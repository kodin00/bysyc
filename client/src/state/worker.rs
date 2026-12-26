//! Deferred crypto/store work: the staging queue and its one worker thread.
//!
//! Everything the WS receive path used to run while holding the state mutex
//! — Megolm/Olm decrypt, engine bootstrap (1024-round KDF), plaintext and
//! message-row writes — is staged here in arrival order and run sequentially
//! by one worker thread holding no lock. Results are published back under a
//! brief state lock; the single FIFO queue keeps per-channel decrypt order
//! identical to arrival order. See [`super`] for the entry point that stages
//! jobs ([`stage_crypto_job`]) and [`super::apply`] for the helpers this
//! worker calls into (decrypt, file envelopes).

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use bysyc_common::protocol::{MailboxItem, MessageDto, WsClientBody, WsClientMsg};
use eframe::egui::Context;

use crate::crypto::{Engine, Envelope, KeyStoreError, prekey_identity};
use crate::store::{HeldMail, Locked, Store};

use super::apply::{Opened, load_file_envelopes, open_message, retry_undecrypted};
use super::{
    ClientState, IncomingSignal, MAILBOX_STALE_MS, MAX_OUTBOX_ACKS, MAX_PENDING_SIGNALS, guard,
    now_ms, push_capped,
};

/// Deferred crypto/store work. Jobs are staged in arrival order, executed
/// sequentially by one worker thread holding no locks, and published back
/// under a brief state lock; the single FIFO keeps decrypt order per channel
/// identical to arrival order.
#[derive(Debug)]
pub(super) enum CryptoJob {
    /// Megolm-decrypt one incoming chat message, persist its plaintext (or
    /// apply its Delete envelope), then insert the row into the live cache.
    Chat { generation: u64, dto: MessageDto },
    /// Hide a deleted message in the store and live cache. Queued (not
    /// applied inline) so it lands after any still-pending decrypt of the
    /// same row; both removals are idempotent.
    Deleted {
        generation: u64,
        channel_id: i64,
        message_id: i64,
    },
    /// Store and ack a batch of mailbox items, import the session shares in
    /// them and retry-decrypt every channel that unlocks. Also worth staging
    /// without items when mail held from earlier may fit now.
    Mailbox {
        generation: u64,
        items: Vec<MailboxItem>,
    },
    /// Open one sealed call signal and hand it to the call subsystem.
    Signal {
        generation: u64,
        from: i64,
        call_id: i64,
        content: String,
    },
    /// Bootstrap the engine from the local store when login staged none
    /// (crash between WS connect and login task). The KDF plus unpickling
    /// of every session is far too slow for the state lock the UI needs
    /// every frame.
    EnsureEngine { generation: u64, username: String },
    /// Retry decryption for one loaded channel's cached rows and rebuild
    /// its attachment chips from persisted envelopes.
    Backfill { generation: u64, channel_id: i64 },
}

/// The staging queue plus a one-worker latch. Locking is leaf-level:
/// staging happens while the state lock may be held (order state → queue);
/// the worker takes the queue lock only to pop or to stage a follow-up,
/// never while holding anything else, so the two locks never nest the
/// other way around.
#[derive(Default)]
pub(super) struct CryptoQueue {
    inner: Mutex<CryptoQueueInner>,
}

#[derive(Default)]
struct CryptoQueueInner {
    queue: VecDeque<CryptoJob>,
    /// Whether a worker thread currently exists. Set under `inner` before
    /// spawning; cleared by the worker when it observes the queue empty
    /// under the same lock — so a job staged in any interleaving either
    /// reaches the running worker or spawns a fresh one.
    worker_alive: bool,
}

/// Test-only latch: when set, [`stage_crypto_job`] enqueues jobs without
/// spawning the crypto worker, so unit tests can assert exactly what
/// [`super::apply_server_msg`] staged (the worker would otherwise pop and run
/// the jobs on another thread before the test could inspect them). The
/// integration tests (`tests/e2e.rs`, `tests/hermetic.rs`) live in separate
/// test binaries that never set this, so their decrypt workers run for real.
/// Set by `apply::apply_tests::Fixture::new`; deliberately never reset — no
/// unit test in this binary relies on the worker, so a single set per process
/// is race-free across parallel tests.
#[cfg(test)]
pub(super) static NO_WORKER: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Test-only: pull every staged job out of the queue. With [`NO_WORKER`] set
/// the worker never ran, so these are exactly the jobs staging pushed.
#[cfg(test)]
pub(super) fn drain_staged(q: &CryptoQueue) -> Vec<CryptoJob> {
    guard(&q.inner).queue.drain(..).collect()
}

/// Test-only: run everything staged (and what that stages) on this thread.
#[cfg(test)]
pub(super) fn run_staged(state: &Arc<Mutex<ClientState>>, store: &Arc<Mutex<Store>>) {
    let worker = CryptoWorker {
        q: Arc::clone(&guard(state).jobs),
        state: Arc::clone(state),
        store: Arc::clone(store),
        ctx: Context::default(),
    };
    while let Some(job) = { guard(&worker.q.inner).queue.pop_front() } {
        worker.job(job);
    }
}

/// Append `job` and make sure exactly one worker thread is draining the
/// queue (see [`CryptoWorker::run`] for the empty-exit protocol).
pub(super) fn stage_crypto_job(
    q: &Arc<CryptoQueue>,
    job: CryptoJob,
    state: &Arc<Mutex<ClientState>>,
    store: &Arc<Mutex<Store>>,
    ctx: &Context,
) {
    #[cfg(test)]
    if NO_WORKER.load(std::sync::atomic::Ordering::Relaxed) {
        guard(&q.inner).queue.push_back(job);
        return;
    }
    let spawn = {
        let mut inner = guard(&q.inner);
        inner.queue.push_back(job);
        if inner.worker_alive {
            false
        } else {
            inner.worker_alive = true;
            true
        }
    };
    if spawn {
        let q = Arc::clone(q);
        let state = Arc::clone(state);
        let store = Arc::clone(store);
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            CryptoWorker {
                q,
                state,
                store,
                ctx,
            }
            .run()
        });
    }
}

/// Decrypt the rows of `channel_id` that have no plaintext yet, behind
/// whatever is already queued (session shares from the mailbox included).
pub fn stage_backfill(
    state: &Arc<Mutex<ClientState>>,
    store: &Arc<Mutex<Store>>,
    ctx: &Context,
    channel_id: i64,
) {
    let (q, generation) = {
        let st = guard(state);
        (Arc::clone(&st.jobs), st.ws_generation)
    };
    let job = CryptoJob::Backfill {
        generation,
        channel_id,
    };
    stage_crypto_job(&q, job, state, store, ctx);
}

/// Everything a worker thread needs: the queue (for the follow-up jobs it
/// stages itself) plus the world handles it gathers from and publishes to.
struct CryptoWorker {
    q: Arc<CryptoQueue>,
    state: Arc<Mutex<ClientState>>,
    store: Arc<Mutex<Store>>,
    ctx: Context,
}

impl CryptoWorker {
    /// Pop and run jobs until the queue is empty, then exit (the latch
    /// clears under the queue lock, atomically with the empty check, so an
    /// idle session holds no thread and nothing staged can be stranded).
    /// A panicking job is caught and logged rather than killing the worker:
    /// the latch would otherwise strand every job staged behind it.
    fn run(&self) {
        loop {
            let job = {
                let mut inner = guard(&self.q.inner);
                match inner.queue.pop_front() {
                    Some(job) => job,
                    None => {
                        inner.worker_alive = false;
                        return;
                    }
                }
            };
            if let Err(p) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.job(job)))
            {
                eprintln!("bysyc: crypto worker job panicked: {p:?}");
            }
        }
    }

    /// Dispatch one job. Every handler re-checks the generation under its
    /// gather lock and drops stale work before touching the engine or
    /// store (sign-out bumped the generation) — except `deleted`, whose
    /// idempotent store write always applies, exactly as this branch's
    /// store delete ran unconditionally before the worker existed.
    fn job(&self, job: CryptoJob) {
        match job {
            CryptoJob::Chat { generation, dto } => self.chat(generation, dto),
            CryptoJob::Deleted {
                generation,
                channel_id,
                message_id,
            } => self.deleted(generation, channel_id, message_id),
            CryptoJob::Mailbox { generation, items } => self.mailbox(generation, items),
            CryptoJob::Signal {
                generation,
                from,
                call_id,
                content,
            } => self.signal(generation, from, call_id, &content),
            CryptoJob::EnsureEngine {
                generation,
                username,
            } => self.ensure_engine(generation, username),
            CryptoJob::Backfill {
                generation,
                channel_id,
            } => self.backfill(generation, channel_id),
        }
    }

    /// What `apply_chat_message` used to do under the state lock, now with
    /// the decrypt outside it: Megolm-decrypt, persist the plaintext (or
    /// apply the Delete), then a brief re-lock to publish the row (or the
    /// delete's effect) and the file chip, plus a repaint. Our own sends
    /// skip decryption: the send task already stored the plaintext from
    /// the REST response, and the engine deliberately holds no
    /// self-import. A row whose key has not arrived (or with no engine yet)
    /// stays in the retry set until a backfill can open it.
    fn chat(&self, generation: u64, dto: MessageDto) {
        let msg_id = dto.id;
        let channel_id = dto.channel_id;
        let (engine, own_id) = {
            let st = guard(&self.state);
            if st.ws_generation != generation {
                return;
            }
            let Some(m) = st.main() else { return };
            (m.engine.clone(), m.account.id)
        };
        // The WS receive loop batches raw inserts; this job can beat the
        // batch to the store. Put the row in first — INSERT OR IGNORE keeps
        // this a no-op when the batch already flushed, and never clobbers a
        // plaintext another path stored. The batch moves the channel's mark.
        {
            let s = guard(&self.store);
            let _ = s.append_message(&dto);
        }
        let mut file = None;
        let mut deleted = None;
        let mut show = true;
        if let Some(engine) = engine
            && dto.sender_id != own_id
        {
            match open_message(
                &engine,
                &self.store,
                msg_id,
                channel_id,
                dto.sender_id,
                &dto.content,
            ) {
                Opened::Text => {}
                Opened::File(fe) => file = Some(fe),
                Opened::Deleted(target) => {
                    deleted = target;
                    show = false; // the carrier never renders
                }
                // A share held back until we heard of its channel may fit
                // now that a message arrived there.
                Opened::Locked(Locked::WaitingForKey) => self.import_held(generation, &engine),
                Opened::Locked(_) => {}
            }
        }
        let repaint = {
            let mut st = guard(&self.state);
            if st.ws_generation != generation {
                return;
            }
            match st.main_mut() {
                Some(m) => {
                    if let Some(target) = deleted {
                        m.remove_message(channel_id, target);
                    }
                    if show {
                        let theirs = dto.sender_id != own_id;
                        m.append_message(dto);
                        if theirs && !m.is_selected_channel(channel_id) {
                            m.unread.insert(channel_id);
                        }
                    }
                    if let Some(fe) = file {
                        m.file_meta.insert(msg_id, fe);
                    }
                    true
                }
                None => false,
            }
        };
        if repaint {
            self.ctx.request_repaint();
        }
    }

    /// Hide a deleted message: the store write first (idempotent), then a
    /// brief re-lock to drop the live row. The queue guarantees this runs
    /// after any still-pending decrypt of the same row.
    fn deleted(&self, generation: u64, channel_id: i64, message_id: i64) {
        let _ = guard(&self.store).delete_message(message_id);
        let repaint = {
            let mut st = guard(&self.state);
            if st.ws_generation != generation {
                return;
            }
            match st.main_mut() {
                Some(m) => {
                    m.remove_message(channel_id, message_id);
                    true
                }
                None => false,
            }
        };
        if repaint {
            self.ctx.request_repaint();
        }
    }

    /// Take mailbox items off the Instance: each is stored here as it came
    /// and acked, so that items we cannot open yet never hold up the ones
    /// behind them. [`CryptoWorker::import_held`] does the rest.
    ///
    /// Acks flush straight out when the socket handle exists, else they queue
    /// in [`super::MainState::outbox_acks`] for the WS loop's follow-up drain
    /// (there is no handle at the first Ready yet).
    fn mailbox(&self, generation: u64, items: Vec<MailboxItem>) {
        let engine = {
            let st = guard(&self.state);
            if st.ws_generation != generation {
                return;
            }
            let Some(m) = st.main() else { return };
            m.engine.clone()
        };
        let mut acks: Vec<i64> = Vec::new();
        for item in items {
            let mail = HeldMail {
                item_id: item.id,
                sender_id: item.sender_id,
                content: item.content.into_bytes(),
                opened: false,
                created_at_ms: item.created_at_ms,
            };
            let held = guard(&self.store).hold_mail(&mail);
            match held {
                Ok(()) => acks.push(item.id),
                Err(e) => eprintln!("bysyc: storing mailbox item {} failed: {e}", item.id),
            }
        }
        if !acks.is_empty() {
            let mut st = guard(&self.state);
            if st.ws_generation != generation {
                return;
            }
            if let Some(m) = st.main_mut() {
                let sent = m.net.as_ref().is_some_and(|h| {
                    h.out
                        .try_send(WsClientMsg {
                            id: crate::net::next_msg_id(),
                            body: WsClientBody::AckMailbox { ids: acks.clone() },
                        })
                        .is_ok()
                });
                if !sent {
                    for id in acks {
                        push_capped(&mut m.outbox_acks, id, MAX_OUTBOX_ACKS);
                    }
                }
            }
        }
        if let Some(engine) = engine {
            self.import_held(generation, &engine);
        }
        self.ctx.request_repaint();
    }

    /// Decrypt held mail as received, expected to be an
    /// [`Envelope::SessionShare`] over Olm from the sender's pinned identity,
    /// and store its opened form. It stays as it is while the sender's
    /// identity is unknown or not the one we pinned, and is dropped if it can
    /// never be of use: stale, damaged, not a share.
    fn open_held(
        &self,
        engine: &Engine,
        mail: &HeldMail,
        identity: Option<&str>,
    ) -> Option<HeldMail> {
        let discard = || {
            let _ = guard(&self.store).drop_held_mail(mail.item_id);
        };
        let Ok(content) = std::str::from_utf8(&mail.content) else {
            discard();
            return None;
        };
        let identity = identity?;
        if prekey_identity(content).is_some_and(|key| key != identity) {
            return None; // from an identity nobody accepted
        }
        let mut opened = None;
        let decrypted = engine.olm_decrypt_from(mail.sender_id, identity, content, |text| {
            if !matches!(Envelope::from_json(text), Ok(Envelope::SessionShare { .. })) {
                return;
            }
            // Before the ratchet moves on: it opens only once.
            match engine.seal_local(text) {
                Ok(sealed) => {
                    let mail = HeldMail {
                        content: sealed,
                        opened: true,
                        ..mail.clone()
                    };
                    if let Err(e) = guard(&self.store).hold_mail(&mail) {
                        eprintln!("bysyc: storing a session share failed: {e}");
                    }
                    opened = Some(mail);
                }
                Err(e) => eprintln!("bysyc: sealing a session share failed: {e}"),
            }
        });
        if let Err(e) = decrypted {
            eprintln!("bysyc: discarding mailbox item {}: {e}", mail.item_id);
        }
        if opened.is_none() {
            discard();
        }
        opened
    }

    /// Open the held mail that can be opened by now, import every session
    /// share whose sender may send in the channel it is for, and stage a
    /// backfill for the channels that unlocks. A share for a channel or
    /// member we have not heard of yet stays held.
    fn import_held(&self, generation: u64, engine: &Engine) {
        let held = guard(&self.store).held_mail();
        let now = now_ms();
        let mut unlocked: Vec<i64> = Vec::new();
        for mail in held {
            if now.saturating_sub(mail.created_at_ms) > MAILBOX_STALE_MS {
                let _ = guard(&self.store).drop_held_mail(mail.item_id);
                continue;
            }
            let mail = if mail.opened {
                mail
            } else {
                let identity = {
                    let st = guard(&self.state);
                    if st.ws_generation != generation {
                        return;
                    }
                    let Some(m) = st.main() else { return };
                    m.trust.pin(mail.sender_id).map(|p| p.key.clone())
                };
                match self.open_held(engine, &mail, identity.as_deref()) {
                    Some(mail) => mail,
                    None => continue,
                }
            };
            let sender_id = mail.sender_id;
            let share = engine
                .open_local(&mail.content)
                .and_then(|json| Envelope::from_json(&json));
            let Ok(Envelope::SessionShare {
                channel_id,
                session_id,
                session_key,
                from,
                to,
            }) = share
            else {
                let _ = guard(&self.store).drop_held_mail(mail.item_id);
                continue;
            };
            let allowed = {
                let st = guard(&self.state);
                if st.ws_generation != generation {
                    return;
                }
                let Some(m) = st.main() else { return };
                let misdirected = from.is_some_and(|id| id != sender_id)
                    || to.is_some_and(|id| id != m.account.id);
                if misdirected {
                    Some(false)
                } else {
                    m.may_send_in(channel_id, sender_id)
                }
            };
            // Someone who left since may still have written there.
            let allowed = allowed.or_else(|| {
                guard(&self.store)
                    .has_message_from(channel_id, sender_id)
                    .then_some(true)
            });
            match allowed {
                Some(true) => {
                    let imported =
                        engine.megolm_import(channel_id, sender_id, &session_id, &session_key);
                    if let Err(e) = &imported {
                        eprintln!("bysyc: megolm import failed (channel {channel_id}): {e}");
                    }
                    match imported {
                        Ok(()) if !unlocked.contains(&channel_id) => unlocked.push(channel_id),
                        // Would be gone after a restart: keep the mail.
                        Err(e) if e.is::<KeyStoreError>() => continue,
                        _ => {}
                    }
                }
                Some(false) => eprintln!(
                    "bysyc: refusing a session share from account {sender_id} for channel \
                     {channel_id}"
                ),
                None => continue,
            }
            let _ = guard(&self.store).drop_held_mail(mail.item_id);
        }
        // A freshly imported session may unlock history we already cached —
        // stage a backfill behind whatever is already queued.
        for channel_id in unlocked {
            stage_crypto_job(
                &self.q,
                CryptoJob::Backfill {
                    generation,
                    channel_id,
                },
                &self.state,
                &self.store,
                &self.ctx,
            );
        }
    }

    /// Unseal one call signal (ADR 0009). It counts only if it comes from
    /// the pinned identity of the account the Instance names and was made
    /// for this very call; anything else is dropped.
    fn signal(&self, generation: u64, from: i64, call_id: i64, content: &str) {
        let (engine, me, identity) = {
            let st = guard(&self.state);
            if st.ws_generation != generation {
                return;
            }
            let Some(m) = st.main() else { return };
            let Some(engine) = m.engine.clone() else {
                return;
            };
            (engine, m.account.id, m.trust.key(from).map(str::to_string))
        };
        let Some(identity) = identity else {
            eprintln!("bysyc: ignoring a call signal: no trusted key for account {from}");
            return;
        };
        let opened = engine
            .olm_decrypt_from(from, &identity, content, |_| {})
            .and_then(|json| Envelope::from_json(&json))
            .and_then(|envelope| {
                envelope
                    .open_call_signal(call_id, from, me, now_ms())
                    .map_err(anyhow::Error::msg)
            });
        let kind = match opened {
            Ok(kind) => kind,
            Err(e) => {
                eprintln!("bysyc: ignoring a call signal from account {from}: {e}");
                return;
            }
        };
        {
            let mut st = guard(&self.state);
            if st.ws_generation != generation {
                return;
            }
            let Some(m) = st.main_mut() else { return };
            push_capped(
                &mut m.pending_signals,
                IncomingSignal {
                    from,
                    call_id,
                    kind,
                    sealed: true,
                },
                MAX_PENDING_SIGNALS,
            );
        }
        self.ctx.request_repaint();
    }

    /// Build the engine when login staged none: the KDF, unpickling of
    /// every session and the initial re-persist all happen on this thread;
    /// a brief re-lock then attaches the engine or surfaces the failure
    /// notice.
    fn ensure_engine(&self, generation: u64, username: String) {
        if guard(&self.state).ws_generation != generation {
            return; // session superseded — no KDF for a dead world
        }
        let engine = crate::store::bootstrap_engine(&self.store, &username);
        let repaint = {
            let mut st = guard(&self.state);
            if st.ws_generation != generation {
                return;
            }
            match st.main_mut() {
                Some(m) if m.engine.is_none() => match engine {
                    Ok(engine) => {
                        m.engine = Some(engine);
                        true
                    }
                    Err(e) => {
                        eprintln!("bysyc: {e}");
                        m.notice = Some("crypto engine unavailable — sending disabled".into());
                        true
                    }
                },
                _ => false,
            }
        };
        if repaint {
            self.ctx.request_repaint();
        }
    }

    /// The retry pass ([`retry_undecrypted`]) plus the persisted-envelope
    /// rebuild ([`load_file_envelopes`]), run with no state lock held; only
    /// publishing the results needs the world.
    fn backfill(&self, generation: u64, channel_id: i64) {
        let (engine, own_id, known) = {
            let st = guard(&self.state);
            if st.ws_generation != generation {
                return;
            }
            let Some(m) = st.main() else { return };
            (
                m.engine.clone(),
                m.account.id,
                m.file_meta.keys().copied().collect::<HashSet<i64>>(),
            )
        };
        let mut files = load_file_envelopes(&self.store, channel_id, &known);
        let mut changed = !files.is_empty();
        let mut deleted = Vec::new();
        if let Some(engine) = engine {
            self.import_held(generation, &engine);
            let retried = retry_undecrypted(&engine, own_id, &self.store, channel_id);
            files.extend(retried.0);
            deleted = retried.1;
            changed |= retried.2;
        }
        if !changed {
            return;
        }
        let repaint = {
            let mut st = guard(&self.state);
            if st.ws_generation != generation {
                return;
            }
            match st.main_mut() {
                Some(m) => {
                    for id in deleted {
                        m.remove_message(channel_id, id);
                    }
                    for (id, fe) in files {
                        m.file_meta.insert(id, fe);
                    }
                    true
                }
                None => false,
            }
        };
        if repaint {
            self.ctx.request_repaint();
        }
    }
}

/// The receive path with real engines on both ends, minus the network: every
/// ciphertext is made by a peer's [`Engine`] and fed in as a server message.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MemKeyStore;
    use crate::state::{MainState, accept_identity, apply_server_msg, stage_backfill};
    use bysyc_common::protocol::{
        AccountBrief, AccountInfo, CallSignalKind, ChannelInfo, ChannelKind, DmChannel, GuildInfo,
        MessageKind, WsServerBody, WsServerMsg,
    };

    const ME: i64 = 1;
    const BOB: i64 = 2;
    const CAROL: i64 = 3;
    const DM: i64 = 200;
    const GUILD: i64 = 100;
    const GENERAL: i64 = 101;

    fn engine(keys: &Arc<MemKeyStore>) -> Engine {
        Engine::new(keys.clone(), "pass".into()).unwrap()
    }

    fn channel(id: i64, guild_id: Option<i64>, kind: ChannelKind) -> ChannelInfo {
        ChannelInfo {
            id,
            guild_id,
            kind,
            name: format!("c{id}"),
        }
    }

    struct Peer {
        id: i64,
        engine: Engine,
    }

    impl Peer {
        fn new(id: i64) -> Peer {
            Peer {
                id,
                engine: engine(&Arc::default()),
            }
        }

        fn brief(&self) -> AccountBrief {
            AccountBrief {
                id: self.id,
                username: format!("user{}", self.id),
                identity_key: self.engine.identity_key(),
                online: true,
            }
        }
    }

    struct Fixture {
        state: Arc<Mutex<ClientState>>,
        store: Arc<Mutex<Store>>,
        keys: Arc<MemKeyStore>,
        next_id: std::cell::Cell<i64>,
    }

    impl Fixture {
        /// Signed in; a DM with `bob`, no guild.
        fn new(bob: &Peer) -> Fixture {
            NO_WORKER.store(true, std::sync::atomic::Ordering::Relaxed);
            let f = Fixture {
                state: Arc::default(),
                store: Arc::new(Mutex::new(
                    Store::open(std::path::Path::new(":memory:")).expect("open store"),
                )),
                keys: Arc::default(),
                next_id: std::cell::Cell::new(1000),
            };
            f.ready(bob, vec![], vec![]);
            f
        }

        fn ready(&self, bob: &Peer, guilds: Vec<GuildInfo>, mailbox: Vec<MailboxItem>) {
            {
                let mut st = guard(&self.state);
                if st.main().is_none() {
                    st.pending_engine = Some(Arc::new(engine(&self.keys)));
                }
            }
            self.apply(WsServerBody::Ready {
                account: AccountInfo {
                    id: ME,
                    username: "me".into(),
                    identity_key: String::new(),
                    created_at_ms: 0,
                    is_admin: false,
                },
                friends: vec![bob.brief()],
                incoming_requests: vec![],
                outgoing_requests: vec![],
                guilds,
                dm_channels: vec![DmChannel {
                    channel: channel(DM, None, ChannelKind::Dm),
                    peer: bob.brief(),
                }],
                mailbox,
            });
        }

        /// The app is closed and opened again: only store and keys survive.
        fn restart(&mut self, bob: &Peer, mailbox: Vec<MailboxItem>) {
            self.state = Arc::default();
            self.ready(bob, vec![], mailbox);
        }

        fn apply(&self, body: WsServerBody) {
            apply_server_msg(
                &self.state,
                &self.store,
                &Context::default(),
                WsServerMsg { body },
            );
            run_staged(&self.state, &self.store);
        }

        fn main<T>(&self, f: impl FnOnce(&mut MainState) -> T) -> T {
            f(guard(&self.state).main_mut().expect("signed in"))
        }

        fn engine(&self) -> Arc<Engine> {
            self.main(|m| m.engine.clone().unwrap())
        }

        fn id(&self) -> i64 {
            self.next_id.set(self.next_id.get() + 1);
            self.next_id.get()
        }

        /// `peer` encrypts `envelope` for `channel`, holding a session for
        /// us alone.
        fn encrypt(&self, peer: &Peer, channel: i64, envelope: &Envelope) -> String {
            let me = (ME, self.engine().identity_key());
            peer.engine.prepare_outbound(channel, &[me]).unwrap();
            peer.engine
                .megolm_encrypt(channel, &envelope.to_json().unwrap())
                .unwrap()
                .1
        }

        /// The mailbox item with `peer`'s current session key for `channel`.
        fn share(&self, peer: &Peer, channel: i64) -> MailboxItem {
            let sid = peer.engine.outbound_session_id(channel).unwrap();
            let mine = self.engine();
            let otk = (!peer.engine.has_olm_session(ME, &mine.identity_key()))
                .then(|| mine.uploadable_otks(1).remove(0));
            let content = peer
                .engine
                .wrap_share(peer.id, channel, ME, &sid, otk.as_deref())
                .unwrap();
            self.mail(peer, content)
        }

        fn mail(&self, peer: &Peer, content: String) -> MailboxItem {
            MailboxItem {
                id: self.id(),
                sender_id: peer.id,
                content,
                created_at_ms: now_ms(),
            }
        }

        fn deliver(&self, sender: i64, channel_id: i64, content: &str) -> i64 {
            let id = self.id();
            self.apply(WsServerBody::Message(MessageDto {
                id,
                channel_id,
                sender_id: sender,
                kind: MessageKind::Chat,
                content: content.into(),
                reply_to: None,
                attachment: None,
                created_at_ms: id,
            }));
            id
        }

        fn chat(&self, peer: &Peer, channel: i64, text: &str) -> i64 {
            let content = self.encrypt(peer, channel, &chat(text));
            self.deliver(peer.id, channel, &content)
        }

        fn plaintext(&self, id: i64) -> Option<String> {
            guard(&self.store).plaintext(id)
        }

        fn locked(&self, id: i64) -> Locked {
            guard(&self.store).locked(id)
        }

        fn acks(&self) -> Vec<i64> {
            self.main(|m| std::mem::take(&mut m.outbox_acks))
        }

        fn shown(&self, channel: i64) -> Vec<i64> {
            self.main(|m| {
                m.messages
                    .get(&channel)
                    .map(|v| v.iter().map(|x| x.id).collect())
                    .unwrap_or_default()
            })
        }
    }

    fn chat(text: &str) -> Envelope {
        Envelope::Chat {
            text: text.into(),
            reply_to: None,
        }
    }

    fn guild(members: &[&Peer]) -> GuildInfo {
        GuildInfo {
            id: GUILD,
            name: "g".into(),
            owner_id: BOB,
            channels: vec![channel(GENERAL, Some(GUILD), ChannelKind::Text)],
            members: members.iter().map(|p| p.brief()).collect(),
        }
    }

    #[test]
    fn a_message_waits_for_its_key_and_opens_when_it_arrives() {
        let bob = Peer::new(BOB);
        let f = Fixture::new(&bob);
        let msg = f.chat(&bob, DM, "early");
        assert_eq!(f.plaintext(msg), None);
        assert_eq!(f.locked(msg), Locked::WaitingForKey);
        assert_eq!(f.shown(DM), vec![msg], "shown, but as waiting");

        let item = f.share(&bob, DM);
        f.apply(WsServerBody::MailboxAppend(item.clone()));
        assert_eq!(f.plaintext(msg).as_deref(), Some("early"));
        assert_eq!(f.acks(), vec![item.id]);
        let next = f.chat(&bob, DM, "later");
        assert_eq!(f.plaintext(next).as_deref(), Some("later"));
    }

    #[test]
    fn a_waiting_message_opens_after_a_restart_too() {
        let bob = Peer::new(BOB);
        let mut f = Fixture::new(&bob);
        let msg = f.chat(&bob, DM, "early");
        let item = f.share(&bob, DM);
        f.restart(&bob, vec![item.clone()]);
        assert_eq!(f.plaintext(msg).as_deref(), Some("early"));
        assert_eq!(f.acks(), vec![item.id]);
    }

    /// The share was acked before its channel was known; it must not depend
    /// on the Instance still having it.
    #[test]
    fn a_share_for_an_unknown_channel_is_held_across_a_restart() {
        let bob = Peer::new(BOB);
        let mut f = Fixture::new(&bob);
        let content = f.encrypt(&bob, GENERAL, &chat("hello guild"));
        let item = f.share(&bob, GENERAL);
        f.apply(WsServerBody::MailboxAppend(item.clone()));
        assert_eq!(f.acks(), vec![item.id]);
        assert_eq!(guard(&f.store).held_mail().len(), 1);

        f.restart(&bob, vec![]);
        f.apply(WsServerBody::GuildJoined {
            guild: guild(&[&bob]),
        });
        assert!(guard(&f.store).held_mail().is_empty());
        let msg = f.deliver(BOB, GENERAL, &content);
        assert_eq!(f.plaintext(msg).as_deref(), Some("hello guild"));
    }

    /// The ack got lost, so the Instance delivers the item again.
    #[test]
    fn a_share_delivered_twice_while_it_waits_is_not_lost() {
        let bob = Peer::new(BOB);
        let mut f = Fixture::new(&bob);
        let content = f.encrypt(&bob, GENERAL, &chat("hello guild"));
        let item = f.share(&bob, GENERAL);
        f.apply(WsServerBody::MailboxAppend(item.clone()));
        f.acks();
        f.restart(&bob, vec![item.clone()]);
        assert_eq!(f.acks(), vec![item.id]);

        f.apply(WsServerBody::GuildJoined {
            guild: guild(&[&bob]),
        });
        let msg = f.deliver(BOB, GENERAL, &content);
        assert_eq!(f.plaintext(msg).as_deref(), Some("hello guild"));
    }

    #[test]
    fn a_session_key_is_held_until_it_is_stored() {
        use std::sync::atomic::Ordering::Relaxed;
        let bob = Peer::new(BOB);
        let mut f = Fixture::new(&bob);
        let msg = f.chat(&bob, DM, "hi");
        let item = f.share(&bob, DM);
        f.keys.read_only.store(true, Relaxed);
        f.apply(WsServerBody::MailboxAppend(item));
        assert_eq!(guard(&f.store).held_mail().len(), 1);

        f.keys.read_only.store(false, Relaxed);
        f.restart(&bob, vec![]);
        assert_eq!(f.plaintext(msg).as_deref(), Some("hi"));
        assert!(guard(&f.store).held_mail().is_empty());
    }

    #[test]
    fn mail_from_a_stranger_is_held_until_their_identity_is_known() {
        let (bob, carol) = (Peer::new(BOB), Peer::new(CAROL));
        let f = Fixture::new(&bob);
        f.apply(WsServerBody::GuildJoined { guild: guild(&[]) });
        let msg = f.chat(&carol, GENERAL, "hi, new here");
        let item = f.share(&carol, GENERAL);
        f.apply(WsServerBody::MailboxAppend(item.clone()));
        assert_eq!(f.acks(), vec![item.id], "it must not hold up what follows");
        let held = guard(&f.store).held_mail();
        assert_eq!((held.len(), held[0].opened), (1, false));
        assert_eq!(f.plaintext(msg), None);

        f.apply(WsServerBody::MemberJoined {
            guild_id: GUILD,
            account: carol.brief(),
        });
        assert_eq!(f.plaintext(msg).as_deref(), Some("hi, new here"));
        assert!(guard(&f.store).held_mail().is_empty());
    }

    #[test]
    fn mail_that_can_never_be_used_is_acked_once() {
        let bob = Peer::new(BOB);
        let f = Fixture::new(&bob);
        // Not a ciphertext at all.
        let junk = f.mail(&bob, "junk".into());
        // Too old to matter.
        let mut stale = f.mail(&bob, "junk".into());
        stale.created_at_ms -= MAILBOX_STALE_MS + 1000;
        // Encrypted properly, but no share.
        let mine = f.engine();
        let otk = mine.uploadable_otks(1).remove(0);
        let ct = bob
            .engine
            .olm_encrypt_to(ME, &mine.identity_key(), Some(&otk), "\"hello\"")
            .unwrap();
        let odd = f.mail(&bob, ct);
        let ids = [junk.id, stale.id, odd.id];
        f.ready(&bob, vec![], vec![junk, stale, odd]);
        assert_eq!(f.acks(), ids);
        assert!(guard(&f.store).held_mail().is_empty());
    }

    #[test]
    fn a_share_counts_only_from_someone_who_can_send_in_the_channel() {
        let (bob, carol) = (Peer::new(BOB), Peer::new(CAROL));
        let f = Fixture::new(&bob);
        f.main(|m| m.learn_identity(CAROL, &carol.engine.identity_key()));
        let msg = f.chat(&carol, DM, "let me in");
        f.apply(WsServerBody::MailboxAppend(f.share(&carol, DM)));
        assert_eq!(f.plaintext(msg), None, "not a party to this DM");
        assert!(guard(&f.store).held_mail().is_empty(), "nor held");

        // Made for somebody else, or claiming another sender.
        for (from, to) in [(Some(BOB), Some(CAROL)), (Some(CAROL), Some(ME))] {
            let content = f.encrypt(&bob, DM, &chat("x"));
            let share = Envelope::SessionShare {
                channel_id: DM,
                session_id: bob.engine.outbound_session_id(DM).unwrap(),
                session_key: "irrelevant".into(),
                from,
                to,
            };
            let mine = f.engine();
            let otk = mine.uploadable_otks(1).remove(0);
            let ct = bob
                .engine
                .olm_encrypt_to(
                    ME,
                    &mine.identity_key(),
                    Some(&otk),
                    &share.to_json().unwrap(),
                )
                .unwrap();
            let item = f.mail(&bob, ct);
            f.apply(WsServerBody::MailboxAppend(item));
            let msg = f.deliver(BOB, DM, &content);
            assert_eq!(f.plaintext(msg), None);
            assert!(guard(&f.store).held_mail().is_empty());
        }
    }

    /// The peer reinstalled: nothing under the new identity counts until the
    /// user accepts it, then everything that waited opens.
    #[test]
    fn a_changed_identity_waits_for_the_user_and_then_recovers() {
        let old_bob = Peer::new(BOB);
        let mut f = Fixture::new(&old_bob);
        let before = f.chat(&old_bob, DM, "old times");
        f.apply(WsServerBody::MailboxAppend(f.share(&old_bob, DM)));
        assert!(f.plaintext(before).is_some());
        f.acks();

        let bob = Peer::new(BOB);
        f.apply(WsServerBody::FriendRequestAccepted { by: bob.brief() });
        assert!(f.main(|m| m.trust.is_blocked(BOB)));
        let to = f.main(|m| m.recipients(DM)).unwrap();
        assert_eq!((to.trusted.len(), to.blocked), (0, vec![BOB]));

        let msg = f.chat(&bob, DM, "it is me");
        let item = f.share(&bob, DM);
        f.apply(WsServerBody::MailboxAppend(item.clone()));
        assert_eq!(f.plaintext(msg), None);
        assert_eq!(f.acks(), vec![item.id]);
        // Nor does it get lost if the user takes their time.
        f.restart(&bob, vec![]);
        assert!(f.main(|m| m.trust.is_blocked(BOB)));

        let rt = tokio::runtime::Runtime::new().unwrap();
        let accept = |key: &str| {
            let done = accept_identity(
                &f.state,
                &f.store,
                &Context::default(),
                rt.handle(),
                BOB,
                key,
            );
            run_staged(&f.state, &f.store);
            done
        };
        assert!(!accept("some other key"));
        assert!(f.main(|m| m.trust.is_blocked(BOB)));
        assert!(accept(&bob.engine.identity_key()));
        assert_eq!(f.plaintext(msg).as_deref(), Some("it is me"));
        assert!(f.plaintext(before).is_some(), "history stays readable");
        let to = f.main(|m| m.recipients(DM)).unwrap();
        assert_eq!(to.trusted, vec![(BOB, bob.engine.identity_key())]);
        assert!(
            !f.engine()
                .has_olm_session(BOB, &old_bob.engine.identity_key())
        );
    }

    /// Our own message echoes back after we moved on to another channel.
    #[test]
    fn only_what_others_say_makes_a_channel_unread() {
        let bob = Peer::new(BOB);
        let f = Fixture::new(&bob);
        f.deliver(ME, DM, "mine");
        assert!(f.main(|m| m.unread.is_empty()));
        f.chat(&bob, DM, "his");
        assert!(f.main(|m| m.unread.contains(&DM)));
    }

    #[test]
    fn a_replayed_or_moved_message_does_not_open_twice() {
        let bob = Peer::new(BOB);
        let f = Fixture::new(&bob);
        f.apply(WsServerBody::GuildJoined {
            guild: guild(&[&bob]),
        });
        let content = f.encrypt(&bob, DM, &chat("pay carol"));
        f.apply(WsServerBody::MailboxAppend(f.share(&bob, DM)));
        let first = f.deliver(BOB, DM, &content);
        assert_eq!(f.plaintext(first).as_deref(), Some("pay carol"));

        let again = f.deliver(BOB, DM, &content);
        assert_eq!(f.plaintext(again), None);
        assert_eq!(f.locked(again), Locked::Invalid);
        let moved = f.deliver(BOB, GENERAL, &content);
        assert_eq!(f.plaintext(moved), None);
        let stolen = f.deliver(CAROL, DM, &content);
        assert_eq!(f.plaintext(stolen), None);
        assert!(f.plaintext(first).is_some(), "the original is unharmed");
    }

    #[test]
    fn a_delete_envelope_only_removes_its_senders_own_messages() {
        let (bob, carol) = (Peer::new(BOB), Peer::new(CAROL));
        let f = Fixture::new(&bob);
        f.apply(WsServerBody::GuildJoined {
            guild: guild(&[&bob, &carol]),
        });
        let hers = f.chat(&carol, GENERAL, "keep me");
        f.apply(WsServerBody::MailboxAppend(f.share(&carol, GENERAL)));
        let his = f.chat(&bob, GENERAL, "oops");
        f.apply(WsServerBody::MailboxAppend(f.share(&bob, GENERAL)));
        let elsewhere = f.chat(&bob, DM, "in the DM");

        for target in [hers, elsewhere, his] {
            let content = f.encrypt(&bob, GENERAL, &Envelope::Delete { target });
            f.deliver(BOB, GENERAL, &content);
        }
        assert_eq!(f.shown(GENERAL), vec![hers], "no carrier is shown either");
        assert_eq!(f.shown(DM), vec![elsewhere]);
        let stored: Vec<i64> = guard(&f.store)
            .messages_for(GENERAL, None, 10)
            .iter()
            .map(|m| m.id)
            .collect();
        assert_eq!(stored, vec![hers]);
    }

    /// Rows cached without a key: the backfill that follows its arrival also
    /// restores attachment chips and applies deletes.
    #[test]
    fn backfill_restores_files_and_applies_deletes() {
        let bob = Peer::new(BOB);
        let mut f = Fixture::new(&bob);
        let file = Envelope::File {
            name: "cat.png".into(),
            size: 12345,
            nonce: "bm9uY2U=".into(),
            key: "a2V5".into(),
            attachment_id: 300,
        };
        let content = f.encrypt(&bob, DM, &file);
        let msg = f.deliver(BOB, DM, &content);
        let oops = f.chat(&bob, DM, "oops");
        let content = f.encrypt(&bob, DM, &Envelope::Delete { target: oops });
        f.deliver(BOB, DM, &content);
        assert_eq!(f.shown(DM).len(), 3);

        f.apply(WsServerBody::MailboxAppend(f.share(&bob, DM)));
        assert_eq!(f.shown(DM), vec![msg]);
        assert_eq!(
            f.main(|m| m.file_meta.get(&msg).cloned()),
            Some(file.clone())
        );
        assert_eq!(
            f.plaintext(msg).as_deref(),
            Some("[file: cat.png (12.1 KiB)]")
        );

        // After a restart nothing is left to decrypt; the chip comes back
        // from the persisted envelope.
        f.restart(&bob, vec![]);
        assert!(f.main(|m| m.file_meta.is_empty()));
        stage_backfill(&f.state, &f.store, &Context::default(), DM);
        run_staged(&f.state, &f.store);
        assert_eq!(f.main(|m| m.file_meta.get(&msg).cloned()), Some(file));
    }

    #[test]
    fn a_sealed_signal_opens_once_for_its_own_call() {
        let bob = Peer::new(BOB);
        let f = Fixture::new(&bob);
        let mine = f.engine();
        let seal = |call_id, from, sent_at_ms| {
            let signal = Envelope::CallSignal {
                call_id,
                from,
                to: ME,
                sent_at_ms,
                kind: CallSignalKind::Offer { sdp: "v=0".into() },
            };
            let otk = (!bob.engine.has_olm_session(ME, &mine.identity_key()))
                .then(|| mine.uploadable_otks(1).remove(0));
            bob.engine
                .olm_encrypt_to(
                    ME,
                    &mine.identity_key(),
                    otk.as_deref(),
                    &signal.to_json().unwrap(),
                )
                .unwrap()
        };
        let relay = |from, call_id, content: &str| {
            f.apply(WsServerBody::CallSignal {
                call_id,
                from,
                kind: CallSignalKind::Sealed {
                    content: content.into(),
                },
            });
            f.main(|m| std::mem::take(&mut m.pending_signals))
        };

        let good = seal(DM, BOB, now_ms());
        assert_eq!(
            relay(BOB, DM, &good),
            vec![IncomingSignal {
                from: BOB,
                call_id: DM,
                kind: CallSignalKind::Offer { sdp: "v=0".into() },
                sealed: true,
            }]
        );
        assert!(relay(BOB, DM, &good).is_empty(), "delivered twice");
        assert!(
            relay(BOB, GENERAL, &seal(DM, BOB, now_ms())).is_empty(),
            "another call"
        );
        assert!(
            relay(CAROL, DM, &seal(DM, BOB, now_ms())).is_empty(),
            "another sender"
        );
        assert!(
            relay(BOB, DM, &seal(DM, BOB, now_ms() - 3_600_000)).is_empty(),
            "an hour late"
        );
        assert_eq!(relay(BOB, DM, &seal(DM, BOB, now_ms())).len(), 1);

        // Blocked: not even from the identity we knew.
        let last = seal(DM, BOB, now_ms());
        f.main(|m| m.learn_identity(BOB, "another key"));
        assert!(relay(BOB, DM, &last).is_empty());
    }
}
