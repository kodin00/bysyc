//! Client world state shared between the UI thread and background network
//! tasks through `Arc<Mutex<ClientState>>`.
//!
//! The UI locks per frame (friends-scale data, short critical sections);
//! network tasks lock to push deltas and then call [`egui::Context::request_repaint`].
//!
//! `apply_server_msg` (in [`apply`]) is the single entry point through which
//! every server-pushed [`WsServerMsg`] mutates the world — the WS loop in
//! [`crate::net`] calls it, nothing else touches these fields ad hoc.
//! It only performs cheap mutations under the lock: the expensive tail of
//! each event (Megolm/Olm decrypt, engine bootstrap, SQLite plaintext and
//! message-row writes) is staged onto the crypto queue ([`worker`]) and run
//! by one worker thread holding no lock, which re-locks briefly to publish
//! its results. The single FIFO queue keeps per-channel decrypt order
//! identical to arrival order.
//!
//! # Submodules
//!
//! - [`mod@crate::state`]: the world ([`MainState`]) and the session root
//!   ([`ClientState`]), plus the small lock/time helpers every other
//!   submodule reaches for (`now_ms`, `guard`, `push_capped`, the queue
//!   caps, `TYPING_TTL_SECS`, `MAILBOX_STALE_MS`).
//! - [`worker`]: the deferred crypto queue — [`worker::CryptoJob`] plus the
//!   one-worker lifecycle that drains it.
//! - [`trust`]: which Identity Key each account is pinned to (ADR 0009).
//! - [`apply`]: [`apply::apply_server_msg`] (the WS receive entry point) and
//!   the file-envelope helpers shared between it and the worker.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use bysyc_common::protocol::{
    AccountBrief, AccountInfo, CallSignalKind, ChannelKind, DmChannel, FriendList, GuildInfo,
    MessageDto,
};

use crate::crypto::{Engine, Envelope};
use crate::net::NetHandle;
use crate::store::Store;

mod apply;
pub mod trust;
mod worker;

use trust::Trust;
use worker::CryptoJob;

// Re-export the public items that moved into the submodules so every
// `crate::state::*` / `state::*` call site continues to resolve unchanged.
pub use apply::{apply_server_msg, file_row_text, human_size, is_image_name};

/// Current Unix time in whole milliseconds.
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Lock ignoring poisoning: one panicking thread must not take the UI down.
pub fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// How long a typing indicator stays valid after the last `Typing` event.
pub const TYPING_TTL_SECS: u64 = 6;

/// A mailbox item older than this is acked and dropped unread: session shares
/// older than a week predate any rotation window we care about (ADR 0001
/// rotates at 100 messages / 1 week), so they cannot unlock anything the
/// user still sees.
pub const MAILBOX_STALE_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// Caps for the producer→consumer queues the WS path pushes and other
/// subsystems drain per frame or per socket tick
/// ([`MainState::pending_signals`], [`MainState::outbox_acks`]): a flooding server must not grow client
/// memory without bound. Pushes past a cap drop the OLDEST entry.
pub(super) const MAX_PENDING_SIGNALS: usize = 128;
pub(super) const MAX_OUTBOX_ACKS: usize = 1024;

/// Push `item` onto `v`, evicting the oldest entry once `cap` is reached
/// (the drains consume whatever survived; a dropped head is treated as
/// consumed rather than queued forever).
pub(super) fn push_capped<T>(v: &mut Vec<T>, item: T, cap: usize) {
    if v.len() >= cap {
        v.remove(0);
    }
    v.push(item);
}

// ---------------------------------------------------------------------------
// Phases
// ---------------------------------------------------------------------------

/// Top-level application phase. `Connecting` exists only between a
/// login/restore click and the first WS `Ready`; once [`Phase::LoggedIn`],
/// a dropped socket keeps the world and flips [`MainState::connection`].
#[allow(clippy::large_enum_variant)] // lives behind Arc<Mutex<ClientState>>; boxing the live variant would only add an alloc
pub enum Phase {
    /// No session — show the login view.
    Disconnected,
    /// Auth in flight or waiting for the first WS `Ready` (status text).
    Connecting(String),
    /// Signed in; the whole world lives in [`MainState`].
    LoggedIn(MainState),
}

/// Socket state while logged in.
pub enum ConnStatus {
    Online,
    /// Backing off before the next reconnect attempt (reason shown to user).
    Reconnecting(String),
}

/// What the main view is currently showing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Selection {
    /// A guild text channel.
    Channel(i64),
    /// A DM channel (id is the channel id, not the peer account id).
    Dm(i64),
    /// The friends home.
    Friends,
}

// ---------------------------------------------------------------------------
// Attachments (C4)
// ---------------------------------------------------------------------------

/// Progress of one attachment upload, shown above the composer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UploadPhase {
    /// Reading + AES-GCM encrypting the bytes (worker thread).
    Encrypting,
    /// `POST /attachments` + presigned `PUT` of the ciphertext.
    Uploading,
    /// Megolm session share (if needed) + message POST.
    Sending,
    /// Fully sent; the status row disappears on the next frame.
    Done,
    /// Terminal failure (message shown, dismissible).
    Failed(String),
}

/// One row of the upload strip above the composer.
#[derive(Clone, Debug)]
pub struct UploadStatus {
    /// Monotonic id; background tasks update their row by id.
    pub id: u64,
    /// File name.
    pub name: String,
    pub phase: UploadPhase,
}

/// One relayed call signal.
#[derive(Clone, Debug, PartialEq)]
pub struct IncomingSignal {
    pub from: i64,
    pub call_id: i64,
    pub kind: CallSignalKind,
    /// Came end-to-end encrypted from `from` (ADR 0009). `false` only for a
    /// hangup the Instance sent.
    pub sealed: bool,
}

/// Who may be given the session key of a channel, see
/// [`MainState::recipients`]. Never includes ourselves.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recipients {
    pub is_dm: bool,
    /// `(account id, pinned Identity Key)`.
    pub trusted: Vec<(i64, String)>,
    /// Members whose Identity Key we have never seen.
    pub unknown: Vec<i64>,
    /// Members presenting an Identity Key the user has not accepted.
    pub blocked: Vec<i64>,
}

// ---------------------------------------------------------------------------
// World
// ---------------------------------------------------------------------------

/// Everything the client knows once signed in.
pub struct MainState {
    pub account: AccountInfo,
    pub friends: Vec<AccountBrief>,
    pub incoming_requests: Vec<AccountBrief>,
    pub outgoing_requests: Vec<AccountBrief>,
    pub guilds: Vec<GuildInfo>,
    pub dms: Vec<DmChannel>,
    pub selected: Selection,
    /// Per-channel message cache, oldest first, newest last. Pending
    /// optimistic sends carry negative ids and stay at the tail.
    pub messages: HashMap<i64, Vec<MessageDto>>,
    /// Per-channel set of the message ids held in `messages` — the dedup
    /// index for `append_message`/`merge_messages`, kept in lockstep with
    /// the vec so dedup is a hash lookup instead of a linear scan per row.
    /// Optimistic temps (negative ids, pushed raw by the composer) are
    /// never tracked and never deduped.
    known_ids: HashMap<i64, HashSet<i64>>,
    /// Per-channel: who is typing and when their last event arrived.
    pub typing: HashMap<i64, (i64, Instant)>,
    /// Account ids currently holding a WS connection (from Ready + Presence).
    pub online: HashSet<i64>,
    /// Clone-able handle to REST + the WS outgoing queue.
    pub net: Option<NetHandle>,
    /// Channel ids with unseen messages (drives badges).
    pub unread: HashSet<i64>,
    /// Voice channels → current participants (complete snapshots, replaced).
    pub voice: HashMap<i64, Vec<AccountBrief>>,
    /// Relayed call signaling C5 drains, already unsealed.
    pub pending_signals: Vec<IncomingSignal>,
    /// Channels whose history was already fetched from the Instance.
    pub loaded: HashSet<i64>,
    /// Per channel: whether older server history exists past what we hold.
    pub has_more: HashMap<i64, bool>,
    /// Last transient error surfaced to the user.
    pub notice: Option<String>,
    /// Socket state.
    pub connection: ConnStatus,
    // -- E2EE (C3) ------------------------------------------------------------
    /// The crypto engine; `None` only if bootstrap failed (chat then refuses
    /// to send rather than going out in the clear).
    pub engine: Option<Arc<Engine>>,
    /// Pinned Identity Keys (ADR 0009), fed with every key the server
    /// presents. The only source of keys to encrypt to.
    pub trust: Trust,
    /// The Instance publishes another Identity Key for us than the engine
    /// holds (see [`crate::sharing::check_own_identity`]).
    pub own_key_mismatch: bool,
    /// guild id → member ids, from [`GuildInfo::members`] and the
    /// MemberJoined/MemberLeft events since. Drives who gets session keys.
    pub guild_members: HashMap<i64, HashSet<i64>>,
    /// Session keys may have to be shared or retired: restarts the share
    /// loop on the next [`crate::net::drain_followups`].
    pub recipients_changed: bool,
    /// A `Ready` was applied since the last [`crate::net::drain_followups`].
    pub just_connected: bool,
    /// Bookkeeping of [`crate::sharing`]: the running share loop, whether it
    /// still has work, and one lock per channel.
    pub share_epoch: u64,
    pub share_retrying: bool,
    pub share_locks: HashMap<i64, Arc<tokio::sync::Mutex<()>>>,
    /// Accounts whose keys are not claimed again for now.
    pub claim_waits: HashMap<i64, crate::sharing::ClaimWait>,
    /// Mailbox ids to ack on the next drain (they are in our store).
    pub outbox_acks: Vec<i64>,
    /// Latest guild invite code to show/copy: (guild name, code). Transient
    /// UI state that outlives the REST task, like [`MainState::notice`].
    pub invite: Option<(String, String)>,
    // -- Attachments (C4) -------------------------------------------------------
    /// Decoded [`Envelope::File`] payloads keyed by MESSAGE id: the
    /// attachment's content key/nonce exist only inside the E2EE envelope,
    /// so this map is what lets the UI fetch, decrypt and render files
    /// (see [`crate::views::attachments`]). Not persisted itself, but every
    /// producer also stores the envelope JSON in the local store, and
    /// [`stage_backfill`] rebuilds this map from it — so rows keep their
    /// chip and preview after a restart instead of falling back to the
    /// stored "[file: …]" plaintext.
    pub file_meta: HashMap<i64, Envelope>,
    /// Live attachment uploads for the composer strip.
    pub uploads: Vec<UploadStatus>,
    /// Attachment ids with an image fetch/decode in flight (spawn guard).
    pub img_inflight: HashSet<i64>,
    /// Attachment ids whose fetch or decode failed terminally (render an
    /// "unavailable" note instead of retrying every frame).
    pub img_failed: HashSet<i64>,
    /// Chosen microphone device name (None = system default). Loaded from
    /// the local store at login and edited by the settings view; read by
    /// the call engine when it opens its cpal streams.
    pub audio_input: Option<String>,
    /// Chosen speaker/output device name (None = system default).
    pub audio_output: Option<String>,
    /// Last admin-minted registration invite code (shown + copied in Settings).
    pub reg_invite: Option<String>,
}

impl MainState {
    #[allow(clippy::too_many_arguments)]
    fn from_ready(
        account: AccountInfo,
        friends: Vec<AccountBrief>,
        incoming_requests: Vec<AccountBrief>,
        outgoing_requests: Vec<AccountBrief>,
        guilds: Vec<GuildInfo>,
        dms: Vec<DmChannel>,
        boot: Option<EngineBoot>,
    ) -> Self {
        let online = friends.iter().filter(|f| f.online).map(|f| f.id).collect();
        let engine = boot.map(|b| b.engine);
        MainState {
            account,
            friends,
            incoming_requests,
            outgoing_requests,
            guilds,
            dms,
            selected: Selection::Friends,
            messages: HashMap::new(),
            known_ids: HashMap::new(),
            typing: HashMap::new(),
            online,
            net: None, // stamped by the WS task right after Ready is applied
            unread: HashSet::new(),
            voice: HashMap::new(),
            pending_signals: Vec::new(),
            loaded: HashSet::new(),
            has_more: HashMap::new(),
            notice: None,
            connection: ConnStatus::Online,
            engine,
            trust: Trust::default(),
            own_key_mismatch: false,
            guild_members: HashMap::new(),
            recipients_changed: false,
            just_connected: false,
            share_epoch: 0,
            share_retrying: false,
            share_locks: HashMap::new(),
            claim_waits: HashMap::new(),
            outbox_acks: Vec::new(),
            invite: None,
            file_meta: HashMap::new(),
            uploads: Vec::new(),
            img_inflight: HashSet::new(),
            img_failed: HashSet::new(),
            audio_input: None,
            audio_output: None,
            reg_invite: None,
        }
    }

    /// The persisted microphone device name, if the user picked one in
    /// settings (None = system default). Read by [`crate::call`] when it
    /// opens its input stream.
    pub fn audio_input_device(&self) -> Option<String> {
        self.audio_input.clone()
    }

    /// The persisted speaker/output device name, if the user picked one.
    pub fn audio_output_device(&self) -> Option<String> {
        self.audio_output.clone()
    }

    /// The channel id the main view should render, if any.
    pub fn selected_channel(&self) -> Option<i64> {
        match self.selected {
            Selection::Channel(c) | Selection::Dm(c) => Some(c),
            Selection::Friends => None,
        }
    }

    pub fn is_selected_channel(&self, channel_id: i64) -> bool {
        self.selected_channel() == Some(channel_id)
    }

    /// Guild owning the currently selected channel, if a guild channel is
    /// selected.
    pub fn current_guild(&self) -> Option<&GuildInfo> {
        match self.selected {
            Selection::Channel(c) => self
                .guilds
                .iter()
                .find(|g| g.channels.iter().any(|ch| ch.id == c)),
            _ => None,
        }
    }

    /// First text channel of a guild (used when picking a guild in the nav).
    pub fn first_text_channel(&self, guild_id: i64) -> Option<i64> {
        self.guilds
            .iter()
            .find(|g| g.id == guild_id)?
            .channels
            .iter()
            .find(|c| c.kind == ChannelKind::Text)
            .map(|c| c.id)
    }

    /// Best-effort display name for an account id seen anywhere.
    pub fn account_name(&self, id: i64) -> String {
        if self.account.id == id {
            return self.account.username.clone();
        }
        self.friends
            .iter()
            .chain(self.dms.iter().map(|d| &d.peer))
            .chain(self.incoming_requests.iter())
            .chain(self.outgoing_requests.iter())
            .chain(self.guilds.iter().flat_map(|g| &g.members))
            .find(|a| a.id == id)
            .map(|a| a.username.clone())
            .unwrap_or_else(|| format!("#{id}"))
    }

    /// Display name of a channel: DMs render the peer's username.
    pub fn channel_name(&self, channel_id: i64) -> String {
        if let Some(dm) = self.dms.iter().find(|d| d.channel.id == channel_id) {
            return format!("@{}", dm.peer.username);
        }
        self.guilds
            .iter()
            .flat_map(|g| &g.channels)
            .find(|c| c.id == channel_id)
            .map(|c| format!("#{}", c.name))
            .unwrap_or_else(|| format!("channel {channel_id}"))
    }

    /// Append a server-confirmed message, deduplicating by id (the same dto
    /// can arrive via both the REST response and the WS echo).
    pub fn append_message(&mut self, dto: MessageDto) {
        if self
            .known_ids
            .entry(dto.channel_id)
            .or_default()
            .insert(dto.id)
        {
            self.messages.entry(dto.channel_id).or_default().push(dto);
        }
    }

    /// Replace the optimistic placeholder `temp_id` (negative) with the
    /// server-confirmed dto, deduplicating against what already arrived.
    pub fn replace_temp(&mut self, temp_id: i64, dto: MessageDto) {
        if let Some(v) = self.messages.get_mut(&dto.channel_id) {
            v.retain(|m| m.id != temp_id);
        }
        self.append_message(dto);
    }

    /// Union-merge a batch of messages into a channel, keeping the vector
    /// sorted oldest-first with pending temps pinned at the tail.
    pub fn merge_messages(&mut self, channel_id: i64, incoming: Vec<MessageDto>) {
        if incoming.is_empty() {
            return;
        }
        let mut fresh = Vec::with_capacity(incoming.len());
        {
            let ids = self.known_ids.entry(channel_id).or_default();
            for dto in incoming {
                if ids.insert(dto.id) {
                    fresh.push(dto);
                }
            }
        }
        if fresh.is_empty() {
            return;
        }
        let v = self.messages.entry(channel_id).or_default();
        v.extend(fresh);
        sort_messages(v);
    }

    /// Replace the friend graph from a fresh `GET /friends`.
    pub fn resync_friends(&mut self, fl: FriendList) {
        self.online = fl
            .friends
            .iter()
            .filter(|f| f.online)
            .map(|f| f.id)
            .collect();
        self.friends = fl.friends;
        self.incoming_requests = fl.incoming;
        self.outgoing_requests = fl.outgoing;
    }

    /// Replace the guild list from a fresh `GET /guilds`.
    pub fn resync_guilds(&mut self, guilds: Vec<GuildInfo>) {
        self.guilds = guilds;
        self.seed_world();
        self.validate_selection();
    }

    /// Add a guild we joined or created, or replace what we knew about it.
    pub fn upsert_guild(&mut self, guild: GuildInfo) {
        self.seed_roster(&guild);
        match self.guilds.iter_mut().find(|g| g.id == guild.id) {
            Some(existing) => *existing = guild,
            None => self.guilds.push(guild),
        }
    }

    /// Drop the selection if it no longer points at something we can see.
    pub fn validate_selection(&mut self) {
        match self.selected {
            Selection::Channel(c) => {
                if !self
                    .guilds
                    .iter()
                    .any(|g| g.channels.iter().any(|ch| ch.id == c))
                {
                    self.selected = Selection::Friends;
                }
            }
            Selection::Dm(c) => {
                if !self.dms.iter().any(|d| d.channel.id == c) {
                    self.selected = Selection::Friends;
                }
            }
            Selection::Friends => {}
        }
    }

    // -- E2EE helpers (C3) ------------------------------------------------------

    /// The server says `account` has this Identity Key: pin or compare it.
    /// Our own is not a matter of trust (see [`MainState::own_key_mismatch`]).
    pub(super) fn learn_identity(&mut self, account_id: i64, identity_key: &str) {
        if account_id != self.account.id {
            self.trust.observe(account_id, identity_key);
        }
    }

    /// Seed derived crypto world state after (re)connect: identity keys from
    /// every AccountBrief the server handed us, and the guild rosters.
    fn seed_world(&mut self) {
        let seen: Vec<(i64, String)> = self
            .friends
            .iter()
            .chain(self.incoming_requests.iter())
            .chain(self.outgoing_requests.iter())
            .chain(self.dms.iter().map(|d| &d.peer))
            .map(|a| (a.id, a.identity_key.clone()))
            .collect();
        for (id, key) in seen {
            self.learn_identity(id, &key);
        }
        let guilds = std::mem::take(&mut self.guilds);
        self.guild_members
            .retain(|id, _| guilds.iter().any(|g| g.id == *id));
        for g in &guilds {
            self.seed_roster(g);
        }
        self.guilds = guilds;
        self.recipients_changed = true;
    }

    /// Take over a guild's member list. An empty one means the server did
    /// not say (every guild has at least its owner): then only owner and
    /// self are certain, next to whoever we saw joining.
    fn seed_roster(&mut self, guild: &GuildInfo) {
        for a in &guild.members {
            self.learn_identity(a.id, &a.identity_key);
        }
        let own_id = self.account.id;
        let roster = self.guild_members.entry(guild.id).or_default();
        if guild.members.is_empty() {
            roster.extend([guild.owner_id, own_id]);
        } else {
            *roster = guild.members.iter().map(|a| a.id).collect();
        }
        self.recipients_changed = true;
    }

    /// Everybody but ourselves who may read a channel: the DM peer, or the
    /// guild's members. `None` for a channel we do not know. History before
    /// a member's join point stays unreadable by design (ADR 0001).
    pub fn channel_peer_ids(&self, channel_id: i64) -> Option<Vec<i64>> {
        if let Some(dm) = self.dms.iter().find(|d| d.channel.id == channel_id) {
            return Some(vec![dm.peer.id]);
        }
        let g = self
            .guilds
            .iter()
            .find(|g| g.channels.iter().any(|c| c.id == channel_id))?;
        let mut ids: Vec<i64> = match self.guild_members.get(&g.id) {
            Some(roster) => roster.iter().copied().collect(),
            None => vec![g.owner_id],
        };
        ids.retain(|id| *id != self.account.id);
        ids.sort_unstable();
        Some(ids)
    }

    /// Sort [`MainState::channel_peer_ids`] by whether we may encrypt to
    /// them (ADR 0009).
    pub fn recipients(&self, channel_id: i64) -> Option<Recipients> {
        let mut to = Recipients {
            is_dm: self.dms.iter().any(|d| d.channel.id == channel_id),
            ..Recipients::default()
        };
        for id in self.channel_peer_ids(channel_id)? {
            match self.trust.key(id) {
                Some(key) => to.trusted.push((id, key.to_string())),
                None if self.trust.is_blocked(id) => to.blocked.push(id),
                None => to.unknown.push(id),
            }
        }
        Some(to)
    }

    /// Whether messages by `account_id` belong in a channel. `None` if we
    /// cannot tell (yet): the channel is new to us, or the account is not on
    /// the guild's member list right now.
    pub(super) fn may_send_in(&self, channel_id: i64, account_id: i64) -> Option<bool> {
        if self.dms.iter().any(|d| d.channel.id == channel_id) {
            return Some(self.channel_peer_ids(channel_id)?.contains(&account_id));
        }
        let listed = self
            .guilds
            .iter()
            .any(|g| !g.members.is_empty() && g.channels.iter().any(|c| c.id == channel_id));
        let member = self.channel_peer_ids(channel_id)?.contains(&account_id);
        // Without a full member list the roster is only what we discovered.
        (member || !listed).then_some(true)
    }

    /// Drop a message from the live cache (an [`Envelope::Delete`] landed).
    pub fn remove_message(&mut self, channel_id: i64, target: i64) {
        if let Some(v) = self.messages.get_mut(&channel_id) {
            v.retain(|m| m.id != target);
        }
        if let Some(ids) = self.known_ids.get_mut(&channel_id) {
            ids.remove(&target);
        }
    }
}

/// Retry decryption of a channel's cached rows that still wait for a key, and
/// rebuild [`MainState::file_meta`] from the envelopes persisted in the store
/// (rows from earlier runs already carry their placeholder plaintext, and our
/// own sent rows cannot be decrypted at all: the engine holds no
/// self-import). Runs on the crypto worker.
pub fn stage_backfill(
    state: &Arc<Mutex<ClientState>>,
    store: &Arc<Mutex<Store>>,
    ctx: &eframe::egui::Context,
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
    worker::stage_crypto_job(&q, job, state, store, ctx);
}

/// The user accepts `key` as `account_id`'s new Identity Key (ADR 0009):
/// drop everything set up with the previous one, open what the peer sent in
/// the meantime, and share our session keys with them again. `false` if the
/// account does not present that key (any more).
pub fn accept_identity(
    state: &Arc<Mutex<ClientState>>,
    store: &Arc<Mutex<Store>>,
    ctx: &eframe::egui::Context,
    rt: &tokio::runtime::Handle,
    account_id: i64,
    key: &str,
) -> bool {
    let (engine, net, q, job) = {
        let mut st = guard(state);
        let (q, generation) = (Arc::clone(&st.jobs), st.ws_generation);
        let Some(m) = st.main_mut() else { return false };
        if !m.trust.accept(account_id, key) {
            return false;
        }
        m.claim_waits.remove(&account_id);
        let items = Vec::new(); // what we hold of theirs
        let job = CryptoJob::Mailbox { generation, items };
        (m.engine.clone(), m.net.clone(), q, job)
    };
    if let Some(engine) = engine {
        engine.forget_peer(account_id);
    }
    worker::stage_crypto_job(&q, job, state, store, ctx);
    if let Some(h) = net {
        crate::sharing::kick(state, &h.net, rt);
    }
    crate::call::identity_accepted(state, rt, account_id);
    true
}

/// Ascending by id, with optimistic temps (negative ids) kept at the tail.
fn sort_messages(v: &mut [MessageDto]) {
    v.sort_by(|a, b| match (a.id < 0, b.id < 0) {
        (false, false) | (true, true) => a.id.cmp(&b.id),
        (true, false) => std::cmp::Ordering::Greater,
        (false, true) => std::cmp::Ordering::Less,
    });
}

// ---------------------------------------------------------------------------
// ClientState
// ---------------------------------------------------------------------------

/// A crypto engine built by the login/restore task before the WS `Ready`
/// arrives, so the first mailbox batch (session shares!) can decrypt the
/// moment the world exists.
pub struct EngineBoot {
    pub engine: Arc<Engine>,
    /// Unused: the engine itself persists who holds which session.
    pub outbound: HashSet<i64>,
}

/// Root state. `ws_generation` invalidates stale WS loops: every spawned
/// loop carries the generation current at its start and exits once the
/// counter moves (logout, or a new login superseding it).
pub struct ClientState {
    pub phase: Phase,
    pub ws_generation: u64,
    /// Last login/restore failure to show on the login view.
    pub login_error: Option<String>,
    /// Engine staged by login/restore, consumed by the first WS `Ready`.
    pub pending_engine: Option<EngineBoot>,
    /// Deferred crypto/store work drained by the crypto worker
    /// (see [`stage_crypto_job`]); owned here so each session has its own
    /// worker lifecycle and stale jobs die with the generation.
    jobs: Arc<worker::CryptoQueue>,
}

impl ClientState {
    pub fn new() -> Self {
        ClientState {
            phase: Phase::Disconnected,
            ws_generation: 0,
            login_error: None,
            pending_engine: None,
            jobs: Arc::new(worker::CryptoQueue::default()),
        }
    }

    pub fn main(&self) -> Option<&MainState> {
        match &self.phase {
            Phase::LoggedIn(m) => Some(m),
            _ => None,
        }
    }

    pub fn main_mut(&mut self) -> Option<&mut MainState> {
        match &mut self.phase {
            Phase::LoggedIn(m) => Some(m),
            _ => None,
        }
    }

    pub fn is_logged_in(&self) -> bool {
        matches!(self.phase, Phase::LoggedIn(_))
    }

    /// Tear the session down locally (does not touch the saved token — the
    /// caller does that where it knows the username). Bumps
    /// `ws_generation` so the owning WS loop stops reconnecting.
    pub fn sign_out_local(&mut self, reason: &str) {
        self.ws_generation += 1;
        self.phase = Phase::Disconnected;
        self.pending_engine = None;
        if !reason.is_empty() {
            self.login_error = Some(reason.to_string());
        }
    }
}

impl Default for ClientState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bysyc_common::protocol::{ChannelInfo, MessageKind};

    fn acct(id: i64, name: &str) -> AccountInfo {
        AccountInfo {
            id,
            username: name.into(),
            identity_key: format!("identity-{id}"),
            created_at_ms: 0,
            is_admin: false,
        }
    }

    fn brief(id: i64, name: &str) -> AccountBrief {
        AccountBrief {
            id,
            username: name.into(),
            identity_key: format!("identity-{id}"),
            online: false,
        }
    }

    fn channel(id: i64, guild: Option<i64>, kind: ChannelKind, name: &str) -> ChannelInfo {
        ChannelInfo {
            id,
            guild_id: guild,
            kind,
            name: name.into(),
        }
    }

    fn world() -> MainState {
        let me = acct(1, "me");
        let owner = brief(2, "owner");
        let peer = brief(3, "peer");
        let guilds = vec![GuildInfo {
            id: 100,
            name: "guild".into(),
            owner_id: 2,
            channels: vec![
                channel(101, Some(100), ChannelKind::Text, "general"),
                channel(102, Some(100), ChannelKind::Voice, "voice"),
            ],
            members: Vec::new(),
        }];
        let dms = vec![DmChannel {
            channel: channel(200, None, ChannelKind::Dm, "dm"),
            peer: peer.clone(),
        }];
        MainState::from_ready(me, vec![owner.clone()], vec![], vec![], guilds, dms, None)
    }

    #[test]
    fn dm_recipient_is_just_the_peer() {
        let m = world();
        assert_eq!(m.channel_peer_ids(200), Some(vec![3]));
        assert_eq!(m.channel_peer_ids(999), None, "unknown channel");
    }

    /// Without a member list (older cache) owner and self are certain, and
    /// joins seen since widen that; a reconnect does not forget them.
    #[test]
    fn guild_roster_without_a_member_list_grows_from_events() {
        let mut m = world();
        m.seed_world();
        assert_eq!(m.channel_peer_ids(101), Some(vec![2]));
        m.guild_members.entry(100).or_default().insert(9);
        m.seed_world();
        assert_eq!(m.channel_peer_ids(101), Some(vec![2, 9]));
        assert_eq!(
            m.may_send_in(101, 77),
            Some(true),
            "a member we may not know"
        );
        assert_eq!(m.may_send_in(999, 2), None, "unknown channel");
        assert_eq!(m.may_send_in(200, 3), Some(true));
        assert_eq!(m.may_send_in(200, 2), Some(false), "not their DM");
    }

    /// A member list is the whole truth: it adds members we never saw join
    /// and drops those who left while we were away.
    #[test]
    fn guild_roster_follows_the_member_list() {
        let mut m = world();
        m.guild_members.entry(100).or_default().insert(9);
        m.guilds[0].members = vec![brief(1, "me"), brief(2, "owner"), brief(4, "dora")];
        m.recipients_changed = false;
        m.seed_world();
        assert_eq!(m.channel_peer_ids(101), Some(vec![2, 4]));
        assert_eq!(m.trust.key(4), Some("identity-4"), "learned from the list");
        assert_eq!(m.account_name(4), "dora");
        assert!(m.recipients_changed, "keys may have to be shared");
        assert_eq!(m.may_send_in(101, 4), Some(true));
        assert_eq!(m.may_send_in(101, 77), None, "not listed right now");

        // A guild we are no longer in keeps no roster.
        m.resync_guilds(vec![]);
        assert!(m.guild_members.is_empty());
    }

    #[test]
    fn recipients_are_sorted_by_trust() {
        let mut m = world();
        m.guilds[0].members = vec![brief(1, "me"), brief(2, "owner"), brief(4, "dora")];
        let mut keyless = brief(5, "eve");
        keyless.identity_key.clear();
        m.guilds[0].members.push(keyless);
        m.seed_world();
        m.learn_identity(4, "another key");
        assert_eq!(
            m.recipients(101),
            Some(Recipients {
                is_dm: false,
                trusted: vec![(2, "identity-2".into())],
                unknown: vec![5],
                blocked: vec![4],
            })
        );
        assert_eq!(m.recipients(999), None);
    }

    #[test]
    fn seed_world_pins_every_visible_identity_but_our_own() {
        let mut m = world();
        m.seed_world();
        assert_eq!(m.trust.key(2), Some("identity-2"));
        assert_eq!(m.trust.key(3), Some("identity-3"));
        assert_eq!(m.trust.pin(1), None, "ourselves is no matter of trust");
        // Re-seeding after a reconnect must not lose or block anything.
        m.seed_world();
        assert!(m.trust.key(2).is_some() && m.trust.key(3).is_some());
    }

    #[test]
    fn delete_envelope_removes_target_from_cache() {
        let mut m = world();
        for id in 1..=3 {
            m.append_message(bysyc_common::protocol::MessageDto {
                id,
                channel_id: 200,
                sender_id: 3,
                kind: MessageKind::Chat,
                content: format!("ct-{id}"),
                reply_to: None,
                attachment: None,
                created_at_ms: id,
            });
        }
        m.remove_message(200, 2);
        let ids: Vec<i64> = m.messages[&200].iter().map(|x| x.id).collect();
        assert_eq!(ids, vec![1, 3]);
    }

    #[test]
    fn human_size_units() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(1024), "1.0 KiB");
        assert_eq!(human_size(2048), "2.0 KiB");
        assert_eq!(human_size(12345), "12.1 KiB");
        assert_eq!(human_size(48 * 1024 * 1024), "48.0 MiB");
        assert_eq!(human_size(3 * 1024 * 1024 * 1024), "3.0 GiB");
        assert_eq!(human_size(-5), "0 B");
    }

    #[test]
    fn image_name_dispatch() {
        for name in [
            "cat.png",
            "photo.JPG",
            "photo.Jpeg",
            "anim.gif",
            "shot.webp",
            "a.b.png",
        ] {
            assert!(is_image_name(name), "{name} should be an image");
        }
        for name in [
            "notes.txt",
            "archive.tar.gz",
            "png",
            ".png/",
            "movie.mkv",
            "noext",
        ] {
            assert!(!is_image_name(name), "{name} should not be an image");
        }
    }
}
