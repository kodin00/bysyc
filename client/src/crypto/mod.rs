//! The bysyc E2EE engine (ADR 0001): Olm for pairwise control channels,
//! Megolm per channel for content, both built on vodozemac.
//!
//! # Model
//!
//! - **Identity** — one Olm [`Account`] per device, pickled (encrypted with a
//!   key derived from the caller-supplied passphrase) into the injected
//!   [`KeyStore`] under the scope `olm_account`.
//! - **OTKs** — `unpublished_otks(n)` returns `"{key_id}:{b64_pubkey}"`
//!   strings for `POST /keys/otk`. Peers claim one through the server and
//!   use it to bootstrap an Olm session while we are offline.
//! - **Olm sessions** — one ratchet per peer: the control channel over which
//!   Megolm session keys and call signals travel. First message from a new
//!   peer is a prekey message; `olm_decrypt_from` transparently establishes
//!   the inbound session from it. Multiple sessions per peer are kept and
//!   tried newest-first, but each is bound to the Identity Key it was
//!   established with. The caller always names the *pinned* key (ADR 0009),
//!   so a session never outlives the identity it belongs to.
//! - **Megolm sessions** — each sender keeps one outbound session per
//!   channel (rotated after 100 messages or one week, and whenever somebody
//!   who holds it is no longer a recipient). The session key is
//!   shared pairwise as an Olm-encrypted [`Envelope::SessionShare`] through
//!   the directed mailbox (the WhatsApp sender-key model). Receivers keep
//!   one inbound session per (channel, sender, session_id). Per ADR 0001
//!   newcomers only get history from their join point: the *current* session
//!   key is shared, never past ones.
//!
//! Megolm messages do not carry their session id, so the id travels
//! out-of-band: in every [`Envelope::SessionShare`], and (from the sender
//! side) as the `session_id` returned by [`Engine::megolm_encrypt`]. The
//! wire `MessageDto` stays an opaque base64 blob for the Instance.
//!
//! # App call sequence (for the client glue)
//!
//! Sending a chat message into channel `c`:
//!
//! 1. `engine.unpublished_otks(n)` at login; upload the returned strings, then
//!    `mark_otks_published`.
//! 2. Before every send: `engine.prepare_outbound(c, recipients)` with the
//!    accounts that may read the channel right now and their pinned keys. It
//!    rotates the session if anyone holding it is not on that list, and
//!    records a session key *owed* to every recipient who lacks it.
//! 3. For each `engine.owed_shares(c)`: claim an OTK if
//!    `has_olm_session` is false, `wrap_share`, POST to the mailbox, and only
//!    then `share_accepted`. Whatever fails stays owed (persisted) and is
//!    retried later with the same key, so it hides no message.
//! 4. `engine.megolm_encrypt(c, json)` and POST the `SendMessageRequest`.
//!
//! Receiving: for a `MailboxItem`, `olm_decrypt_from`; if the plaintext is
//! an [`Envelope::SessionShare`], `megolm_import` it and ack. For a chat
//! `MessageDto`, `megolm_decrypt(channel, sender, content)`; the result says
//! which session and message index it came from, and [`MegolmError::NoKey`]
//! means the key has not arrived yet.

mod envelope;
mod keys;
mod megolm;
mod olm;

pub use envelope::Envelope;
#[cfg(test)]
pub(crate) use keys::MemKeyStore;
pub(crate) use keys::SCOPE_OLM_ACCOUNT;
pub use keys::{KeyStore, KeyStoreError, fingerprint};
pub use olm::prekey_identity;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::Context as _;
use vodozemac::megolm::{DecryptionError as MegolmDecryptionError, InboundGroupSession};
use vodozemac::olm::{Account, AccountPickle, OlmMessage, SessionConfig as OlmSessionConfig};

use keys::{
    SCOPE_MEGOLM_IN, SCOPE_MEGOLM_OUT, SCOPE_OLM_SESSIONS, SCOPE_PENDING_SHARES, STORE_SALT,
    derive_pickle_key, open_blob, seal_blob,
};
use megolm::{
    InboundSessionRecord, OutboundSession, OutboundSessionRecord, OwedShare,
    inbound_from_session_key, inbound_to_record, megolm_message_from_b64, now_ms,
};
use olm::{
    MAX_SESSIONS_PER_PEER, MAX_UNANSWERED, OlmSessionRecord, PeerSession, olm_message_from_b64,
    olm_message_to_b64, parse_identity_key, parse_otk, session_to_record,
};

/// Dirty-table bits for [`EngineInner::dirty`]: each operation marks exactly
/// the persisted tables it changed, and [`Engine::persist`] re-pickles and
/// rewrites only those (one batched store write) instead of the whole state.
mod dirty {
    /// Pickled Olm account (OTKs generated or consumed, identity replaced).
    pub(crate) const OLM_ACCOUNT: u8 = 1 << 0;
    /// Table of pickled Olm peer sessions (ratchet advanced, session added).
    pub(crate) const OLM_SESSIONS: u8 = 1 << 1;
    /// Table of pickled outbound Megolm sessions.
    pub(crate) const MEGOLM_OUT: u8 = 1 << 2;
    /// Table of pickled inbound Megolm sessions.
    pub(crate) const MEGOLM_IN: u8 = 1 << 3;
    /// Megolm session shares the Instance has not accepted yet.
    pub(crate) const PENDING_SHARES: u8 = 1 << 4;
    /// Everything — what [`Engine::new`] persists up front.
    pub(crate) const ALL: u8 = OLM_ACCOUNT | OLM_SESSIONS | MEGOLM_OUT | MEGOLM_IN | PENDING_SHARES;
}

/// One successfully decrypted Megolm message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MegolmPlain {
    pub text: String,
    /// Session it was encrypted with.
    pub session_id: String,
    /// Position in that session. A sender never uses one twice, so a second
    /// message with the same position is a replay.
    pub index: u32,
}

/// Why a Megolm message did not decrypt.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MegolmError {
    /// None of the sender's sessions we hold signed this message: its key
    /// has not reached us (yet).
    #[error("no session key for this message yet")]
    NoKey,
    /// We hold the session, but only from a later message on (ADR 0001: no
    /// history from before the join point).
    #[error("sent before our session key starts")]
    BeforeKey,
    /// Damaged or malformed; no key will ever open it.
    #[error("invalid message: {0}")]
    Invalid(String),
}

/// The E2EE engine. Interior-mutable and thread-safe (`Send + Sync`);
/// every operation picks a lock, mutates the live vodozemac state, marks the
/// persisted tables it touched dirty, and re-pickles only those into the
/// [`KeyStore`] before returning.
pub struct Engine {
    store: Arc<dyn KeyStore>,
    pickle_key: [u8; 32],
    inner: Mutex<EngineInner>,
}

struct EngineInner {
    account: Account,
    /// Olm sessions per peer account id, oldest first (newest tried first).
    olm_sessions: HashMap<i64, Vec<PeerSession>>,
    /// Outbound Megolm session per channel id (we are the sender).
    megolm_out: HashMap<i64, OutboundSession>,
    /// Inbound Megolm sessions per (channel, sender, session id).
    megolm_in: HashMap<(i64, i64, String), InboundGroupSession>,
    /// Megolm session keys the Instance has not accepted for their recipient
    /// yet, across every channel (including sessions already rotated out).
    owed: Vec<OwedShare>,
    /// Bitset of `dirty::*` tables changed since the last successful
    /// [`Engine::persist`]. Bits survive a failed persist so the next
    /// operation retries the write.
    dirty: u8,
    /// Session id that last decrypted a message per (channel, sender), tried
    /// first by [`Engine::megolm_decrypt`].
    /// An in-memory fast path only — never persisted, never authoritative;
    /// a miss simply falls back to the full session scan.
    megolm_hint: HashMap<(i64, i64), String>,
}

impl Engine {
    /// Create or restore the engine's identity.
    ///
    /// If the store already holds an account pickle it is decrypted with
    /// `passphrase`; a failure (usually a wrong passphrase or corrupted
    /// store) is an error rather than a silent fresh identity, so an account
    /// can never be silently replaced. Otherwise a new [`Account`] is
    /// generated and persisted.
    pub fn new(store: Arc<dyn KeyStore>, passphrase: String) -> anyhow::Result<Engine> {
        let pickle_key = derive_pickle_key(&passphrase, STORE_SALT);

        let account = match store.get(SCOPE_OLM_ACCOUNT)? {
            Some(blob) => {
                let pickle =
                    String::from_utf8(blob).context("stored olm account pickle is not utf-8")?;
                let pickle = AccountPickle::from_encrypted(&pickle, &pickle_key).map_err(|e| {
                    anyhow::anyhow!("failed to decrypt stored olm account (wrong passphrase?): {e}")
                })?;
                Account::from_pickle(pickle)
            }
            None => Account::new(),
        };
        let own_identity = account.identity_keys().curve25519.to_base64();

        let olm_sessions = load_vec(&*store, SCOPE_OLM_SESSIONS)
            .context("loading olm session table")?
            .map(|records: Vec<OlmSessionRecord>| {
                let mut map: HashMap<i64, Vec<PeerSession>> = HashMap::new();
                for record in records {
                    match olm::session_from_record(&record, &pickle_key, &own_identity) {
                        Ok(session) => map.entry(record.peer_id).or_default().push(session),
                        Err(e) => {
                            // One corrupt session must not brick the engine;
                            // the peer simply re-establishes on next contact.
                            eprintln!("bysyc crypto: dropping corrupt olm session: {e}");
                        }
                    }
                }
                map
            })
            .unwrap_or_default();

        let megolm_out = load_vec(&*store, SCOPE_MEGOLM_OUT)
            .context("loading megolm outbound table")?
            .map(|records: Vec<OutboundSessionRecord>| {
                let mut map = HashMap::new();
                for record in records.into_iter().filter(|r| r.recipients.is_some()) {
                    match record.to_live(&pickle_key) {
                        Ok(session) => {
                            map.insert(record.channel_id, session);
                        }
                        Err(e) => eprintln!("bysyc crypto: dropping corrupt megolm outbound: {e}"),
                    }
                }
                map
            })
            .unwrap_or_default();

        let megolm_in = load_vec(&*store, SCOPE_MEGOLM_IN)
            .context("loading megolm inbound table")?
            .map(|records: Vec<InboundSessionRecord>| {
                let mut map = HashMap::new();
                for record in records {
                    match record.to_live(&pickle_key) {
                        Ok(session) => {
                            map.insert(
                                (
                                    record.channel_id,
                                    record.sender_id,
                                    record.session_id.clone(),
                                ),
                                session,
                            );
                        }
                        Err(e) => eprintln!("bysyc crypto: dropping corrupt megolm inbound: {e}"),
                    }
                }
                map
            })
            .unwrap_or_default();

        // An unreadable table is one from before shares were tracked per
        // recipient; its sessions are not loaded either (above).
        let owed: Vec<OwedShare> = store
            .get(SCOPE_PENDING_SHARES)?
            .and_then(|sealed| open_blob(&pickle_key, &sealed).ok())
            .and_then(|json| serde_json::from_slice(&json).ok())
            .unwrap_or_default();

        let engine = Engine {
            store,
            pickle_key,
            inner: Mutex::new(EngineInner {
                account,
                olm_sessions,
                megolm_out,
                megolm_in,
                owed,
                dirty: dirty::ALL,
                megolm_hint: HashMap::new(),
            }),
        };
        // Persist immediately so a fresh account survives even if the app
        // dies before the first real operation.
        {
            let mut inner = engine.lock();
            engine
                .persist(&mut inner)
                .context("persisting fresh engine state")?;
        }
        Ok(engine)
    }

    fn lock(&self) -> MutexGuard<'_, EngineInner> {
        // A poisoned mutex means a bug panic'd mid-mutation; refusing to
        // continue protects the pickled state from corruption.
        self.inner
            .lock()
            .expect("bysyc crypto engine mutex poisoned")
    }

    /// Base64 Curve25519 public identity key of this account.
    pub fn identity_key(&self) -> String {
        self.lock().account.identity_keys().curve25519.to_base64()
    }

    /// Generate `n` one-time prekeys and return them in the exact wire
    /// format `"{key_id}:{b64_pubkey}"` for `POST /keys/otk`.
    ///
    /// The keys are marked as published immediately (they leave the
    /// `one_time_keys` view), so each call hands out fresh keys. The private
    /// halves stay in the account until a peer's prekey message consumes
    /// them. For tests; the app only offers keys it has stored
    /// ([`Engine::unpublished_otks`]).
    #[cfg(test)]
    pub(crate) fn uploadable_otks(&self, n: usize) -> Vec<String> {
        if n == 0 {
            return Vec::new();
        }
        let mut inner = self.lock();
        inner.account.generate_one_time_keys(n);
        let mut wire: Vec<String> = inner
            .account
            .one_time_keys()
            .into_iter()
            .map(|(key_id, public)| olm::otk_wire_format(String::from(key_id), public))
            .collect();
        wire.sort();
        inner.account.mark_keys_as_published();
        inner.dirty |= dirty::OLM_ACCOUNT;
        self.persist(&mut inner).unwrap();
        wire
    }

    /// At least `n` one-time prekeys awaiting upload, in the wire format
    /// `"{key_id}:{b64_pubkey}"`. They stay unpublished until
    /// [`Engine::mark_otks_published`], so a failed upload offers the same
    /// keys again. The private halves are persisted before this returns;
    /// vodozemac keeps the newest 5000 of them, far above what an Instance
    /// holds for one Account.
    pub fn unpublished_otks(&self, n: usize) -> anyhow::Result<Vec<String>> {
        let mut inner = self.lock();
        let missing = n.saturating_sub(inner.account.one_time_keys().len());
        if missing > 0 {
            inner.account.generate_one_time_keys(missing);
            inner.dirty |= dirty::OLM_ACCOUNT;
            self.persist(&mut inner)
                .context("persisting fresh one-time keys")?;
        }
        let mut wire: Vec<String> = inner
            .account
            .one_time_keys()
            .into_iter()
            .map(|(key_id, public)| olm::otk_wire_format(String::from(key_id), public))
            .collect();
        wire.sort();
        Ok(wire)
    }

    /// The Instance accepted the keys from [`Engine::unpublished_otks`].
    pub fn mark_otks_published(&self) -> anyhow::Result<()> {
        let mut inner = self.lock();
        inner.account.mark_keys_as_published();
        inner.dirty |= dirty::OLM_ACCOUNT;
        self.persist(&mut inner)
            .context("persisting published one-time keys")
    }

    /// Whether [`Engine::olm_encrypt_to`] can reach `peer_id` under
    /// `identity` without a freshly claimed one-time key.
    pub fn has_olm_session(&self, peer_id: i64, identity: &str) -> bool {
        self.lock().olm_sessions.get(&peer_id).is_some_and(|v| {
            v.iter()
                .any(|s| s.identity == identity && s.unanswered < MAX_UNANSWERED)
        })
    }

    /// Encrypt `plaintext` to one peer over Olm (a `SessionShare` for the
    /// mailbox, or a sealed call signal).
    ///
    /// Reuses the newest session established with `identity`. Without one, a
    /// session is created from `identity` + `otk` (a claimed
    /// `"{key_id}:{b64}"` or bare b64 one-time key); the first message is
    /// then a prekey message the peer unpacks with
    /// [`Engine::olm_decrypt_from`]. vodozemac requires *some* prekey to
    /// establish a session, so a missing OTK is an error — claim one and
    /// retry (the protocol's fallback story is simply "peer's OTK pool is
    /// empty, try again later").
    ///
    /// Returns the base64 transport string for the wire.
    pub fn olm_encrypt_to(
        &self,
        peer_id: i64,
        identity: &str,
        otk: Option<&str>,
        plaintext: &str,
    ) -> anyhow::Result<String> {
        let mut inner = self.lock();
        let message = olm_encrypt(&mut inner, peer_id, identity, otk, plaintext)?;
        self.persist(&mut inner)
            .context("persisting olm state after encrypt")?;
        olm_message_to_b64(&message)
    }

    /// Decrypt a base64 Olm transport string from `peer_id`.
    ///
    /// Tries the sessions established with `identity` newest-first; a prekey
    /// message that none matches establishes a new inbound session (consuming
    /// the matching one-time key). Fails per message — callers skip on
    /// error. The sender binding is authenticated: only sessions of
    /// `identity` are used, and a prekey message naming any other identity is
    /// refused.
    ///
    /// A ciphertext decrypts once. `commit` therefore runs with the
    /// plaintext *before* the advanced ratchet is persisted: if the process
    /// dies in between, a redelivered item still decrypts. For the same reason
    /// failing to persist is no failure to decrypt; the next operation, at
    /// the latest the next encryption, stores the state.
    pub fn olm_decrypt_from(
        &self,
        peer_id: i64,
        identity: &str,
        ciphertext_b64: &str,
        commit: impl FnOnce(&str),
    ) -> anyhow::Result<String> {
        let mut inner = self.lock();
        let message = olm_message_from_b64(ciphertext_b64)?;
        let plaintext = olm_decrypt(&mut inner, peer_id, identity, &message)?;
        let plaintext = String::from_utf8(plaintext).context("olm plaintext is not utf-8");
        if let Ok(text) = &plaintext {
            commit(text);
        }
        self.persist_logged(&mut inner, "decrypting an olm message");
        plaintext
    }

    /// Forget everything that was set up with any identity of a peer but
    /// `identity`: its Olm sessions, the shares owed to it, and every outbound
    /// Megolm session it holds. Inbound sessions stay, they still open
    /// history, and so does whatever already uses `identity`.
    pub fn forget_peer(&self, peer_id: i64, identity: &str) {
        let mut inner = self.lock();
        if let Some(sessions) = inner.olm_sessions.get_mut(&peer_id) {
            sessions.retain(|s| s.identity == identity);
        }
        inner
            .owed
            .retain(|o| o.peer_id != peer_id || o.identity == identity);
        inner
            .megolm_out
            .retain(|_, out| out.recipients.get(&peer_id).is_none_or(|k| k == identity));
        inner.dirty |= dirty::OLM_SESSIONS | dirty::MEGOLM_OUT | dirty::PENDING_SHARES;
        self.persist_logged(&mut inner, "forgetting a peer");
    }

    /// Encrypt `plaintext` (an [`Envelope::Chat`] JSON in practice) into a
    /// channel with our outbound Megolm session. Returns `(session_id,
    /// base64_megolm_message)`. An error if
    /// [`Engine::prepare_outbound`] has not set a session up: a session
    /// without known recipients would be readable by nobody.
    pub fn megolm_encrypt(
        &self,
        channel_id: i64,
        plaintext: &str,
    ) -> anyhow::Result<(String, String)> {
        let mut inner = self.lock();
        let out = inner
            .megolm_out
            .get_mut(&channel_id)
            .with_context(|| format!("no outbound session prepared for channel {channel_id}"))?;
        let session_id = out.session.session_id();
        let message = out.session.encrypt(plaintext);
        out.message_count += 1;
        inner.dirty |= dirty::MEGOLM_OUT;
        self.persist(&mut inner)
            .context("persisting megolm outbound after encrypt")?;
        Ok((session_id, message.to_base64()))
    }

    /// Import a Megolm session key received in an [`Envelope::SessionShare`].
    ///
    /// The id claimed by the share is checked against the key (mismatch is
    /// an error). A share always carries the sender's *current* ratchet
    /// index — vodozemac exports `session_key()` at the index it is called —
    /// so importing is join-point semantics by construction (ADR 0001: no
    /// history before the share). If an inbound for the same session id
    /// already exists, the one that can decrypt from the earlier index wins
    /// (`compare`), so a late re-share never narrows decryptable history. A
    /// key that is not the same ratchet as the one held is refused.
    pub fn megolm_import(
        &self,
        channel_id: i64,
        sender_id: i64,
        session_id: &str,
        session_key: &str,
    ) -> anyhow::Result<()> {
        use vodozemac::megolm::SessionOrdering;

        let mut incoming = inbound_from_session_key(session_key, session_id)?;
        let mut inner = self.lock();
        let key = (channel_id, sender_id, session_id.to_string());
        match inner.megolm_in.get_mut(&key) {
            Some(existing) => {
                match existing.compare(&mut incoming) {
                    // `Worse` = the existing session starts at a later index
                    // than the incoming one → replace to widen history.
                    SessionOrdering::Worse => {
                        inner.megolm_in.insert(key, incoming);
                        inner.dirty |= dirty::MEGOLM_IN;
                    }
                    SessionOrdering::Equal | SessionOrdering::Better => {}
                    SessionOrdering::Unconnected => {
                        anyhow::bail!("share does not match the session already held")
                    }
                }
            }
            None => {
                inner.megolm_in.insert(key, incoming);
                inner.dirty |= dirty::MEGOLM_IN;
            }
        }
        self.persist(&mut inner)
            .context("persisting megolm inbound after import")
    }

    /// Decrypt a base64 Megolm message from `sender_id` in `channel_id`,
    /// with whichever session imported from that sender signed it (Megolm
    /// messages do not name theirs).
    pub fn megolm_decrypt(
        &self,
        channel_id: i64,
        sender_id: i64,
        ciphertext_b64: &str,
    ) -> Result<MegolmPlain, MegolmError> {
        let mut guard = self.lock();
        // A plain `&mut EngineInner` reborrow (instead of going through the
        // guard's Deref everywhere) lets borrowck split borrows per field, so
        // the scan below can hold `&mut` sessions while the hint updates.
        let inner = &mut *guard;
        let message = megolm_message_from_b64(ciphertext_b64)
            .map_err(|e| MegolmError::Invalid(e.to_string()))?;

        // Steady state is the same session as the sender's previous message:
        // try that one first, then every other session of theirs.
        let hint = inner.megolm_hint.get(&(channel_id, sender_id)).cloned();
        let mut candidates: Vec<(&String, &mut InboundGroupSession)> = inner
            .megolm_in
            .iter_mut()
            .filter(|((ch, sender, _), _)| *ch == channel_id && *sender == sender_id)
            .map(|((_, _, sid), session)| (sid, session))
            .collect();
        candidates.sort_by_key(|(sid, _)| Some(*sid) != hint.as_ref());

        for (sid, session) in candidates {
            let decrypted = match session.decrypt(&message) {
                Ok(d) => d,
                // Each session has its own signing key: not signed by this
                // one means it belongs to another.
                Err(MegolmDecryptionError::Signature(_)) => continue,
                Err(MegolmDecryptionError::UnknownMessageIndex(..)) => {
                    return Err(MegolmError::BeforeKey);
                }
                Err(e) => return Err(MegolmError::Invalid(e.to_string())),
            };
            let text = String::from_utf8(decrypted.plaintext)
                .map_err(|_| MegolmError::Invalid("plaintext is not utf-8".into()))?;
            inner
                .megolm_hint
                .insert((channel_id, sender_id), sid.clone());
            return Ok(MegolmPlain {
                text,
                session_id: sid.clone(),
                index: decrypted.message_index,
            });
        }
        Err(MegolmError::NoKey)
    }

    /// Channels we currently hold an outbound Megolm session for, plus those
    /// somebody is still owed a key of.
    pub fn outbound_channels(&self) -> Vec<i64> {
        let inner = self.lock();
        let mut ids: Vec<i64> = inner
            .megolm_out
            .keys()
            .copied()
            .chain(inner.owed.iter().map(|o| o.channel_id))
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// Id of the channel's current outbound session, if any.
    pub fn outbound_session_id(&self, channel_id: i64) -> Option<String> {
        self.lock()
            .megolm_out
            .get(&channel_id)
            .map(|out| out.session.session_id())
    }

    /// Get the channel's outbound session ready for one more message to
    /// `recipients` (account id, pinned Identity Key; never ourselves):
    /// retire it if it is worn out or held by anyone not on the list, create
    /// one if there is none, and owe its key to every recipient who lacks
    /// it. A recipient of a fresh session is owed it from the first message;
    /// one who is added later, from the next message on (ADR 0001).
    pub fn prepare_outbound(
        &self,
        channel_id: i64,
        recipients: &[(i64, String)],
    ) -> anyhow::Result<()> {
        self.reconcile_outbound(channel_id, recipients, true)
    }

    /// [`Engine::prepare_outbound`] without a message to send: an existing
    /// session is retired or widened to newcomers, but none is created.
    pub fn sync_recipients(
        &self,
        channel_id: i64,
        recipients: &[(i64, String)],
    ) -> anyhow::Result<()> {
        self.reconcile_outbound(channel_id, recipients, false)
    }

    fn reconcile_outbound(
        &self,
        channel_id: i64,
        recipients: &[(i64, String)],
        create: bool,
    ) -> anyhow::Result<()> {
        let mut guard = self.lock();
        let inner = &mut *guard;
        let now = now_ms();

        let owed_before = inner.owed.len();
        inner.owed.retain(|o| {
            o.channel_id != channel_id
                || recipients
                    .iter()
                    .any(|(id, key)| *id == o.peer_id && *key == o.identity)
        });
        if inner.owed.len() != owed_before {
            inner.dirty |= dirty::PENDING_SHARES;
        }

        if inner
            .megolm_out
            .get(&channel_id)
            .is_some_and(|out| out.needs_rotation(now) || out.has_former_recipient(recipients))
        {
            inner.megolm_out.remove(&channel_id);
            inner.dirty |= dirty::MEGOLM_OUT;
        }
        if create && !inner.megolm_out.contains_key(&channel_id) {
            inner
                .megolm_out
                .insert(channel_id, OutboundSession::new(now));
            inner.dirty |= dirty::MEGOLM_OUT;
        }
        if let Some(out) = inner.megolm_out.get_mut(&channel_id) {
            for (peer_id, identity) in recipients {
                if out.recipients.contains_key(peer_id) {
                    continue;
                }
                out.recipients.insert(*peer_id, identity.clone());
                inner.owed.push(OwedShare {
                    channel_id,
                    peer_id: *peer_id,
                    identity: identity.clone(),
                    session_id: out.session.session_id(),
                    session_key: out.session.session_key().to_base64(),
                });
                inner.dirty |= dirty::MEGOLM_OUT | dirty::PENDING_SHARES;
            }
        }
        self.persist(inner)
            .context("persisting outbound session recipients")
    }

    /// `(peer_id, identity, session_id)` of every share of `channel_id` the
    /// Instance has not accepted yet, oldest session first.
    pub fn owed_shares(&self, channel_id: i64) -> Vec<(i64, String, String)> {
        self.lock()
            .owed
            .iter()
            .filter(|o| o.channel_id == channel_id)
            .map(|o| (o.peer_id, o.identity.clone(), o.session_id.clone()))
            .collect()
    }

    /// Olm-encrypt one owed share as an [`Envelope::SessionShare`] from
    /// account `me`, using `otk` if there is no session with the peer yet.
    /// The share stays owed until [`Engine::share_accepted`].
    pub fn wrap_share(
        &self,
        me: i64,
        channel_id: i64,
        peer_id: i64,
        session_id: &str,
        otk: Option<&str>,
    ) -> anyhow::Result<String> {
        let mut inner = self.lock();
        let share = inner
            .owed
            .iter()
            .find(|o| {
                o.channel_id == channel_id && o.peer_id == peer_id && o.session_id == session_id
            })
            .cloned()
            .context("this share is no longer owed")?;
        let json = Envelope::SessionShare {
            channel_id,
            session_id: share.session_id,
            session_key: share.session_key,
            from: Some(me),
            to: Some(peer_id),
        }
        .to_json()?;
        let message = olm_encrypt(&mut inner, peer_id, &share.identity, otk, &json)?;
        self.persist(&mut inner)
            .context("persisting olm state after share")?;
        olm_message_to_b64(&message)
    }

    /// The Instance took the mailbox item for this share.
    pub fn share_accepted(&self, channel_id: i64, peer_id: i64, session_id: &str) {
        let mut inner = self.lock();
        inner.owed.retain(|o| {
            o.channel_id != channel_id || o.peer_id != peer_id || o.session_id != session_id
        });
        inner.dirty |= dirty::PENDING_SHARES;
        self.persist_logged(&mut inner, "recording a delivered share");
    }

    /// The Instance will not deliver to this peer (no Friend, no co-member).
    /// Nothing is owed any more; should they still, or again, be a recipient
    /// when the next message is sent, they are owed the key anew.
    pub fn share_refused(&self, channel_id: i64, peer_id: i64, session_id: &str) {
        {
            let mut inner = self.lock();
            if let Some(out) = inner.megolm_out.get_mut(&channel_id)
                && out.session.session_id() == session_id
            {
                out.recipients.remove(&peer_id);
                inner.dirty |= dirty::MEGOLM_OUT;
            }
        }
        self.share_accepted(channel_id, peer_id, session_id);
    }

    /// Encrypt a small secret for storage next to the pickles (a received
    /// session key waiting to be imported).
    pub fn seal_local(&self, plain: &str) -> anyhow::Result<Vec<u8>> {
        seal_blob(&self.pickle_key, plain.as_bytes())
    }

    /// Open a [`Engine::seal_local`] blob.
    pub fn open_local(&self, sealed: &[u8]) -> anyhow::Result<String> {
        String::from_utf8(open_blob(&self.pickle_key, sealed)?).context("local blob is not utf-8")
    }

    /// Encrypt a file's bytes with AES-256-GCM (12-byte nonce), as C4 does
    /// for attachments. Returns `(ciphertext_and_tag, key_b64, nonce_b64)`;
    /// ship the key and nonce inside an [`Envelope::File`] — never in the
    /// clear.
    pub fn encrypt_file(&self, bytes: &[u8]) -> anyhow::Result<(Vec<u8>, String, String)> {
        use aes_gcm::aead::{Aead, KeyInit};
        use aes_gcm::{Aes256Gcm, Key, Nonce};
        use base64::{Engine as _, engine::general_purpose::STANDARD};

        let key: [u8; 32] = rand::random();
        let nonce: [u8; 12] = rand::random();
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), bytes)
            .map_err(|e| anyhow::anyhow!("AES-256-GCM encryption failed: {e}"))?;
        Ok((ciphertext, STANDARD.encode(key), STANDARD.encode(nonce)))
    }

    /// Decrypt bytes produced by [`Engine::encrypt_file`]. Fails (per file)
    /// on a wrong key/nonce or tampered ciphertext.
    pub fn decrypt_file(
        &self,
        encrypted: &[u8],
        key_b64: &str,
        nonce_b64: &str,
    ) -> anyhow::Result<Vec<u8>> {
        use aes_gcm::aead::{Aead, KeyInit};
        use aes_gcm::{Aes256Gcm, Key, Nonce};
        use base64::{Engine as _, engine::general_purpose::STANDARD};

        let key = STANDARD
            .decode(key_b64.trim())
            .context("file key is not base64")?;
        let nonce = STANDARD
            .decode(nonce_b64.trim())
            .context("file nonce is not base64")?;
        if key.len() != 32 {
            anyhow::bail!("file key must be 32 bytes, got {}", key.len());
        }
        if nonce.len() != 12 {
            anyhow::bail!("file nonce must be 12 bytes, got {}", nonce.len());
        }
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
        cipher
            .decrypt(Nonce::from_slice(&nonce), encrypted)
            .map_err(|e| {
                anyhow::anyhow!("AES-256-GCM decryption failed (wrong key or tampered file?): {e}")
            })
    }

    /// Export the whole account identity as a passphrase-encrypted string
    /// (the ADR 0001 reinstall/recovery story). This is the Olm account only
    /// — Megolm channel state is per-device and is not carried over.
    pub fn export_identity(&self, passphrase: &str) -> anyhow::Result<String> {
        let export_key = derive_pickle_key(passphrase, keys::EXPORT_SALT);
        let inner = self.lock();
        let pickle = inner.account.pickle().encrypt(&export_key);
        Ok(serde_json::json!({ "v": 1, "pickle": pickle }).to_string())
    }

    /// Replace this engine's identity with an [`Engine::export_identity`]
    /// backup. Olm sessions bound to the previous identity are dropped
    /// (they would never decrypt); Megolm channel state is kept since
    /// sender sessions are identity-independent.
    pub fn import_identity(&self, export: &str, passphrase: &str) -> anyhow::Result<()> {
        let export_key = derive_pickle_key(passphrase, keys::EXPORT_SALT);
        let value: serde_json::Value =
            serde_json::from_str(export).context("identity export is not valid JSON")?;
        if value.get("v").and_then(serde_json::Value::as_i64) != Some(1) {
            anyhow::bail!("unsupported identity export version");
        }
        let pickle_str = value
            .get("pickle")
            .and_then(serde_json::Value::as_str)
            .context("identity export has no pickle field")?;
        let pickle = AccountPickle::from_encrypted(pickle_str, &export_key).map_err(|e| {
            anyhow::anyhow!("failed to decrypt identity export (wrong passphrase?): {e}")
        })?;
        let account = Account::from_pickle(pickle);

        let mut inner = self.lock();
        inner.account = account;
        inner.olm_sessions.clear();
        inner.dirty |= dirty::OLM_ACCOUNT | dirty::OLM_SESSIONS;
        self.persist(&mut inner)
            .context("persisting imported identity")
    }

    /// [`Engine::persist`] where the caller has no use for the error: the
    /// dirty bits survive, so the next operation retries the write.
    fn persist_logged(&self, inner: &mut EngineInner, what: &str) {
        if let Err(e) = self.persist(inner) {
            eprintln!("bysyc crypto: persisting after {what} failed: {e}");
        }
    }

    /// Pickle exactly the state tables operations marked dirty (bitset in
    /// `inner.dirty`) into the [`KeyStore`], as one batched write — a single
    /// transaction/commit where the store supports it. Untouched tables are
    /// neither re-pickled nor rewritten, so a steady-state encrypt or decrypt
    /// costs one table write instead of the whole state. The dirty bits are
    /// cleared only after the batch goes through, so a failed persist is
    /// retried by the next operation, and an operation that advanced a
    /// sending ratchet returns the error instead of its ciphertext: sent, it
    /// could meet another one from the same position after a restart. The
    /// on-disk format (one blob per scope,
    /// same record shapes) is unchanged.
    fn persist(&self, inner: &mut EngineInner) -> anyhow::Result<()> {
        let dirty = inner.dirty;
        if dirty == 0 {
            return Ok(()); // no tables touched (e.g. a megolm decrypt): no write at all
        }

        let mut writes: Vec<(&'static str, Vec<u8>)> = Vec::new();
        if dirty & dirty::OLM_ACCOUNT != 0 {
            let blob = inner
                .account
                .pickle()
                .encrypt(&self.pickle_key)
                .into_bytes();
            writes.push((SCOPE_OLM_ACCOUNT, blob));
        }
        if dirty & dirty::OLM_SESSIONS != 0 {
            let olm: Vec<OlmSessionRecord> = inner
                .olm_sessions
                .iter()
                .flat_map(|(peer_id, sessions)| {
                    sessions
                        .iter()
                        .map(|s| session_to_record(*peer_id, s, &self.pickle_key))
                })
                .collect();
            writes.push((SCOPE_OLM_SESSIONS, json_blob(&olm)?));
        }
        if dirty & dirty::MEGOLM_OUT != 0 {
            let out: Vec<OutboundSessionRecord> = inner
                .megolm_out
                .iter()
                .map(|(channel_id, out)| out.to_record(*channel_id, &self.pickle_key))
                .collect();
            writes.push((SCOPE_MEGOLM_OUT, json_blob(&out)?));
        }
        if dirty & dirty::MEGOLM_IN != 0 {
            let inb: Vec<InboundSessionRecord> = inner
                .megolm_in
                .iter()
                .map(|((channel_id, sender_id, _), session)| {
                    inbound_to_record(*channel_id, *sender_id, session, &self.pickle_key)
                })
                .collect();
            writes.push((SCOPE_MEGOLM_IN, json_blob(&inb)?));
        }
        if dirty & dirty::PENDING_SHARES != 0 {
            let sealed = seal_blob(&self.pickle_key, &json_blob(&inner.owed)?)?;
            writes.push((SCOPE_PENDING_SHARES, sealed));
        }

        let batch: Vec<(&str, &[u8])> = writes
            .iter()
            .map(|(scope, blob)| (*scope, blob.as_slice()))
            .collect();
        self.store.put_batch(&batch)?;
        inner.dirty &= !dirty;
        Ok(())
    }
}

/// Core Olm encrypt used by [`Engine::olm_encrypt_to`] and
/// [`Engine::wrap_share`]; mutates `inner` (marking the session table
/// dirty) so callers must persist.
fn olm_encrypt(
    inner: &mut EngineInner,
    peer_id: i64,
    identity: &str,
    otk: Option<&str>,
    plaintext: &str,
) -> anyhow::Result<OlmMessage> {
    let existing = inner
        .olm_sessions
        .get_mut(&peer_id)
        .and_then(|v| v.iter_mut().rev().find(|s| s.identity == identity))
        // A session worn thin by unanswered messages is only used while no
        // key for a new one is at hand.
        .filter(|s| s.unanswered < MAX_UNANSWERED || otk.is_none());
    if let Some(peer) = existing {
        let message = peer
            .session
            .encrypt(plaintext)
            .map_err(|e| anyhow::anyhow!("olm encrypt failed: {e}"))?;
        peer.unanswered = peer.unanswered.saturating_add(1);
        inner.dirty |= dirty::OLM_SESSIONS;
        return Ok(message);
    }

    // No session yet: bootstrap one. vodozemac's 3DH requires the peer's
    // identity key AND a one-time (or fallback) key.
    let their_key = parse_identity_key(identity)?;
    let (_, one_time_key) = match otk {
        Some(otk) => parse_otk(otk)?,
        None => anyhow::bail!(
            "no olm session with peer {peer_id} and no one-time key claimed; \
             vodozemac requires a prekey to establish a session — claim an OTK \
             and retry"
        ),
    };
    let mut session = inner
        .account
        .create_outbound_session(OlmSessionConfig::version_1(), their_key, one_time_key)
        .map_err(|e| anyhow::anyhow!("creating outbound olm session failed: {e}"))?;
    let message = session
        .encrypt(plaintext)
        .map_err(|e| anyhow::anyhow!("olm encrypt failed: {e}"))?;
    push_session(inner, peer_id, session, identity, 1);
    Ok(message)
}

/// Core Olm decrypt used by [`Engine::olm_decrypt_from`]; mutates `inner`
/// (marking what changed dirty) so callers must persist.
fn olm_decrypt(
    inner: &mut EngineInner,
    peer_id: i64,
    identity: &str,
    message: &OlmMessage,
) -> anyhow::Result<Vec<u8>> {
    let their_key = parse_identity_key(identity)?;
    if let OlmMessage::PreKey(prekey) = message
        && prekey.identity_key() != their_key
    {
        anyhow::bail!("prekey message from peer {peer_id} names another identity");
    }

    // Existing sessions first, newest first.
    if let Some(sessions) = inner.olm_sessions.get_mut(&peer_id) {
        for peer in sessions
            .iter_mut()
            .rev()
            .filter(|s| s.identity == identity || s.identity.is_empty())
        {
            if let Ok(plaintext) = peer.session.decrypt(message) {
                peer.unanswered = 0;
                peer.identity = identity.to_string();
                inner.dirty |= dirty::OLM_SESSIONS;
                return Ok(plaintext);
            }
        }
    }

    // No session matched: a prekey message can still bootstrap one.
    if let OlmMessage::PreKey(prekey) = message {
        let created = inner
            .account
            .create_inbound_session(OlmSessionConfig::version_1(), their_key, prekey)
            .map_err(|e| {
                anyhow::anyhow!("establishing inbound olm session from prekey message failed: {e}")
            })?;
        push_session(inner, peer_id, created.session, identity, 0);
        // The account consumed the claimed one-time key.
        inner.dirty |= dirty::OLM_ACCOUNT;
        return Ok(created.plaintext);
    }

    anyhow::bail!("no olm session with peer {peer_id} could decrypt the message")
}

/// Add a session as the peer's newest, evicting the oldest past the cap.
fn push_session(
    inner: &mut EngineInner,
    peer_id: i64,
    session: vodozemac::olm::Session,
    identity: &str,
    unanswered: u32,
) {
    let sessions = inner.olm_sessions.entry(peer_id).or_default();
    let id = session.session_id();
    sessions.retain(|s| s.session.session_id() != id);
    if sessions.len() >= MAX_SESSIONS_PER_PEER {
        sessions.remove(0);
    }
    sessions.push(PeerSession {
        session,
        identity: identity.to_string(),
        unanswered,
    });
    inner.dirty |= dirty::OLM_SESSIONS;
}

/// Load a JSON-serialized `Vec<T>` from a store scope; `Ok(None)` when the
/// scope is empty (fresh install).
fn load_vec<T: serde::de::DeserializeOwned>(
    store: &dyn KeyStore,
    scope: &str,
) -> anyhow::Result<Option<Vec<T>>> {
    match store.get(scope)? {
        None => Ok(None),
        Some(blob) => {
            Ok(Some(serde_json::from_slice(&blob).with_context(|| {
                format!("stored {scope} table is corrupt")
            })?))
        }
    }
}

fn json_blob<T: serde::Serialize>(value: &T) -> anyhow::Result<Vec<u8>> {
    serde_json::to_vec(value).context("serializing engine state")
}

// ---------------------------------------------------------------------------
// Tests — pure unit, alice+bob engines over an in-memory store.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use vodozemac::Curve25519PublicKey;

    const ALICE: i64 = 1;
    const BOB: i64 = 2;
    const CAROL: i64 = 3;
    const PASS: &str = "passphrase-for-tests";

    const CHAT: &str = r#"{"chat":{"text":"x","reply_to":null}}"#;

    fn engine() -> Engine {
        Engine::new(Arc::new(MemKeyStore::default()), PASS.into()).unwrap()
    }

    fn otk(engine: &Engine) -> String {
        engine.uploadable_otks(1).pop().unwrap()
    }

    impl Engine {
        fn open(&self, from: i64, identity: &str, ct: &str) -> anyhow::Result<String> {
            self.olm_decrypt_from(from, identity, ct, |_| {})
        }

        /// Prepare + encrypt, the way every real send does.
        fn send(&self, channel: i64, to: &[(i64, &Engine)]) -> (String, String) {
            let to: Vec<_> = to.iter().map(|(id, e)| (*id, e.identity_key())).collect();
            self.prepare_outbound(channel, &to).unwrap();
            self.megolm_encrypt(channel, CHAT).unwrap()
        }

        /// Deliver every share owed to `peer` over the real Olm path.
        fn deliver_owed(&self, me: i64, channel: i64, peer_id: i64, peer: &Engine) -> usize {
            let owed = self.owed_shares(channel);
            let mut delivered = 0;
            for (id, identity, sid) in owed {
                if id != peer_id {
                    continue;
                }
                let otk = (!self.has_olm_session(id, &identity)).then(|| otk(peer));
                let ct = self
                    .wrap_share(me, channel, id, &sid, otk.as_deref())
                    .unwrap();
                let json = peer.open(me, &self.identity_key(), &ct).unwrap();
                let Envelope::SessionShare {
                    channel_id,
                    session_id,
                    session_key,
                    from,
                    to,
                } = Envelope::from_json(&json).unwrap()
                else {
                    panic!("expected a SessionShare envelope, got {json}");
                };
                assert_eq!((from, to), (Some(me), Some(peer_id)));
                peer.megolm_import(channel_id, me, &session_id, &session_key)
                    .unwrap();
                self.share_accepted(channel, id, &sid);
                delivered += 1;
            }
            delivered
        }
    }

    struct World {
        alice: Engine,
        bob: Engine,
        carol: Engine,
    }

    impl World {
        fn new() -> World {
            World {
                alice: engine(),
                bob: engine(),
                carol: engine(),
            }
        }
    }

    /// (a) OTK upload format is exactly "{key_id}:{b64_pubkey}".
    #[test]
    fn otk_upload_format() {
        let world = World::new();
        let otks = world.bob.uploadable_otks(2);
        assert_eq!(otks.len(), 2);
        let mut seen = std::collections::HashSet::new();
        for otk in &otks {
            let (id, key) = otk.split_once(':').expect("format is id:pubkey");
            assert!(!id.is_empty(), "key id must be non-empty: {otk}");
            Curve25519PublicKey::from_base64(key)
                .unwrap_or_else(|e| panic!("pubkey half must decode: {e} in {otk}"));
            assert!(seen.insert(otk.clone()), "otks must be unique: {otk}");
        }
        // Identity keys are non-empty base64 curve25519 values.
        assert!(!world.alice.identity_key().is_empty());
        assert_ne!(world.alice.identity_key(), world.bob.identity_key());
    }

    /// (b) Olm: prekey bootstrap, both directions, session reuse.
    #[test]
    fn otks_stay_unpublished_until_marked() {
        let store: Arc<MemKeyStore> = Default::default();
        let engine = Engine::new(store.clone(), "pw".into()).unwrap();
        let first = engine.unpublished_otks(10).unwrap();
        assert_eq!(first.len(), 10);
        assert_eq!(engine.unpublished_otks(10).unwrap(), first);
        drop(engine);
        // Also across a restart: an interrupted upload repeats itself.
        let engine = Engine::new(store, "pw".into()).unwrap();
        assert_eq!(engine.unpublished_otks(5).unwrap(), first);
        engine.mark_otks_published().unwrap();
        let next = engine.unpublished_otks(10).unwrap();
        assert!(next.iter().all(|key| !first.contains(key)));
    }

    #[test]
    fn olm_prekey_roundtrip_and_reuse() {
        let World { alice, bob, .. } = World::new();
        let (ak, bk) = (alice.identity_key(), bob.identity_key());
        assert!(!alice.has_olm_session(BOB, &bk));
        assert!(alice.olm_encrypt_to(BOB, &bk, None, "no key").is_err());

        // Alice bootstraps with Bob's claimed OTK → prekey message.
        let ct = alice
            .olm_encrypt_to(BOB, &bk, Some(&otk(&bob)), "hello bob")
            .unwrap();
        assert_eq!(prekey_identity(&ct).as_deref(), Some(ak.as_str()));
        assert_eq!(bob.open(ALICE, &ak, &ct).unwrap(), "hello bob");
        assert!(bob.open(ALICE, &ak, &ct).is_err(), "decrypts only once");

        // Bob replies over the established session (no OTK needed).
        let reply = bob.olm_encrypt_to(ALICE, &ak, None, "hello alice").unwrap();
        assert_eq!(alice.open(BOB, &bk, &reply).unwrap(), "hello alice");

        // Second alice→bob message reuses the session: still exactly one
        // session per peer on each side.
        assert!(alice.has_olm_session(BOB, &bk));
        let ct2 = alice.olm_encrypt_to(BOB, &bk, None, "still me").unwrap();
        assert_eq!(bob.open(ALICE, &ak, &ct2).unwrap(), "still me");
        assert_eq!(alice.lock().olm_sessions[&BOB].len(), 1);
        assert_eq!(bob.lock().olm_sessions[&ALICE].len(), 1);

        // A message relayed under a third party's name fails.
        assert!(bob.open(ALICE + 5, &ak, &ct2).is_err());
    }

    /// Both sides opening a session at once (glare) settles without either
    /// of them needing another key, and either session keeps working.
    #[test]
    fn olm_glare_settles_on_the_sessions_already_open() {
        let World { alice, bob, .. } = World::new();
        let (ak, bk) = (alice.identity_key(), bob.identity_key());
        let to_bob = alice
            .olm_encrypt_to(BOB, &bk, Some(&otk(&bob)), "a0")
            .unwrap();
        let to_alice = bob
            .olm_encrypt_to(ALICE, &ak, Some(&otk(&alice)), "b0")
            .unwrap();
        assert_eq!(bob.open(ALICE, &ak, &to_bob).unwrap(), "a0");
        assert_eq!(alice.open(BOB, &bk, &to_alice).unwrap(), "b0");
        for i in 0..20 {
            let ct = alice.olm_encrypt_to(BOB, &bk, None, "ping").unwrap();
            assert_eq!(bob.open(ALICE, &ak, &ct).unwrap(), "ping", "round {i}");
            let ct = bob.olm_encrypt_to(ALICE, &ak, None, "pong").unwrap();
            assert_eq!(alice.open(BOB, &bk, &ct).unwrap(), "pong", "round {i}");
        }
        assert_eq!(alice.lock().olm_sessions[&BOB].len(), 2);
        assert_eq!(bob.lock().olm_sessions[&ALICE].len(), 2);
    }

    /// Lost and reordered messages are tolerated; a session that ran up a
    /// long unanswered streak is replaced before vodozemac's gap limit makes
    /// it undecryptable for the peer.
    #[test]
    fn olm_tolerates_loss_and_retires_unanswered_sessions() {
        let World { alice, bob, .. } = World::new();
        let (ak, bk) = (alice.identity_key(), bob.identity_key());
        let first = alice
            .olm_encrypt_to(BOB, &bk, Some(&otk(&bob)), "m0")
            .unwrap();
        let mut sent: Vec<String> = (1..=30)
            .map(|i| {
                alice
                    .olm_encrypt_to(BOB, &bk, None, &format!("m{i}"))
                    .unwrap()
            })
            .collect();
        // Newest first, and one in the middle never arrives.
        sent.remove(14);
        for ct in sent.iter().rev() {
            assert!(bob.open(ALICE, &ak, ct).is_ok());
        }
        assert_eq!(bob.open(ALICE, &ak, &first).unwrap(), "m0");

        while alice.has_olm_session(BOB, &bk) {
            alice.olm_encrypt_to(BOB, &bk, None, "lost").unwrap();
        }
        // Without a key at hand the old session is still better than none.
        let ct = alice.olm_encrypt_to(BOB, &bk, None, "late").unwrap();
        assert_eq!(bob.open(ALICE, &ak, &ct).unwrap(), "late");
        // With one, a new session takes over.
        let ct = alice
            .olm_encrypt_to(BOB, &bk, Some(&otk(&bob)), "fresh")
            .unwrap();
        assert!(alice.has_olm_session(BOB, &bk));
        assert_eq!(alice.lock().olm_sessions[&BOB].len(), 2);
        assert_eq!(bob.open(ALICE, &ak, &ct).unwrap(), "fresh");
    }

    /// A session only ever serves the identity it was established with.
    #[test]
    fn olm_session_is_bound_to_its_identity() {
        let World { alice, bob, carol } = World::new();
        let (ak, bk) = (alice.identity_key(), bob.identity_key());
        let ct = alice
            .olm_encrypt_to(BOB, &bk, Some(&otk(&bob)), "hi")
            .unwrap();
        bob.open(ALICE, &ak, &ct).unwrap();
        let answer = bob.olm_encrypt_to(ALICE, &ak, None, "yo").unwrap();

        // Account BOB now has carol's engine behind it (a reinstall): the
        // old session is not used for the new identity...
        let new_key = carol.identity_key();
        assert!(!alice.has_olm_session(BOB, &new_key));
        assert!(alice.olm_encrypt_to(BOB, &new_key, None, "x").is_err());
        // ...nor does it vouch for the old device under the new one.
        assert!(alice.open(BOB, &new_key, &answer).is_err());

        // A prekey message must name exactly the expected identity.
        let from_new = carol
            .olm_encrypt_to(ALICE, &ak, Some(&otk(&alice)), "it is me")
            .unwrap();
        assert!(alice.open(BOB, &bk, &from_new).is_err());
        assert_eq!(alice.open(BOB, &new_key, &from_new).unwrap(), "it is me");
        // And the new identity is reachable from here on.
        let ct = alice.olm_encrypt_to(BOB, &new_key, None, "ok").unwrap();
        assert_eq!(carol.open(ALICE, &ak, &ct).unwrap(), "ok");
    }

    /// (c) Megolm: share over the real Olm path, import, decrypt in order;
    /// a late joiner reads from its join point on.
    #[test]
    fn megolm_share_import_and_ordered_decrypt() {
        let World { alice, bob, carol } = World::new();
        const CHANNEL: i64 = 7;
        assert!(
            alice.megolm_encrypt(CHANNEL, CHAT).is_err(),
            "nothing is encrypted before its recipients are known"
        );

        let (sid0, ct0) = alice.send(CHANNEL, &[(BOB, &bob)]);
        assert_eq!(
            bob.megolm_decrypt(CHANNEL, ALICE, &ct0),
            Err(MegolmError::NoKey)
        );
        // The share goes out after the message here and still opens it.
        assert_eq!(alice.deliver_owed(ALICE, CHANNEL, BOB, &bob), 1);
        assert!(alice.owed_shares(CHANNEL).is_empty());
        assert_eq!(
            bob.megolm_decrypt(CHANNEL, ALICE, &ct0).unwrap(),
            MegolmPlain {
                text: CHAT.into(),
                session_id: sid0.clone(),
                index: 0,
            }
        );
        for index in 1..=3 {
            let (sid, ct) = alice.send(CHANNEL, &[(BOB, &bob)]);
            assert_eq!(sid, sid0, "no rotation under the message cap");
            assert_eq!(
                bob.megolm_decrypt(CHANNEL, ALICE, &ct).unwrap().index,
                index
            );
        }
        assert!(alice.owed_shares(CHANNEL).is_empty(), "shared exactly once");

        // Another channel's session is separate.
        let (_, other) = alice.send(CHANNEL + 1, &[(BOB, &bob)]);
        assert_eq!(
            bob.megolm_decrypt(CHANNEL + 1, ALICE, &other),
            Err(MegolmError::NoKey)
        );

        // Late joiner (ADR 0001): owed the current session from here on,
        // even if delivery only succeeds after more messages went out.
        let carol_key = carol.identity_key();
        alice
            .sync_recipients(
                CHANNEL,
                &[(BOB, bob.identity_key()), (CAROL, carol_key.clone())],
            )
            .unwrap();
        let (sid, ct_joined) = alice.send(CHANNEL, &[(BOB, &bob), (CAROL, &carol)]);
        assert_eq!(sid, sid0, "a newcomer does not rotate the session");
        assert_eq!(alice.deliver_owed(ALICE, CHANNEL, CAROL, &carol), 1);
        assert_eq!(
            carol.megolm_decrypt(CHANNEL, ALICE, &ct0),
            Err(MegolmError::BeforeKey),
            "no history from before the join point"
        );
        assert!(carol.megolm_decrypt(CHANNEL, ALICE, &ct_joined).is_ok());

        assert!(matches!(
            bob.megolm_decrypt(CHANNEL, ALICE, "not megolm"),
            Err(MegolmError::Invalid(_))
        ));
    }

    #[test]
    fn a_refused_share_is_owed_again_only_with_the_next_message() {
        let w = World::new();
        let (_, _) = w.alice.send(7, &[(BOB, &w.bob)]);
        let sid = w.alice.outbound_session_id(7).unwrap();
        assert_eq!(w.alice.owed_shares(7).len(), 1);
        w.alice.share_refused(7, BOB, &sid);
        assert!(w.alice.owed_shares(7).is_empty());
        w.alice.send(7, &[(BOB, &w.bob)]);
        assert_eq!(w.alice.outbound_session_id(7), Some(sid));
        assert_eq!(w.alice.owed_shares(7).len(), 1);
    }

    /// Whoever holds the session but is no longer a recipient cannot read
    /// the next message; the others can, and nobody loses what they are owed.
    #[test]
    fn leaving_or_changed_recipient_rotates_before_the_next_message() {
        let World { alice, bob, carol } = World::new();
        const CH: i64 = 7;
        let (sid0, ct0) = alice.send(CH, &[(BOB, &bob), (CAROL, &carol)]);
        // Only carol got her share so far.
        alice.deliver_owed(ALICE, CH, CAROL, &carol);

        let (sid1, ct1) = alice.send(CH, &[(BOB, &bob)]);
        assert_ne!(sid0, sid1);
        assert_eq!(
            alice.deliver_owed(ALICE, CH, CAROL, &carol),
            0,
            "a former recipient is owed nothing"
        );
        assert_eq!(
            carol.megolm_decrypt(CH, ALICE, &ct1),
            Err(MegolmError::NoKey)
        );
        // Bob is still owed the retired session as well as the new one.
        assert_eq!(alice.deliver_owed(ALICE, CH, BOB, &bob), 2);
        assert!(bob.megolm_decrypt(CH, ALICE, &ct0).is_ok());
        assert!(bob.megolm_decrypt(CH, ALICE, &ct1).is_ok());

        // Bob reinstalls: same account, new identity.
        let bob2 = engine();
        let (sid2, ct2) = alice.send(CH, &[(BOB, &bob2)]);
        assert_ne!(sid1, sid2);
        assert_eq!(bob.megolm_decrypt(CH, ALICE, &ct2), Err(MegolmError::NoKey));
        alice.deliver_owed(ALICE, CH, BOB, &bob2);
        assert!(bob2.megolm_decrypt(CH, ALICE, &ct2).is_ok());

        // Without a message to send, a leave only retires the session.
        alice.sync_recipients(CH, &[]).unwrap();
        assert_eq!(alice.outbound_session_id(CH), None);
    }

    /// `forget_peer` recovers from a changed identity in both directions.
    #[test]
    fn forgetting_a_peer_drops_everything_bound_to_it() {
        let World { alice, bob, carol } = World::new();
        alice.send(7, &[(BOB, &bob), (CAROL, &carol)]);
        alice.send(8, &[(CAROL, &carol)]);
        alice.deliver_owed(ALICE, 7, BOB, &bob);
        // The mail loop is quick to use the new identity.
        let new_bob = engine();
        alice
            .olm_encrypt_to(BOB, &new_bob.identity_key(), Some(&otk(&new_bob)), "x")
            .unwrap();
        alice.send(9, &[(BOB, &new_bob)]);
        alice.forget_peer(BOB, &new_bob.identity_key());
        assert!(alice.has_olm_session(BOB, &new_bob.identity_key()));
        assert!(alice.outbound_session_id(9).is_some());
        assert_eq!(alice.deliver_owed(ALICE, 9, BOB, &new_bob), 1);
        assert!(!alice.has_olm_session(BOB, &bob.identity_key()));
        assert_eq!(alice.outbound_session_id(7), None, "bob held it");
        assert!(alice.outbound_session_id(8).is_some(), "bob did not");
        assert_eq!(
            alice.owed_shares(7).len(),
            1,
            "carol is still owed what was sent"
        );
        // Still true after a restart is covered by the persistence test.
    }

    /// An import can widen a session but never swap it for another one.
    #[test]
    fn import_never_replaces_a_session_with_a_worse_or_foreign_one() {
        let World { alice, bob, .. } = World::new();
        const CH: i64 = 7;
        let to = [(BOB, bob.identity_key())];
        alice.prepare_outbound(CH, &to).unwrap();
        let share = |e: &Engine| e.lock().owed.last().unwrap().clone();
        let at0 = share(&alice);
        let (_, ct0) = alice.megolm_encrypt(CH, CHAT).unwrap();
        // The same session exported one message later.
        let at1 = {
            let inner = alice.lock();
            let key = inner.megolm_out[&CH].session.session_key();
            key.to_base64()
        };
        bob.megolm_import(CH, ALICE, &at0.session_id, &at1).unwrap();
        assert_eq!(
            bob.megolm_decrypt(CH, ALICE, &ct0),
            Err(MegolmError::BeforeKey)
        );
        bob.megolm_import(CH, ALICE, &at0.session_id, &at0.session_key)
            .unwrap();
        assert!(bob.megolm_decrypt(CH, ALICE, &ct0).is_ok());
        bob.megolm_import(CH, ALICE, &at0.session_id, &at1).unwrap();
        assert!(
            bob.megolm_decrypt(CH, ALICE, &ct0).is_ok(),
            "a later export must not narrow what we can read"
        );
        // A key for a different session under this id is refused outright.
        let other = engine();
        other.prepare_outbound(CH, &to).unwrap();
        assert!(
            bob.megolm_import(CH, ALICE, &at0.session_id, &share(&other).session_key)
                .is_err()
        );
        assert!(bob.megolm_decrypt(CH, ALICE, &ct0).is_ok());
    }

    /// (e) Pickle persistence: rebuild engines from the same store and keep
    /// decrypting; wrong passphrase is an error, not a new identity.
    #[test]
    fn pickle_persistence_across_restart() {
        let alice_store = Arc::new(MemKeyStore::default());
        let bob_store = Arc::new(MemKeyStore::default());
        let (alice_key, bob_key, sid, first_ct);
        {
            let alice = Engine::new(alice_store.clone(), PASS.into()).unwrap();
            let bob = Engine::new(bob_store.clone(), PASS.into()).unwrap();
            alice_key = alice.identity_key();
            bob_key = bob.identity_key();
            let ct = alice
                .olm_encrypt_to(BOB, &bob_key, Some(&otk(&bob)), "before restart")
                .unwrap();
            assert_eq!(bob.open(ALICE, &alice_key, &ct).unwrap(), "before restart");
            // Sent, but the share never made it out.
            (sid, first_ct) = alice.send(7, &[(BOB, &bob)]);
        }

        let alice = Engine::new(alice_store.clone(), PASS.into()).unwrap();
        let bob = Engine::new(bob_store, PASS.into()).unwrap();
        assert_eq!(alice.identity_key(), alice_key, "identity survives restart");

        // Olm state survived: no new handshake needed in either direction.
        assert!(bob.has_olm_session(ALICE, &alice_key));
        let reply = bob
            .olm_encrypt_to(ALICE, &alice_key, None, "bob after")
            .unwrap();
        assert_eq!(alice.open(BOB, &bob_key, &reply).unwrap(), "bob after");

        // The owed share survived too, still from the first message on.
        assert_eq!(alice.outbound_channels(), vec![7]);
        assert_eq!(alice.deliver_owed(ALICE, 7, BOB, &bob), 1);
        assert!(bob.megolm_decrypt(7, ALICE, &first_ct).is_ok());
        let (sid2, ct) = alice.send(7, &[(BOB, &bob)]);
        assert_eq!(sid2, sid, "outbound continues the same megolm session");
        assert!(bob.megolm_decrypt(7, ALICE, &ct).is_ok());

        // Session keys do not sit in the store in the clear.
        let blob = alice_store.get(SCOPE_PENDING_SHARES).unwrap().unwrap();
        assert!(!String::from_utf8_lossy(&blob).contains("session_key"));

        // A wrong passphrase must not silently mint a new identity.
        let err = Engine::new(alice_store, "wrong passphrase".into());
        assert!(err.is_err(), "wrong passphrase must fail loudly");
    }

    /// While the store refuses writes no ciphertext comes out, and none that
    /// did shares its ratchet position with one made after a restart.
    #[test]
    fn nothing_is_encrypted_that_the_store_did_not_record() {
        use std::sync::atomic::Ordering::Relaxed;
        const CH: i64 = 7;
        let store = Arc::new(MemKeyStore::default());
        let alice = Engine::new(store.clone(), PASS.into()).unwrap();
        let bob = engine();
        let (ak, bk) = (alice.identity_key(), bob.identity_key());
        let (_, first) = alice.send(CH, &[(BOB, &bob)]);
        assert_eq!(alice.deliver_owed(ALICE, CH, BOB, &bob), 1);

        store.read_only.store(true, Relaxed);
        for _ in 0..2 {
            let refused = alice.megolm_encrypt(CH, CHAT).unwrap_err();
            assert!(refused.is::<KeyStoreError>());
            assert!(alice.olm_encrypt_to(BOB, &bk, None, "x").is_err());
        }
        assert!(Engine::new(store.clone(), PASS.into()).is_err());
        // Reading goes on; what it changed is stored later.
        let ct = bob.olm_encrypt_to(ALICE, &ak, None, "hi").unwrap();
        assert_eq!(alice.open(BOB, &bk, &ct).unwrap(), "hi");

        store.read_only.store(false, Relaxed);
        let (_, second) = alice.megolm_encrypt(CH, CHAT).unwrap();
        // That stored the Olm state left over from before, too.
        let alice = Engine::new(store.clone(), PASS.into()).unwrap();
        assert!(alice.open(BOB, &bk, &ct).is_err(), "opened before");
        let olm = alice.olm_encrypt_to(BOB, &bk, None, "one").unwrap();
        let alice = Engine::new(store, PASS.into()).unwrap();
        let (_, third) = alice.megolm_encrypt(CH, CHAT).unwrap();
        let olm2 = alice.olm_encrypt_to(BOB, &bk, None, "two").unwrap();

        let index = |ct: &str| bob.megolm_decrypt(CH, ALICE, ct).unwrap().index;
        assert_eq!([&first, &second, &third].map(|ct| index(ct)), [0, 3, 4]);
        // An Olm message key opens one message only.
        assert_eq!(bob.open(ALICE, &ak, &olm).unwrap(), "one");
        assert_eq!(bob.open(ALICE, &ak, &olm2).unwrap(), "two");
    }

    /// The commit hook sees the plaintext before the ratchet is persisted,
    /// so a crash between the two leaves the item decryptable.
    #[test]
    fn olm_commit_runs_before_the_ratchet_is_persisted() {
        let alice = engine();
        let store = Arc::new(MemKeyStore::default());
        let bob = Engine::new(store.clone(), PASS.into()).unwrap();
        let ak = alice.identity_key();
        let ct = alice
            .olm_encrypt_to(BOB, &bob.identity_key(), Some(&otk(&bob)), "share")
            .unwrap();
        let snapshot = MemKeyStore::default();
        bob.olm_decrypt_from(ALICE, &ak, &ct, |text| {
            assert_eq!(text, "share");
            for scope in [SCOPE_OLM_ACCOUNT, SCOPE_OLM_SESSIONS] {
                snapshot
                    .put(scope, &store.get(scope).unwrap().unwrap())
                    .unwrap();
            }
        })
        .unwrap();
        // "Restart" from what was on disk while the hook ran.
        let bob = Engine::new(Arc::new(snapshot), PASS.into()).unwrap();
        assert_eq!(bob.open(ALICE, &ak, &ct).unwrap(), "share");
    }

    /// State written before recipients and identities were tracked: the
    /// outbound Megolm session and the Olm session we opened are not trusted
    /// to reach the right people any more; what the peer opened still works.
    #[test]
    fn untracked_sessions_from_older_versions_are_not_reused() {
        let World { alice, bob, .. } = World::new();
        let (ak, bk) = (alice.identity_key(), bob.identity_key());
        let ct = alice
            .olm_encrypt_to(BOB, &bk, Some(&otk(&bob)), "hi")
            .unwrap();
        bob.open(ALICE, &ak, &ct).unwrap();
        bob.send(7, &[(ALICE, &alice)]);
        alice.send(7, &[(BOB, &bob)]);

        let downgrade = |e: &Engine| {
            for (scope, field) in [
                (SCOPE_OLM_SESSIONS, "identity"),
                (SCOPE_MEGOLM_OUT, "recipients"),
            ] {
                let blob = e.store.get(scope).unwrap().unwrap();
                let mut rows: Vec<serde_json::Value> = serde_json::from_slice(&blob).unwrap();
                for row in &mut rows {
                    row.as_object_mut().unwrap().remove(field);
                }
                let blob = serde_json::to_vec(&rows).unwrap();
                e.store.put(scope, &blob).unwrap();
            }
            e.store.put(SCOPE_PENDING_SHARES, b"[]").unwrap();
            Engine::new(e.store.clone(), PASS.into()).unwrap()
        };
        let alice = downgrade(&alice);
        assert!(!alice.has_olm_session(BOB, &bk));
        assert_eq!(alice.outbound_session_id(7), None);
        let bob = downgrade(&bob);
        assert!(bob.has_olm_session(ALICE, &ak), "alice opened this one");
        assert_eq!(bob.outbound_session_id(7), None);
        // Bob goes on using it, which tells alice whose it is.
        let ct = bob.olm_encrypt_to(ALICE, &ak, None, "still here").unwrap();
        assert_eq!(alice.open(BOB, &bk, &ct).unwrap(), "still here");
        assert!(alice.has_olm_session(BOB, &bk));
        // The next send reaches everybody again.
        alice.send(7, &[(BOB, &bob)]);
        assert_eq!(alice.deliver_owed(ALICE, 7, BOB, &bob), 1);
    }

    /// Rotation: 100 messages then a new session id, owed to everyone.
    #[test]
    fn megolm_rotation_after_100_messages() {
        let World { alice, bob, .. } = World::new();
        let (first, _) = alice.send(7, &[(BOB, &bob)]);
        assert_eq!(alice.deliver_owed(ALICE, 7, BOB, &bob), 1);
        for _ in 1..100 {
            assert_eq!(alice.send(7, &[(BOB, &bob)]).0, first);
        }
        assert!(alice.owed_shares(7).is_empty(), "no rotation yet");
        let (second, _) = alice.send(7, &[(BOB, &bob)]);
        assert_ne!(first, second);
        assert_eq!(
            alice.owed_shares(7),
            vec![(BOB, bob.identity_key(), second)]
        );
    }

    /// (dirty) persist rewrites only the tables an operation touched: an olm
    /// bootstrap/decrypt never rewrites megolm state, a megolm encrypt never
    /// rewrites the account, and a megolm decrypt writes nothing at all
    /// (the inbound ratchet position is a cache, not durable state).
    #[test]
    fn persist_writes_only_dirty_tables() {
        #[derive(Default)]
        struct Recording {
            mem: MemKeyStore,
            writes: Mutex<Vec<String>>,
        }
        impl KeyStore for Recording {
            fn get(&self, scope: &str) -> Result<Option<Vec<u8>>, KeyStoreError> {
                self.mem.get(scope)
            }
            fn put(&self, scope: &str, blob: &[u8]) -> Result<(), KeyStoreError> {
                self.writes.lock().unwrap().push(scope.to_string());
                self.mem.put(scope, blob)
            }
            fn delete(&self, scope: &str) -> Result<(), KeyStoreError> {
                self.mem.delete(scope)
            }
        }

        let alice_store = Arc::new(Recording::default());
        let bob_store = Arc::new(Recording::default());
        let wrote = |store: &Arc<Recording>| std::mem::take(&mut *store.writes.lock().unwrap());

        let alice = Engine::new(alice_store.clone(), PASS.into()).unwrap();
        let bob = Engine::new(bob_store.clone(), PASS.into()).unwrap();
        // Startup persists the whole state once.
        assert_eq!(
            wrote(&alice_store),
            [
                "olm_account",
                "olm_sessions",
                "megolm_out",
                "megolm_in",
                "pending_shares"
            ]
        );
        wrote(&bob_store);
        let (ak, bk) = (alice.identity_key(), bob.identity_key());

        // OTK generation touches only the account.
        let key = otk(&bob);
        assert_eq!(wrote(&bob_store), ["olm_account"]);

        // Olm bootstrap encrypt touches only the session table (creating an
        // outbound session does not consume any of our own keys).
        let ct = alice.olm_encrypt_to(BOB, &bk, Some(&key), "hi").unwrap();
        assert_eq!(wrote(&alice_store), ["olm_sessions"]);

        // Prekey decrypt consumes an account OTK and stores the new session.
        assert_eq!(bob.open(ALICE, &ak, &ct).unwrap(), "hi");
        assert_eq!(wrote(&bob_store), ["olm_account", "olm_sessions"]);

        // Steady-state olm: one session-table write per direction.
        let reply = bob.olm_encrypt_to(ALICE, &ak, None, "yo").unwrap();
        assert_eq!(wrote(&bob_store), ["olm_sessions"]);
        assert!(alice.open(BOB, &bk, &reply).is_ok());
        assert_eq!(wrote(&alice_store), ["olm_sessions"]);

        // A new outbound session writes its table plus the owed share.
        let to = [(BOB, bk.clone())];
        alice.prepare_outbound(7, &to).unwrap();
        assert_eq!(wrote(&alice_store), ["megolm_out", "pending_shares"]);

        // Steady state: preparing writes nothing, encrypting one table.
        alice.prepare_outbound(7, &to).unwrap();
        assert!(wrote(&alice_store).is_empty());
        let (_, ct) = alice.megolm_encrypt(7, CHAT).unwrap();
        assert_eq!(wrote(&alice_store), ["megolm_out"]);

        // Import: one table (plus the olm ratchet that carried it). Decrypt:
        // nothing.
        alice.deliver_owed(ALICE, 7, BOB, &bob);
        assert_eq!(wrote(&alice_store), ["olm_sessions", "pending_shares"]);
        assert_eq!(wrote(&bob_store), ["olm_sessions", "megolm_in"]);
        assert!(bob.megolm_decrypt(7, ALICE, &ct).is_ok());
        assert!(wrote(&bob_store).is_empty());
    }

    /// (hint) Decrypts try the last successful session first and still fall
    /// back to the full scan when the hint is stale (a rotation happened
    /// between messages), so history stays readable.
    #[test]
    fn megolm_decrypt_hint_falls_back_across_rotation() {
        let World { alice, bob, .. } = World::new();
        const CHANNEL: i64 = 11;
        let (sid0, ct0) = alice.send(CHANNEL, &[(BOB, &bob)]);
        alice.deliver_owed(ALICE, CHANNEL, BOB, &bob);
        assert!(bob.megolm_decrypt(CHANNEL, ALICE, &ct0).is_ok());
        let hint = |e: &Engine| e.lock().megolm_hint.get(&(CHANNEL, ALICE)).cloned();
        assert_eq!(hint(&bob), Some(sid0));

        // Retire the session; the next send opens another.
        alice.sync_recipients(CHANNEL, &[]).unwrap();
        let (sid1, ct1) = alice.send(CHANNEL, &[(BOB, &bob)]);
        alice.deliver_owed(ALICE, CHANNEL, BOB, &bob);
        assert!(bob.megolm_decrypt(CHANNEL, ALICE, &ct1).is_ok());
        assert_eq!(hint(&bob), Some(sid1));

        // A stale hint never blocks history.
        assert!(bob.megolm_decrypt(CHANNEL, ALICE, &ct0).is_ok());
    }

    /// File encryption roundtrip and tamper detection.
    #[test]
    fn file_encryption_roundtrip_and_tamper() {
        let engine = Engine::new(Arc::new(MemKeyStore::default()), PASS.into()).unwrap();
        let data = b"the bysyc attachment bytes \x00\x01\x02".repeat(64);
        let (ct, key, nonce) = engine.encrypt_file(&data).unwrap();
        assert_ne!(ct, data, "ciphertext must differ from plaintext");
        assert_eq!(engine.decrypt_file(&ct, &key, &nonce).unwrap(), data);

        let mut tampered = ct.clone();
        tampered[0] ^= 0xff;
        assert!(engine.decrypt_file(&tampered, &key, &nonce).is_err());
        // A valid-length but wrong key must error, not panic.
        assert!(
            engine
                .decrypt_file(&ct, &key_b64_flip(&key), &nonce)
                .is_err()
        );
        // Wrong-length key material is rejected with a clear error.
        assert!(engine.decrypt_file(&ct, &nonce, &nonce).is_err());
    }

    fn key_b64_flip(s: &str) -> String {
        let mut chars: Vec<char> = s.chars().collect();
        if chars[0] == 'A' {
            chars[0] = 'B';
        } else {
            chars[0] = 'A';
        }
        chars.into_iter().collect()
    }

    /// Identity export/import roundtrip.
    #[test]
    fn identity_export_import() {
        let store = Arc::new(MemKeyStore::default());
        let engine = Engine::new(store.clone(), PASS.into()).unwrap();
        let key = engine.identity_key();
        let export = engine.export_identity("backup-passphrase").unwrap();

        let restored = Engine::new(Arc::new(MemKeyStore::default()), PASS.into()).unwrap();
        assert_ne!(restored.identity_key(), key);
        restored
            .import_identity(&export, "backup-passphrase")
            .unwrap();
        assert_eq!(restored.identity_key(), key);
        assert!(restored.import_identity(&export, "wrong").is_err());
    }

    /// The engine is shareable across threads (egui + tokio glue).
    #[test]
    fn engine_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Engine>();
        assert_send_sync::<Arc<dyn KeyStore>>();
    }
}
