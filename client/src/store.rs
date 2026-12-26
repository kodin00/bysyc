//! Local persistence: SQLite (rusqlite, bundled) for the world cache and
//! message history of one Account. [`crate::accounts`] decides which file a
//! store lives in and keeps the session token and pickle passphrase outside
//! it (ADR 0001).
//!
//! All methods take `&self` and lock one of two interior connections: a
//! write [`Connection`] for mutating methods, and a read-only partner
//! (`PRAGMA query_only = 1`) for queries, so a UI-thread read never waits
//! on a network-thread write; SQLite WAL serves it a consistent snapshot
//! alongside one active writer. The whole [`Store`] is shared as
//! `Arc<Mutex<Store>>` and locked briefly from the UI and network threads;
//! because the Store is `Send + Sync` on its own, that outer `Mutex` can be
//! retired to `Arc<Store>` (letting reads and writes progress on separate
//! threads with no outer lock at all) without touching the methods.
//! Message rows carry a `plaintext` column that stays `NULL` until C2/C3
//! decrypt and fill it via [`Store::set_plaintext`].

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bysyc_common::protocol::{AttachmentMeta, MessageDto, MessageKind, MessagePage};
use rusqlite::{Connection, OptionalExtension, params};

use crate::accounts::{Home, create_private_file, restrict_file};
use crate::crypto::{Engine, KeyStoreError};
use crate::state::guard;
use crate::state::trust::Pin;

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

/// Numbered migrations applied in order on open; each step bumps
/// `PRAGMA user_version` so it runs exactly once per database. This
/// replaces the old "CREATE TABLE IF NOT EXISTS + best-effort ALTER"
/// pattern, which could silently skip a column add when the table
/// pre-existed and left no record of what had been applied.
///
/// v1 is the original schema (the `messages` table predates the `deleted`
/// column); v2 is the `ALTER TABLE` that was previously swallowed by a
/// best-effort `execute` whose error meant "already there"; v3 tracks how
/// much of each channel's history is held (see [`Store::commit_history`]); v4
/// adds identity pins (ADR 0009), mailbox items still to be dealt with, the
/// Megolm positions already seen, and why a message has no plaintext. It
/// also reopens rows an older client had written off as undecryptable: the
/// ciphertext is still there and the key may have arrived since.
const MIGRATIONS: &[(u32, &str)] = &[
    (
        1,
        "
CREATE TABLE IF NOT EXISTS settings(
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS keys(
    scope  TEXT PRIMARY KEY,
    pickle BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS messages(
    id             INTEGER PRIMARY KEY,
    channel_id     INTEGER NOT NULL,
    sender_id      INTEGER NOT NULL,
    kind           TEXT NOT NULL,
    content        TEXT NOT NULL,
    reply_to       INTEGER NULL,
    attachment_json TEXT NULL,
    created_at_ms  INTEGER NOT NULL,
    plaintext      TEXT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_channel ON messages(channel_id);
CREATE TABLE IF NOT EXISTS file_envelopes(
    message_id INTEGER PRIMARY KEY,
    envelope   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS friends(
    id           INTEGER PRIMARY KEY,
    username     TEXT NOT NULL,
    identity_key TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS guilds(
    id       INTEGER PRIMARY KEY,
    name     TEXT NOT NULL,
    owner_id INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS channels(
    id       INTEGER PRIMARY KEY,
    guild_id INTEGER NOT NULL,
    kind     TEXT NOT NULL,
    name     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dm(
    channel_id INTEGER PRIMARY KEY,
    peer_id    INTEGER NOT NULL
);
",
    ),
    (
        2,
        "ALTER TABLE messages ADD COLUMN deleted INTEGER NOT NULL DEFAULT 0",
    ),
    (
        3,
        "
CREATE TABLE IF NOT EXISTS channel_marks(
    channel_id INTEGER PRIMARY KEY,
    synced_to  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS history_gaps(
    channel_id INTEGER NOT NULL,
    low        INTEGER NOT NULL,
    high       INTEGER NOT NULL,
    PRIMARY KEY(channel_id, low)
);
",
    ),
    (
        4,
        "
CREATE TABLE identity_pins(
    account_id INTEGER PRIMARY KEY,
    key        TEXT NOT NULL,
    verified   INTEGER NOT NULL DEFAULT 0,
    presented  TEXT NULL
);
CREATE TABLE held_mail(
    item_id       INTEGER PRIMARY KEY,
    sender_id     INTEGER NOT NULL,
    content       BLOB NOT NULL,
    opened        INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE TABLE megolm_seen(
    channel_id INTEGER NOT NULL,
    sender_id  INTEGER NOT NULL,
    session_id TEXT NOT NULL,
    position   INTEGER NOT NULL,
    message_id INTEGER NOT NULL,
    PRIMARY KEY(channel_id, sender_id, session_id, position)
) WITHOUT ROWID;
ALTER TABLE messages ADD COLUMN locked INTEGER NOT NULL DEFAULT 0;
UPDATE messages SET plaintext = NULL WHERE plaintext = '[undecryptable]';
",
    ),
];

/// Why a cached message has no plaintext (`messages.locked`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locked {
    /// Its session key has not arrived; retried whenever one does.
    WaitingForKey,
    /// Damaged, malformed, or a copy of another message.
    Invalid,
    /// Sent before the point our key for its session starts at.
    BeforeKey,
}

/// Mailbox items kept per sender ([`Store::hold_mail`]); the oldest is
/// dropped beyond this.
const MAX_HELD_MAIL: i64 = 200;

/// A mailbox item taken off the Instance but not dealt with yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldMail {
    pub item_id: i64,
    pub sender_id: i64,
    /// The base64 ciphertext as received while its sender's identity is
    /// unknown or not accepted; once `opened`, the session share in it,
    /// sealed by [`crate::crypto::Engine::seal_local`].
    pub content: Vec<u8>,
    pub opened: bool,
    pub created_at_ms: i64,
}

/// What [`Store::commit_history`] changed.
#[derive(Debug, Default, PartialEq)]
pub struct HistoryCommit {
    /// `(id, sender)` of the messages that were not stored before.
    pub fresh: Vec<(i64, i64)>,
    /// Stored messages the Instance no longer has; now marked deleted.
    pub removed: Vec<i64>,
    /// The channel was synced up to this id before (`None`: never).
    pub synced_to: Option<i64>,
    /// Oldest id contiguous with the newest history: a gap lies right below
    /// it. `None` when nothing is known to be missing.
    pub floor: Option<i64>,
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/// Local SQLite store: one write connection and one read-only partner on
/// the same file. Reads lock only the read connection (`PRAGMA query_only =
/// 1`), so a UI-thread query never waits on a network-thread write; SQLite
/// WAL serves it a consistent snapshot alongside one active writer. Both
/// connections sit behind `Mutex`es only because `rusqlite::Connection` is
/// `!Sync`; the SQLite library itself is the real serialization point for
/// writers. The Store is `Send + Sync`, so callers may retire the legacy
/// `Arc<Mutex<Store>>` wrapper in favor of `Arc<Store>` to let reads and
/// writes progress on separate threads without any outer lock at all.
pub struct Store {
    write: Mutex<Connection>,
    read: Mutex<Connection>,
    /// The directory holding the file; `None` for an in-memory store.
    dir: Option<PathBuf>,
    home: Option<Home>,
}

impl Store {
    /// Open (and migrate) the store at an explicit path.
    pub fn open(path: &Path) -> Result<Self, String> {
        // `:memory:` is private per connection, so the read partner would
        // see an empty, unmigrated database. Map it to a uniquely named
        // shared-cache in-memory URI that both connections attach to (and
        // that stays isolated from every other `Store`).
        let in_memory = path.as_os_str() == ":memory:";
        let target = if in_memory {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            std::borrow::Cow::Owned(std::path::PathBuf::from(format!(
                "file:bysyc-mem-{}-{n}?mode=memory&cache=shared",
                std::process::id()
            )))
        } else {
            // SQLite gives the -wal and -shm files the mode of the main one,
            // so creating that privately covers all three; files from before
            // this are tightened here.
            match create_private_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
                    return Err(format!("create {}: {e}", path.display()));
                }
                _ => {}
            }
            for suffix in ["", "-wal", "-shm"] {
                let mut file = path.as_os_str().to_owned();
                file.push(suffix);
                restrict_file(Path::new(&file))?;
            }
            std::borrow::Cow::Borrowed(path)
        };
        let write =
            Connection::open(&target).map_err(|e| format!("open {}: {e}", path.display()))?;
        // WAL lets the read-only partner serve a consistent snapshot
        // alongside one writer, and NORMAL sync under WAL trades a crash's
        // very last commits for far faster writes, fine for a cache; what
        // cannot be fetched again is written with [`Store::durable`]
        // (secrets live in their own file). `fullfsync` makes a sync on macOS
        // reach the disk itself. Best-effort: a filesystem that cannot do WAL
        // still works as before.
        let _ = write.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA fullfsync = ON;",
        );
        run_migrations(&write).map_err(|e| format!("migrate {}: {e}", path.display()))?;
        // Open the read partner AFTER migrating so it observes the final
        // schema; `query_only = ON` turns any accidental write on this
        // connection into a hard error rather than a silent mutation.
        let read =
            Connection::open(&target).map_err(|e| format!("open read {}: {e}", path.display()))?;
        let _ = read.execute_batch("PRAGMA query_only = ON;");
        Ok(Store {
            write: Mutex::new(write),
            read: Mutex::new(read),
            dir: path.parent().filter(|_| !in_memory).map(Path::to_path_buf),
            home: None,
        })
    }

    /// Attach the Account this store belongs to.
    pub(crate) fn with_home(mut self, home: Home) -> Self {
        self.home = Some(home);
        self
    }

    /// The Account this store belongs to, with access to its secrets.
    pub fn home(&self) -> Option<&Home> {
        self.home.as_ref()
    }

    /// Where stored attachment bytes and thumbnails of this Account go.
    pub fn attachment_cache(&self) -> Option<PathBuf> {
        self.dir.as_ref().map(|d| d.join("attachment-cache"))
    }

    /// Whether encryption keys are stored here.
    pub(crate) fn has_keys(&self) -> Result<bool, String> {
        let account = self.pickle(crate::crypto::SCOPE_OLM_ACCOUNT)?;
        Ok(account.is_some())
    }

    /// Run `write` (one transaction) so that its commit survives a power
    /// cut: key state, and mail the Instance forgets once it is acked.
    fn durable(
        &self,
        write: impl FnOnce(&Connection) -> rusqlite::Result<()>,
    ) -> rusqlite::Result<()> {
        let conn = guard(&self.write);
        conn.execute_batch("PRAGMA synchronous = FULL")?;
        let result = write(&conn);
        // At worst every later write is this careful, too.
        let _ = conn.execute_batch("PRAGMA synchronous = NORMAL");
        result
    }

    /// Guard on the read-only connection, for ad-hoc queries that should not
    /// block a writer. Recovers from poisoning so one panicking thread
    /// cannot take the store down with it.
    pub fn read(&self) -> std::sync::MutexGuard<'_, Connection> {
        guard(&self.read)
    }

    // -- settings ----------------------------------------------------------

    pub fn setting(&self, key: &str) -> Option<String> {
        let conn = guard(&self.read);
        conn.prepare_cached("SELECT value FROM settings WHERE key = ?1")
            .and_then(|mut stmt| stmt.query_row(params![key], |r| r.get(0)))
            .optional()
            .ok()
            .flatten()
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), String> {
        let conn = guard(&self.write);
        conn.prepare_cached(
            "INSERT INTO settings(key, value) VALUES(?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .and_then(|mut stmt| stmt.execute(params![key, value]))
        .map_err(|e| format!("settings: {e}"))?;
        Ok(())
    }

    pub fn del_setting(&self, key: &str) -> Result<(), String> {
        let conn = guard(&self.write);
        conn.prepare_cached("DELETE FROM settings WHERE key = ?1")
            .and_then(|mut stmt| stmt.execute(params![key]))
            .map_err(|e| format!("settings: {e}"))?;
        Ok(())
    }

    // -- audio device preferences -----------------------------------------

    /// Persisted chosen microphone device name (None = system default).
    pub fn audio_input(&self) -> Option<String> {
        self.setting("audio_input")
    }

    /// Persisted chosen speaker/output device name (None = system default).
    pub fn audio_output(&self) -> Option<String> {
        self.setting("audio_output")
    }

    /// `None` clears the stored preference (revert to default).
    pub fn set_audio_input(&self, name: Option<&str>) -> Result<(), String> {
        match name {
            Some(v) => self.set_setting("audio_input", v),
            None => self.del_setting("audio_input"),
        }
    }

    pub fn set_audio_output(&self, name: Option<&str>) -> Result<(), String> {
        match name {
            Some(v) => self.set_setting("audio_output", v),
            None => self.del_setting("audio_output"),
        }
    }

    // -- pickles (C2: generic encrypted-key-pickle store) --------------------

    /// Load the pickled blob stored under `scope` (e.g. an account-scoped
    /// pickle name C2 chooses).
    pub fn pickle(&self, scope: &str) -> Result<Option<Vec<u8>>, String> {
        let conn = guard(&self.read);
        conn.prepare_cached("SELECT pickle FROM keys WHERE scope = ?1")
            .and_then(|mut stmt| stmt.query_row(params![scope], |r| r.get(0)))
            .optional()
            .map_err(|e| format!("keys: {e}"))
    }

    pub fn put_pickle(&self, scope: &str, pickle: &[u8]) -> Result<(), String> {
        self.put_pickle_batch(&[(scope, pickle)])
    }

    /// Persist several pickles in one transaction — the crypto engine's
    /// multi-table persist pays one WAL fsync instead of one per scope.
    pub fn put_pickle_batch(&self, puts: &[(&str, &[u8])]) -> Result<(), String> {
        self.durable(|conn| {
            let tx = conn.unchecked_transaction()?;
            {
                let mut stmt = conn.prepare_cached(
                    "INSERT INTO keys(scope, pickle) VALUES(?1, ?2)
                     ON CONFLICT(scope) DO UPDATE SET pickle = excluded.pickle",
                )?;
                for (scope, pickle) in puts {
                    stmt.execute(params![scope, pickle])?;
                }
            }
            tx.commit()
        })
        .map_err(|e| format!("keys: {e}"))
    }

    pub fn del_pickle(&self, scope: &str) -> Result<(), String> {
        let conn = guard(&self.write);
        conn.prepare_cached("DELETE FROM keys WHERE scope = ?1")
            .and_then(|mut stmt| stmt.execute(params![scope]))
            .map_err(|e| format!("keys: {e}"))?;
        Ok(())
    }

    // -- identity pins (ADR 0009) ----------------------------------------------

    pub fn put_pin(&self, account_id: i64, pin: &Pin) -> Result<(), String> {
        let conn = guard(&self.write);
        conn.prepare_cached(
            "INSERT INTO identity_pins(account_id, key, verified, presented)
             VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(account_id) DO UPDATE SET key = excluded.key,
                 verified = excluded.verified, presented = excluded.presented",
        )
        .and_then(|mut stmt| {
            stmt.execute(params![account_id, pin.key, pin.verified, pin.presented])
        })
        .map_err(|e| format!("identity_pins: {e}"))?;
        Ok(())
    }

    /// Every pinned identity. An error is not "no pins": treating it so would
    /// silently trust whatever key is presented next.
    pub fn pins(&self) -> Result<Vec<(i64, Pin)>, String> {
        let conn = guard(&self.read);
        let run = || -> rusqlite::Result<Vec<(i64, Pin)>> {
            conn.prepare_cached("SELECT account_id, key, verified, presented FROM identity_pins")?
                .query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        Pin {
                            key: r.get(1)?,
                            verified: r.get(2)?,
                            presented: r.get(3)?,
                        },
                    ))
                })?
                .collect()
        };
        run().map_err(|e| format!("identity_pins: {e}"))
    }

    // -- mailbox items not dealt with yet ---------------------------------------

    /// Keep a mailbox item, or replace it by its opened form, until its
    /// session share is imported. It may be acked once this returned `Ok`.
    /// The Instance delivers an item again if it missed the ack; that never
    /// replaces the opened form, which can be made only once.
    pub fn hold_mail(&self, mail: &HeldMail) -> Result<(), String> {
        self.durable(|conn| {
            let tx = conn.unchecked_transaction()?;
            conn.prepare_cached(
                "INSERT INTO held_mail(
                     item_id, sender_id, content, opened, created_at_ms)
                 VALUES(?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(item_id) DO UPDATE SET
                     content = excluded.content, opened = excluded.opened
                 WHERE excluded.opened",
            )?
            .execute(params![
                mail.item_id,
                mail.sender_id,
                mail.content,
                mail.opened,
                mail.created_at_ms
            ])?;
            conn.prepare_cached(
                "DELETE FROM held_mail WHERE sender_id = ?1 AND item_id NOT IN (
                     SELECT item_id FROM held_mail WHERE sender_id = ?1
                     ORDER BY item_id DESC LIMIT ?2)",
            )?
            .execute(params![mail.sender_id, MAX_HELD_MAIL])?;
            tx.commit()
        })
        .map_err(|e| format!("held_mail: {e}"))
    }

    /// Everything held, in arrival order.
    pub fn held_mail(&self) -> Vec<HeldMail> {
        let conn = guard(&self.read);
        let Ok(mut stmt) = conn.prepare_cached(
            "SELECT item_id, sender_id, content, opened, created_at_ms
             FROM held_mail ORDER BY item_id",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([], |r| {
            Ok(HeldMail {
                item_id: r.get(0)?,
                sender_id: r.get(1)?,
                content: r.get(2)?,
                opened: r.get(3)?,
                created_at_ms: r.get(4)?,
            })
        }) else {
            return Vec::new();
        };
        rows.filter_map(|r| r.ok()).collect()
    }

    pub fn drop_held_mail(&self, item_id: i64) -> Result<(), String> {
        let conn = guard(&self.write);
        conn.prepare_cached("DELETE FROM held_mail WHERE item_id = ?1")
            .and_then(|mut stmt| stmt.execute(params![item_id]))
            .map_err(|e| format!("held_mail: {e}"))?;
        Ok(())
    }

    /// Whether we have ever received a message by `sender_id` in this channel.
    pub fn has_message_from(&self, channel_id: i64, sender_id: i64) -> bool {
        let conn = guard(&self.read);
        conn.prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM messages WHERE channel_id = ?1 AND sender_id = ?2)",
        )
        .and_then(|mut stmt| stmt.query_row(params![channel_id, sender_id], |r| r.get(0)))
        .unwrap_or(false)
    }

    /// Record that `message_id` used this position of a sender's Megolm
    /// session. `false` if another message already did: a sender never reuses
    /// one, so this is a copy.
    pub fn claim_megolm_position(
        &self,
        channel_id: i64,
        sender_id: i64,
        session_id: &str,
        position: u32,
        message_id: i64,
    ) -> Result<bool, String> {
        let conn = guard(&self.write);
        let run = || -> rusqlite::Result<i64> {
            conn.prepare_cached(
                "INSERT OR IGNORE INTO megolm_seen(
                     channel_id, sender_id, session_id, position, message_id)
                 VALUES(?1, ?2, ?3, ?4, ?5)",
            )?
            .execute(params![
                channel_id, sender_id, session_id, position, message_id
            ])?;
            conn.prepare_cached(
                "SELECT message_id FROM megolm_seen
                 WHERE channel_id = ?1 AND sender_id = ?2 AND session_id = ?3 AND position = ?4",
            )?
            .query_row(params![channel_id, sender_id, session_id, position], |r| {
                r.get(0)
            })
        };
        run()
            .map(|holder| holder == message_id)
            .map_err(|e| format!("megolm_seen: {e}"))
    }

    // -- messages --------------------------------------------------------------

    /// Row insert shared by [`Store::append_message`] and every row of
    /// [`Store::insert_message_page`] (bound once via `prepare_cached`).
    const INSERT_MESSAGE: &str = "INSERT OR IGNORE INTO messages(
                    id, channel_id, sender_id, kind, content, reply_to,
                    attachment_json, created_at_ms, plaintext)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,NULL)";

    /// Persist a server-confirmed message (optimistic temps are never
    /// persisted). Re-inserting the same id is a no-op. Says nothing about
    /// what may be missing below it ([`Store::insert_live`]).
    pub fn append_message(&self, m: &MessageDto) -> Result<(), String> {
        self.insert_live(std::slice::from_ref(m), &HashSet::new())
            .map_err(|e| format!("messages: {e}"))
    }

    /// Insert a batch of messages in one transaction (a WS drain burst, a
    /// REST history page): per-message autocommit would pay a WAL fsync per
    /// row. Re-inserting an existing id is a no-op, like
    /// [`Store::append_message`].
    pub fn insert_message_page(&self, dtos: &[MessageDto]) -> rusqlite::Result<()> {
        let conn = guard(&self.write);
        let tx = conn.unchecked_transaction()?;
        Self::insert_rows(&conn, dtos)?;
        tx.commit()
    }

    /// Insert `dtos`, returning `(id, sender)` of those not stored before.
    fn insert_rows(conn: &Connection, dtos: &[MessageDto]) -> rusqlite::Result<Vec<(i64, i64)>> {
        let mut fresh = Vec::new();
        let mut stmt = conn.prepare_cached(Self::INSERT_MESSAGE)?;
        for m in dtos {
            let attachment_json = m
                .attachment
                .as_ref()
                .map(|a| serde_json::to_string(a).unwrap_or_default());
            let inserted = stmt.execute(params![
                m.id,
                m.channel_id,
                m.sender_id,
                kind_str(&m.kind),
                m.content,
                m.reply_to,
                attachment_json,
                m.created_at_ms,
            ])?;
            if inserted > 0 {
                fresh.push((m.id, m.sender_id));
            }
        }
        Ok(fresh)
    }

    // -- history sync ----------------------------------------------------------
    //
    // `channel_marks.synced_to`: every message of the channel up to this id
    // was received, except inside recorded gaps. `history_gaps`: messages
    // with low < id < high may exist on the Instance and are not held.

    /// Insert messages the gateway pushed. In the channels of `synced` they
    /// continue known history, so the mark moves along; elsewhere something
    /// may still be missing below them, also in a channel without a mark.
    pub fn insert_live(&self, dtos: &[MessageDto], synced: &HashSet<i64>) -> rusqlite::Result<()> {
        let conn = guard(&self.write);
        let tx = conn.unchecked_transaction()?;
        Self::insert_rows(&conn, dtos)?;
        for m in dtos {
            let proven = synced.contains(&m.channel_id);
            Self::raise_mark(&conn, m.channel_id, if proven { m.id } else { 0 })?;
        }
        tx.commit()
    }

    fn raise_mark(conn: &Connection, channel_id: i64, id: i64) -> rusqlite::Result<()> {
        conn.prepare_cached(
            "INSERT INTO channel_marks(channel_id, synced_to) VALUES(?1, ?2)
             ON CONFLICT(channel_id) DO UPDATE SET synced_to = MAX(synced_to, excluded.synced_to)",
        )?
        .execute(params![channel_id, id])?;
        Ok(())
    }

    /// Mark channels that hold messages but were never synced as synced up
    /// to their newest one. Runs at every connect, before new messages can
    /// arrive and hide what was missed below them.
    pub fn mark_unsynced_channels(&self) -> rusqlite::Result<()> {
        guard(&self.write)
            .execute(
                "INSERT OR IGNORE INTO channel_marks(channel_id, synced_to)
                 SELECT channel_id, MAX(id) FROM messages GROUP BY channel_id",
                [],
            )
            .map(|_| ())
    }

    /// Ids of visible stored messages older than `before`, newest first.
    /// Taken before requesting a page: what the page then lacks was deleted.
    pub fn held_ids(&self, channel_id: i64, before: Option<i64>) -> Vec<i64> {
        let conn = guard(&self.read);
        conn.prepare_cached(
            "SELECT id FROM messages
             WHERE channel_id = ?1 AND deleted = 0 AND (?2 IS NULL OR id < ?2)
             ORDER BY id DESC LIMIT 1000",
        )
        .and_then(|mut stmt| {
            stmt.query_map(params![channel_id, before], |r| r.get(0))?
                .collect()
        })
        .unwrap_or_default()
    }

    /// Store one history page fetched with `before`, in one transaction:
    /// insert its messages, mark those of `held` it should contain but does
    /// not as deleted, and update what is known to be missing. A newest page
    /// (`before == None`) that does not reach back to the channel's mark
    /// leaves a gap; older pages close it.
    pub fn commit_history(
        &self,
        channel_id: i64,
        before: Option<i64>,
        held: &[i64],
        page: &MessagePage,
    ) -> rusqlite::Result<HistoryCommit> {
        if page.messages.is_empty() && page.has_more {
            return Ok(HistoryCommit::default()); // contradictory: proves nothing
        }
        let conn = guard(&self.write);
        let tx = conn.unchecked_transaction()?;
        let below = before.unwrap_or(i64::MAX);
        let ids: HashSet<i64> = page.messages.iter().map(|m| m.id).collect();
        // The page holds every message of the channel in from..below.
        let from = match ids.iter().min() {
            Some(&oldest) if page.has_more => oldest,
            _ => i64::MIN,
        };

        let shown: Vec<MessageDto> = page
            .messages
            .iter()
            .filter(|m| m.kind != MessageKind::Control)
            .cloned()
            .collect();
        let fresh = Self::insert_rows(&conn, &shown)?;
        let removed: Vec<i64> = held
            .iter()
            .copied()
            .filter(|id| (from..below).contains(id) && !ids.contains(id))
            .collect();
        for id in &removed {
            conn.prepare_cached("UPDATE messages SET deleted = 1 WHERE id = ?1")?
                .execute([id])?;
        }

        conn.execute(
            "DELETE FROM history_gaps
             WHERE channel_id = ?1 AND high > ?2 AND high <= ?3 AND low >= ?2",
            params![channel_id, from, below],
        )?;
        conn.execute(
            "UPDATE history_gaps SET high = ?2
             WHERE channel_id = ?1 AND high > ?2 AND high <= ?3",
            params![channel_id, from, below],
        )?;
        let synced_to: Option<i64> = conn
            .query_row(
                "SELECT synced_to FROM channel_marks WHERE channel_id = ?1",
                [channel_id],
                |r| r.get(0),
            )
            .optional()?;
        if before.is_none() {
            if let Some(low) = synced_to.filter(|&low| low < from) {
                conn.execute(
                    "INSERT OR REPLACE INTO history_gaps(channel_id, low, high) VALUES(?1, ?2, ?3)",
                    params![channel_id, low, from],
                )?;
            }
            Self::raise_mark(&conn, channel_id, ids.iter().max().copied().unwrap_or(0))?;
        }
        let floor = conn.query_row(
            "SELECT MAX(high) FROM history_gaps WHERE channel_id = ?1",
            [channel_id],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(HistoryCommit {
            fresh,
            removed,
            synced_to,
            floor,
        })
    }

    /// One page of cached history, newest last. `before` pages older than
    /// the given message id (mirrors the REST paging). Stops above the
    /// newest gap: rows below it would read as if nothing were missing.
    pub fn messages_for(
        &self,
        channel_id: i64,
        before: Option<i64>,
        limit: u32,
    ) -> Vec<MessageDto> {
        let conn = guard(&self.read);
        let mut stmt = match conn.prepare_cached(
            "SELECT id, channel_id, sender_id, kind, content, reply_to,
                    attachment_json, created_at_ms
             FROM messages
             WHERE channel_id = ?1 AND deleted = 0 AND (?2 IS NULL OR id < ?2)
               AND id >= COALESCE(
                   (SELECT MAX(high) FROM history_gaps WHERE channel_id = ?1), 0)
             ORDER BY id DESC
             LIMIT ?3",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = match stmt.query_map(params![channel_id, before, limit], |r| {
            let kind: String = r.get(3)?;
            let attachment_json: Option<String> = r.get(6)?;
            Ok(MessageDto {
                id: r.get(0)?,
                channel_id: r.get(1)?,
                sender_id: r.get(2)?,
                kind: parse_kind(&kind),
                content: r.get(4)?,
                reply_to: r.get(5)?,
                attachment: attachment_json
                    .and_then(|j| serde_json::from_str::<AttachmentMeta>(&j).ok()),
                created_at_ms: r.get(7)?,
            })
        }) {
            Ok(rows) => rows,
            Err(_) => return Vec::new(),
        };
        let mut out: Vec<MessageDto> = rows.filter_map(|r| r.ok()).collect();
        out.reverse(); // query is DESC (newest first) → newest last
        out
    }

    /// Fill in the decrypted plaintext for a message (C2/C3 call this).
    pub fn set_plaintext(&self, msg_id: i64, text: &str) -> Result<(), String> {
        let conn = guard(&self.write);
        conn.prepare_cached("UPDATE messages SET plaintext = ?2 WHERE id = ?1")
            .and_then(|mut stmt| stmt.execute(params![msg_id, text]))
            .map_err(|e| format!("messages: {e}"))?;
        Ok(())
    }

    /// The decrypted plaintext of a message, if any (C3 renders from this).
    pub fn plaintext(&self, msg_id: i64) -> Option<String> {
        let conn = guard(&self.read);
        conn.prepare_cached("SELECT plaintext FROM messages WHERE id = ?1")
            .and_then(|mut stmt| stmt.query_row(params![msg_id], |r| r.get::<_, Option<String>>(0)))
            .optional()
            .ok()
            .flatten()
            .flatten()
    }

    /// Record why a message has no plaintext.
    pub fn set_locked(&self, msg_id: i64, why: Locked) -> Result<(), String> {
        let code = match why {
            Locked::WaitingForKey => 0,
            Locked::Invalid => 1,
            Locked::BeforeKey => 2,
        };
        let conn = guard(&self.write);
        conn.prepare_cached("UPDATE messages SET locked = ?2 WHERE id = ?1")
            .and_then(|mut stmt| stmt.execute(params![msg_id, code]))
            .map_err(|e| format!("messages: {e}"))?;
        Ok(())
    }

    /// Why a message without plaintext is unreadable.
    pub fn locked(&self, msg_id: i64) -> Locked {
        let conn = guard(&self.read);
        let code: i64 = conn
            .prepare_cached("SELECT locked FROM messages WHERE id = ?1")
            .and_then(|mut stmt| stmt.query_row(params![msg_id], |r| r.get(0)))
            .unwrap_or(0);
        match code {
            1 => Locked::Invalid,
            2 => Locked::BeforeKey,
            _ => Locked::WaitingForKey,
        }
    }

    /// Hide `target` on its author's request (an
    /// [`crate::crypto::Envelope::Delete`]). `false`, and no effect, unless
    /// the target is a message by `sender_id` in this very channel.
    pub fn delete_own_message(
        &self,
        channel_id: i64,
        sender_id: i64,
        target: i64,
    ) -> Result<bool, String> {
        let conn = guard(&self.write);
        conn.prepare_cached(
            "UPDATE messages SET deleted = 1
             WHERE id = ?1 AND channel_id = ?2 AND sender_id = ?3",
        )
        .and_then(|mut stmt| stmt.execute(params![target, channel_id, sender_id]))
        .map(|changed| changed > 0)
        .map_err(|e| format!("messages: {e}"))
    }

    /// Mark a message deleted (the Instance announced it, or it was a control
    /// message with nothing to show). Queries filter deleted rows out; the
    /// ciphertext stays for audit.
    pub fn delete_message(&self, msg_id: i64) -> Result<(), String> {
        let conn = guard(&self.write);
        conn.prepare_cached("UPDATE messages SET deleted = 1 WHERE id = ?1")
            .and_then(|mut stmt| stmt.execute(params![msg_id]))
            .map_err(|e| format!("messages: {e}"))?;
        Ok(())
    }

    /// `(id, sender_id, content)` of cached messages in a channel that are
    /// still waiting for their session key — the retry set for history
    /// backfill once a Megolm session share arrives.
    pub fn undecrypted(&self, channel_id: i64) -> Vec<(i64, i64, String)> {
        let conn = guard(&self.read);
        let Ok(mut stmt) = conn.prepare_cached(
            "SELECT id, sender_id, content FROM messages
             WHERE channel_id = ?1 AND deleted = 0 AND plaintext IS NULL AND locked = 0
             ORDER BY id",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![channel_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        }) else {
            return Vec::new();
        };
        rows.filter_map(|r| r.ok()).collect()
    }

    // -- file envelopes (C4 persistence) ---------------------------------------

    /// Persist the JSON of a decrypted [`crate::crypto::Envelope::File`]
    /// next to its message row. The attachment's key/nonce exist only
    /// inside that envelope, and it is written at send/decrypt time so an
    /// attachment row survives a restart without re-decrypting — the
    /// sender's own rows cannot be re-decrypted at all (the engine holds
    /// no Megolm self-import).
    pub fn set_file_envelope(&self, msg_id: i64, envelope: &str) -> Result<(), String> {
        let conn = guard(&self.write);
        conn.prepare_cached(
            "INSERT INTO file_envelopes(message_id, envelope) VALUES(?1, ?2)
             ON CONFLICT(message_id) DO UPDATE SET envelope = excluded.envelope",
        )
        .and_then(|mut stmt| stmt.execute(params![msg_id, envelope]))
        .map_err(|e| format!("file_envelopes: {e}"))?;
        Ok(())
    }

    /// `(message_id, envelope JSON)` of every visible (not deleted) message
    /// in a channel that has a persisted File envelope — the rebuild set
    /// for [`crate::state::MainState::file_meta`] after a restart.
    pub fn file_envelopes(&self, channel_id: i64) -> Vec<(i64, String)> {
        let conn = guard(&self.read);
        let Ok(mut stmt) = conn.prepare_cached(
            "SELECT fe.message_id, fe.envelope FROM file_envelopes fe
             JOIN messages m ON m.id = fe.message_id
             WHERE m.channel_id = ?1 AND m.deleted = 0",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![channel_id], |r| Ok((r.get(0)?, r.get(1)?))) else {
            return Vec::new();
        };
        rows.filter_map(|r| r.ok()).collect()
    }
}

// ---------------------------------------------------------------------------
// Crypto engine bootstrap (C3)
// ---------------------------------------------------------------------------

/// Adapter that lets the engine (which holds `Arc<dyn KeyStore>`) pickle into
/// the shared [`Store`].
pub struct KeyStoreImpl(pub Arc<Mutex<Store>>);

impl crate::crypto::KeyStore for KeyStoreImpl {
    fn get(&self, scope: &str) -> Result<Option<Vec<u8>>, KeyStoreError> {
        lock_store(&self.0).pickle(scope).map_err(KeyStoreError)
    }

    fn put(&self, scope: &str, blob: &[u8]) -> Result<(), KeyStoreError> {
        let store = lock_store(&self.0);
        store.put_pickle(scope, blob).map_err(KeyStoreError)
    }

    fn put_batch(&self, puts: &[(&str, &[u8])]) -> Result<(), KeyStoreError> {
        let store = lock_store(&self.0);
        store.put_pickle_batch(puts).map_err(KeyStoreError)
    }

    fn delete(&self, scope: &str) -> Result<(), KeyStoreError> {
        lock_store(&self.0).del_pickle(scope).map_err(KeyStoreError)
    }
}

/// Build the crypto engine of the Account `store` belongs to.
/// The 1024-round KDF makes this too slow for the UI thread.
pub fn bootstrap_engine(store: &Arc<Mutex<Store>>, username: &str) -> Result<Arc<Engine>, String> {
    let (home, has_keys) = {
        let s = guard(store);
        (s.home().cloned(), s.has_keys()?)
    };
    let passphrase = home
        .ok_or("the local store belongs to no account")?
        .passphrase(has_keys)?;
    Engine::new(Arc::new(KeyStoreImpl(store.clone())), passphrase)
        .map(Arc::new)
        .map_err(|e| format!("cannot open the encryption keys of {username}: {e}"))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Apply every migration whose version is above the database's
/// `PRAGMA user_version`, in order, bumping the version after each step so
/// a migration runs exactly once per database. A pre-migration database
/// (`user_version = 0`) created by the old `SCHEMA` constant already had
/// the `deleted` column folded in; detect that and fast-forward so the v2
/// `ALTER TABLE` does not fail on the existing column. Each step commits
/// together with its version, so an interrupted one starts over.
fn run_migrations(write: &Connection) -> rusqlite::Result<()> {
    let mut current: u32 = write.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if current == 0 && has_column(write, "messages", "deleted")? {
        // Old code created the v2 schema but never set user_version; skip
        // ahead to v2 instead of re-ALTERing the column.
        write.execute_batch("PRAGMA user_version = 2")?;
        current = 2;
    }
    for &(version, sql) in MIGRATIONS {
        if version > current {
            // `PRAGMA user_version = N` does not accept a bound parameter;
            // the integer is a compile-time constant formatted in.
            let tx = write.unchecked_transaction()?;
            write.execute_batch(&format!("{sql}; PRAGMA user_version = {version}"))?;
            tx.commit()?;
        }
    }
    Ok(())
}

/// Whether `table` has a column named `col`. SQLite pragmas do not accept
/// bound parameters for the table name, so the identifier is interpolated
/// from a compile-time literal, never user input.
fn has_column(conn: &Connection, table: &str, col: &str) -> rusqlite::Result<bool> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
    for r in rows {
        if r? == col {
            return Ok(true);
        }
    }
    Ok(false)
}

fn kind_str(k: &MessageKind) -> &'static str {
    match k {
        MessageKind::Chat => "chat",
        MessageKind::Control => "control",
        // `Unknown` (forward-compat `#[serde(other)]` fallback) and any
        // future variant: persist as "unknown" so a round-trip through the
        // store does not downgrade it to "chat".
        _ => "unknown",
    }
}

fn parse_kind(s: &str) -> MessageKind {
    match s {
        "control" => MessageKind::Control,
        "unknown" => MessageKind::Unknown,
        _ => MessageKind::Chat,
    }
}

/// Convenience for locking the shared store without propagating poisoning.
pub fn lock_store(store: &std::sync::Mutex<Store>) -> std::sync::MutexGuard<'_, Store> {
    guard(store)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh Store in a unique temp file (tests never touch the real DB).
    fn tmp_store(tag: &str) -> Store {
        let path = std::env::temp_dir().join(format!(
            "bysyc-test-{}-{tag}-{}.db",
            std::process::id(),
            now_tag()
        ));
        Store::open(&path).expect("open temp store")
    }

    fn now_tag() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        N.fetch_add(1, Ordering::Relaxed)
    }

    fn msg(id: i64, channel: i64) -> MessageDto {
        MessageDto {
            id,
            channel_id: channel,
            sender_id: 7,
            kind: MessageKind::Chat,
            content: format!("cipher-{id}"),
            reply_to: None,
            attachment: None,
            created_at_ms: id * 1000,
        }
    }

    #[test]
    fn undecrypted_tracks_plaintext_and_delete() {
        let s = tmp_store("undecrypted");
        s.append_message(&msg(1, 10)).unwrap();
        s.append_message(&msg(2, 10)).unwrap();
        s.append_message(&msg(3, 10)).unwrap();

        let rows = s.undecrypted(10);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0], (1, 7, "cipher-1".to_string()));
        assert_eq!(s.locked(1), Locked::WaitingForKey);

        // A message no key can open leaves the retry set and says why.
        s.append_message(&msg(4, 10)).unwrap();
        s.append_message(&msg(5, 10)).unwrap();
        s.set_locked(4, Locked::Invalid).unwrap();
        s.set_locked(5, Locked::BeforeKey).unwrap();
        assert_eq!(s.undecrypted(10).len(), 3);
        assert_eq!(s.locked(4), Locked::Invalid);
        assert_eq!(s.locked(5), Locked::BeforeKey);
        s.delete_message(4).unwrap();
        s.delete_message(5).unwrap();

        // Decrypting one row removes just it from the retry set.
        s.set_plaintext(2, "hello").unwrap();
        assert_eq!(s.undecrypted(10).len(), 2);
        assert_eq!(s.plaintext(2).as_deref(), Some("hello"));

        // A Delete hides the row from history and from the retry set.
        s.delete_message(3).unwrap();
        let visible: Vec<i64> = s.messages_for(10, None, 50).iter().map(|m| m.id).collect();
        assert_eq!(visible, vec![1, 2]);
        assert_eq!(s.undecrypted(10).len(), 1);

        // Plaintext of a deleted row is irrelevant (never rendered).
        s.delete_message(2).unwrap();
        let visible: Vec<i64> = s.messages_for(10, None, 50).iter().map(|m| m.id).collect();
        assert_eq!(visible, vec![1]);
    }

    #[test]
    fn only_the_author_deletes_and_only_in_the_same_channel() {
        let s = tmp_store("delete-own");
        s.append_message(&msg(1, 10)).unwrap(); // by account 7
        assert!(!s.delete_own_message(10, 8, 1).unwrap(), "another account");
        assert!(!s.delete_own_message(11, 7, 1).unwrap(), "another channel");
        assert!(!s.delete_own_message(10, 7, 2).unwrap(), "unknown target");
        assert_eq!(s.messages_for(10, None, 50).len(), 1);
        assert!(s.delete_own_message(10, 7, 1).unwrap());
        assert!(s.messages_for(10, None, 50).is_empty());
    }

    #[test]
    fn a_megolm_position_belongs_to_one_message() {
        let s = tmp_store("position");
        assert!(s.claim_megolm_position(10, 7, "sid", 0, 1).unwrap());
        assert!(
            s.claim_megolm_position(10, 7, "sid", 0, 1).unwrap(),
            "decrypting the same message again is not a replay"
        );
        assert!(!s.claim_megolm_position(10, 7, "sid", 0, 2).unwrap());
        assert!(s.claim_megolm_position(10, 7, "sid", 1, 2).unwrap());
        assert!(s.claim_megolm_position(10, 7, "other", 0, 3).unwrap());
    }

    fn mail(item_id: i64, sender_id: i64, content: &[u8], opened: bool) -> HeldMail {
        HeldMail {
            item_id,
            sender_id,
            content: content.to_vec(),
            opened,
            created_at_ms: 5,
        }
    }

    #[test]
    fn held_mail_is_kept_per_sender_up_to_a_cap() {
        let s = tmp_store("held-mail");
        s.hold_mail(&mail(1, 9, b"theirs", false)).unwrap();
        for id in 2..MAX_HELD_MAIL + 7 {
            s.hold_mail(&mail(id, 7, b"x", false)).unwrap();
        }
        let held = s.held_mail();
        assert_eq!(held.len() as i64, MAX_HELD_MAIL + 1);
        assert_eq!(held[0], mail(1, 9, b"theirs", false));
        assert_eq!(held[1].item_id, 7, "the oldest of the busy sender went");
        s.hold_mail(&mail(1, 9, b"sealed", true)).unwrap();
        assert_eq!(s.held_mail()[0], mail(1, 9, b"sealed", true));
        s.hold_mail(&mail(1, 9, b"theirs", false)).unwrap();
        assert_eq!(s.held_mail()[0], mail(1, 9, b"sealed", true));
        s.drop_held_mail(1).unwrap();
        assert_eq!(s.held_mail().len() as i64, MAX_HELD_MAIL);
    }

    /// Triggers note the sync level each write is made with (2 is FULL).
    #[test]
    fn keys_and_mail_are_synced_to_disk_and_messages_are_not() {
        let s = tmp_store("sync-level");
        for table in ["keys", "held_mail", "messages"] {
            guard(&s.write)
                .execute_batch(&format!(
                    "CREATE TEMP TABLE IF NOT EXISTS seen(name, level);
                     CREATE TEMP TRIGGER on_{table} AFTER INSERT ON main.{table} BEGIN
                         INSERT INTO seen SELECT '{table}', synchronous FROM pragma_synchronous;
                     END"
                ))
                .unwrap();
        }
        let level = || -> (String, i64) {
            guard(&s.write)
                .query_row("SELECT * FROM seen ORDER BY rowid DESC", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .unwrap()
        };
        s.append_message(&msg(1, 10)).unwrap();
        assert_eq!(level(), ("messages".into(), 1));
        s.put_pickle_batch(&[("scope", b"x")]).unwrap();
        assert_eq!(level(), ("keys".into(), 2));
        s.hold_mail(&mail(1, 9, b"x", false)).unwrap();
        assert_eq!(level(), ("held_mail".into(), 2));
        s.append_message(&msg(2, 10)).unwrap();
        assert_eq!(level(), ("messages".into(), 1));
        let fullfsync = guard(&s.write).query_row("PRAGMA fullfsync", [], |r| r.get::<_, i64>(0));
        assert_eq!(fullfsync.unwrap(), 1);
    }

    #[test]
    fn insert_message_page_batches_are_idempotent() {
        let s = tmp_store("page");
        let batch: Vec<MessageDto> = (1..=5).map(|i| msg(i, 10)).collect();
        s.insert_message_page(&batch).unwrap();
        // Re-inserting (a WS replay, a refetched history page) is a no-op.
        s.insert_message_page(&batch).unwrap();
        s.append_message(&msg(2, 10)).unwrap();
        let ids: Vec<i64> = s.messages_for(10, None, 50).iter().map(|m| m.id).collect();
        assert_eq!(ids, vec![1, 2, 3, 4, 5]);
        // The single-message path and the batch path write the same rows.
        s.insert_message_page(&[msg(6, 10)]).unwrap();
        assert_eq!(s.messages_for(10, None, 50).len(), 6);
    }

    fn page(ids: impl IntoIterator<Item = i64>, has_more: bool) -> MessagePage {
        MessagePage {
            messages: ids.into_iter().map(|id| msg(id, 10)).collect(),
            has_more,
        }
    }

    fn visible(s: &Store) -> Vec<i64> {
        let rows = s.messages_for(10, None, 1000);
        rows.iter().map(|m| m.id).collect()
    }

    /// Fetch like the sync does: note what is held, then commit the page.
    fn commit(s: &Store, before: Option<i64>, p: &MessagePage) -> HistoryCommit {
        let held = s.held_ids(10, before);
        s.commit_history(10, before, &held, p).unwrap()
    }

    #[test]
    fn history_page_reaching_the_mark_leaves_no_gap() {
        let s = tmp_store("hist-reach");
        s.insert_message_page(&[msg(1, 10), msg(2, 10)]).unwrap();
        s.mark_unsynced_channels().unwrap();
        // A live message lands before the page and must not hide 3 and 4.
        s.insert_live(&[msg(5, 10)], &HashSet::new()).unwrap();
        let done = commit(&s, None, &page(2..=5, true));
        assert_eq!(done.fresh, vec![(3, 7), (4, 7)]);
        assert_eq!((done.synced_to, done.floor), (Some(2), None));
        assert_eq!(visible(&s), vec![1, 2, 3, 4, 5]);
    }

    /// First heard of by a live message: 1 to 4 may have come before it.
    #[test]
    fn a_live_message_alone_does_not_mark_a_channel_as_synced() {
        let s = tmp_store("hist-new");
        s.append_message(&msg(5, 10)).unwrap();
        s.insert_live(&[msg(5, 10)], &HashSet::new()).unwrap();
        s.mark_unsynced_channels().unwrap(); // the next connect
        let done = commit(&s, None, &page(4..=6, true));
        assert_eq!((done.synced_to, done.floor), (Some(0), Some(4)));
    }

    #[test]
    fn history_gap_hides_older_rows_until_paging_closes_it() {
        let s = tmp_store("hist-gap");
        s.insert_message_page(&[msg(1, 10), msg(2, 10)]).unwrap();
        s.mark_unsynced_channels().unwrap();
        let done = commit(&s, None, &page(8..=9, true));
        assert_eq!(done.floor, Some(8));
        assert_eq!(visible(&s), vec![8, 9]);
        // Interrupted here, a later sync that reaches 9 keeps the old gap.
        assert_eq!(commit(&s, None, &page(9..=10, true)).floor, Some(8));
        assert_eq!(commit(&s, Some(8), &page(5..=7, true)).floor, Some(5));
        assert_eq!(commit(&s, Some(5), &page(2..=4, true)).floor, None);
        assert_eq!(visible(&s), (1..=10).collect::<Vec<_>>());
    }

    #[test]
    fn several_gaps_close_from_the_newest_down() {
        let s = tmp_store("hist-gaps");
        s.insert_message_page(&[msg(1, 10)]).unwrap();
        s.mark_unsynced_channels().unwrap();
        commit(&s, None, &page(10..=11, true));
        assert_eq!(commit(&s, None, &page(20..=21, true)).floor, Some(20));
        // One page can cover the rest of one gap and part of the next.
        assert_eq!(commit(&s, Some(20), &page(8..=19, true)).floor, Some(8));
        assert_eq!(commit(&s, Some(8), &page(1..=7, false)).floor, None);
        assert_eq!(visible(&s), (1..=21).collect::<Vec<_>>());
    }

    /// Rows a page should contain but does not were deleted; rows it cannot
    /// speak for, and rows that arrived after the request, stay.
    #[test]
    fn history_page_reveals_deletions() {
        let s = tmp_store("hist-del");
        s.insert_message_page(&(1..=6).map(|i| msg(i, 10)).collect::<Vec<_>>())
            .unwrap();
        s.mark_unsynced_channels().unwrap();
        let held = s.held_ids(10, None);
        s.insert_live(&[msg(7, 10)], &HashSet::new()).unwrap();
        let done = s
            .commit_history(10, None, &held, &page([3, 5], true))
            .unwrap();
        assert_eq!(done.removed, vec![6, 4]);
        assert_eq!(visible(&s), vec![1, 2, 3, 5, 7]);
        // A page that still carries a row deleted here does not revive it.
        commit(&s, None, &page([3, 4, 5, 7], true));
        assert_eq!(visible(&s), vec![1, 2, 3, 5, 7]);
        // An emptied channel is known to be empty.
        commit(&s, None, &page([], false));
        assert!(visible(&s).is_empty());
    }

    /// Only synced channels move their mark with live messages.
    #[test]
    fn live_messages_move_the_mark_of_synced_channels_only() {
        let s = tmp_store("hist-live");
        commit(&s, None, &page([1], false));
        s.insert_live(&[msg(5, 10)], &HashSet::new()).unwrap();
        assert_eq!(commit(&s, None, &page(6..=7, true)).synced_to, Some(1));
        s.insert_live(&[msg(8, 10)], &HashSet::from([10])).unwrap();
        assert_eq!(commit(&s, None, &page([8], true)).synced_to, Some(8));
    }

    #[test]
    fn file_envelopes_roundtrip_per_channel_and_skip_deleted() {
        let s = tmp_store("file-env");
        s.append_message(&msg(1, 10)).unwrap();
        s.append_message(&msg(2, 20)).unwrap();
        s.set_file_envelope(1, r#"{"file":{"name":"a"}}"#).unwrap();
        s.set_file_envelope(2, r#"{"file":{"name":"b"}}"#).unwrap();
        // Scoped to the channel, envelope JSON verbatim.
        assert_eq!(
            s.file_envelopes(10),
            vec![(1, r#"{"file":{"name":"a"}}"#.to_string())]
        );
        assert_eq!(
            s.file_envelopes(20),
            vec![(2, r#"{"file":{"name":"b"}}"#.to_string())]
        );
        // One row per message: a re-write replaces, never duplicates.
        s.set_file_envelope(1, r#"{"file":{"name":"a2"}}"#).unwrap();
        assert_eq!(s.file_envelopes(10).len(), 1);
        // A deleted message's envelope is not rebuilt after a restart.
        s.delete_message(1).unwrap();
        assert!(s.file_envelopes(10).is_empty());
    }

    #[test]
    fn migrations_run_on_fresh_db() {
        let s = tmp_store("fresh");
        // Opening a brand-new DB runs every migration and lands at the
        // latest user_version.
        let latest = MIGRATIONS.last().unwrap().0;
        let v: u32 = s
            .read()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, latest);
        // The v2 column is present and defaults to 0 (filterable).
        assert!(has_column(&s.read(), "messages", "deleted").unwrap());
        // End-to-end: a write then a read both work on the migrated schema.
        s.append_message(&msg(1, 10)).unwrap();
        assert_eq!(s.messages_for(10, None, 50).len(), 1);
    }

    #[test]
    fn migrations_skip_on_reopen() {
        let path = std::env::temp_dir().join(format!(
            "bysyc-test-reopen-{}-{}.db",
            std::process::id(),
            now_tag()
        ));
        let s = Store::open(&path).expect("open");
        let first: u32 = s
            .read()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        drop(s);
        // Reopening an already-migrated DB must not re-run migrations.
        let s = Store::open(&path).expect("reopen");
        let second: u32 = s
            .read()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(first, second);
        assert_eq!(first, MIGRATIONS.last().unwrap().0);
    }

    #[test]
    fn migrations_fast_forward_pre_migration_db() {
        // Simulate a database created by the old code: the full schema with
        // `deleted` already folded in, but user_version left at 0 (the old
        // code never set it). Opening must fast-forward rather than re-ALTER
        // the existing column (which would error with "duplicate column").
        let path = std::env::temp_dir().join(format!(
            "bysyc-test-premig-{}-{}.db",
            std::process::id(),
            now_tag()
        ));
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE messages(
                    id INTEGER PRIMARY KEY, channel_id INTEGER NOT NULL,
                    sender_id INTEGER NOT NULL, kind TEXT NOT NULL,
                    content TEXT NOT NULL, reply_to INTEGER NULL,
                    attachment_json TEXT NULL, created_at_ms INTEGER NOT NULL,
                    plaintext TEXT NULL,
                    deleted INTEGER NOT NULL DEFAULT 0
                );
                INSERT INTO messages VALUES
                    (8, 10, 7, 'chat', 'cipher-8', NULL, NULL, 8, '[undecryptable]', 0),
                    (9, 10, 7, 'chat', 'cipher-9', NULL, NULL, 9, 'read long ago', 0);",
            )
            .unwrap();
            // Deliberately do NOT set user_version.
        }
        let s = Store::open(&path).expect("open pre-migration store");
        let latest = MIGRATIONS.last().unwrap().0;
        let v: u32 = s
            .read()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, latest);
        // Rows an older client had given up on wait for their key again.
        assert_eq!(s.undecrypted(10), vec![(8, 7, "cipher-8".to_string())]);
        assert_eq!(s.plaintext(9).as_deref(), Some("read long ago"));
        // And the store is usable after the fast-forward.
        s.append_message(&msg(1, 10)).unwrap();
        assert_eq!(s.messages_for(10, None, 50).len(), 3);
        s.mark_unsynced_channels().expect("later migrations ran");
    }
}
