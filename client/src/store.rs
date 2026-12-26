//! Local persistence: SQLite (rusqlite, bundled) for the world cache and
//! message history, plus a 0600 `secrets.json` in the same data dir for the
//! session token and pickle passphrase (deliberately not the OS keychain —
//! no keychain access prompts; the file keeps the passphrase outside the
//! SQLite store it encrypts, per ADR 0001).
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

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bysyc_common::protocol::{
    AccountBrief, AttachmentMeta, ChannelInfo, DmChannel, GuildInfo, MessageDto, MessageKind,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::crypto::Engine;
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
/// best-effort `execute` whose error meant "already there"; v3 adds identity
/// pins (ADR 0009), received session shares that still have to be imported,
/// the Megolm positions already seen, and why a message has no plaintext. It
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
}

impl Store {
    /// Open (and migrate) the store in the platform data dir
    /// (`ProjectDirs::from("", "", "bysyc")` → `data_dir/bysyc.db`).
    pub fn open_default() -> Result<Self, String> {
        let dir = directories::ProjectDirs::from("", "", "bysyc")
            .map(|d| d.data_dir().to_path_buf())
            .ok_or("cannot determine the platform data directory")?;
        std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        Self::open(&dir.join("bysyc.db"))
    }

    /// Open (and migrate) the store at an explicit path.
    pub fn open(path: &Path) -> Result<Self, String> {
        // `:memory:` is private per connection, so the read partner would
        // see an empty, unmigrated database. Map it to a uniquely named
        // shared-cache in-memory URI that both connections attach to (and
        // that stays isolated from every other `Store`).
        let target = if path.as_os_str() == ":memory:" {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            std::borrow::Cow::Owned(std::path::PathBuf::from(format!(
                "file:bysyc-mem-{}-{n}?mode=memory&cache=shared",
                std::process::id()
            )))
        } else {
            std::borrow::Cow::Borrowed(path)
        };
        let write =
            Connection::open(&target).map_err(|e| format!("open {}: {e}", path.display()))?;
        // WAL lets the read-only partner serve a consistent snapshot
        // alongside one writer, and NORMAL sync under WAL trades a crash's
        // very last commits for far faster writes, fine for a cache
        // (secrets live in their own file). Best-effort: a filesystem that
        // cannot do WAL still works as before.
        let _ = write.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;");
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
        })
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
    pub fn pickle(&self, scope: &str) -> Option<Vec<u8>> {
        let conn = guard(&self.read);
        conn.prepare_cached("SELECT pickle FROM keys WHERE scope = ?1")
            .and_then(|mut stmt| stmt.query_row(params![scope], |r| r.get(0)))
            .optional()
            .ok()
            .flatten()
    }

    pub fn put_pickle(&self, scope: &str, pickle: &[u8]) -> Result<(), String> {
        let conn = guard(&self.write);
        conn.prepare_cached(
            "INSERT INTO keys(scope, pickle) VALUES(?1, ?2)
             ON CONFLICT(scope) DO UPDATE SET pickle = excluded.pickle",
        )
        .and_then(|mut stmt| stmt.execute(params![scope, pickle]))
        .map_err(|e| format!("keys: {e}"))?;
        Ok(())
    }

    /// Persist several pickles in one transaction — the crypto engine's
    /// multi-table persist pays one WAL fsync instead of one per scope.
    pub fn put_pickle_batch(&self, puts: &[(&str, &[u8])]) -> Result<(), String> {
        let conn = guard(&self.write);
        let run = || -> rusqlite::Result<()> {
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
        };
        run().map_err(|e| format!("keys: {e}"))
    }

    pub fn del_pickle(&self, scope: &str) -> Result<(), String> {
        let conn = guard(&self.write);
        conn.prepare_cached("DELETE FROM keys WHERE scope = ?1")
            .and_then(|mut stmt| stmt.execute(params![scope]))
            .map_err(|e| format!("keys: {e}"))?;
        Ok(())
    }

    /// Drop every pickled crypto blob. Called when a different account signs
    /// in on this device: the pickles belong to exactly one account (the
    /// pickle passphrase is per-username in the secrets file), so keeping them
    /// would make [`Engine::new`] fail with a wrong-passphrase error. The
    /// identity pins and unimported shares are that account's as well.
    pub fn clear_pickles(&self) -> Result<(), String> {
        let conn = guard(&self.write);
        conn.execute_batch(
            "BEGIN;
             DELETE FROM keys;
             DELETE FROM identity_pins;
             DELETE FROM held_mail;
             DELETE FROM megolm_seen;
             COMMIT;",
        )
        .map_err(|e| format!("keys: {e}"))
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
    pub fn hold_mail(&self, mail: &HeldMail) -> Result<(), String> {
        let conn = guard(&self.write);
        let run = || -> rusqlite::Result<()> {
            conn.prepare_cached(
                "INSERT OR REPLACE INTO held_mail(
                     item_id, sender_id, content, opened, created_at_ms)
                 VALUES(?1, ?2, ?3, ?4, ?5)",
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
            Ok(())
        };
        run().map_err(|e| format!("held_mail: {e}"))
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
    /// persisted). Re-inserting the same id is a no-op.
    pub fn append_message(&self, m: &MessageDto) -> Result<(), String> {
        self.insert_message_page(std::slice::from_ref(m))
            .map(|_| ())
            .map_err(|e| format!("messages: {e}"))
    }

    /// Insert a batch of messages in one transaction (a WS drain burst, a
    /// REST history page): per-message autocommit would pay a WAL fsync per
    /// row. Re-inserting an existing id is a no-op, like
    /// [`Store::append_message`].
    pub fn insert_message_page(&self, dtos: &[MessageDto]) -> rusqlite::Result<()> {
        let conn = guard(&self.write);
        let tx = conn.unchecked_transaction()?;
        {
            let mut stmt = conn.prepare_cached(Self::INSERT_MESSAGE)?;
            for m in dtos {
                let attachment_json = m
                    .attachment
                    .as_ref()
                    .map(|a| serde_json::to_string(a).unwrap_or_default());
                stmt.execute(params![
                    m.id,
                    m.channel_id,
                    m.sender_id,
                    kind_str(&m.kind),
                    m.content,
                    m.reply_to,
                    attachment_json,
                    m.created_at_ms,
                ])?;
            }
        }
        tx.commit()
    }

    /// One page of cached history, newest last. `before` pages older than
    /// the given message id (mirrors the REST paging).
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

    // -- world cache ---------------------------------------------------------------

    pub fn upsert_friends(&self, friends: &[AccountBrief]) -> Result<(), String> {
        // One transaction for the whole list: per-row autocommit would pay
        // a WAL fsync per friend. `unchecked_transaction` is the `&self`
        // form (the Store is shared behind a Mutex, never `&mut`).
        let conn = guard(&self.write);
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| format!("friends: {e}"))?;
        {
            let mut stmt = conn
                .prepare_cached(
                    "INSERT INTO friends(id, username, identity_key) VALUES(?1,?2,?3)
                     ON CONFLICT(id) DO UPDATE SET username = excluded.username,
                         identity_key = excluded.identity_key",
                )
                .map_err(|e| format!("friends: {e}"))?;
            for f in friends {
                stmt.execute(params![f.id, f.username, f.identity_key])
                    .map_err(|e| format!("friends: {e}"))?;
            }
        }
        tx.commit().map_err(|e| format!("friends: {e}"))
    }

    pub fn friends(&self) -> Vec<AccountBrief> {
        let conn = guard(&self.read);
        let Ok(mut stmt) =
            conn.prepare_cached("SELECT id, username, identity_key FROM friends ORDER BY username")
        else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([], |r| {
            Ok(AccountBrief {
                id: r.get(0)?,
                username: r.get(1)?,
                identity_key: r.get(2)?,
                online: false,
            })
        }) else {
            return Vec::new();
        };
        rows.filter_map(|r| r.ok()).collect()
    }

    pub fn upsert_guilds(&self, guilds: &[GuildInfo]) -> Result<(), String> {
        // One transaction across every guild and channel row (see
        // [`Store::upsert_friends`]).
        let conn = guard(&self.write);
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| format!("guilds: {e}"))?;
        {
            let mut guild_stmt = conn
                .prepare_cached(
                    "INSERT INTO guilds(id, name, owner_id) VALUES(?1,?2,?3)
                     ON CONFLICT(id) DO UPDATE SET name = excluded.name,
                         owner_id = excluded.owner_id",
                )
                .map_err(|e| format!("guilds: {e}"))?;
            let mut channel_stmt = conn
                .prepare_cached(
                    "INSERT INTO channels(id, guild_id, kind, name) VALUES(?1,?2,?3,?4)
                     ON CONFLICT(id) DO UPDATE SET guild_id = excluded.guild_id,
                         kind = excluded.kind, name = excluded.name",
                )
                .map_err(|e| format!("channels: {e}"))?;
            for g in guilds {
                guild_stmt
                    .execute(params![g.id, g.name, g.owner_id])
                    .map_err(|e| format!("guilds: {e}"))?;
                for c in &g.channels {
                    channel_stmt
                        .execute(params![c.id, g.id, kind_str_channel(&c.kind), c.name])
                        .map_err(|e| format!("channels: {e}"))?;
                }
            }
        }
        tx.commit().map_err(|e| format!("guilds: {e}"))
    }

    pub fn guilds(&self) -> Vec<GuildInfo> {
        let conn = guard(&self.read);
        let mut out: Vec<GuildInfo> = Vec::new();
        let Ok(mut stmt) =
            conn.prepare_cached("SELECT id, name, owner_id FROM guilds ORDER BY name")
        else {
            return out;
        };
        let Ok(rows) = stmt.query_map([], |r| {
            Ok(GuildInfo {
                id: r.get(0)?,
                name: r.get(1)?,
                owner_id: r.get(2)?,
                channels: Vec::new(),
                members: Vec::new(),
            })
        }) else {
            return out;
        };
        for g in rows.filter_map(|r| r.ok()) {
            out.push(g);
        }
        if let Ok(mut stmt) =
            conn.prepare_cached("SELECT id, guild_id, kind, name FROM channels ORDER BY name")
            && let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })
        {
            for (id, guild_id, kind, name) in rows.filter_map(|r| r.ok()) {
                if let Some(g) = out.iter_mut().find(|g| g.id == guild_id) {
                    g.channels.push(ChannelInfo {
                        id,
                        guild_id: Some(guild_id),
                        kind: parse_kind_channel(&kind),
                        name,
                    });
                }
            }
        }
        out
    }

    pub fn upsert_dm(&self, dm: &DmChannel) -> Result<(), String> {
        let conn = guard(&self.write);
        conn.prepare_cached(
            "INSERT INTO dm(channel_id, peer_id) VALUES(?1,?2)
             ON CONFLICT(channel_id) DO UPDATE SET peer_id = excluded.peer_id",
        )
        .and_then(|mut stmt| stmt.execute(params![dm.channel.id, dm.peer.id]))
        .map_err(|e| format!("dm: {e}"))?;
        Ok(())
    }

    // (DM rows are a cache only; the authoritative list comes from Ready.)
}

// ---------------------------------------------------------------------------
// Local secrets file (session token + pickle passphrase)
// ---------------------------------------------------------------------------

/// Session tokens live under this service key in the secrets file.
const TOKEN_SERVICE: &str = "bysyc-session";
/// Separate service for the pickle passphrase (ADR 0001: the passphrase
/// never lives in the SQLite file it protects).
const PICKLE_SERVICE: &str = "bysyc-pickle";

/// `data_dir/secrets.json` — one JSON map of `"service/username"` → secret,
/// written with mode 0600 on unix. Anything unreadable counts as empty (the
/// token just falls back to the login view and the passphrase regenerates).
fn secrets_path() -> Result<PathBuf, String> {
    directories::ProjectDirs::from("", "", "bysyc")
        .map(|d| d.data_dir().join("secrets.json"))
        .ok_or_else(|| "cannot determine the platform data directory".to_string())
}

/// Read the secrets map at an explicit path (missing/corrupt → empty).
/// Split out of [`secrets_load`] so the parse contract is testable without
/// touching the real platform data dir.
fn secrets_at(path: &Path) -> BTreeMap<String, String> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Write the secrets map to an explicit path, mode 0600 on unix. Split out of
/// [`secrets_store`] so the 0600 permission contract is unit-testable without
/// redirecting the real platform data dir.
fn secrets_to(path: &Path, map: &BTreeMap<String, String>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("secrets: {e}"))?;
    }
    let json = serde_json::to_string_pretty(map).map_err(|e| format!("secrets: {e}"))?;
    // Open already at mode 0600 so the file is never briefly world-readable
    // (write-then-chmod leaves a TOCTOU window for the token + passphrase).
    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("secrets: {e}"))?;
        f.write_all(json.as_bytes())
            .map_err(|e| format!("secrets: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, json).map_err(|e| format!("secrets: {e}"))?;
    }
    Ok(())
}

fn secrets_load() -> BTreeMap<String, String> {
    match secrets_path() {
        Ok(path) => secrets_at(&path),
        Err(_) => BTreeMap::new(),
    }
}

fn secrets_store(map: &BTreeMap<String, String>) -> Result<(), String> {
    secrets_to(&secrets_path()?, map)
}

fn secret_get(service: &str, account: &str) -> Option<String> {
    secrets_load().get(&format!("{service}/{account}")).cloned()
}

fn secret_set(service: &str, account: &str, secret: &str) -> Result<(), String> {
    let mut map = secrets_load();
    map.insert(format!("{service}/{account}"), secret.to_string());
    secrets_store(&map)
}

fn secret_remove(service: &str, account: &str) {
    let mut map = secrets_load();
    if map.remove(&format!("{service}/{account}")).is_some() {
        let _ = secrets_store(&map);
    }
}

/// Store the session token for `username` in the local secrets file.
pub fn token_set(username: &str, token: &str) -> Result<(), String> {
    secret_set(TOKEN_SERVICE, username, token)
}

/// Read the stored session token, if any.
pub fn token_get(username: &str) -> Option<String> {
    secret_get(TOKEN_SERVICE, username)
}

/// Delete the stored session token (best-effort).
pub fn token_delete(username: &str) {
    secret_remove(TOKEN_SERVICE, username);
}

/// Remove every secrets-file entry for `username` (token + pickle
/// passphrase). The e2e harness uses this to clean up its throwaway
/// accounts; the login flow uses [`token_delete`] instead (the passphrase
/// must survive logout — it still protects the pickled identity).
pub fn secret_delete_profile(username: &str) {
    secret_remove(TOKEN_SERVICE, username);
    secret_remove(PICKLE_SERVICE, username);
}

// ---------------------------------------------------------------------------
// Crypto engine bootstrap (C3)
// ---------------------------------------------------------------------------

/// Adapter that lets the engine (which holds `Arc<dyn KeyStore>`) pickle into
/// the shared [`Store`]. Failures are logged and swallowed: the engine's
/// contract wants `put` to be fire-and-forget, and a failed pickle write only
/// costs a re-share after restart, never correctness of an in-flight message.
pub struct KeyStoreImpl(pub Arc<Mutex<Store>>);

impl crate::crypto::KeyStore for KeyStoreImpl {
    fn get(&self, scope: &str) -> Option<Vec<u8>> {
        lock_store(&self.0).pickle(scope)
    }

    fn put(&self, scope: &str, blob: &[u8]) {
        if let Err(e) = lock_store(&self.0).put_pickle(scope, blob) {
            eprintln!("[bysyc] pickle write failed ({scope}): {e}");
        }
    }

    fn put_batch(&self, puts: &[(&str, &[u8])]) {
        if let Err(e) = lock_store(&self.0).put_pickle_batch(puts) {
            eprintln!("[bysyc] pickle batch write failed: {e}");
        }
    }

    fn delete(&self, scope: &str) {
        if let Err(e) = lock_store(&self.0).del_pickle(scope) {
            eprintln!("[bysyc] pickle delete failed ({scope}): {e}");
        }
    }
}

/// 32 random bytes as 64 hex chars (OS entropy via `rand`).
fn random_hex32() -> String {
    use rand::Rng;
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The passphrase protecting this account's pickles: looked up in the local
/// secrets file under `PICKLE_SERVICE`/`username`, generated and stored on
/// first login. Losing it means losing the identity (ADR 0001 accepts that:
/// one device per account, no key export in v1), so a failed *write* is an
/// error rather than a silent disposable secret.
pub fn pickle_passphrase(username: &str) -> Result<String, String> {
    if let Some(p) = secret_get(PICKLE_SERVICE, username) {
        return Ok(p);
    }
    let p = random_hex32();
    secret_set(PICKLE_SERVICE, username, &p)?;
    Ok(p)
}

/// Build the crypto engine for `username`. (The channel set next to it is
/// always empty: the engine itself persists who holds which session.)
///
/// Callers that may be switching accounts (login screen) should call
/// [`Store::clear_pickles`] first when the username differs from the one the
/// local state belongs to; the session-restore path calls this with the same
/// username every time.
pub fn bootstrap_engine(
    store: &Arc<Mutex<Store>>,
    username: &str,
) -> Result<(Arc<Engine>, HashSet<i64>), String> {
    let passphrase = pickle_passphrase(username)?;
    let engine = Engine::new(Arc::new(KeyStoreImpl(store.clone())), passphrase)
        .map_err(|e| format!("crypto engine init failed: {e}"))?;
    Ok((Arc::new(engine), HashSet::new()))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Apply every migration whose version is above the database's
/// `PRAGMA user_version`, in order, bumping the version after each step so
/// a migration runs exactly once per database. A pre-migration database
/// (`user_version = 0`) created by the old `SCHEMA` constant already had
/// the `deleted` column folded in; detect that and fast-forward past v2 so
/// its `ALTER TABLE` does not fail on the existing column.
fn run_migrations(write: &Connection) -> rusqlite::Result<()> {
    let mut current: u32 = write.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if current == 0 && has_column(write, "messages", "deleted")? {
        // Old code created `messages` with `deleted` already present but
        // never set user_version; that is the state after v2.
        write.execute_batch("PRAGMA user_version = 2")?;
        current = 2;
    }
    for &(version, sql) in MIGRATIONS {
        if version > current {
            // One transaction, so a crash leaves the step either undone or
            // done, never half-applied. `PRAGMA user_version = N` does not
            // accept a bound parameter; the integer is a compile-time
            // constant formatted in.
            let tx = write.unchecked_transaction()?;
            tx.execute_batch(&format!("{sql}; PRAGMA user_version = {version}"))?;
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

fn kind_str_channel(k: &bysyc_common::protocol::ChannelKind) -> &'static str {
    match k {
        bysyc_common::protocol::ChannelKind::Text => "text",
        bysyc_common::protocol::ChannelKind::Voice => "voice",
        bysyc_common::protocol::ChannelKind::Dm => "dm",
        _ => "unknown",
    }
}

fn parse_kind_channel(s: &str) -> bysyc_common::protocol::ChannelKind {
    match s {
        "voice" => bysyc_common::protocol::ChannelKind::Voice,
        "dm" => bysyc_common::protocol::ChannelKind::Dm,
        "unknown" => bysyc_common::protocol::ChannelKind::Unknown,
        _ => bysyc_common::protocol::ChannelKind::Text,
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
        s.drop_held_mail(1).unwrap();
        assert_eq!(s.held_mail().len() as i64, MAX_HELD_MAIL);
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

    #[test]
    fn clear_pickles_wipes_every_scope() {
        let s = tmp_store("pickles");
        s.put_pickle("olm_account", b"blob-a").unwrap();
        s.put_pickle("megolm_out", b"blob-b").unwrap();
        s.put_pin(2, &Pin::new("key")).unwrap();
        s.hold_mail(&mail(1, 2, b"share", true)).unwrap();
        assert_eq!(
            s.pickle("olm_account").as_deref(),
            Some(b"blob-a".as_slice())
        );
        s.clear_pickles().unwrap();
        assert!(s.pickle("olm_account").is_none());
        assert!(s.pickle("megolm_out").is_none());
        assert!(s.pins().unwrap().is_empty());
        assert!(s.held_mail().is_empty());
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
    fn random_hex32_shape() {
        let h = random_hex32();
        assert_eq!(h.len(), 64);
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(h, random_hex32());
    }

    /// The secrets file is written mode 0600 on unix (no group/other bits)
    /// and round-trips through the same read path. Covers the 0600 contract
    /// `secrets_to` carries for the real platform data dir without redirecting it.
    #[cfg(unix)]
    #[test]
    fn secrets_file_is_0600_and_round_trips() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!(
            "bysyc-test-secrets-{}-{}.json",
            std::process::id(),
            now_tag()
        ));
        let mut map = BTreeMap::new();
        map.insert("bysyc-session/alice".to_string(), "tok-abc".to_string());
        map.insert("bysyc-pickle/alice".to_string(), "pp-xyz".to_string());
        secrets_to(&path, &map).expect("write secrets");

        let mode = std::fs::metadata(&path)
            .expect("secrets metadata")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o077,
            0,
            "secrets file must not be group/other readable (mode={mode:o})"
        );
        assert_eq!(mode & 0o600, 0o600);

        let back = secrets_at(&path);
        assert_eq!(back, map, "secrets round-trip");

        // A missing file parses to an empty map, not an error (the login
        // view falls back gracefully when nothing is stored yet).
        let none = std::env::temp_dir().join(format!(
            "bysyc-test-secrets-missing-{}-{}.json",
            std::process::id(),
            now_tag()
        ));
        assert!(secrets_at(&none).is_empty());
        let _ = std::fs::remove_file(&path);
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
    }
}
