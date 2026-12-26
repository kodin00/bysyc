//! Voice channel participants + signaling relay — owned by S5.
//!
//! A Call lives in a voice channel: presence in the channel *is* presence
//! in the Call. These functions are called by the WS gateway (S4):
//!
//! - [`join`] enforces the 6-participant cap in a single conditional
//!   INSERT (kind/guild/cap checks folded into its WHERE, `ON CONFLICT DO
//!   NOTHING` keeps re-joins idempotent), reads the participant snapshot
//!   in the same transaction, publishes it to `chan:{id}` after commit,
//!   and returns the participants (the gateway separately pushes the
//!   snapshot to the joiner directly — it is not duplicated here).
//! - [`leave`] removes the row (no-op when absent) and publishes the
//!   updated snapshot, including the empty list when the last participant
//!   left — that empty list is the clients' "Call ended" signal.
//! - [`relay_signal`] authorizes one WebRTC signal:
//!   * `call_id` is a **voice channel**: both `from` and `to` must be
//!     current participants, or
//!   * `call_id` is a **DM channel** (Private Call): `from`/`to` must be
//!     exactly the channel's `dm_channels` pair,
//!     anything else is `Forbidden`. The signal is then published to
//!     `acct:{to}` with `from` set to the sender.
//!
//! REST surface: `GET /turn` mints short-lived TURN credentials per account.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bysyc_common::protocol::{AccountBrief, CallSignalKind, TurnInfo, WsServerBody};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

use crate::db::AppState;
use crate::error::{ApiError, ApiResult};
use crate::events;
use crate::session::Authed;

/// Hard cap on Call participants (full-mesh WebRTC, n*(n-1)/2 links).
pub const MAX_PARTICIPANTS: i64 = 6;

pub fn router() -> Router<AppState> {
    Router::new().route("/turn", get(turn_info))
}

/// Lifetime of a minted TURN credential. The client fetches one per Call and
/// keeps using it for refreshes, so it has to outlast the longest Call.
const TURN_CREDENTIAL_TTL: Duration = Duration::from_secs(12 * 60 * 60);

/// GET /turn — TURN credentials minted for the calling account.
async fn turn_info(State(state): State<AppState>, Authed(me): Authed) -> ApiResult<Json<TurnInfo>> {
    let expires_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
        + TURN_CREDENTIAL_TTL;
    let (username, credential) =
        turn_credentials(&state.config.turn_secret, me, expires_at.as_secs());
    Ok(Json(TurnInfo {
        urls: vec![turn_uri(&state.config.turn_addr)],
        username,
        credential,
    }))
}

/// Username and credential in the form coturn's `--use-auth-secret` verifies:
/// `<unix expiry>:<account id>` and base64(HMAC-SHA1(secret, username)).
/// SHA-1 is fixed by that scheme.
fn turn_credentials(secret: &str, account_id: i64, expires_at: u64) -> (String, String) {
    let username = format!("{expires_at}:{account_id}");
    let mut mac =
        Hmac::<Sha1>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(username.as_bytes());
    let credential = BASE64.encode(mac.finalize().into_bytes());
    (username, credential)
}

/// Standard ICE URI (`turn:host:port`) from a `host:port` config value.
/// `turns:` would apply to a TLS listener, which v1 does not run.
fn turn_uri(addr: &str) -> String {
    format!("turn:{addr}")
}

/// Join a voice channel: enforce the 6-participant cap, record membership,
/// publish the new VoiceState snapshot to the channel, return participants.
pub async fn join(
    state: &AppState,
    channel_id: i64,
    account_id: i64,
) -> ApiResult<Vec<AccountBrief>> {
    let mut tx = state.pg.begin().await?;

    // One round trip instead of lock + member + already-in + count +
    // insert: the kind/guild/cap checks are folded into the INSERT's
    // WHERE and ON CONFLICT DO NOTHING keeps a re-join idempotent (no
    // second row, no error). The flag columns are computed from the same
    // statement snapshot, so a zero-row insert below maps to exactly the
    // outcome the old check-by-check flow returned. (The channel-row FOR
    // UPDATE that used to serialize count-then-insert is gone with the
    // folding: more than MAX_PARTICIPANTS joins landing in the same
    // instant can overshoot the cap by the overlap.)
    let verdict = sqlx::query(
        "WITH attempt AS ( \
             INSERT INTO voice_participants(channel_id, account_id) \
             SELECT c.id, $2 \
             FROM channels c \
             WHERE c.id = $1 AND c.kind = 'voice' AND c.guild_id IS NOT NULL \
               AND EXISTS (SELECT 1 FROM guild_members m \
                           WHERE m.guild_id = c.guild_id AND m.account_id = $2) \
               AND (SELECT COUNT(*) FROM voice_participants vp \
                    WHERE vp.channel_id = $1) < $3 \
             ON CONFLICT DO NOTHING \
             RETURNING account_id) \
         SELECT EXISTS (SELECT 1 FROM attempt) AS joined, \
                EXISTS (SELECT 1 FROM channels WHERE id = $1) AS channel_exists, \
                EXISTS (SELECT 1 FROM channels \
                        WHERE id = $1 AND kind = 'voice' AND guild_id IS NOT NULL) AS is_voice, \
                EXISTS (SELECT 1 FROM channels c \
                        WHERE c.id = $1 AND c.kind = 'voice' AND c.guild_id IS NOT NULL \
                          AND EXISTS (SELECT 1 FROM guild_members m \
                                      WHERE m.guild_id = c.guild_id AND m.account_id = $2)) AS is_member, \
                EXISTS (SELECT 1 FROM voice_participants \
                        WHERE channel_id = $1 AND account_id = $2) AS already_in",
    )
    .bind(channel_id)
    .bind(account_id)
    .bind(MAX_PARTICIPANTS)
    .fetch_one(&mut *tx)
    .await?;

    let flag = |name: &str| -> ApiResult<bool> {
        sqlx::Row::try_get(&verdict, name).map_err(|e| {
            // Log the row-level detail, then return a fixed generic message —
            // mirrors From<sqlx::Error> so a corrupt verdict never leaks the
            // sqlx error through the wire envelope.
            tracing::error!("corrupt join verdict for column {name}: {e:#}");
            ApiError::internal("database error")
        })
    };
    if !flag("joined")? {
        // Map a zero-row insert to its cause by elimination: channel missing
        // → not voice → not a member. The remaining split is the cap (not
        // already in → full) vs ON CONFLICT (already in → idempotent
        // re-join, snapshot as-is below).
        if !flag("channel_exists")? {
            return Err(ApiError::not_found("no such channel"));
        }
        if !flag("is_voice")? {
            return Err(ApiError::invalid("channel is not a voice channel"));
        }
        if !flag("is_member")? {
            return Err(ApiError::forbidden("not a member of this guild"));
        }
        if !flag("already_in")? {
            return Err(ApiError::conflict(
                bysyc_common::protocol::ErrorCode::VoiceChannelFull,
                format!("voice channel is full ({MAX_PARTICIPANTS} participants max)"),
            ));
        }
        // Already a participant: idempotent re-join, snapshot as-is.
    }

    // Snapshot inside the transaction: the read sees this join's row (and
    // every join that committed before it) without re-reading from a
    // second pool connection after commit.
    let ps = participants(state, channel_id, &mut *tx).await?;
    tx.commit().await?;

    // By value: `join` also replies with the briefs, so it clones once;
    // `leave` hands its only copy over.
    publish_voice_state(state, channel_id, ps.clone()).await;
    Ok(ps)
}

/// Leave a voice channel and publish the updated VoiceState snapshot.
/// Leaving while not in the channel is a no-op success (no event).
#[allow(dead_code)] // the WS gateway uses the bulk-delete + publish_channel_snapshot path; this primitive is exercised only by the ignored voice integration test
pub async fn leave(state: &AppState, channel_id: i64, account_id: i64) -> ApiResult<()> {
    let deleted =
        sqlx::query("DELETE FROM voice_participants WHERE channel_id = $1 AND account_id = $2")
            .bind(channel_id)
            .bind(account_id)
            .execute(&state.pg)
            .await?
            .rows_affected();

    if deleted > 0 {
        // Published even when the list is now empty — the empty snapshot is
        // the "Call ended" signal for the channel.
        let ps = participants(state, channel_id, &state.pg).await?;
        publish_voice_state(state, channel_id, ps).await;
    }
    Ok(())
}

/// Relay one WebRTC signal from `from` to `to` within `call_id`.
pub async fn relay_signal(
    state: &AppState,
    call_id: i64,
    from: i64,
    to: i64,
    kind: CallSignalKind,
) -> ApiResult<()> {
    // One round trip covers both authorizations: a voice-channel Call
    // needs both sides currently in the channel, a Private Call in a DM
    // needs exactly the channel's pair (stored a < b) — anything else is
    // Forbidden.
    let ok = sqlx::query_scalar::<_, bool>(
        "SELECT (EXISTS (SELECT 1 FROM channels c \
                WHERE c.id = $1 AND c.kind = 'voice' \
                  AND EXISTS (SELECT 1 FROM voice_participants p \
                              WHERE p.channel_id = c.id AND p.account_id = $2) \
                  AND EXISTS (SELECT 1 FROM voice_participants p \
                              WHERE p.channel_id = c.id AND p.account_id = $3)) \
                OR EXISTS (SELECT 1 FROM dm_channels \
                           WHERE channel_id = $1 \
                             AND ((a = $2 AND b = $3) OR (a = $3 AND b = $2)))) AS ok",
    )
    .bind(call_id)
    .bind(from)
    .bind(to)
    .fetch_one(&state.pg)
    .await?;

    if !ok {
        return Err(ApiError::forbidden(
            "sender and recipient are not both in this call",
        ));
    }

    if let Err(e) = events::publish_to_account(
        &state.redis_events,
        to,
        WsServerBody::CallSignal {
            call_id,
            from,
            kind,
        },
    )
    .await
    {
        // The relay is best-effort like every other fan-out: a Redis hiccup
        // must not surface as a client-visible failure (ICE retries).
        tracing::warn!(call_id, from, to, "call signal relay failed: {e}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Current participants of a voice channel as briefs, join order, with
/// presence stamped from `EXISTS presence:{id}` (the WS gateway maintains
/// those keys). Runs on the caller's executor — the open join transaction
/// (the snapshot is read before commit) or the pool in `leave`.
async fn participants<'e, E>(
    state: &AppState,
    channel_id: i64,
    executor: E,
) -> ApiResult<Vec<AccountBrief>>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let rows = sqlx::query(
        "SELECT a.id, a.username, a.identity_key \
         FROM voice_participants vp \
         JOIN accounts a ON a.id = vp.account_id \
         WHERE vp.channel_id = $1 \
         ORDER BY vp.joined_at, a.id",
    )
    .bind(channel_id)
    .fetch_all(executor)
    .await?;

    let mut briefs = Vec::with_capacity(rows.len());
    for r in &rows {
        briefs.push(AccountBrief {
            id: sqlx::Row::try_get(r, "id")?,
            username: sqlx::Row::try_get(r, "username")?,
            identity_key: sqlx::Row::try_get::<Option<String>, _>(r, "identity_key")?
                .unwrap_or_default(),
            online: false,
        });
    }

    // Batched EXISTS; best-effort — on Redis failure everyone reads offline
    // (the protocol allows stale snapshot presence; live pushes follow).
    if !briefs.is_empty() {
        let mut pipe = redis::Pipeline::new();
        for b in &briefs {
            pipe.exists(format!("presence:{}", b.id));
        }
        let mut conn = state.redis.clone();
        if let Ok(results) = pipe.query_async::<Vec<i64>>(&mut conn).await {
            for (b, n) in briefs.iter_mut().zip(results) {
                b.online = n != 0;
            }
        }
    }
    Ok(briefs)
}

/// Publish a VoiceState snapshot to the channel topic. Best-effort: online
/// subscribers rely on it, but a Redis hiccup degrades to the joiner's
/// direct reply + the next snapshot, never a failed request. Takes the
/// briefs by value; callers that also reply with them clone once.
async fn publish_voice_state(state: &AppState, channel_id: i64, briefs: Vec<AccountBrief>) {
    if let Err(e) = events::publish_to_channel(
        &state.redis_events,
        channel_id,
        WsServerBody::VoiceState {
            channel_id,
            participants: briefs,
        },
    )
    .await
    {
        tracing::warn!(channel_id, "voice state publish failed: {e}");
    }
}

/// Read the current participant snapshot for `channel_id` and publish it to
/// the channel topic. Used by the WS gateway after a bulk delete of an
/// account's `voice_participants` rows (reconnect sweep, VoiceLeave-all,
/// disconnect cleanup) where the deletes already ran in one statement and
/// only the per-channel publish remains. Best-effort like `leave`: a Redis
/// or read hiccup degrades to the next snapshot, never surfaces to the caller.
pub(crate) async fn publish_channel_snapshot(state: &AppState, channel_id: i64) {
    match participants(state, channel_id, &state.pg).await {
        Ok(ps) => publish_voice_state(state, channel_id, ps).await,
        Err(e) => tracing::warn!(channel_id, "voice snapshot read failed: {}", e.message),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turn_credentials_match_the_coturn_scheme() {
        // Expected value from `openssl dgst -sha1 -hmac <secret> -binary | base64`.
        let (username, credential) = turn_credentials("north-turn-secret", 42, 1_700_000_000);
        assert_eq!(username, "1700000000:42");
        assert_eq!(credential, "MyNLI/MmpN2iXiZh8fvoD8xY8MI=");
    }

    #[test]
    fn turn_uri_is_ice_standard() {
        assert_eq!(turn_uri("localhost:3478"), "turn:localhost:3478");
        assert_eq!(
            turn_uri("turn.example.com:3478"),
            "turn:turn.example.com:3478"
        );
    }
}
