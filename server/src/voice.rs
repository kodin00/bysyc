//! Voice channel participants + signaling relay — owned by S5.
//!
//! A Call lives in a voice channel: presence in the channel *is* presence
//! in the Call. These functions are called by the WS gateway (S4):
//!
//! - [`join`] adds the row under a lock on the channel, so the
//!   6-participant cap holds however many join at once, and returns the
//!   participants.
//! - [`leave`], [`leave_all`], [`sweep_stale`] remove rows (no-op when
//!   absent). A participation belongs to the gateway connection that joined
//!   (`conn_id`), so a connection's teardown cannot end its successor's.
//! - Every change is followed by [`publish_channel_snapshot`], including the
//!   empty list when the last participant left — that empty list is the
//!   clients' "Call ended" signal.
//! - [`send_snapshots`] gives one account the current state of the voice
//!   channels it can see: on connecting, when it gains channels, on joining.
//! - [`sweep`] removes the participations of connections that ended without
//!   cleaning up, i.e. with their server process.
//! - [`relay_signal`] authorizes one signal:
//!   * `call_id` is a **voice channel**: both `from` and `to` must be
//!     current participants and still members of the guild, or
//!   * `call_id` is a **DM channel** (Private Call): `from`/`to` must be
//!     exactly the channel's `dm_channels` pair, and still Friends;
//!     anything else is `Forbidden`. The signal is then published to
//!     `acct:{to}` with `from` set to the sender.
//!
//!   Since protocol v3 only `Sealed` and `Hangup` are relayed; clients
//!   encrypt everything that describes the media end to end.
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

/// Join a voice channel on gateway connection `conn_id`: enforce the
/// 6-participant cap, record the participation, publish the new VoiceState
/// snapshot to the channel, return participants. Re-joining is idempotent and
/// moves the participation to the joining connection.
pub async fn join(
    state: &AppState,
    channel_id: i64,
    account_id: i64,
    conn_id: &str,
) -> ApiResult<Vec<AccountBrief>> {
    let mut tx = state.pg.begin().await?;

    // The channel lock serializes joins, so counting then inserting holds the
    // cap. NO KEY UPDATE: it does not block the foreign-key checks of other
    // writers. Lock order is channel, then membership; leaving a guild takes
    // the membership and never the channel.
    let channel: Option<(Option<i64>, String)> =
        sqlx::query_as("SELECT guild_id, kind FROM channels WHERE id = $1 FOR NO KEY UPDATE")
            .bind(channel_id)
            .fetch_optional(&mut *tx)
            .await?;
    let guild_id = match channel {
        None => return Err(ApiError::not_found("no such channel")),
        Some((Some(guild_id), kind)) if kind == "voice" => guild_id,
        Some(_) => return Err(ApiError::invalid("channel is not a voice channel")),
    };
    // Shared lock: a concurrent leave waits for us and then removes the row
    // we are about to add, or finishes first and we see no membership.
    let member: Option<i64> = sqlx::query_scalar(
        "SELECT account_id FROM guild_members \
         WHERE guild_id = $1 AND account_id = $2 FOR KEY SHARE",
    )
    .bind(guild_id)
    .bind(account_id)
    .fetch_optional(&mut *tx)
    .await?;
    if member.is_none() {
        return Err(ApiError::forbidden("not a member of this guild"));
    }
    let others: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM voice_participants WHERE channel_id = $1 AND account_id <> $2",
    )
    .bind(channel_id)
    .bind(account_id)
    .fetch_one(&mut *tx)
    .await?;
    if others >= MAX_PARTICIPANTS {
        return Err(ApiError::conflict(
            bysyc_common::protocol::ErrorCode::VoiceChannelFull,
            format!("voice channel is full ({MAX_PARTICIPANTS} participants max)"),
        ));
    }
    sqlx::query(
        "INSERT INTO voice_participants(channel_id, account_id, conn_id) VALUES ($1, $2, $3) \
         ON CONFLICT (channel_id, account_id) DO UPDATE SET conn_id = EXCLUDED.conn_id",
    )
    .bind(channel_id)
    .bind(account_id)
    .bind(conn_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    publish_snapshot(state, channel_id, None).await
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
        publish_snapshot(state, channel_id, None).await?;
    }
    Ok(())
}

/// Leave every Call that connection `conn_id` of `account_id` joined.
pub(crate) async fn leave_all(state: &AppState, account_id: i64, conn_id: &str) -> ApiResult<()> {
    let left: Vec<i64> = sqlx::query_scalar(
        "DELETE FROM voice_participants WHERE account_id = $1 AND conn_id = $2 \
         RETURNING channel_id",
    )
    .bind(account_id)
    .bind(conn_id)
    .fetch_all(&state.pg)
    .await?;
    for channel_id in left {
        publish_channel_snapshot(state, channel_id).await;
    }
    Ok(())
}

/// Clear participations of `account_id` left behind by connections other than
/// `conn_id`, its live one: a predecessor still closing, or one that died
/// with its server process.
pub(crate) async fn sweep_stale(state: &AppState, account_id: i64, conn_id: &str) -> ApiResult<()> {
    let left: Vec<i64> = sqlx::query_scalar(
        "DELETE FROM voice_participants WHERE account_id = $1 AND conn_id <> $2 \
         RETURNING channel_id",
    )
    .bind(account_id)
    .bind(conn_id)
    .fetch_all(&state.pg)
    .await?;
    for channel_id in left {
        publish_channel_snapshot(state, channel_id).await;
    }
    Ok(())
}

/// Remove every participation whose connection is no longer its account's live
/// one, going by the presence key the live connection holds and refreshes: it
/// belongs to another connection, or expired after its server process died.
///
/// Several processes may sweep at once. A row is removed only while it still
/// names the dead connection, so one that rejoined meanwhile stays.
pub async fn sweep(state: &AppState) -> ApiResult<()> {
    let rows: Vec<(i64, i64, String)> =
        sqlx::query_as("SELECT channel_id, account_id, conn_id FROM voice_participants")
            .fetch_all(&state.pg)
            .await?;
    if rows.is_empty() {
        return Ok(());
    }
    let mut live = redis::cmd("MGET");
    for (_, account_id, _) in &rows {
        live.arg(format!("presence:{account_id}"));
    }
    let live: Vec<Option<String>> = live.query_async(&mut state.redis.clone()).await?;

    let mut changed = std::collections::BTreeSet::new();
    for ((channel_id, account_id, conn_id), live) in rows.into_iter().zip(live) {
        if live.as_deref() == Some(conn_id.as_str()) {
            continue;
        }
        let removed = sqlx::query(
            "DELETE FROM voice_participants \
             WHERE channel_id = $1 AND account_id = $2 AND conn_id = $3",
        )
        .bind(channel_id)
        .bind(account_id)
        .bind(&conn_id)
        .execute(&state.pg)
        .await?
        .rows_affected();
        if removed > 0 {
            tracing::info!(channel_id, account_id, "removed a stale call participation");
            changed.insert(channel_id);
        }
    }
    for channel_id in changed {
        publish_channel_snapshot(state, channel_id).await;
    }
    Ok(())
}

/// Send `account_id` the state of the voice channels it can see: of those in
/// `channels`, or of every occupied one.
///
/// The snapshots go through Redis like all others, so the account's connection
/// gets them in order with the changes before and after.
pub(crate) async fn send_snapshots(
    state: &AppState,
    account_id: i64,
    channels: Option<&[i64]>,
) -> ApiResult<()> {
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT c.id FROM channels c \
         JOIN guild_members m ON m.guild_id = c.guild_id AND m.account_id = $1 \
         WHERE c.kind = 'voice' AND CASE WHEN $2::bigint[] IS NULL \
             THEN EXISTS (SELECT 1 FROM voice_participants p WHERE p.channel_id = c.id) \
             ELSE c.id = ANY($2) END \
         ORDER BY c.id",
    )
    .bind(account_id)
    .bind(channels)
    .fetch_all(&state.pg)
    .await?;
    for channel_id in ids {
        publish_snapshot(state, channel_id, Some(account_id)).await?;
    }
    Ok(())
}

/// Relay one call signal from `from` to `to` within `call_id`.
pub async fn relay_signal(
    state: &AppState,
    call_id: i64,
    from: i64,
    to: i64,
    kind: CallSignalKind,
) -> ApiResult<()> {
    match &kind {
        CallSignalKind::Sealed { content } => crate::messages::check_ciphertext(content)?,
        CallSignalKind::Hangup => {}
        _ => {
            return Err(ApiError::invalid(
                "call signals must be sealed (only sealed and hangup are relayed)",
            ));
        }
    }

    // One round trip covers both authorizations: a voice-channel Call
    // needs both sides currently in the channel and in its guild, a Private
    // Call in a DM needs exactly the channel's pair (stored a < b), still
    // Friends — anything else is Forbidden.
    let ok = sqlx::query_scalar::<_, bool>(
        "SELECT $2 <> $3 AND ( \
                (SELECT COUNT(*) FROM channels c \
                 JOIN voice_participants p ON p.channel_id = c.id \
                 JOIN guild_members m ON m.guild_id = c.guild_id AND m.account_id = p.account_id \
                 WHERE c.id = $1 AND c.kind = 'voice' AND p.account_id IN ($2, $3)) = 2 \
                OR EXISTS (SELECT 1 FROM dm_channels d \
                           JOIN friends f ON f.a = d.a AND f.b = d.b \
                           WHERE d.channel_id = $1 \
                             AND d.a = LEAST($2, $3) AND d.b = GREATEST($2, $3)))",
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
/// presence stamped.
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

    crate::ws::stamp_presence(&state.redis, briefs.iter_mut()).await;
    Ok(briefs)
}

/// Read the current participants of `channel_id`, publish them to the channel
/// topic (or to account `to` alone) and return them. Read and publish happen
/// under the channel's lock, so snapshots go out in the order they were taken
/// and the last one a client receives is the current one.
///
/// The publish is best-effort: online subscribers rely on it, but a Redis
/// hiccup degrades to the next snapshot, never a failed request. A channel
/// deleted in the meantime has no participants and nobody to tell.
async fn publish_snapshot(
    state: &AppState,
    channel_id: i64,
    to: Option<i64>,
) -> ApiResult<Vec<AccountBrief>> {
    let mut tx = state.pg.begin().await?;
    // Snapshots for single accounts need no order among themselves, only
    // towards the channel-wide ones.
    let lock = match to {
        None => "SELECT id FROM channels WHERE id = $1 FOR NO KEY UPDATE",
        Some(_) => "SELECT id FROM channels WHERE id = $1 FOR SHARE",
    };
    let exists: Option<i64> = sqlx::query_scalar(lock)
        .bind(channel_id)
        .fetch_optional(&mut *tx)
        .await?;
    if exists.is_none() {
        return Ok(Vec::new());
    }
    let briefs = participants(state, channel_id, &mut *tx).await?;
    let body = WsServerBody::VoiceState {
        channel_id,
        participants: briefs.clone(),
    };
    let published = match to {
        None => events::publish_to_channel(&state.redis_events, channel_id, body).await,
        Some(account_id) => events::publish_to_account(&state.redis_events, account_id, body).await,
    };
    if let Err(e) = published {
        tracing::warn!(channel_id, "voice state publish failed: {e}");
    }
    tx.commit().await?;
    Ok(briefs)
}

/// [`publish_snapshot`] after a change that already happened and won't fail
/// over it.
pub(crate) async fn publish_channel_snapshot(state: &AppState, channel_id: i64) {
    if let Err(e) = publish_snapshot(state, channel_id, None).await {
        tracing::warn!(channel_id, "voice snapshot failed: {}", e.message);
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
