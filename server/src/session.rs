//! Bearer-token sessions in Redis, plus the [`Authed`] request extractor.
//!
//! The extractor lives here (rather than in `auth.rs`) because it *is*
//! session validation: parse `Authorization: Bearer <token>` and resolve it
//! through the session store below. Every authenticated handler in the crate
//! takes `Authed` as an extractor argument.
//!
//! Session format: token = 32 random bytes, hex-encoded (64 chars). Redis
//! only ever sees its SHA-256, the *session id* ([`session_id`]): key
//! `sess:{session id}` holds the account_id, TTL 30 days, sliding — every
//! successful [`validate`] refreshes the TTL back to 30 days. The token is
//! uniformly random, so a plain unsalted hash is enough.
//!
//! One session per account: the per-account pointer `sessacct:{account_id}`
//! holds the account's current session id. [`create`] swaps in the new one
//! and deletes the session it replaced, so a second login on the same account
//! invalidates the first. This is a one-device model (see ADR-0007).
//!
//! Ending a session also publishes [`Control::SessionEnded`], which closes
//! the gateway connections opened with it.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;

use bysyc_common::protocol::AccountInfo;
use sha2::{Digest, Sha256};

use crate::db::AppState;
use crate::error::ApiError;
use crate::events::{Control, control_publish};

/// Session lifetime: 30 days, in seconds.
const SESSION_TTL_SECS: u64 = 30 * 24 * 60 * 60;
/// TTL for the short-lived `AccountInfo` cache under `sessinfo:{id}` that
/// `/auth/me` reads to skip the Postgres hit on the hot path. Short so an
/// identity-key upload (which refreshes it) and any future account mutation
/// propagate within minutes even if the refresh is missed.
const ACCOUNT_INFO_TTL_SECS: u64 = 5 * 60;

/// The authenticated caller: `Authed(me)` yields the account id.
pub struct Authed(pub i64);

impl FromRequestParts<AppState> for Authed {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let session = Session::from_request_parts(parts, state).await?;
        Ok(Authed(session.account_id))
    }
}

/// The caller's session, for the handlers that act on the session itself.
/// Everything else takes [`Authed`].
pub struct Session {
    pub account_id: i64,
    /// The stored session id (see [`session_id`]).
    pub id: String,
}

impl FromRequestParts<AppState> for Session {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = bearer_token(parts.headers.get(axum::http::header::AUTHORIZATION))?;
        let id = session_id(&token);
        let account_id = validate_id(&state.redis, &id).await?;
        Ok(Session { account_id, id })
    }
}

/// What the server stores for a token: its SHA-256, hex-encoded.
pub fn session_id(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Pull the raw token out of an `Authorization` header value.
pub(crate) fn bearer_token(value: Option<&axum::http::HeaderValue>) -> Result<String, ApiError> {
    let raw = value
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("missing Authorization header"))?;
    let token = raw
        .strip_prefix("Bearer ")
        .ok_or_else(|| ApiError::unauthorized("expected 'Authorization: Bearer <token>'"))?;
    if token.is_empty() {
        return Err(ApiError::unauthorized("empty bearer token"));
    }
    Ok(token.to_owned())
}

/// Mint a session token for `account_id` and store it with a 30-day TTL.
///
/// Also caches `account_info` (as JSON) under `sessinfo:{account_id}` with a
/// short TTL so [`account_info`] (and thus `/auth/me`) can serve the hot path
/// from Redis without a Postgres hit. The cache is refreshed on identity-key
/// upload (see `crate::keys::put_identity`); the short TTL bounds staleness if
/// a refresh is missed.
///
/// One session per account: `sessacct:{account_id}` is repointed at the new
/// session and the one it pointed to before is deleted. A second login on
/// the same account thus invalidates the first session — its token returns
/// 401 on [`validate`] and its gateway connection is closed.
pub async fn create(
    redis: &redis::aio::ConnectionManager,
    account_id: i64,
    account_info: &AccountInfo,
) -> Result<String, ApiError> {
    // 32 random bytes hex-encoded (64 chars). `hex::encode` preallocates the
    // 64-byte String in one shot; the old `format!("{b:02x}")` allocated a
    // String per byte before collecting.
    let token = hex::encode(rand::random::<[u8; 32]>());
    let id = session_id(&token);
    let info_json = serde_json::to_string(account_info)
        .map_err(|e| ApiError::internal(format!("account info serialize failed: {e}")))?;

    // One transaction, so concurrent logins serialize: SET .. GET swaps the
    // pointer and returns the session it replaced, and that session was
    // necessarily written before the swap — so deleting it below always finds
    // it, and exactly one login survives.
    //
    // The pointer has no TTL on purpose. `validate` slides `sess:{id}` but
    // not the pointer, so an expiring pointer would vanish after 30 days under
    // a session still in use, and the next login would leave both live.
    let mut conn = redis.clone();
    let (prior,): (Option<String>,) = redis::Pipeline::new()
        .atomic()
        .cmd("SET")
        .arg(format!("sess:{id}"))
        .arg(account_id.to_string())
        .arg("EX")
        .arg(SESSION_TTL_SECS)
        .ignore()
        .cmd("SET")
        .arg(format!("sessinfo:{account_id}"))
        .arg(info_json)
        .arg("EX")
        .arg(ACCOUNT_INFO_TTL_SECS)
        .ignore()
        .cmd("SET")
        .arg(format!("sessacct:{account_id}"))
        .arg(&id)
        .arg("GET")
        .query_async(&mut conn)
        .await?;
    if let Some(prior) = prior {
        delete(redis, account_id, &prior).await?;
    }
    Ok(token)
}

/// Read the cached `AccountInfo` for `account_id`, if present. `/auth/me`
/// uses this to skip the Postgres hit on the hot path; a miss (cache empty,
/// expired, or corrupt) falls through to a Postgres fetch that re-caches
/// via [`cache_account_info`]. Returns `Ok(None)` for a corrupt record so
/// the caller degrades to the Postgres fallback rather than erroring the
/// request.
pub async fn account_info(
    redis: &redis::aio::ConnectionManager,
    account_id: i64,
) -> Result<Option<AccountInfo>, ApiError> {
    let mut conn = redis.clone();
    let json: Option<String> = redis::cmd("GET")
        .arg(format!("sessinfo:{account_id}"))
        .query_async(&mut conn)
        .await?;
    match json {
        Some(s) => match serde_json::from_str::<AccountInfo>(&s) {
            Ok(info) => Ok(Some(info)),
            Err(e) => {
                tracing::warn!(account_id, "corrupt sessinfo cache, ignoring: {e}");
                Ok(None)
            }
        },
        None => Ok(None),
    }
}

/// Write (or refresh) the cached `AccountInfo` for `account_id`. Called by
/// [`create`] on session creation, by `/auth/me` on a cache miss (read-
/// through), and by `keys::put_identity` after the identity key changes.
pub async fn cache_account_info(
    redis: &redis::aio::ConnectionManager,
    account_id: i64,
    info: &AccountInfo,
) -> Result<(), ApiError> {
    let info_json = serde_json::to_string(info)
        .map_err(|e| ApiError::internal(format!("account info serialize failed: {e}")))?;
    let mut conn = redis.clone();
    redis::cmd("SET")
        .arg(format!("sessinfo:{account_id}"))
        .arg(info_json)
        .arg("EX")
        .arg(ACCOUNT_INFO_TTL_SECS)
        .query_async::<()>(&mut conn)
        .await?;
    Ok(())
}

/// Resolve a token to its account id, refreshing the sliding TTL.
///
/// Returns `unauthorized` when the token is unknown or expired.
pub async fn validate(redis: &redis::aio::ConnectionManager, token: &str) -> Result<i64, ApiError> {
    validate_id(redis, &session_id(token)).await
}

/// [`validate`] for a caller that holds the session id rather than the token.
pub async fn validate_id(redis: &redis::aio::ConnectionManager, id: &str) -> Result<i64, ApiError> {
    let key = format!("sess:{id}");
    let mut conn = redis.clone();
    // GETEX fetches and slides the TTL in one round trip; a missing key
    // yields None without creating anything.
    let account_id: Option<String> = redis::cmd("GETEX")
        .arg(&key)
        .arg("EX")
        .arg(SESSION_TTL_SECS)
        .query_async(&mut conn)
        .await?;
    let Some(account_id) = account_id else {
        return Err(ApiError::unauthorized("invalid or expired session token"));
    };
    let account_id: i64 = account_id
        .parse()
        .map_err(|_| ApiError::internal("corrupt session record"))?;
    Ok(account_id)
}

/// End a session (logout, or replaced by a newer sign-in) and tell the
/// gateway to close its connections. Idempotent: an unknown id is fine.
pub async fn delete(
    redis: &redis::aio::ConnectionManager,
    account_id: i64,
    id: &str,
) -> Result<(), ApiError> {
    let ended = Control::SessionEnded {
        session: id.to_owned(),
    };
    let (topic, payload) = control_publish(account_id, &ended);
    let mut conn = redis.clone();
    redis::Pipeline::new()
        .atomic()
        .cmd("DEL")
        .arg(format!("sess:{id}"))
        .ignore()
        .publish(topic, payload)
        .ignore()
        .query_async::<()>(&mut conn)
        .await?;
    Ok(())
}
