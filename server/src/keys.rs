//! Key material endpoints: identity-key upload, one-time-key pooling, and
//! single-claim key fetch for Olm session bootstrap.
//!
//! One-time keys belong to the identity key they were generated under. The
//! two are only ever changed under the account's row lock, so a pool never
//! holds keys of two identities.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::Engine as _;
use bysyc_common::protocol::{ClaimedKeys, OtkCountResponse, UploadOtkRequest};
use serde::Deserialize;

use crate::db::AppState;
use crate::error::{ApiError, ApiResult};
use crate::session::{self, Authed, Session};

/// Max one-time keys accepted per upload call.
const MAX_OTKS_PER_UPLOAD: usize = 50;
/// Max unclaimed one-time keys held per account.
const MAX_POOLED_OTKS: i64 = 200;
/// Max length of a one-time key's id.
const MAX_KEY_ID_BYTES: usize = 64;
/// One-time keys one account may take from one peer's pool per window.
const MAX_CLAIMS_PER_PEER: i64 = 5;
const CLAIM_WINDOW_SECS: u64 = 60 * 60;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/keys/identity", put(put_identity))
        .route("/keys/otk", post(upload_otk).get(count_otk))
        .route("/keys/{account_id}", get(claim_keys))
}

#[derive(Deserialize)]
struct PutIdentityRequest {
    identity_key: String,
}

/// `key` must be the base64 (padded or not) of a 32-byte Curve25519 public
/// key.
pub(crate) fn check_key(key: &str) -> ApiResult<()> {
    let decoded =
        base64::engine::general_purpose::STANDARD_NO_PAD.decode(key.trim_end_matches('='));
    if key.len() <= 44 && decoded.is_ok_and(|bytes| bytes.len() == 32) {
        Ok(())
    } else {
        Err(ApiError::invalid("key must be 32 bytes in base64"))
    }
}

/// A new identity key takes the old one's one-time keys with it: nobody can
/// use them any more, and a peer that claimed one would build a session the
/// account cannot open. Re-uploading the current key changes nothing.
///
/// Like [`upload_otk`], refused to a device that has since been replaced: the
/// session is checked under the account's lock, so a newer device's key is
/// never overwritten by the older one's.
async fn put_identity(
    State(state): State<AppState>,
    session: Session,
    Json(req): Json<PutIdentityRequest>,
) -> ApiResult<StatusCode> {
    let me = session.account_id;
    check_key(&req.identity_key)?;
    let mut tx = state.pg.begin().await?;
    lock_account(&mut tx, me).await?;
    session::validate_id(&state.redis, &session.id).await?;
    let changed = sqlx::query(
        "UPDATE accounts SET identity_key = $1 \
         WHERE id = $2 AND identity_key IS DISTINCT FROM $1",
    )
    .bind(&req.identity_key)
    .bind(me)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if changed > 0 {
        sqlx::query("DELETE FROM one_time_keys WHERE account_id = $1")
            .bind(me)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    // The cached AccountInfo (see session::create / /auth/me) holds the OLD
    // identity key; re-fetch and refresh so /auth/me serves the new key
    // without a Postgres fallback. Best-effort: a Redis hiccup just means
    // the next /me misses the cache, reads Postgres, and re-caches.
    if let Some(info) = crate::auth::fetch_account_info(&state.pg, me).await?
        && let Err(e) = crate::session::cache_account_info(&state.redis, me, &info).await
    {
        tracing::warn!(me, "identity-key upload cache refresh failed: {e}");
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Serialize changes to what `account_id` owns until the transaction ends.
pub(crate) async fn lock_account(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    account_id: i64,
) -> sqlx::Result<()> {
    sqlx::query("SELECT 1 FROM accounts WHERE id = $1 FOR NO KEY UPDATE")
        .bind(account_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// `GET /keys/otk` — how many of the caller's one-time keys are unclaimed.
async fn count_otk(
    State(state): State<AppState>,
    Authed(me): Authed,
) -> ApiResult<Json<OtkCountResponse>> {
    let count = sqlx::query_scalar("SELECT COUNT(*) FROM one_time_keys WHERE account_id = $1")
        .bind(me)
        .fetch_one(&state.pg)
        .await?;
    Ok(Json(OtkCountResponse { count }))
}

async fn upload_otk(
    State(state): State<AppState>,
    session: Session,
    Json(req): Json<UploadOtkRequest>,
) -> ApiResult<StatusCode> {
    let me = session.account_id;
    if req.one_time_keys.len() > MAX_OTKS_PER_UPLOAD {
        return Err(ApiError::invalid(format!(
            "at most {MAX_OTKS_PER_UPLOAD} one-time keys per upload"
        )));
    }
    // Client-side format: a single opaque "key_id:b64pubkey" string.
    // Validate in one pass, deduping repeated key_ids last-wins — a single
    // set-based INSERT ... ON CONFLICT DO UPDATE would reject the whole
    // batch with "cannot affect row a second time".
    let mut pairs: Vec<(&str, &str)> = Vec::with_capacity(req.one_time_keys.len());
    for entry in &req.one_time_keys {
        let Some((key_id, pubkey)) = entry.split_once(':') else {
            return Err(ApiError::invalid(
                "one-time key entries must be formatted 'key_id:b64pubkey'",
            ));
        };
        if key_id.is_empty() || key_id.len() > MAX_KEY_ID_BYTES {
            return Err(ApiError::invalid(format!(
                "one-time key ids must be 1..={MAX_KEY_ID_BYTES} bytes"
            )));
        }
        check_key(pubkey)?;
        match pairs.iter_mut().find(|(k, _)| *k == key_id) {
            Some(slot) => slot.1 = pubkey,
            None => pairs.push((key_id, pubkey)),
        }
    }
    if pairs.is_empty() {
        return Ok(StatusCode::NO_CONTENT);
    }
    let (key_ids, pubkeys): (Vec<&str>, Vec<&str>) = pairs.into_iter().unzip();

    let mut tx = state.pg.begin().await?;
    lock_account(&mut tx, me).await?;
    // A device that has since been replaced by a newer sign-in must not add
    // keys of its own identity to the new device's pool. Checked under the
    // lock: a sign-in after this point can only change the identity once we
    // commit, and that removes these keys again.
    session::validate_id(&state.redis, &session.id).await?;
    sqlx::query(
        "INSERT INTO one_time_keys (account_id, key_id, pubkey) \
         SELECT $1, k, p FROM unnest($2::text[], $3::text[]) AS t(k, p) \
         ON CONFLICT (account_id, key_id) DO UPDATE SET pubkey = EXCLUDED.pubkey",
    )
    .bind(me)
    .bind(&key_ids)
    .bind(&pubkeys)
    .execute(&mut *tx)
    .await?;
    let pooled: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM one_time_keys WHERE account_id = $1")
            .bind(me)
            .fetch_one(&mut *tx)
            .await?;
    if pooled > MAX_POOLED_OTKS {
        return Err(ApiError::invalid(format!(
            "one-time key pool is full (at most {MAX_POOLED_OTKS})"
        )));
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Identity key plus one atomically-claimed OTK (deleted as it is returned, so
/// each key is handed out at most once), for a Friend or guild co-member.
///
/// An empty peer OTK pool is not an error: `one_time_key` comes back `None`
/// and the client proceeds without a one-time key. The same goes for a caller
/// that used up its allowance for this peer ([`MAX_CLAIMS_PER_PEER`]): one
/// key is enough to start a session, so nobody needs a whole pool, and a
/// caller that already has a session keeps working.
async fn claim_keys(
    State(state): State<AppState>,
    Authed(me): Authed,
    Path(account_id): Path<i64>,
) -> ApiResult<Json<ClaimedKeys>> {
    if !crate::friends::related(&state.pg, me, account_id).await? {
        return Err(ApiError::forbidden(
            "keys are available to friends and guild co-members only",
        ));
    }
    let may_claim = within_claim_allowance(&state, me, account_id).await?;

    // One statement, one snapshot: the key claimed belongs to the identity
    // returned with it. SKIP LOCKED so simultaneous claims take different
    // keys instead of racing for the same one.
    let row: Option<(Option<String>, Option<String>)> = sqlx::query_as(
        "WITH claimed AS ( \
             DELETE FROM one_time_keys \
             WHERE account_id = $1 AND key_id = ( \
                 SELECT key_id FROM one_time_keys WHERE account_id = $1 AND $2 \
                 LIMIT 1 FOR UPDATE SKIP LOCKED) \
             RETURNING key_id || ':' || pubkey AS otk) \
         SELECT identity_key, (SELECT otk FROM claimed) FROM accounts WHERE id = $1",
    )
    .bind(account_id)
    .bind(may_claim)
    .fetch_optional(&state.pg)
    .await?;
    let (identity_key, one_time_key) = row.ok_or_else(|| ApiError::not_found("no such account"))?;

    Ok(Json(ClaimedKeys {
        identity_key: identity_key.ok_or_else(|| ApiError::invalid("peer has no identity key"))?,
        one_time_key,
    }))
}

/// Count one claim by `me` against `peer`'s pool; false once the allowance
/// for this window is spent. In Redis, so it holds across processes.
async fn within_claim_allowance(state: &AppState, me: i64, peer: i64) -> ApiResult<bool> {
    let key = format!("otkclaims:{me}:{peer}");
    let (claims,): (i64,) = redis::pipe()
        .atomic()
        .cmd("INCR")
        .arg(&key)
        .cmd("EXPIRE")
        .arg(&key)
        .arg(CLAIM_WINDOW_SECS)
        .arg("NX")
        .ignore()
        .query_async(&mut state.redis.clone())
        .await?;
    Ok(claims <= MAX_CLAIMS_PER_PEER)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_32_bytes_of_base64() {
        let encode = |n: usize| base64::engine::general_purpose::STANDARD.encode(vec![0xfbu8; n]);
        assert!(check_key(&encode(32)).is_ok());
        assert!(check_key(encode(32).trim_end_matches('=')).is_ok());
        assert!(check_key(&encode(31)).is_err());
        assert!(check_key(&encode(33)).is_err());
        assert!(check_key(&format!("{}====", encode(32))).is_err());
        assert!(check_key("").is_err());
        assert!(check_key("not base64").is_err());
    }
}
