//! Auth endpoints: invite-gated registration, login, logout, and "me".
//!
//! Sessions and the [`Authed`] extractor live in [`crate::session`].

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bysyc_common::protocol::{
    AccountInfo, ErrorCode, LoginRequest, RegisterRequest, TokenResponse,
};

use crate::db::{self, AppState};
use crate::error::{ApiError, ApiResult};
use crate::passwd;
use crate::rate_limit::{self, AuthLimits};
use crate::session::{self, Authed, Session};

/// Body cap on register and login: bounds what gets parsed and hashed for a
/// caller nobody has authenticated yet.
const MAX_AUTH_BODY_BYTES: usize = 16 * 1024;
/// Password length accepted at registration. Sign-in has no minimum, so
/// Accounts that predate it keep working.
const PASSWORD_CHARS: std::ops::RangeInclusive<usize> = 8..=1024;

pub fn router(limits: Arc<AuthLimits>) -> Router<AppState> {
    passwd::warm_up();
    // The layers only cover routes added before them (register/login);
    // logout and me are appended afterwards and stay unthrottled.
    Router::new()
        .route("/auth/register", post(register))
        .route("/auth/login", post(login))
        .route_layer(DefaultBodyLimit::max(MAX_AUTH_BODY_BYTES))
        .route_layer(from_fn_with_state(limits, rate_limit_middleware))
        .route("/auth/logout", post(logout))
        .route("/auth/me", get(me))
        .route("/auth/invites", post(create_invite))
}

/// Who is calling an unauthenticated route, as established by
/// [`rate_limit_middleware`].
#[derive(Clone)]
struct Caller {
    limits: Arc<AuthLimits>,
    ip: Option<IpAddr>,
}

/// Per-address throttle on the login/register routes. No address at all means
/// allow, so serving without connect-info in local dev isn't broken.
async fn rate_limit_middleware(
    State(limits): State<Arc<AuthLimits>>,
    mut req: Request,
    next: Next,
) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let ip = client_ip(req.headers(), peer, limits.trusted_proxy_hops);
    if ip.is_some_and(|ip| !limits.allow_address(ip)) {
        return too_many_attempts().into_response();
    }
    req.extensions_mut().insert(Caller { limits, ip });
    next.run(req).await
}

fn too_many_attempts() -> ApiError {
    ApiError::rate_limited("too many attempts, try again in a minute")
}

/// The client's address. `hops` is the number of trusted reverse proxies in
/// front of this server; each appends the address it was called from to
/// `X-Forwarded-For`, so the client is the `hops`-th entry from the right (1 =
/// one proxy, the last entry). Everything further left came with the request
/// and is not evidence of anything. Without proxies the header is ignored.
///
/// Repeated header lines are one list, in order. A list too short for `hops`,
/// or an entry that is no address, falls back to the direct peer.
fn client_ip(headers: &HeaderMap, peer: Option<IpAddr>, hops: usize) -> Option<IpAddr> {
    if hops == 0 {
        return peer;
    }
    let entries: Vec<&[u8]> = headers
        .get_all("x-forwarded-for")
        .iter()
        .flat_map(|line| line.as_bytes().split(|&b| b == b','))
        .collect();
    entries
        .len()
        .checked_sub(hops)
        .and_then(|idx| std::str::from_utf8(entries[idx]).ok())
        .and_then(|entry| entry.trim().parse().ok())
        .or(peer)
}

/// (id, username, identity_key, created_at_ms, is_admin)
type AccountRow = (i64, String, Option<String>, i64, bool);

fn account_info((id, username, identity_key, created_at_ms, is_admin): AccountRow) -> AccountInfo {
    AccountInfo {
        id,
        username,
        identity_key: identity_key.unwrap_or_default(),
        created_at_ms,
        is_admin,
    }
}

/// 3–32 chars of `[a-z0-9_.]`.
fn valid_username(username: &str) -> bool {
    (3..=32).contains(&username.len())
        && username
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.')
}

async fn register(
    State(state): State<AppState>,
    Extension(caller): Extension<Caller>,
    Json(req): Json<RegisterRequest>,
) -> ApiResult<Json<TokenResponse>> {
    if !valid_username(&req.username) {
        return Err(ApiError::invalid(
            "username must be 3-32 characters of a-z, 0-9, '_' or '.'",
        ));
    }

    if !PASSWORD_CHARS.contains(&req.password.chars().count()) {
        return Err(ApiError::invalid(format!(
            "password must be {}-{} characters",
            PASSWORD_CHARS.start(),
            PASSWORD_CHARS.end()
        )));
    }
    crate::keys::check_key(&req.identity_key)?;

    // Hash before opening the transaction: argon2 is slow and must not hold
    // the locks below.
    let password_hash = passwd::hash(req.password).await?;

    let mut tx = state.pg.begin().await?;

    // One registration at a time, so the username check and the "am I the
    // first account" count below are authoritative whichever invite codes are
    // in play; released automatically at commit/rollback.
    sqlx::query(db::REGISTRATION_LOCK).execute(&mut *tx).await?;

    // Lock the invite row so concurrent redemptions of the same code
    // serialize, and validate it exists and is unused.
    let invite: Option<(Option<i64>,)> =
        sqlx::query_as("SELECT used_by FROM registration_invites WHERE code = $1 FOR UPDATE")
            .bind(&req.invite_code)
            .fetch_optional(&mut *tx)
            .await?;
    match invite {
        None => {
            return Err(ApiError::bad(
                ErrorCode::InvalidInvite,
                "unknown registration invite code",
            ));
        }
        Some((Some(_),)) => {
            return Err(ApiError::bad(
                ErrorCode::InvalidInvite,
                "registration invite already used",
            ));
        }
        Some((None,)) => {}
    }

    let taken: Option<i64> = sqlx::query_scalar("SELECT id FROM accounts WHERE username = $1")
        .bind(&req.username)
        .fetch_optional(&mut *tx)
        .await?;
    if taken.is_some() {
        return Err(ApiError::bad(
            ErrorCode::UsernameTaken,
            "username is already taken",
        ));
    }

    // First account to register becomes the Instance's single admin. The
    // registration lock above lets exactly one registration observe
    // count == 0.
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts")
        .fetch_one(&mut *tx)
        .await?;
    let is_admin = count == 0;

    let row: AccountRow = sqlx::query_as(
        "INSERT INTO accounts (username, password_hash, identity_key, is_admin) \
         VALUES ($1, $2, $3, $4) \
         RETURNING id, username, identity_key, \
                   (EXTRACT(EPOCH FROM created_at) * 1000)::bigint, is_admin",
    )
    .bind(&req.username)
    .bind(&password_hash)
    .bind(&req.identity_key)
    .bind(is_admin)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query("UPDATE registration_invites SET used_by = $1, used_at = now() WHERE code = $2")
        .bind(row.0)
        .bind(&req.invite_code)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;
    tracing::info!(
        account_id = row.0,
        username = %req.username,
        admin = is_admin,
        "account registered"
    );

    let info = account_info(row);
    rate_limit::remember(&state.redis, &info.username, caller.ip).await?;
    let token = session::create(&state.redis, info.id, &info).await?;
    Ok(Json(TokenResponse {
        token,
        account: info,
    }))
}

async fn login(
    State(state): State<AppState>,
    Extension(caller): Extension<Caller>,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Json<TokenResponse>> {
    // Unknown user and wrong password are indistinguishable: same answer,
    // same work, same per-username budget. No account has a name outside the
    // registration rules, so those need none of it.
    let invalid = || ApiError::unauthorized("invalid credentials");
    if !valid_username(&req.username) {
        return Err(invalid());
    }
    let known = rate_limit::is_known(&state.redis, &req.username, caller.ip).await?;
    if !known && !caller.limits.allow_login(&req.username, caller.ip) {
        return Err(too_many_attempts());
    }
    let row: Option<(i64, String, String, Option<String>, i64, bool)> = sqlx::query_as(
        "SELECT id, username, password_hash, identity_key, \
                (EXTRACT(EPOCH FROM created_at) * 1000)::bigint, is_admin \
         FROM accounts WHERE username = $1",
    )
    .bind(&req.username)
    .fetch_optional(&state.pg)
    .await?;
    let stored_hash = row.as_ref().map(|r| r.2.clone());
    let verified = passwd::verify(req.password, stored_hash).await?;
    let Some((id, username, _, identity_key, created_at_ms, is_admin)) = row else {
        tracing::info!("login failed: unknown account");
        return Err(invalid());
    };
    if !verified {
        tracing::info!(account_id = id, "login failed: wrong password");
        return Err(invalid());
    }
    rate_limit::remember(&state.redis, &username, caller.ip).await?;

    tracing::info!(account_id = id, "login ok");
    let info = AccountInfo {
        id,
        username,
        identity_key: identity_key.unwrap_or_default(),
        created_at_ms,
        is_admin,
    };
    let token = session::create(&state.redis, info.id, &info).await?;
    Ok(Json(TokenResponse {
        token,
        account: info,
    }))
}

async fn logout(State(state): State<AppState>, session: Session) -> ApiResult<StatusCode> {
    session::delete(&state.redis, session.account_id, &session.id).await?;
    tracing::info!(account_id = session.account_id, "logout");
    Ok(StatusCode::NO_CONTENT)
}

/// Fetch the caller's [`AccountInfo`] from Postgres. Shared by [`me`] (the
/// cache-miss read-through path) and `keys::put_identity` (cache refresh
/// after an identity-key upload). `None` means the account no longer exists.
pub(crate) async fn fetch_account_info(
    pg: &sqlx::PgPool,
    account_id: i64,
) -> Result<Option<AccountInfo>, ApiError> {
    let row: Option<AccountRow> = sqlx::query_as(
        "SELECT id, username, identity_key, \
                  (EXTRACT(EPOCH FROM created_at) * 1000)::bigint, is_admin \
         FROM accounts WHERE id = $1",
    )
    .bind(account_id)
    .fetch_optional(pg)
    .await?;
    Ok(row.map(account_info))
}

async fn me(State(state): State<AppState>, Authed(me): Authed) -> ApiResult<Json<AccountInfo>> {
    // Hot path: the AccountInfo was cached alongside the session at login
    // (or by a prior read-through); serve it from Redis without a Postgres
    // hit, so /auth/me resolves at the same cost as the session lookup that
    // Authed already did.
    if let Some(info) = session::account_info(&state.redis, me).await? {
        return Ok(Json(info));
    }
    // Cache miss: read Postgres and re-cache so the next /me is hot again.
    let Some(info) = fetch_account_info(&state.pg, me).await? else {
        return Err(ApiError::unauthorized("account no longer exists"));
    };
    // Best-effort re-cache: a Redis hiccup just means the next /me falls
    // through to Postgres again, not a request failure.
    if let Err(e) = session::cache_account_info(&state.redis, me, &info).await {
        tracing::warn!(me, "account info cache re-fill failed: {e}");
    }
    Ok(Json(info))
}

/// `POST /auth/invites` — admin-only: mint a fresh registration invite code.
/// Non-admins (or a stale session whose account was deleted) get 403.
async fn create_invite(
    State(state): State<AppState>,
    Authed(me): Authed,
) -> ApiResult<Json<serde_json::Value>> {
    let is_admin: Option<bool> = sqlx::query_scalar("SELECT is_admin FROM accounts WHERE id = $1")
        .bind(me)
        .fetch_optional(&state.pg)
        .await?;
    if is_admin != Some(true) {
        return Err(ApiError::forbidden("admin only"));
    }
    let code = crate::db::new_invite_code();
    sqlx::query("INSERT INTO registration_invites(code) VALUES ($1)")
        .bind(&code)
        .execute(&state.pg)
        .await?;
    Ok(Json(serde_json::json!({ "code": code })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(lines: &[&[u8]]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for line in lines {
            map.append(
                "x-forwarded-for",
                axum::http::HeaderValue::from_bytes(line).expect("header value"),
            );
        }
        map
    }

    #[test]
    fn client_is_the_nth_forwarded_entry_from_the_right() {
        let peer: IpAddr = "127.0.0.1".parse().expect("ip");
        let resolve = |lines: &[&[u8]], hops| {
            client_ip(&headers(lines), Some(peer), hops)
                .expect("ip")
                .to_string()
        };

        // No trusted proxy: the header is just a claim.
        assert_eq!(resolve(&[b"203.0.113.9"], 0), "127.0.0.1");
        // One proxy: the entry it appended, not what the client sent along.
        assert_eq!(resolve(&[b"203.0.113.9"], 1), "203.0.113.9");
        assert_eq!(resolve(&[b"1.1.1.1, 203.0.113.9"], 1), "203.0.113.9");
        // Two proxies: the outer one's entry.
        let two = b"1.1.1.1, 203.0.113.9 , 10.0.0.2";
        assert_eq!(resolve(&[two], 2), "203.0.113.9");
        assert_eq!(resolve(&[b"2001:db8::7, 10.0.0.2"], 2), "2001:db8::7");
        // Repeated header lines form one list; undecodable client bytes on
        // the same line don't hide the proxy's entry.
        assert_eq!(resolve(&[b"1.1.1.1", b"203.0.113.9"], 1), "203.0.113.9");
        assert_eq!(resolve(&[b"\xff\xfe, 203.0.113.9"], 1), "203.0.113.9");
        // Too short, absent or unparsable: the direct peer.
        assert_eq!(resolve(&[b"203.0.113.9"], 2), "127.0.0.1");
        assert_eq!(resolve(&[], 1), "127.0.0.1");
        assert_eq!(resolve(&[b"unknown"], 1), "127.0.0.1");
        assert_eq!(resolve(&[b"203.0.113.9"], usize::MAX), "127.0.0.1");
    }
}
