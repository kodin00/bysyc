//! Directed encrypted control-message delivery — owned by S4.
//!
//! The mailbox queues 1:1 ciphertext control items (typically Olm messages
//! carrying Megolm session keys — ADR 0001's sender-key bootstrap) for an
//! account that may be offline. Items are delivered as
//! [`WsServerBody::MailboxAppend`] pushes while the recipient is connected
//! and re-drained in the [`WsServerBody::Ready`] snapshot on reconnect;
//! they are deleted only when the client acknowledges them
//! (`WsClientBody::AckMailbox`, handled by the gateway).
//!
//! Only Friends and guild co-members of the recipient may queue items, and
//! only so many: see [`MAX_PER_SENDER`] and [`MAX_PER_RECIPIENT`]. `Ready`
//! carries the first [`PAGE`]; the gateway delivers the rest of a longer
//! backlog as the client acknowledges.
//!
//! # Schema assumptions (S1 owns migrations)
//!
//! - `accounts(id, ...)`
//! - `mailbox(id, recipient_id, sender_id, content, created_at BIGINT
//!   epoch-ms)`

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use sqlx::Row;

use bysyc_common::protocol::{MailboxItem, WsServerBody};

use crate::db::AppState;
use crate::error::{ApiError, ApiResult};
use crate::messages::check_ciphertext;
use crate::session::Authed;

pub fn router() -> axum::Router<AppState> {
    axum::Router::new().route("/mailbox", post(post_mailbox))
}

#[derive(serde::Deserialize)]
struct MailboxSendRequest {
    to: i64,
    content: String,
}

/// Largest item, in characters of base64. An Olm message carrying a Megolm
/// session key is well under 1 KiB.
const MAX_ITEM_CHARS: usize = 16 * 1024;
/// Unacknowledged items one account may have waiting for another.
const MAX_PER_SENDER: i64 = 500;
/// Unacknowledged items waiting for one account in total.
const MAX_PER_RECIPIENT: i64 = 5_000;
/// Items delivered at a time (in `Ready`, and per page after it).
pub(crate) const PAGE: usize = 100;

/// Queue one directed ciphertext item for `recipient_id` and push it to
/// their live connections.
///
/// `content` is taken by value so one buffer serves both the row (written
/// under a borrow) and the pushed [`MailboxItem`] (moved in) — no copy in
/// between.
///
/// The row is committed before the push: if Redis fan-out fails the item
/// still arrives in the recipient's next `Ready` drain, so a publish error
/// is logged, not propagated.
async fn deliver(
    state: &AppState,
    recipient_id: i64,
    sender_id: i64,
    content: String,
) -> ApiResult<()> {
    if !crate::friends::related(&state.pg, sender_id, recipient_id).await? {
        return Err(ApiError::forbidden(
            "recipient is neither a friend nor a guild co-member",
        ));
    }
    let row = sqlx::query(
        "INSERT INTO mailbox (recipient_id, sender_id, content) \
         SELECT $1, $2, $3 \
         WHERE (SELECT COUNT(*) FROM mailbox WHERE recipient_id = $1) < $4 \
           AND (SELECT COUNT(*) FROM mailbox WHERE recipient_id = $1 AND sender_id = $2) < $5 \
         RETURNING id, (EXTRACT(EPOCH FROM created_at) * 1000)::bigint AS created_at_ms",
    )
    .bind(recipient_id)
    .bind(sender_id)
    .bind(content.as_str())
    .bind(MAX_PER_RECIPIENT)
    .bind(MAX_PER_SENDER)
    .fetch_optional(&state.pg)
    .await?
    .ok_or_else(|| ApiError::rate_limited("recipient's mailbox is full"))?;

    let item = MailboxItem {
        id: row.try_get("id")?,
        sender_id,
        content,
        created_at_ms: row.try_get("created_at_ms")?,
    };

    if let Err(e) = crate::events::publish_to_account(
        &state.redis_events,
        recipient_id,
        WsServerBody::MailboxAppend(item),
    )
    .await
    {
        tracing::warn!(recipient_id, "mailbox item stored but push failed: {e}");
    }
    Ok(())
}

/// The next [`PAGE`] items waiting for `me`, oldest first, leaving out the
/// ones in `already_sent`; the flag says whether more remain after them.
pub(crate) async fn next_page(
    pg: &sqlx::PgPool,
    me: i64,
    already_sent: &[i64],
) -> sqlx::Result<(Vec<MailboxItem>, bool)> {
    let rows = sqlx::query(
        "SELECT id, sender_id, content, \
                (EXTRACT(EPOCH FROM created_at) * 1000)::bigint AS created_at_ms \
         FROM mailbox WHERE recipient_id = $1 AND id <> ALL($2) ORDER BY id LIMIT $3",
    )
    .bind(me)
    .bind(already_sent)
    .bind(PAGE as i64 + 1)
    .fetch_all(pg)
    .await?;
    let more = rows.len() > PAGE;
    let items = rows
        .iter()
        .take(PAGE)
        .map(|r| {
            Ok(MailboxItem {
                id: r.try_get("id")?,
                sender_id: r.try_get("sender_id")?,
                content: r.try_get("content")?,
                created_at_ms: r.try_get("created_at_ms")?,
            })
        })
        .collect::<sqlx::Result<_>>()?;
    Ok((items, more))
}

/// POST /mailbox — send one directed ciphertext control item to a Friend or
/// guild co-member. `204` on acceptance.
async fn post_mailbox(
    State(state): State<AppState>,
    auth: Authed,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let me = auth.0;
    let req: MailboxSendRequest = serde_json::from_slice(&body)
        .map_err(|e| ApiError::invalid(format!("malformed request body: {e}")))?;
    if req.content.len() > MAX_ITEM_CHARS {
        return Err(ApiError::invalid(format!(
            "content exceeds {MAX_ITEM_CHARS} characters"
        )));
    }
    check_ciphertext(&req.content)?;

    deliver(&state, req.to, me, req.content).await?;
    Ok(StatusCode::NO_CONTENT)
}
