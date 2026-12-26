//! Work that is not tied to one request: periodic cleanup, and requests that
//! outlive their caller. Every server process runs the periodic jobs; they are
//! written to share the database with each other.

use std::time::Duration;

use axum::extract::Request;
use axum::http::Method;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::db::AppState;
use crate::error::ApiError;

/// How often old unclaimed attachments are looked for.
const ATTACHMENT_SWEEP_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Start the periodic jobs. Each runs once right away, which clears up after
/// a process that ended without doing so itself.
pub fn start(state: &AppState) {
    let attachments = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(ATTACHMENT_SWEEP_INTERVAL);
        loop {
            tick.tick().await;
            if let Err(e) = crate::attachments::remove_unclaimed(&attachments).await {
                tracing::warn!("removing unclaimed attachments failed: {}", e.message);
            }
        }
    });
}

/// Middleware: a request that changes something runs to its end even if the
/// caller hangs up, so a change is never stored without being announced.
pub(crate) async fn run_to_completion(req: Request, next: Next) -> Response {
    if req.method() == Method::GET {
        return next.run(req).await;
    }
    tokio::spawn(next.run(req)).await.unwrap_or_else(|e| {
        tracing::error!("request handler failed: {e}");
        ApiError::internal("internal error").into_response()
    })
}
