//! Composition root: merges every module's router into one stateful router.
//! Owned by the orchestrator; new endpoints are registered inside their own
//! module files, not here.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;

use crate::db::AppState;
use crate::rate_limit::AuthLimits;

/// How long `/readyz` waits for each dependency.
const READY_TIMEOUT: Duration = Duration::from_secs(2);

/// The production router, with the auth limits taken from the environment.
pub fn router(state: AppState) -> axum::Router {
    router_with(state, AuthLimits::from_env())
}

pub fn router_with(state: AppState, auth_limits: AuthLimits) -> axum::Router {
    // axum caps request bodies at 2 MB by default, which silently rejects
    // the configured attachment ceiling (ATTACHMENT_MAX_MB) before the
    // handler runs. Raise the cap only on the attachments router — every
    // other endpoint keeps the small default.
    let attachment_body_limit =
        axum::extract::DefaultBodyLimit::max(state.config.attachment_max_bytes as usize);
    axum::Router::new()
        .merge(crate::auth::router(Arc::new(auth_limits)))
        .merge(crate::friends::router())
        .merge(crate::keys::router())
        .merge(crate::guilds::router())
        .merge(crate::attachments::router().layer(attachment_body_limit))
        .merge(crate::messages::router())
        .merge(crate::mailbox::router())
        .merge(crate::voice::router())
        .merge(crate::ws::router())
        .layer(axum::middleware::from_fn(
            crate::background::run_to_completion,
        ))
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(readyz))
        .with_state(state)
}

/// `GET /readyz`: whether this instance can serve, i.e. Postgres and Redis
/// answer. `/healthz` stays the liveness check that touches neither. Which
/// dependency failed goes to the log, not to the (unauthenticated) caller.
async fn readyz(State(state): State<AppState>) -> (StatusCode, &'static str) {
    let postgres = async {
        sqlx::query("SELECT 1")
            .execute(&state.pg)
            .await
            .map(drop)
            .map_err(|e| e.to_string())
    };
    let redis = async {
        redis::cmd("PING")
            .query_async::<()>(&mut state.redis.clone())
            .await
            .map_err(|e| e.to_string())
    };
    let (postgres, redis) = tokio::join!(
        tokio::time::timeout(READY_TIMEOUT, postgres),
        tokio::time::timeout(READY_TIMEOUT, redis),
    );
    let mut ready = true;
    for (name, outcome) in [("postgres", postgres), ("redis", redis)] {
        if let Err(e) = outcome.unwrap_or_else(|_| Err("timed out".into())) {
            tracing::warn!("not ready: {name}: {e}");
            ready = false;
        }
    }
    if ready {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready")
    }
}
