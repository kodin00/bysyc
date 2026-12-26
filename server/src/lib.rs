pub mod attachments;
pub mod auth;
pub mod background;
pub mod config;
pub mod db;
pub mod error;
pub mod events;
pub mod friends;
pub mod guilds;
pub mod keys;
pub mod mailbox;
pub mod messages;
pub mod passwd;
pub mod rate_limit;
pub mod routes;
pub mod s3;
pub mod session;
pub mod voice;
pub mod ws;

use std::time::Duration;

pub use config::Config;
pub use db::{AppState, bootstrap, connect_pool, make_invite, migrate};
pub use rate_limit::AuthLimits;
pub use routes::{router, router_with};

/// How long a stopping server waits for requests and connections to finish.
/// Below the 10 seconds `docker stop` allows before it kills.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(8);

/// Serve until `stop` resolves, then shut down in order: accept nothing new,
/// let running requests finish, close every gateway connection and undo what
/// it had set up.
pub async fn serve(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    stop: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let (stopping, stopped) = tokio::sync::oneshot::channel();
    // into_make_service_with_connect_info injects the peer's SocketAddr into
    // request extensions, so the auth rate-limiter (rate_limit.rs) can key on
    // the real client IP even without a reverse proxy setting X-Forwarded-For.
    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        stop.await;
        let _ = stopping.send(());
    });
    let mut server = std::pin::pin!(server.into_future());
    // The HTTP side may be done the moment it is asked to stop: gateway
    // connections do not count as requests, so they are closed either way.
    let ended = tokio::select! {
        ended = &mut server => Some(ended),
        _ = stopped => None,
    };
    tracing::info!("shutting down");
    let server = async {
        match ended {
            Some(ended) => ended,
            None => server.await,
        }
    };
    let finished = async { tokio::join!(server, ws::close_all()).0 };
    match tokio::time::timeout(SHUTDOWN_TIMEOUT, finished).await {
        Ok(ended) => ended?,
        Err(_) => tracing::warn!("not everything finished within {SHUTDOWN_TIMEOUT:?}"),
    }
    Ok(())
}

pub async fn boot(config: &Config) -> anyhow::Result<db::AppState> {
    let pg = db::connect_pool(&config.database_url, config.db_max_connections).await?;
    db::migrate(&pg).await?;
    let redis_client = redis::Client::open(config.redis_url.as_str())?;
    let redis = redis::aio::ConnectionManager::new(redis_client.clone()).await?;
    // Not a clone of `redis` (a manager clone shares one connection): a
    // second manager so event publishes get their own pipe.
    let redis_events = redis::aio::ConnectionManager::new(redis_client).await?;
    let s3 = s3::client(config, &config.s3_endpoint);
    let s3_presign = s3::client(config, &config.s3_public_endpoint);
    Ok(AppState {
        pg,
        redis,
        redis_events,
        s3,
        s3_presign,
        config: config.clone(),
    })
}
