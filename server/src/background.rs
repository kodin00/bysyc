//! Periodic cleanup. Every server process runs it; the jobs are written to share
//! the database with each other.

use std::time::Duration;

use crate::db::AppState;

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
