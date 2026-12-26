//! What the gateway notices on its own, without an event telling it: silent
//! connections, and sessions or presence that changed unannounced. Runs with
//! short intervals, hence a test binary of its own.

mod common;

use std::time::Duration;

use bysyc_common::protocol::{CLOSE_SESSION_ENDED, WsClientBody, WsServerBody};
use bysyc_server::{session, ws::Timing};
use common::{GATEWAY_TIMING, Gateway, Harness, account, befriend, guild};

const TICK: Duration = Duration::from_millis(400);
const IDLE: Duration = Duration::from_secs(2);

async fn setup() -> Harness {
    GATEWAY_TIMING.get_or_init(|| Timing {
        tick: TICK,
        idle_timeout: IDLE,
    });
    common::setup().await
}

#[tokio::test]
async fn a_silent_connection_is_closed_and_an_idle_one_is_not() {
    let h = setup().await;
    let silent = account(&h.state, "sl").await;
    let idle = account(&h.state, "id").await;
    befriend(&h.state, silent.id, idle.id).await;
    let g = guild(&h.state, &[silent.id, idle.id]).await;
    let mut watch = Gateway::open(&h, &idle.token).await;
    let mut dead = Gateway::open(&h, &silent.token).await;
    let join = WsClientBody::VoiceJoin {
        channel_id: g.voice,
    };
    dead.send(1, join).await;
    // From here on `dead` is not polled, so it answers no ping. The watcher
    // sends nothing either, but its pongs keep it open well past the limit.
    let mut call_ended = false;
    watch
        .wait_for(|body| match body {
            WsServerBody::VoiceState { participants, .. } => {
                call_ended = participants.is_empty();
                None
            }
            WsServerBody::Presence { online: false, .. } => Some(()),
            _ => None,
        })
        .await;
    assert!(call_ended);
    watch.drain(IDLE * 2).await;
    assert_eq!(dead.closed().await, Some(1001));
}

#[tokio::test]
async fn the_tick_catches_what_no_event_announced() {
    let h = setup().await;
    let mut redis = h.state.redis.clone();

    // The session is gone (expired, or its notice was lost).
    let a = account(&h.state, "ex").await;
    let mut ws = Gateway::open(&h, &a.token).await;
    let key = format!("sess:{}", session::session_id(&a.token));
    let _: () = redis::cmd("DEL")
        .arg(key)
        .query_async(&mut redis)
        .await
        .expect("del");
    assert_eq!(ws.closed().await, Some(CLOSE_SESSION_ENDED));

    // Another connection holds the account.
    let b = account(&h.state, "ot").await;
    let mut ws = Gateway::open(&h, &b.token).await;
    let presence = format!("presence:{}", b.id);
    let _: () = redis::cmd("SET")
        .arg(&presence)
        .arg("another connection")
        .query_async(&mut redis)
        .await
        .expect("set");
    assert_eq!(ws.closed().await, Some(1000));
    tokio::time::sleep(TICK).await;
    let holder: Option<String> = redis::cmd("GET")
        .arg(&presence)
        .query_async(&mut redis)
        .await
        .expect("get");
    assert_eq!(holder.as_deref(), Some("another connection"));

    // Lost presence comes back while connected.
    let c = account(&h.state, "bk").await;
    let mut ws = Gateway::open(&h, &c.token).await;
    let presence = format!("presence:{}", c.id);
    let _: () = redis::cmd("DEL")
        .arg(&presence)
        .query_async(&mut redis)
        .await
        .expect("del");
    ws.drain(TICK * 3).await;
    let back: bool = redis::cmd("EXISTS")
        .arg(&presence)
        .query_async(&mut redis)
        .await
        .expect("exists");
    assert!(back);
}
