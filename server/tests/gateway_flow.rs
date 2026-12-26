//! The gateway connection from open to close: the snapshot and what follows
//! it, takeover by a newer connection, the mailbox backlog and the limits on
//! client frames, against testcontainers.

mod common;

use std::time::{Duration, Instant};

use bysyc_common::protocol::{
    CLOSE_SESSION_ENDED, ErrorCode, MailboxItem, MessageDto, MessageKind, WsClientBody,
    WsServerBody,
};
use common::{Account, Gateway, Got, Harness, account, befriend, call, guild, setup, sign_in};
use futures_util::SinkExt;
use serde_json::json;
use tokio_tungstenite::tungstenite::Message;

fn mailbox_id(body: WsServerBody) -> Option<i64> {
    match body {
        WsServerBody::MailboxAppend(item) => Some(item.id),
        _ => None,
    }
}

fn ready_mailbox(gateway: &Gateway) -> &[MailboxItem] {
    match &gateway.ready {
        WsServerBody::Ready { mailbox, .. } => mailbox,
        _ => unreachable!("open() checked it"),
    }
}

async fn online(h: &Harness, id: i64) -> bool {
    redis::cmd("EXISTS")
        .arg(format!("presence:{id}"))
        .query_async(&mut h.state.redis.clone())
        .await
        .expect("exists")
}

async fn in_call(h: &Harness, channel: i64) -> Vec<i64> {
    sqlx::query_scalar("SELECT account_id FROM voice_participants WHERE channel_id = $1")
        .bind(channel)
        .fetch_all(&h.state.pg)
        .await
        .expect("participants")
}

/// Queue `n` items for `to` directly in the table.
async fn fill_mailbox(h: &Harness, from: i64, to: i64, n: i64) {
    sqlx::query(
        "INSERT INTO mailbox(recipient_id, sender_id, content) \
         SELECT $1, $2, 'AAAA' FROM generate_series(1, $3)",
    )
    .bind(to)
    .bind(from)
    .bind(n)
    .execute(&h.state.pg)
    .await
    .expect("fill mailbox");
}

async fn post_mailbox(h: &Harness, from: &Account, to: i64, content: &str) -> u16 {
    let body = json!({"to": to, "content": content});
    let url = format!("{}/mailbox", h.base_url);
    call("POST", url, &from.token, Some(body)).await.0
}

#[tokio::test]
async fn a_newer_connection_keeps_its_state_when_the_old_one_goes() {
    let h = setup().await;
    let a = account(&h.state, "tk").await;
    let watcher = account(&h.state, "tw").await;
    befriend(&h.state, a.id, watcher.id).await;
    let g = guild(&h.state, &[a.id]).await;
    let join = || WsClientBody::VoiceJoin {
        channel_id: g.voice,
    };
    let joined = |body| matches!(body, WsServerBody::VoiceState { .. }).then_some(());
    let mut watch = Gateway::open(&h, &watcher.token).await;

    let mut old = Gateway::open(&h, &a.token).await;
    old.send(1, join()).await;
    old.wait_for(joined).await;
    // The old connection's Call ends with it, not with its cleanup.
    let mut new = Gateway::open(&h, &a.token).await;
    assert_eq!(in_call(&h, g.voice).await, Vec::<i64>::new());
    new.send(1, join()).await;
    new.wait_for(joined).await;

    assert_eq!(old.closed().await, Some(1000), "replaced, still signed in");
    drop(old);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(online(&h, a.id).await);
    assert_eq!(in_call(&h, g.voice).await, [a.id]);
    let presence: Vec<bool> = watch
        .drain(Duration::from_millis(500))
        .await
        .into_iter()
        .filter_map(|body| match body {
            WsServerBody::Presence { online, .. } => Some(online),
            _ => None,
        })
        .collect();
    assert_eq!(presence, [true, true], "never shown as offline");

    new.ws.close(None).await.expect("close");
    let offline = |body| matches!(body, WsServerBody::Presence { online: false, .. }).then_some(());
    watch.wait_for(offline).await;
    assert!(!online(&h, a.id).await);
    assert_eq!(in_call(&h, g.voice).await, Vec::<i64>::new());
}

#[tokio::test]
async fn ending_the_session_closes_the_connection() {
    let h = setup().await;
    let a = account(&h.state, "lo").await;
    let mut ws = Gateway::open(&h, &a.token).await;
    let logout = format!("{}/auth/logout", h.base_url);
    assert_eq!(call("POST", logout, &a.token, None).await.0, 204);
    assert_eq!(ws.closed().await, Some(CLOSE_SESSION_ENDED));

    // A newer sign-in ends the session too, also when its connection is up
    // before the old one has heard.
    let first = sign_in(&h.state, a.id, &a.username).await;
    let mut old = Gateway::open(&h, &first).await;
    let second = sign_in(&h.state, a.id, &a.username).await;
    let mut new = Gateway::open(&h, &second).await;
    assert_eq!(old.closed().await, Some(CLOSE_SESSION_ENDED));
    let quiet = new.drain(Duration::from_millis(500)).await;
    assert!(quiet.is_empty(), "{quiet:?}");
}

/// Items sent while a connection opens arrive on it exactly once, in `Ready`
/// or after it.
#[tokio::test]
async fn nothing_falls_between_ready_and_the_live_events() {
    let h = setup().await;
    let a = account(&h.state, "ra").await;
    let b = account(&h.state, "rb").await;
    befriend(&h.state, a.id, b.id).await;
    for _ in 0..10 {
        let send = async {
            for _ in 0..12 {
                assert_eq!(post_mailbox(&h, &b, a.id, "AAAA").await, 204);
            }
        };
        let (mut ws, ()) = tokio::join!(Gateway::open(&h, &a.token), send);
        let mut got: Vec<i64> = ready_mailbox(&ws).iter().map(|item| item.id).collect();
        while got.len() < 12 {
            got.push(ws.wait_for(mailbox_id).await);
        }
        let stored: Vec<i64> =
            sqlx::query_scalar("SELECT id FROM mailbox WHERE recipient_id = $1 ORDER BY id")
                .bind(a.id)
                .fetch_all(&h.state.pg)
                .await
                .expect("stored");
        assert_eq!(got, stored);
        ws.send(1, WsClientBody::AckMailbox { ids: got }).await;
        // Answered in order, so the ack is done once this comes back.
        ws.send(2, WsClientBody::Typing { channel_id: 0 }).await;
        ws.error_for(2).await;
    }
}

/// A client that stops reading is told to start over instead of silently
/// missing events.
#[tokio::test]
async fn falling_behind_closes_the_connection() {
    let h = setup().await;
    let a = account(&h.state, "slow").await;
    let g = guild(&h.state, &[a.id]).await;
    let mut ws = Gateway::open(&h, &a.token).await;
    let message = |id| {
        WsServerBody::Message(MessageDto {
            id,
            channel_id: g.text,
            sender_id: 0,
            kind: MessageKind::Chat,
            content: "A".repeat(16 * 1024),
            reply_to: None,
            attachment: None,
            created_at_ms: 0,
        })
    };
    for id in 0..4000 {
        bysyc_server::events::publish_to_channel(&h.state.redis_events, g.text, message(id))
            .await
            .expect("publish");
    }
    let mut next = 0;
    let code = loop {
        match ws.next().await {
            Got::Event(WsServerBody::Message(m)) => {
                assert_eq!(m.id, next, "no gap before the close");
                next += 1;
            }
            Got::Event(other) => panic!("unexpected {other:?}"),
            Got::Closed(code) => break code,
        }
    };
    assert_eq!(code, Some(1013));
    assert!(next < 4000);
}

#[tokio::test]
async fn a_long_mailbox_arrives_page_by_page() {
    let h = setup().await;
    let a = account(&h.state, "pa").await;
    let b = account(&h.state, "pb").await;
    befriend(&h.state, a.id, b.id).await;
    fill_mailbox(&h, b.id, a.id, 250).await;
    let mut ws = Gateway::open(&h, &a.token).await;
    let mut seen: Vec<i64> = ready_mailbox(&ws).iter().map(|item| item.id).collect();
    assert_eq!(seen.len(), 100);
    // A live item waits its turn behind the backlog.
    assert_eq!(post_mailbox(&h, &b, a.id, "AAAA").await, 204);
    let early = ws.drain(Duration::from_millis(500)).await;
    assert!(early.is_empty(), "{early:?}");

    ws.send(1, WsClientBody::AckMailbox { ids: seen.clone() })
        .await;
    for _ in 0..100 {
        seen.push(ws.wait_for(mailbox_id).await);
    }
    // A client with nothing to acknowledge moves on with a heartbeat.
    ws.send(2, WsClientBody::Heartbeat).await;
    for _ in 0..51 {
        seen.push(ws.wait_for(mailbox_id).await);
    }
    assert!(seen.is_sorted_by(|x, y| x < y), "in order, each once");
    // Caught up: live items flow directly again.
    assert_eq!(post_mailbox(&h, &b, a.id, "AAAA").await, 204);
    assert!(ws.wait_for(mailbox_id).await > seen[250]);

    // Only what was acknowledged is gone.
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mailbox WHERE recipient_id = $1")
        .bind(a.id)
        .fetch_one(&h.state.pg)
        .await
        .expect("count");
    assert_eq!(left, 152);
}

#[tokio::test]
async fn mailbox_capacity_is_bounded() {
    let h = setup().await;
    let to = account(&h.state, "ct").await;
    let busy = account(&h.state, "cb").await;
    let other = account(&h.state, "co").await;
    guild(&h.state, &[to.id, busy.id, other.id]).await;

    assert_eq!(post_mailbox(&h, &busy, to.id, "not base64!").await, 400);
    let too_long = "A".repeat(16 * 1024 + 4);
    assert_eq!(post_mailbox(&h, &busy, to.id, &too_long).await, 400);

    // One sender cannot crowd out the others.
    fill_mailbox(&h, busy.id, to.id, 499).await;
    assert_eq!(post_mailbox(&h, &busy, to.id, "AAAA").await, 204);
    assert_eq!(post_mailbox(&h, &busy, to.id, "AAAA").await, 429);
    assert_eq!(post_mailbox(&h, &other, to.id, "AAAA").await, 204);
    for _ in 0..9 {
        let filler = account(&h.state, "cf").await;
        fill_mailbox(&h, filler.id, to.id, 500).await;
    }
    assert_eq!(post_mailbox(&h, &other, to.id, "AAAA").await, 429);
}

#[tokio::test]
async fn client_frames_are_bounded() {
    let h = setup().await;
    let a = account(&h.state, "fr").await;
    let mut ws = Gateway::open(&h, &a.token).await;
    let invalid = |body| match body {
        WsServerBody::Error { code, .. } => Some(code),
        _ => None,
    };
    for frame in [
        Message::Text(r#"{"id":1,"body":"heartbeat"}"#.into()),
        Message::Binary(vec![0xc1; 16].into()),
        Message::Binary(vec![0; 129 * 1024].into()),
    ] {
        ws.ws.send(frame).await.expect("send");
        assert_eq!(ws.wait_for(invalid).await, ErrorCode::InvalidRequest);
    }
    let ids = (0..1025).collect();
    ws.send(4, WsClientBody::AckMailbox { ids }).await;
    assert_eq!(ws.error_for(4).await, ErrorCode::InvalidRequest);

    // Flooding slows the sender down; nothing gets lost.
    let started = Instant::now();
    for id in 100..260 {
        ws.send(id, WsClientBody::Typing { channel_id: 0 }).await;
    }
    for id in 100..260 {
        assert_eq!(ws.error_for(id).await, ErrorCode::Forbidden);
    }
    assert!(started.elapsed() > Duration::from_secs(2));

    // Far too large ends the connection.
    let _ = ws
        .ws
        .send(Message::Binary(vec![0; 600 * 1024].into()))
        .await;
    ws.closed().await;
}
