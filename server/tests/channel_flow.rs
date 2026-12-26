//! Gaining, using and losing channels while connected: nothing sent in a
//! channel right after it came about is missed, voice state is complete from
//! the start, and deletion is announced whatever happens around it. Against
//! testcontainers.

mod common;

use std::time::Duration;

use bysyc_common::protocol::{MailboxItem, WsClientBody, WsServerBody};
use bysyc_server::events::{Control, FanOut};
use common::{
    Account, Gateway, Harness, account, befriend, call, guild, lock_waiters, setup,
    setup_with_stalled_s3,
};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;

/// Long enough for an event to have arrived if it was going to.
const QUIET: Duration = Duration::from_millis(500);

async fn post(h: &Harness, who: &Account, path: &str, body: Value) -> Value {
    let url = format!("{}{path}", h.base_url);
    let (status, answer) = call("POST", url, &who.token, Some(body)).await;
    assert!((200..300).contains(&status), "{path}: {status} {answer}");
    answer
}

/// Share a key with `to` and send a message it opens, as clients do; the
/// message's id.
async fn say(h: &Harness, from: &Account, to: i64, channel: i64) -> i64 {
    post(h, from, "/mailbox", json!({"to": to, "content": "AAAA"})).await;
    let message = json!({"kind": "chat", "content": "AAAA", "reply_to": null,
                         "attachment_id": null});
    let path = format!("/channels/{channel}/messages");
    let sent = post(h, from, &path, message).await;
    sent["id"].as_i64().expect("id")
}

/// The next `n` messages, each preceded by the key that opens it.
async fn keyed_messages(ws: &mut Gateway, n: usize) -> Vec<i64> {
    keyed_messages_and(ws, n, |_| {}).await
}

/// [`keyed_messages`], showing `other` the events in between.
async fn keyed_messages_and(
    ws: &mut Gateway,
    n: usize,
    mut other: impl FnMut(WsServerBody),
) -> Vec<i64> {
    let (mut keys, mut messages) = (0, Vec::new());
    while messages.len() < n {
        match ws.event().await {
            WsServerBody::MailboxAppend(_) => keys += 1,
            WsServerBody::Message(m) => {
                messages.push(m.id);
                assert!(keys >= messages.len(), "message before its key");
            }
            body => other(body),
        }
    }
    messages
}

#[tokio::test]
async fn a_new_dm_reaches_both_sides_with_its_first_messages() {
    let h = setup().await;
    let a = account(&h.state, "da").await;
    let mut ws_a = Gateway::open(&h, &a.token).await;
    for _ in 0..8 {
        let b = account(&h.state, "db").await;
        befriend(&h.state, a.id, b.id).await;
        let mut ws_b = Gateway::open(&h, &b.token).await;
        let dm = post(&h, &a, "/dms", json!({"account_id": b.id})).await;
        let channel = dm["channel"]["id"].as_i64().expect("id");
        let mut sent = Vec::new();
        for _ in 0..3 {
            sent.push(say(&h, &a, b.id, channel).await);
        }

        let opened = |body| match body {
            WsServerBody::DmOpened { dm } => Some(dm),
            WsServerBody::Message(_) => panic!("message before its dm"),
            _ => None,
        };
        let seen_by_b = ws_b.wait_for(opened).await;
        assert_eq!(seen_by_b.channel.id, channel);
        assert_eq!(seen_by_b.channel.name, a.username);
        assert_eq!((seen_by_b.peer.id, seen_by_b.peer.online), (a.id, true));
        assert_eq!(keyed_messages(&mut ws_b, 3).await, sent);
        let seen_by_a = ws_a.wait_for(opened).await;
        assert_eq!(serde_json::to_value(seen_by_a).expect("json"), dm);

        // The other direction, and later messages, work the same.
        let reply = say(&h, &b, a.id, channel).await;
        let got = ws_a
            .wait_for(|body| match body {
                WsServerBody::Message(m) if m.sender_id == b.id => Some(m.id),
                _ => None,
            })
            .await;
        assert_eq!(got, reply);
        // Opening it again announces nothing.
        post(&h, &b, "/dms", json!({"account_id": a.id})).await;
        let rest = ws_b.drain(QUIET).await;
        let repeated = |body: &WsServerBody| match body {
            WsServerBody::DmOpened { .. } => true,
            WsServerBody::Message(m) => m.id != reply,
            _ => false,
        };
        assert!(!rest.iter().any(repeated), "{rest:?}");
    }
}

#[tokio::test]
async fn a_new_channel_reaches_the_members_with_its_first_messages() {
    let h = setup().await;
    let owner = account(&h.state, "no").await;
    let member = account(&h.state, "nm").await;
    let g = guild(&h.state, &[owner.id, member.id]).await;
    let mut ws = Gateway::open(&h, &member.token).await;
    for _ in 0..8 {
        let body = json!({"name": "new", "kind": "text"});
        let created = post(&h, &owner, &format!("/guilds/{}/channels", g.id), body).await;
        let channel = created["id"].as_i64().expect("id");
        let sent = [
            say(&h, &owner, member.id, channel).await,
            say(&h, &owner, member.id, channel).await,
        ];
        let announced = ws
            .wait_for(|body| match body {
                WsServerBody::ChannelCreated { channel, .. } => Some(channel.id),
                WsServerBody::Message(_) => panic!("message before its channel"),
                _ => None,
            })
            .await;
        assert_eq!(announced, channel);
        assert_eq!(keyed_messages(&mut ws, 2).await, sent);
    }
}

/// The narrow case of the tests above, spelled out: the messages were stored
/// before the connection heard of its new channel, and their keys come behind
/// the news.
#[tokio::test]
async fn catching_up_on_a_channel_waits_for_the_keys() {
    let h = setup().await;
    let owner = account(&h.state, "co").await;
    let member = account(&h.state, "cm").await;
    let g = guild(&h.state, &[owner.id, member.id]).await;
    let mut ws = Gateway::open(&h, &member.token).await;
    let channel: i64 = sqlx::query_scalar(
        "INSERT INTO channels(guild_id, kind, name) VALUES ($1, 'text', 'new') RETURNING id",
    )
    .bind(g.id)
    .fetch_one(&h.state.pg)
    .await
    .expect("channel");
    let stored: Vec<i64> = sqlx::query_scalar(
        "INSERT INTO messages(channel_id, sender_id, kind, content) \
         SELECT $1, $2, 'chat', 'AAAA' FROM generate_series(1, 3) RETURNING id",
    )
    .bind(channel)
    .bind(owner.id)
    .fetch_all(&h.state.pg)
    .await
    .expect("messages");
    let granted = Control::ChannelsGranted {
        channels: vec![channel],
        since: stored[0],
    };
    let mut fan_out = FanOut::new().control(member.id, &granted);
    for id in [-1, -2] {
        let key = MailboxItem {
            id,
            sender_id: owner.id,
            content: "AAAA".into(),
            created_at_ms: 0,
        };
        fan_out = fan_out.account(member.id, WsServerBody::MailboxAppend(key));
    }
    let published = fan_out.flush(&h.state.redis_events).await;
    assert!(published.is_ok());
    assert_eq!(keyed_messages(&mut ws, 2).await, stored[1..]);
}

#[tokio::test]
async fn joining_and_creating_a_guild_need_no_heartbeat() {
    let h = setup().await;
    let owner = account(&h.state, "jo").await;
    let mut ws_owner = Gateway::open(&h, &owner.token).await;
    for _ in 0..5 {
        let joiner = account(&h.state, "jj").await;
        let caller = account(&h.state, "jc").await;
        let created = post(&h, &owner, "/guilds", json!({"name": "crew"})).await;
        let (guild, text, voice) = (
            created["id"].as_i64().expect("id"),
            created["channels"][0]["id"].as_i64().expect("text"),
            created["channels"][1]["id"].as_i64().expect("voice"),
        );
        let limits = json!({"max_uses": null, "ttl_secs": null});
        let invite = post(&h, &owner, &format!("/guilds/{guild}/invites"), limits).await;
        let code = json!({"code": invite["code"]});
        post(&h, &caller, "/guilds/join", code.clone()).await;
        let mut ws_caller = Gateway::open(&h, &caller.token).await;
        let join = WsClientBody::VoiceJoin { channel_id: voice };
        ws_caller.send(1, join).await;
        ws_caller
            .wait_for(|body| matches!(body, WsServerBody::VoiceState { .. }).then_some(()))
            .await;

        let mut ws = Gateway::open(&h, &joiner.token).await;
        say(&h, &owner, caller.id, text).await;
        post(&h, &joiner, "/guilds/join", code).await;
        let sent = [
            say(&h, &owner, joiner.id, text).await,
            say(&h, &owner, joiner.id, text).await,
        ];
        ws.wait_for(|body| matches!(body, WsServerBody::GuildJoined { .. }).then_some(()))
            .await;
        // From the join on, nothing from before it.
        let on_call = |body| match body {
            WsServerBody::VoiceState { participants, .. } => {
                Some(participants.iter().map(|p| p.id).collect::<Vec<_>>())
            }
            _ => None,
        };
        let mut seen = None;
        let got = keyed_messages_and(&mut ws, 2, |body| seen = on_call(body).or(seen.take()));
        assert_eq!(got.await, sent);
        let seen = match seen {
            Some(seen) => seen,
            None => ws.wait_for(on_call).await,
        };
        assert_eq!(seen, [caller.id]);

        // The creator is subscribed as well.
        let reply = say(&h, &joiner, owner.id, text).await;
        ws_owner
            .wait_for(|body| match body {
                WsServerBody::Message(m) => (m.id == reply).then_some(()),
                _ => None,
            })
            .await;
    }
}

#[tokio::test]
async fn occupied_voice_channels_follow_ready() {
    let h = setup().await;
    let caller = account(&h.state, "vc").await;
    let watcher = account(&h.state, "vw").await;
    let busy = guild(&h.state, &[caller.id, watcher.id]).await;
    guild(&h.state, &[caller.id, watcher.id]).await;
    let elsewhere = guild(&h.state, &[caller.id]).await;
    let mut ws_caller = Gateway::open(&h, &caller.token).await;
    let state_of = |channel| {
        move |body| match body {
            WsServerBody::VoiceState {
                channel_id,
                participants,
            } if channel_id == channel => {
                Some(participants.iter().map(|p| p.id).collect::<Vec<_>>())
            }
            _ => None,
        }
    };
    for g in [&busy, &elsewhere] {
        let join = WsClientBody::VoiceJoin {
            channel_id: g.voice,
        };
        ws_caller.send(1, join).await;
        ws_caller.wait_for(state_of(g.voice)).await;
    }

    // `Gateway::open` checks that `Ready` comes first.
    let mut ws = Gateway::open(&h, &watcher.token).await;
    let seen: Vec<_> = ws
        .drain(QUIET)
        .await
        .into_iter()
        .filter_map(|body| match body {
            WsServerBody::VoiceState {
                channel_id,
                participants,
            } => Some((channel_id, participants.len())),
            _ => None,
        })
        .collect();
    assert_eq!(seen, [(busy.voice, 1)], "occupied and visible ones only");

    // It waits for a change to the channel that is still being announced.
    let mut changing = h.state.pg.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM channels WHERE id = $1 FOR NO KEY UPDATE")
        .bind(busy.voice)
        .execute(&mut *changing)
        .await
        .expect("lock");
    let mut ws = Gateway::open(&h, &watcher.token).await;
    let early = ws.drain(QUIET).await;
    let is_state = |body: &WsServerBody| matches!(body, WsServerBody::VoiceState { .. });
    assert!(!early.iter().any(is_state), "{early:?}");
    changing.commit().await.expect("release");
    ws.wait_for(state_of(busy.voice)).await;

    // Whatever changes while a connection opens, the last state it hears is
    // the current one.
    for round in 0..20 {
        let toggle = async {
            for n in 0..=(round % 3) {
                let change = match n % 2 {
                    0 => WsClientBody::VoiceLeave,
                    _ => WsClientBody::VoiceJoin {
                        channel_id: busy.voice,
                    },
                };
                ws_caller.send(1, change).await;
            }
            ws_caller.drain(Duration::from_millis(200)).await;
        };
        let (mut ws, ()) = tokio::join!(Gateway::open(&h, &watcher.token), toggle);
        // `None`: never told, i.e. empty since `Ready`.
        let last = ws
            .drain(Duration::from_millis(200))
            .await
            .into_iter()
            .filter_map(state_of(busy.voice))
            .next_back()
            .unwrap_or_default();
        let current: Vec<i64> =
            sqlx::query_scalar("SELECT account_id FROM voice_participants WHERE channel_id = $1")
                .bind(busy.voice)
                .fetch_all(&h.state.pg)
                .await
                .expect("participants");
        assert_eq!(last, current, "round {round}");
    }
}

#[tokio::test]
async fn participants_without_a_live_connection_are_swept() {
    let h = setup().await;
    let live = account(&h.state, "sl").await;
    let dead = account(&h.state, "sd").await;
    let moved = account(&h.state, "sm").await;
    let g = guild(&h.state, &[live.id, dead.id, moved.id]).await;
    let mut ws = Gateway::open(&h, &live.token).await;
    let _ws_moved = Gateway::open(&h, &moved.token).await;
    let join = WsClientBody::VoiceJoin {
        channel_id: g.voice,
    };
    ws.send(1, join).await;
    // Left behind by a process that is gone: one account is offline since,
    // the other has connected elsewhere.
    for id in [dead.id, moved.id] {
        let joined = bysyc_server::voice::join(&h.state, g.voice, id, "gone").await;
        assert!(joined.is_ok());
    }
    let ids = |body| match body {
        WsServerBody::VoiceState { participants, .. } => {
            let mut ids: Vec<i64> = participants.iter().map(|p| p.id).collect();
            ids.sort();
            Some(ids)
        }
        _ => None,
    };
    while ws.wait_for(ids).await.len() < 3 {}

    // Several processes at once.
    let sweep = || bysyc_server::voice::sweep(&h.state);
    let (a, b, c) = tokio::join!(sweep(), sweep(), sweep());
    assert!(a.is_ok() && b.is_ok() && c.is_ok());
    while ws.wait_for(ids).await != [live.id] {}
    let left: Vec<i64> =
        sqlx::query_scalar("SELECT account_id FROM voice_participants WHERE channel_id = $1")
            .bind(g.voice)
            .fetch_all(&h.state.pg)
            .await
            .expect("participants");
    assert_eq!(left, [live.id]);
}

/// An attachment sent to `channel`, straight in the database.
async fn attached(h: &Harness, uploader: i64, channel: i64) -> i64 {
    sqlx::query_scalar(
        "WITH m AS (INSERT INTO messages(channel_id, sender_id, kind, content) \
                    VALUES ($1, $2, 'chat', 'AAAA') RETURNING id) \
         INSERT INTO attachments(uploader_id, name, size, nonce, s3_key, message_id) \
         SELECT $2, 'a', 1, 'AAAA', 'att/test-' || m.id, m.id FROM m RETURNING id",
    )
    .bind(channel)
    .bind(uploader)
    .fetch_one(&h.state.pg)
    .await
    .expect("attachment")
}

fn deleted(channel: i64) -> impl FnMut(WsServerBody) -> Option<()> {
    move |body| match body {
        WsServerBody::ChannelDeleted { channel_id, .. } => (channel_id == channel).then_some(()),
        _ => None,
    }
}

#[tokio::test]
async fn channel_deletion_does_not_wait_for_object_storage() {
    let h = setup_with_stalled_s3().await;
    let owner = account(&h.state, "xo").await;
    let g = guild(&h.state, &[owner.id]).await;
    attached(&h, owner.id, g.text).await;
    let mut ws = Gateway::open(&h, &owner.token).await;
    let url = format!("{}/channels/{}", h.base_url, g.text);
    let request = call("DELETE", url, &owner.token, None);
    let (status, _) = tokio::time::timeout(Duration::from_secs(5), request)
        .await
        .expect("answered while storage hangs");
    assert_eq!(status, 204);
    ws.wait_for(deleted(g.text)).await;
}

#[tokio::test]
async fn channel_deletion_removes_attachments() {
    let h = setup().await;
    let owner = account(&h.state, "xr").await;
    let g = guild(&h.state, &[owner.id]).await;
    // Creates the bucket.
    let body = json!({"name": "b", "size": 1, "nonce": "AAAA"});
    post(&h, &owner, "/attachments", body).await;
    let id = attached(&h, owner.id, g.text).await;
    let url = format!("{}/channels/{}", h.base_url, g.text);
    assert_eq!(call("DELETE", url, &owner.token, None).await.0, 204);
    let gone = async {
        while sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM attachments WHERE id = $1)",
        )
        .bind(id)
        .fetch_one(&h.state.pg)
        .await
        .expect("exists")
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), gone)
        .await
        .expect("row removed");
}

#[tokio::test]
async fn a_deletion_is_announced_when_the_caller_hangs_up() {
    let h = setup().await;
    let owner = account(&h.state, "xh").await;
    let g = guild(&h.state, &[owner.id]).await;
    let mut ws = Gateway::open(&h, &owner.token).await;
    // Hold the deletion up long enough to hang up in the middle of it.
    let mut held = h.state.pg.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM channels WHERE id = $1 FOR UPDATE")
        .bind(g.text)
        .execute(&mut *held)
        .await
        .expect("lock");
    let address = h.base_url.trim_start_matches("http://");
    let mut socket = tokio::net::TcpStream::connect(address).await.expect("tcp");
    let request = format!(
        "DELETE /channels/{} HTTP/1.1\r\nhost: {address}\r\nauthorization: Bearer {}\r\n\r\n",
        g.text, owner.token
    );
    socket.write_all(request.as_bytes()).await.expect("send");
    lock_waiters(&h.state.pg, 1).await;
    drop(socket);
    tokio::time::sleep(QUIET).await;
    held.commit().await.expect("release");
    ws.wait_for(deleted(g.text)).await;
}
