//! Who may do what, and that it ends when the relationship does: friendships,
//! guild membership, Guild Invites, attachments and Call signals, against
//! testcontainers.

mod common;

use std::time::Duration;

use bysyc_common::protocol::{
    CallSignalKind, ErrorCode, GuildInfo, MessageDto, WsClientBody, WsServerBody,
};
use common::{Account, Gateway, Harness, account, befriend, call, dm, guild, setup};
use serde_json::{Value, json};

/// Long enough for an event to have arrived if it was going to.
const QUIET: Duration = Duration::from_millis(700);

fn chat(attachment_id: Option<i64>) -> Option<Value> {
    Some(json!({"kind": "chat", "content": "AAAA", "reply_to": null,
                "attachment_id": attachment_id}))
}

impl Harness {
    async fn rest(&self, who: &Account, method: &str, path: &str) -> (u16, Value) {
        call(method, format!("{}{path}", self.base_url), &who.token, None).await
    }

    async fn rest_with(
        &self,
        who: &Account,
        method: &str,
        path: &str,
        body: Value,
    ) -> (u16, Value) {
        let url = format!("{}{path}", self.base_url);
        call(method, url, &who.token, Some(body)).await
    }

    async fn say(&self, who: &Account, channel: i64) -> u16 {
        let url = format!("{}/channels/{channel}/messages", self.base_url);
        call("POST", url, &who.token, chat(None)).await.0
    }
}

async fn attachment(h: &Harness, who: &Account) -> i64 {
    let body = json!({"name": "a.bin", "size": 3, "nonce": "AAAA"});
    let (status, body) = h.rest_with(who, "POST", "/attachments", body).await;
    assert_eq!(status, 200, "{body}");
    body["attachment"]["id"].as_i64().expect("id")
}

fn sealed() -> CallSignalKind {
    CallSignalKind::Sealed {
        content: "AAAA".into(),
    }
}

#[tokio::test]
async fn unfriending_ends_everything_but_reading() {
    let h = setup().await;
    let a = account(&h.state, "ua").await;
    let b = account(&h.state, "ub").await;
    befriend(&h.state, a.id, b.id).await;
    let channel = dm(&h.state, a.id, b.id).await;
    let file = attachment(&h, &a).await;
    let messages = format!("/channels/{channel}/messages");
    let url = format!("{}{messages}", h.base_url);
    let (status, sent) = call("POST", url, &a.token, chat(Some(file))).await;
    assert_eq!(status, 200);
    let download = format!("/attachments/{file}/download-url");
    let signal = |to| WsClientBody::CallSignal {
        call_id: channel,
        to,
        kind: sealed(),
    };

    let mut ws_a = Gateway::open(&h, &a.token).await;
    let mut ws_b = Gateway::open(&h, &b.token).await;
    assert_eq!(h.rest(&b, "GET", &download).await.0, 200);
    ws_a.send(1, signal(b.id)).await;
    ws_a.send(
        2,
        WsClientBody::Typing {
            channel_id: channel,
        },
    )
    .await;
    let relayed = ws_b
        .wait_for(|body| match body {
            WsServerBody::CallSignal { from, kind, .. } => Some((from, kind)),
            _ => None,
        })
        .await;
    assert_eq!(relayed, (a.id, sealed()));
    ws_b.wait_for(|body| matches!(body, WsServerBody::Typing { .. }).then_some(()))
        .await;

    let unfriend = format!("/friends/{}", b.id);
    assert_eq!(h.rest(&a, "DELETE", &unfriend).await.0, 204);
    let spare = attachment(&h, &a).await;
    for (me, ws, peer) in [(&a, &mut ws_a, b.id), (&b, &mut ws_b, a.id)] {
        assert_eq!(h.say(me, channel).await, 403);
        assert_eq!(h.rest(me, "GET", &download).await.0, 403);
        ws.send(3, signal(peer)).await;
        assert_eq!(ws.error_for(3).await, ErrorCode::Forbidden);
        ws.send(
            4,
            WsClientBody::Typing {
                channel_id: channel,
            },
        )
        .await;
        assert_eq!(ws.error_for(4).await, ErrorCode::Forbidden);
        let (status, _) = h
            .rest_with(
                me,
                "POST",
                "/mailbox",
                json!({"to": peer, "content": "AAAA"}),
            )
            .await;
        assert_eq!(status, 403);
        assert_eq!(h.rest(me, "GET", &format!("/keys/{peer}")).await.0, 403);
        let (status, _) = h
            .rest_with(me, "POST", "/dms", json!({"account_id": peer}))
            .await;
        assert_eq!(status, 403);
        // History stays.
        let (status, page) = h.rest(me, "GET", &messages).await;
        assert_eq!(status, 200);
        assert_eq!(page["messages"][0]["id"], sent["id"]);
    }
    // Neither does an attachment get in on the claim path.
    let url = format!("{}{messages}", h.base_url);
    assert_eq!(call("POST", url, &a.token, chat(Some(spare))).await.0, 403);
    // The sender can still take a message back.
    let own = format!("{messages}/{}", sent["id"]);
    assert_eq!(h.rest(&b, "DELETE", &own).await.0, 403);
    assert_eq!(h.rest(&a, "DELETE", &own).await.0, 204);
}

/// Requests that crossed are settled by one acceptance, so ending the
/// friendship leaves nothing behind that could restore it.
#[tokio::test]
async fn crossed_friend_requests_do_not_outlive_the_friendship() {
    let h = setup().await;
    let a = account(&h.state, "ca").await;
    let b = account(&h.state, "cb").await;
    sqlx::query("INSERT INTO friend_requests(from_id, to_id) VALUES ($1, $2), ($2, $1)")
        .bind(a.id)
        .bind(b.id)
        .execute(&h.state.pg)
        .await
        .expect("crossed requests");
    let accept = |id| format!("/friends/requests/{id}/accept");
    assert_eq!(h.rest(&a, "POST", &accept(b.id)).await.0, 200);
    let unfriend = format!("/friends/{}", b.id);
    assert_eq!(h.rest(&a, "DELETE", &unfriend).await.0, 204);
    assert_eq!(h.rest(&b, "POST", &accept(a.id)).await.0, 400);
    let (_, list) = h.rest(&b, "GET", "/friends").await;
    assert_eq!(list["friends"], json!([]));
}

#[tokio::test]
async fn leaving_a_guild_ends_access_at_once() {
    let h = setup().await;
    let owner = account(&h.state, "go").await;
    let leaver = account(&h.state, "gl").await;
    let g = guild(&h.state, &[owner.id, leaver.id]).await;
    let file = attachment(&h, &owner).await;
    let url = format!("{}/channels/{}/messages", h.base_url, g.text);
    assert_eq!(
        call("POST", url, &owner.token, chat(Some(file))).await.0,
        200
    );
    let download = format!("/attachments/{file}/download-url");
    assert_eq!(h.rest(&leaver, "GET", &download).await.0, 200);

    let mut ws_owner = Gateway::open(&h, &owner.token).await;
    let mut ws_leaver = Gateway::open(&h, &leaver.token).await;
    let join = || WsClientBody::VoiceJoin {
        channel_id: g.voice,
    };
    let signal = |to| WsClientBody::CallSignal {
        call_id: g.voice,
        to,
        kind: sealed(),
    };
    ws_owner.send(1, join()).await;
    ws_leaver.send(1, join()).await;
    let roster = |ids: Vec<i64>| {
        move |body| match body {
            WsServerBody::VoiceState { participants, .. } => {
                let mut now: Vec<i64> = participants.iter().map(|p| p.id).collect();
                now.sort();
                (now == ids).then_some(())
            }
            _ => None,
        }
    };
    ws_owner.wait_for(roster(vec![owner.id, leaver.id])).await;
    ws_leaver.wait_for(roster(vec![owner.id, leaver.id])).await;
    ws_leaver.send(2, signal(owner.id)).await;
    ws_owner
        .wait_for(|body| matches!(body, WsServerBody::CallSignal { .. }).then_some(()))
        .await;

    let leave = format!("/guilds/{}/leave", g.id);
    assert_eq!(h.rest(&leaver, "POST", &leave).await.0, 204);
    // The Call goes on without them, and both sides of it are cut.
    ws_owner.wait_for(roster(vec![owner.id])).await;
    ws_owner.send(3, signal(leaver.id)).await;
    assert_eq!(ws_owner.error_for(3).await, ErrorCode::Forbidden);
    ws_leaver.send(3, signal(owner.id)).await;
    assert_eq!(ws_leaver.error_for(3).await, ErrorCode::Forbidden);

    // Without a heartbeat or reconnect, nothing from the guild arrives.
    assert_eq!(h.say(&owner, g.text).await, 200);
    ws_owner
        .send(4, WsClientBody::Typing { channel_id: g.text })
        .await;
    let late = ws_leaver.drain(QUIET).await;
    assert!(late.is_empty(), "{late:?}");

    ws_leaver
        .send(5, WsClientBody::Typing { channel_id: g.text })
        .await;
    assert_eq!(ws_leaver.error_for(5).await, ErrorCode::Forbidden);
    ws_leaver.send(6, join()).await;
    assert_eq!(ws_leaver.error_for(6).await, ErrorCode::Forbidden);
    let messages = format!("/channels/{}/messages", g.text);
    assert_eq!(h.say(&leaver, g.text).await, 403);
    assert_eq!(h.rest(&leaver, "GET", &messages).await.0, 403);
    assert_eq!(h.rest(&leaver, "GET", &download).await.0, 403);
    assert_eq!(h.rest(&leaver, "POST", &leave).await.0, 404);
}

/// Joining a Call while leaving its guild never leaves a participant behind
/// who is no Member.
#[tokio::test]
async fn joining_a_call_races_leaving_the_guild() {
    let h = setup().await;
    let owner = account(&h.state, "ro").await;
    let racer = account(&h.state, "rr").await;
    for _ in 0..25 {
        let g = guild(&h.state, &[owner.id, racer.id]).await;
        let path = format!("/guilds/{}/leave", g.id);
        let (_, left) = tokio::join!(
            bysyc_server::voice::join(&h.state, g.voice, racer.id, "test"),
            h.rest(&racer, "POST", &path),
        );
        assert_eq!(left.0, 204);
        let rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM voice_participants WHERE channel_id = $1")
                .bind(g.voice)
                .fetch_one(&h.state.pg)
                .await
                .expect("count");
        assert_eq!(rows, 0);
    }
}

#[tokio::test]
async fn only_sealed_signals_and_hangups_are_relayed() {
    let h = setup().await;
    let a = account(&h.state, "sa").await;
    let b = account(&h.state, "sb").await;
    befriend(&h.state, a.id, b.id).await;
    let call_id = dm(&h.state, a.id, b.id).await;
    let mut ws_a = Gateway::open(&h, &a.token).await;
    let mut ws_b = Gateway::open(&h, &b.token).await;
    let plain = [
        CallSignalKind::Offer { sdp: "v=0".into() },
        CallSignalKind::Answer { sdp: "v=0".into() },
        CallSignalKind::Candidate {
            candidate: "candidate:1".into(),
            mid: None,
        },
        CallSignalKind::Sealed {
            content: "not base64!".into(),
        },
        CallSignalKind::Sealed {
            content: "A".repeat(90_001),
        },
    ];
    for (id, kind) in (1..).zip(plain) {
        let signal = WsClientBody::CallSignal {
            call_id,
            to: b.id,
            kind,
        };
        ws_a.send(id, signal).await;
        assert_eq!(ws_a.error_for(id).await, ErrorCode::InvalidRequest);
    }
    for kind in [sealed(), CallSignalKind::Hangup] {
        let signal = WsClientBody::CallSignal {
            call_id,
            to: b.id,
            kind: kind.clone(),
        };
        ws_a.send(9, signal).await;
        let got = ws_b
            .wait_for(|body| match body {
                WsServerBody::CallSignal { kind, .. } => Some(kind),
                _ => None,
            })
            .await;
        assert_eq!(got, kind, "the first signal to arrive is the valid one");
    }
}

#[tokio::test]
async fn guild_info_lists_members_with_presence_everywhere() {
    let h = setup().await;
    let owner = account(&h.state, "mo").await;
    let joiner = account(&h.state, "mj").await;
    let members = |guild: &GuildInfo| -> Vec<(i64, bool)> {
        guild.members.iter().map(|m| (m.id, m.online)).collect()
    };
    let parse = |body: Value| serde_json::from_value::<GuildInfo>(body).expect("guild");

    let _ws_owner = Gateway::open(&h, &owner.token).await;
    let (status, created) = h
        .rest_with(&owner, "POST", "/guilds", json!({"name": "crew"}))
        .await;
    assert_eq!(status, 200);
    let created = parse(created);
    assert_eq!(members(&created), [(owner.id, true)]);

    let invites = format!("/guilds/{}/invites", created.id);
    let limits = json!({"max_uses": null, "ttl_secs": null});
    let (_, invite) = h.rest_with(&owner, "POST", &invites, limits).await;
    let code = json!({"code": invite["code"]});
    let expected = [(owner.id, true), (joiner.id, false)];
    // The second time is the idempotent re-join.
    for _ in 0..2 {
        let (status, joined) = h
            .rest_with(&joiner, "POST", "/guilds/join", code.clone())
            .await;
        assert_eq!(status, 200);
        assert_eq!(members(&parse(joined)), expected);
    }
    // A second guild: members are not mixed up between them.
    guild(&h.state, &[joiner.id]).await;
    let (_, list) = h.rest(&joiner, "GET", "/guilds").await;
    let list: Vec<GuildInfo> = serde_json::from_value(list).expect("guilds");
    assert_eq!(members(&list[0]), expected);
    assert_eq!(members(&list[1]), [(joiner.id, false)]);

    let ws = Gateway::open(&h, &joiner.token).await;
    let WsServerBody::Ready { guilds, .. } = &ws.ready else {
        unreachable!("open() checked it")
    };
    let first = guilds.iter().find(|g| g.id == created.id).expect("guild");
    assert_eq!(members(first), [(owner.id, true), (joiner.id, true)]);
}

#[tokio::test]
async fn guild_invites_are_the_owners_to_list_and_revoke() {
    let h = setup().await;
    let owner = account(&h.state, "io").await;
    let member = account(&h.state, "im").await;
    let outsider = account(&h.state, "ix").await;
    let g = guild(&h.state, &[owner.id, member.id]).await;
    let other = guild(&h.state, &[outsider.id]).await;
    let invites = format!("/guilds/{}/invites", g.id);
    let mint = async |max_uses: Option<i64>, ttl_secs: Option<i64>| {
        let body = json!({"max_uses": max_uses, "ttl_secs": ttl_secs});
        h.rest_with(&owner, "POST", &invites, body).await
    };
    for (max_uses, ttl) in [(Some(0), None), (None, Some(0)), (None, Some(i64::MAX))] {
        assert_eq!(mint(max_uses, ttl).await.0, 400);
    }
    let (_, open) = mint(None, None).await;
    let (_, limited) = mint(Some(3), Some(3600)).await;
    let (_, gone) = mint(None, Some(60)).await;
    let gone = gone["code"].as_str().expect("code");
    sqlx::query("UPDATE guild_invites SET expires_at = now() - interval '1 s' WHERE code = $1")
        .bind(gone)
        .execute(&h.state.pg)
        .await
        .expect("expire");

    let (status, listed) = h.rest(&owner, "GET", &invites).await;
    assert_eq!(status, 200);
    assert_eq!(listed, json!([limited, open]), "usable ones, soonest first");

    let code = open["code"].as_str().expect("code");
    let one = format!("{invites}/{code}");
    for who in [&member, &outsider] {
        assert_eq!(h.rest(who, "GET", &invites).await.0, 403);
        assert_eq!(h.rest(who, "DELETE", &one).await.0, 403);
    }
    // Owning some other guild does not reach this one's invites.
    let elsewhere = format!("/guilds/{}/invites/{code}", other.id);
    assert_eq!(h.rest(&outsider, "DELETE", &elsewhere).await.0, 404);

    assert_eq!(h.rest(&owner, "DELETE", &one).await.0, 204);
    assert_eq!(h.rest(&owner, "DELETE", &one).await.0, 404);
    let (status, body) = h
        .rest_with(&outsider, "POST", "/guilds/join", json!({"code": code}))
        .await;
    assert_eq!((status, &body["code"]), (400, &json!("invalid_invite")));
}

/// Every route on somebody else's resource, asked by an account with no
/// relationship to it (and by nobody at all).
#[tokio::test]
async fn outsiders_get_nothing() {
    let h = setup().await;
    let owner = account(&h.state, "oo").await;
    let member = account(&h.state, "om").await;
    let friend = account(&h.state, "of").await;
    let outsider = account(&h.state, "ox").await;
    befriend(&h.state, owner.id, friend.id).await;
    let g = guild(&h.state, &[owner.id, member.id]).await;
    let private = dm(&h.state, owner.id, friend.id).await;
    let unsent = attachment(&h, &owner).await;
    let url = format!("{}/channels/{}/messages", h.base_url, g.text);
    let (_, sent) = call("POST", url, &owner.token, chat(None)).await;
    let sent: MessageDto = serde_json::from_value(sent).expect("message");

    let channel = json!({"name": "x", "kind": "text"});
    let limits = json!({"max_uses": null, "ttl_secs": null});
    let message = chat(None).expect("body");
    let cases: Vec<(&str, String, Option<Value>, u16)> = vec![
        ("POST", "/auth/invites".into(), None, 403),
        (
            "POST",
            format!("/guilds/{}/channels", g.id),
            Some(channel.clone()),
            403,
        ),
        (
            "POST",
            format!("/guilds/{}/invites", g.id),
            Some(limits),
            403,
        ),
        ("GET", format!("/guilds/{}/invites", g.id), None, 403),
        ("DELETE", format!("/guilds/{}/invites/x", g.id), None, 403),
        ("POST", format!("/guilds/{}/leave", g.id), None, 404),
        ("DELETE", format!("/channels/{}", g.text), None, 403),
        ("DELETE", format!("/channels/{private}"), None, 404),
        ("GET", format!("/channels/{}/messages", g.text), None, 403),
        ("GET", format!("/channels/{private}/messages"), None, 403),
        (
            "POST",
            format!("/channels/{}/messages", g.text),
            Some(message.clone()),
            403,
        ),
        (
            "POST",
            format!("/channels/{private}/messages"),
            Some(message.clone()),
            403,
        ),
        (
            "DELETE",
            format!("/channels/{}/messages/{}", g.text, sent.id),
            None,
            403,
        ),
        (
            "GET",
            format!("/attachments/{unsent}/download-url"),
            None,
            403,
        ),
        ("GET", format!("/keys/{}", owner.id), None, 403),
        (
            "POST",
            "/mailbox".into(),
            Some(json!({"to": owner.id, "content": "AAAA"})),
            403,
        ),
        (
            "POST",
            "/dms".into(),
            Some(json!({"account_id": owner.id})),
            403,
        ),
        (
            "POST",
            format!("/friends/requests/{}/accept", owner.id),
            None,
            400,
        ),
        ("DELETE", format!("/friends/{}", owner.id), None, 404),
    ];
    for (method, path, body, expected) in &cases {
        let url = format!("{}{path}", h.base_url);
        let (status, answer) = call(method, url.clone(), &outsider.token, body.clone()).await;
        assert_eq!(status, *expected, "{method} {path}: {answer}");
        let (status, answer) = call(method, url, "", body.clone()).await;
        assert_eq!(status, 401, "{method} {path} without a session");
        assert_eq!(answer["code"], "unauthorized");
    }
    for (method, path) in [
        ("GET", "/auth/me"),
        ("POST", "/auth/logout"),
        ("GET", "/friends"),
        ("GET", "/accounts/by-username/someone"),
        ("GET", "/keys/otk"),
        ("GET", "/guilds"),
        ("GET", "/dms"),
        ("POST", "/attachments/image"),
        ("GET", "/turn"),
    ] {
        let status = call(method, format!("{}{path}", h.base_url), "", None)
            .await
            .0;
        assert_eq!(status, 401, "{method} {path} without a session");
    }

    // Members who do not own the guild may read and write, not manage.
    assert_eq!(h.say(&member, g.text).await, 200);
    let manage = format!("/guilds/{}/channels", g.id);
    let status = h
        .rest_with(&member, "POST", &manage, channel.clone())
        .await
        .0;
    assert_eq!(status, 403);
    let path = format!("/channels/{}", g.text);
    assert_eq!(h.rest(&member, "DELETE", &path).await.0, 403);
    let theirs = format!("/channels/{}/messages/{}", g.text, sent.id);
    assert_eq!(h.rest(&member, "DELETE", &theirs).await.0, 403);
    // Somebody else's upload cannot be attached.
    let url = format!("{}/channels/{}/messages", h.base_url, g.text);
    assert_eq!(
        call("POST", url, &member.token, chat(Some(unsent))).await.0,
        400
    );

    // An Owner who left has no say until they are back.
    let leave = format!("/guilds/{}/leave", g.id);
    assert_eq!(h.rest(&owner, "POST", &leave).await.0, 204);
    assert_eq!(h.rest_with(&owner, "POST", &manage, channel).await.0, 403);
}

#[tokio::test]
async fn names_are_bounded_and_printable() {
    let h = setup().await;
    let owner = account(&h.state, "nm").await;
    let g = guild(&h.state, &[owner.id]).await;
    let channels = format!("/guilds/{}/channels", g.id);
    for bad in ["", "   ", "two\nlines", "nul\0", &"x".repeat(101)] {
        let (status, _) = h
            .rest_with(&owner, "POST", "/guilds", json!({"name": bad}))
            .await;
        assert_eq!(status, 400, "guild {bad:?}");
        let body = json!({"name": bad, "kind": "text"});
        let status = h.rest_with(&owner, "POST", &channels, body).await.0;
        assert_eq!(status, 400, "channel {bad:?}");
    }
    let longest = json!({"name": "ü".repeat(100), "kind": "voice"});
    assert_eq!(h.rest_with(&owner, "POST", &channels, longest).await.0, 200);
    // Text no column can hold is the caller's mistake, not a server error.
    let body = json!({"name": "a\0b", "size": 3, "nonce": "AAAA"});
    let (status, body) = h.rest_with(&owner, "POST", "/attachments", body).await;
    assert_eq!((status, &body["code"]), (400, &json!("invalid_request")));
}
