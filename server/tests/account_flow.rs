//! Accounts from the outside in: first registration, sign-in limits, session
//! storage, key material and readiness, against testcontainers.

mod common;

use base64::Engine as _;
use bysyc_common::PROTOCOL_VERSION;
use bysyc_server::{AuthLimits, boot, bootstrap, passwd, rate_limit, session};
use common::{
    Gateway, IDENTITY_KEY, account, befriend, call, dm, guild, lock_waiters, login, mint_invite,
    setup, setup_fresh, setup_with, sign_in, unique_name,
};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

/// Limits that stay out of the way of a test about something else.
fn relaxed() -> AuthLimits {
    AuthLimits::new(1000, 0)
}

/// `POST {base}/auth/{route}` as the trusted proxy would forward it for a
/// client at `ip`; `claimed` is what the client put into the header itself.
async fn auth_from(base: &str, route: &str, claimed: &str, ip: &str, body: Value) -> (u16, Value) {
    let resp = reqwest::Client::new()
        .post(format!("{base}/auth/{route}"))
        .header("x-forwarded-for", format!("{claimed}, {ip}"))
        .json(&body)
        .send()
        .await
        .expect("send");
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap_or_default())
}

fn registration(username: &str, password: &str, code: &str) -> Value {
    json!({"username": username, "password": password, "invite_code": code,
           "identity_key": IDENTITY_KEY})
}

/// A distinct well-formed key.
fn key(n: u8) -> String {
    base64::engine::general_purpose::STANDARD_NO_PAD.encode([n; 32])
}

#[tokio::test]
async fn simultaneous_first_registrations_make_one_admin() {
    let h = setup_fresh(relaxed()).await;
    // Hold back inserts into `accounts` until several registrations are under
    // way, so that they do overlap.
    let gate = sqlx::PgPool::connect(&h.state.config.database_url)
        .await
        .expect("connect");
    let mut held = gate.begin().await.expect("begin");
    sqlx::raw_sql("LOCK TABLE accounts IN SHARE MODE")
        .execute(&mut *held)
        .await
        .expect("lock");
    let mut registrations = tokio::task::JoinSet::new();
    for n in 0..8 {
        let code = mint_invite(&h.state).await;
        let url = format!("{}/auth/register", h.base_url);
        registrations.spawn(async move {
            let body = registration(&format!("first{n}"), "correct horse", &code);
            call("POST", url, "", Some(body)).await
        });
    }
    lock_waiters(&gate, 3).await;
    held.commit().await.expect("release");
    let admins = registrations
        .join_all()
        .await
        .into_iter()
        .filter(|(status, body)| {
            assert_eq!(*status, 200, "{body}");
            body["account"]["is_admin"] == true
        })
        .count();
    assert_eq!(admins, 1);
}

#[tokio::test]
async fn restarts_before_the_first_registration_keep_one_code() {
    let h = setup_fresh(relaxed()).await;
    let codes = async || -> Vec<String> {
        sqlx::query_scalar("SELECT code FROM registration_invites")
            .fetch_all(&h.state.pg)
            .await
            .expect("codes")
    };
    bootstrap(&h.state).await.expect("bootstrap");
    let first = codes().await;
    assert_eq!(first.len(), 1);
    let (a, b) = tokio::join!(bootstrap(&h.state), bootstrap(&h.state));
    a.and(b).expect("bootstrap again");
    assert_eq!(codes().await, first);

    let body = registration("admin", "correct horse", &first[0]);
    let url = format!("{}/auth/register", h.base_url);
    let (status, body) = call("POST", url, "", Some(body)).await;
    assert_eq!((status, &body["account"]["is_admin"]), (200, &json!(true)));
    bootstrap(&h.state).await.expect("bootstrap with accounts");
    assert_eq!(codes().await, first, "no code once an account exists");
}

/// Upgrading a database from before migration 5, with a Call in it.
#[tokio::test]
async fn migrations_upgrade_a_populated_database() {
    let h = setup_fresh(relaxed()).await;
    let a = account(&h.state, "old").await;
    let g = guild(&h.state, &[a.id]).await;
    sqlx::raw_sql(
        "ALTER TABLE voice_participants DROP COLUMN conn_id; \
         DROP INDEX idx_attachments_unclaimed; \
         DELETE FROM schema_migrations WHERE version >= 5;",
    )
    .execute(&h.state.pg)
    .await
    .expect("back to version 4");
    sqlx::query("INSERT INTO voice_participants(channel_id, account_id) VALUES ($1, $2)")
        .bind(g.voice)
        .bind(a.id)
        .execute(&h.state.pg)
        .await
        .expect("old participation");

    let upgraded = boot(&h.state.config).await.expect("boot");
    let conn: String =
        sqlx::query_scalar("SELECT conn_id FROM voice_participants WHERE account_id = $1")
            .bind(a.id)
            .fetch_one(&upgraded.pg)
            .await
            .expect("row survives");
    assert_eq!(conn, "");
}

#[tokio::test]
async fn address_budget_follows_the_proxys_entry() {
    let h = setup_with(AuthLimits::new(2, 1)).await;
    let body = || json!({"username": "nobody_here", "password": "whatever1"});
    // Whatever the client claims, its requests share one budget.
    for (n, expected) in [(1, 401), (2, 401), (3, 429)] {
        let claimed = format!("198.51.100.{n}");
        let (status, answer) =
            auth_from(&h.base_url, "login", &claimed, "203.0.113.9", body()).await;
        assert_eq!(status, expected, "{answer}");
        if status == 429 {
            assert_eq!(answer["code"], "rate_limited");
        }
    }
    let (status, _) = auth_from(&h.base_url, "login", "1.1.1.1", "203.0.113.10", body()).await;
    assert_eq!(status, 401, "another client has its own budget");
}

#[tokio::test]
async fn username_budget_spans_addresses_and_spares_the_holder() {
    let h = setup_with(AuthLimits::new(1000, 1)).await;
    let name = unique_name("target");
    let code = mint_invite(&h.state).await;
    let home = "198.51.100.1";
    let right = json!({"username": name, "password": "correct horse"});
    let wrong = json!({"username": name, "password": "battery staple"});
    let body = registration(&name, "correct horse", &code);
    let (status, _) = auth_from(&h.base_url, "register", "x", home, body).await;
    assert_eq!(status, 200);

    // A restart in between: known addresses outlive the process.
    let h = setup_with(AuthLimits::new(1000, 1)).await;
    let login = async |ip: &str, body: &Value| {
        auth_from(&h.base_url, "login", "x", ip, body.clone())
            .await
            .0
    };
    // Two addresses keep the shared budget spent.
    let mut refused = 0;
    for n in 0..16 {
        let ip = format!("203.0.113.{}", n % 2);
        refused += usize::from(login(&ip, &wrong).await == 429);
    }
    assert_eq!(refused, 6);
    assert_eq!(login("198.51.100.77", &right).await, 200, "a new place");
    // Many addresses use up the reserve as well.
    for n in 10..15 {
        login(&format!("203.0.113.{n}"), &wrong).await;
    }
    assert_eq!(login("198.51.100.78", &right).await, 429);
    for ip in [home, "198.51.100.77"] {
        assert_eq!(login(ip, &right).await, 200, "{ip} signed in before");
    }

    let known: Vec<String> = redis::cmd("ZRANGE")
        .arg(format!("known:{name}"))
        .arg(0)
        .arg(-1)
        .query_async(&mut h.state.redis.clone())
        .await
        .expect("known addresses");
    assert_eq!(known.len(), 2);
    assert!(known.iter().all(|entry| !entry.contains("198.51")));
}

#[tokio::test]
async fn known_addresses_are_bounded() {
    let h = setup().await;
    let name = unique_name("roaming");
    let ip = |n: u8| Some(std::net::IpAddr::from([192, 0, 2, n]));
    let mut redis = h.state.redis.clone();
    // Sign-ins of the past, oldest first.
    for n in 0..30 {
        rate_limit::remember(&redis, &name, ip(n))
            .await
            .expect("remember");
        redis::pipe()
            .cmd("ZUNIONSTORE")
            .arg(format!("known:{name}"))
            .arg(1)
            .arg(format!("known:{name}"))
            .arg("WEIGHTS")
            .arg(0.9999)
            .query_async::<()>(&mut redis)
            .await
            .expect("age");
    }
    let mut known = Vec::new();
    for n in 0..30 {
        if rate_limit::is_known(&redis, &name, ip(n))
            .await
            .expect("lookup")
        {
            known.push(n);
        }
    }
    assert_eq!(known, (10..30).collect::<Vec<u8>>());
}

#[tokio::test]
async fn password_length_applies_to_registration_only() {
    let h = setup_with(relaxed()).await;
    let url = format!("{}/auth/register", h.base_url);
    for password in ["short12", "", &"x".repeat(1025)] {
        let code = mint_invite(&h.state).await;
        let body = registration(&unique_name("pw"), password, &code);
        let (status, body) = call("POST", url.clone(), "", Some(body)).await;
        assert_eq!((status, &body["code"]), (400, &json!("invalid_request")));
    }
    // An Account from before the minimum.
    let old = account(&h.state, "oldpw").await;
    let hash = passwd::hash("tiny".into())
        .await
        .unwrap_or_else(|e| panic!("hash: {e}"));
    sqlx::query("UPDATE accounts SET password_hash = $1 WHERE id = $2")
        .bind(hash)
        .bind(old.id)
        .execute(&h.state.pg)
        .await
        .expect("set password");
    assert_eq!(login(&h.base_url, &old.username, "tiny").await.1, old.id);
}

#[tokio::test]
async fn redis_never_holds_a_token_and_the_gateway_takes_a_bearer_header() {
    let h = setup().await;
    let a = account(&h.state, "tok").await;
    let keys: Vec<String> = redis::cmd("KEYS")
        .arg("*")
        .query_async(&mut h.state.redis.clone())
        .await
        .expect("keys");
    assert!(keys.contains(&format!("sess:{}", session::session_id(&a.token))));
    assert!(!keys.iter().any(|k| k.contains(&a.token)));
    let pointer: String = redis::cmd("GET")
        .arg(format!("sessacct:{}", a.id))
        .query_async(&mut h.state.redis.clone())
        .await
        .expect("pointer");
    assert_eq!(pointer, session::session_id(&a.token));
    // What Redis does hold is no credential.
    let (status, _) = call("GET", format!("{}/auth/me", h.base_url), &pointer, None).await;
    assert_eq!(status, 401);

    let upgrade = async |token: &str| {
        let mut request = format!("{}?protocol={PROTOCOL_VERSION}", h.ws_url)
            .into_client_request()
            .expect("request");
        let value = format!("Bearer {token}").parse().expect("header");
        request.headers_mut().insert("authorization", value);
        tokio_tungstenite::connect_async(request).await
    };
    assert!(upgrade(&a.token).await.is_ok());
    assert!(upgrade("nonsense").await.is_err());
}

#[tokio::test]
async fn readiness_tracks_dependencies_and_liveness_does_not() {
    let h = setup().await;
    let get = async |path: &str| {
        call("GET", format!("{}{path}", h.base_url), "", None)
            .await
            .0
    };
    assert_eq!((get("/healthz").await, get("/readyz").await), (200, 200));
    h.state.pg.close().await;
    assert_eq!((get("/healthz").await, get("/readyz").await), (200, 503));
}

#[tokio::test]
async fn one_time_keys_follow_the_identity() {
    let h = setup().await;
    let a = account(&h.state, "ident").await;
    let otk = format!("{}/keys/otk", h.base_url);
    let identity = format!("{}/keys/identity", h.base_url);
    let count = async |token: &str| call("GET", otk.clone(), token, None).await.1["count"].clone();
    let upload = async |token: &str, keys: Vec<String>| {
        let body = json!({"one_time_keys": keys});
        call("POST", otk.clone(), token, Some(body)).await.0
    };
    let set_identity = async |token: &str, key: &str| {
        let body = json!({"identity_key": key});
        call("PUT", identity.clone(), token, Some(body)).await.0
    };

    let batch = |tag: &str| (0..10).map(|n| format!("{tag}{n}:{}", key(n))).collect();
    assert_eq!(upload(&a.token, batch("a")).await, 204);
    assert_eq!(count(&a.token).await, 10);
    // The same identity again (every sign-in uploads it) keeps the pool.
    assert_eq!(set_identity(&a.token, IDENTITY_KEY).await, 204);
    assert_eq!(count(&a.token).await, 10);
    // A new one starts empty.
    assert_eq!(set_identity(&a.token, &key(7)).await, 204);
    assert_eq!(count(&a.token).await, 0);

    // Malformed keys change nothing.
    for bad in ["nocolon", ":AAAA", "id:tooshort", "id:"] {
        assert_eq!(upload(&a.token, vec![bad.into()]).await, 400, "{bad}");
    }
    let long_id = format!("{}:{}", "i".repeat(65), key(1));
    assert_eq!(upload(&a.token, vec![long_id]).await, 400);
    assert_eq!(upload(&a.token, vec![format!("\0:{}", key(1))]).await, 400);
    assert_eq!(set_identity(&a.token, "a2V5").await, 400);
    assert_eq!(count(&a.token).await, 0);

    // The pool and each upload are bounded.
    let many = |from: u32, n: u32| {
        (from..from + n)
            .map(|i| format!("k{i}:{}", key(1)))
            .collect()
    };
    assert_eq!(upload(&a.token, many(0, 51)).await, 400);
    for page in 0..4 {
        assert_eq!(upload(&a.token, many(page * 50, 50)).await, 204);
    }
    assert_eq!(upload(&a.token, many(200, 1)).await, 400);
    assert_eq!(count(&a.token).await, 200);

    // The replaced device can no longer add keys to the new one's pool.
    let new = sign_in(&h.state, a.id, &a.username).await;
    assert_eq!(set_identity(&new, &key(8)).await, 204);
    assert_eq!(upload(&a.token, batch("late")).await, 401);
    assert_eq!(count(&new).await, 0);
}

#[tokio::test]
async fn keys_go_to_related_accounts_once_and_in_moderation() {
    let h = setup().await;
    let holder = account(&h.state, "holder").await;
    let friend = account(&h.state, "friend").await;
    let member = account(&h.state, "member").await;
    let stranger = account(&h.state, "stranger").await;
    befriend(&h.state, holder.id, friend.id).await;
    guild(&h.state, &[holder.id, member.id]).await;
    let keys: Vec<String> = (0..20).map(|n| format!("k{n}:{}", key(n))).collect();
    let body = json!({"one_time_keys": keys});
    let otk = format!("{}/keys/otk", h.base_url);
    assert_eq!(call("POST", otk, &holder.token, Some(body)).await.0, 204);

    let claim = async |token: &str, id: i64| {
        call("GET", format!("{}/keys/{id}", h.base_url), token, None).await
    };
    // Strangers, one's own id and unknown ids are all refused alike.
    for (token, id) in [
        (&stranger.token, holder.id),
        (&holder.token, holder.id),
        (&stranger.token, i64::MAX),
    ] {
        let (status, body) = claim(token, id).await;
        assert_eq!((status, &body["code"]), (403, &json!("forbidden")));
    }

    let mut handed_out = Vec::new();
    for token in [&friend.token, &member.token] {
        for n in 1..=7 {
            let (status, body) = claim(token, holder.id).await;
            assert_eq!(status, 200);
            assert_eq!(body["identity_key"], IDENTITY_KEY);
            match body["one_time_key"].as_str() {
                Some(key) => handed_out.push(key.to_owned()),
                None => assert!(n > 5, "claim {n} is within the allowance"),
            }
        }
    }
    assert_eq!(handed_out.len(), 10, "five each");
    handed_out.sort();
    handed_out.dedup();
    assert_eq!(handed_out.len(), 10, "each key once");
}

#[tokio::test]
async fn overlapping_claims_take_different_keys() {
    let h = setup().await;
    let holder = account(&h.state, "pool").await;
    let mut peers = Vec::new();
    for _ in 0..8 {
        peers.push(account(&h.state, "peer").await);
    }
    let ids: Vec<i64> = peers.iter().map(|p| p.id).chain([holder.id]).collect();
    guild(&h.state, &ids).await;
    let keys: Vec<String> = (0..8).map(|n| format!("k{n}:{}", key(n))).collect();
    let body = json!({"one_time_keys": keys});
    let otk = format!("{}/keys/otk", h.base_url);
    assert_eq!(call("POST", otk, &holder.token, Some(body)).await.0, 204);

    // Somebody is in the middle of taking a key: the next caller gets another
    // one instead of waiting for it.
    let mut tx = h.state.pg.begin().await.expect("begin");
    let taken: String = sqlx::query_scalar(
        "SELECT key_id FROM one_time_keys WHERE account_id = $1 LIMIT 1 FOR UPDATE",
    )
    .bind(holder.id)
    .fetch_one(&mut *tx)
    .await
    .expect("a key");
    let url = format!("{}/keys/{}", h.base_url, holder.id);
    let early = peers.remove(0);
    let first = call("GET", url, &early.token, None);
    let (_, first) = tokio::time::timeout(std::time::Duration::from_secs(5), first)
        .await
        .expect("does not wait");
    let first = first["one_time_key"].as_str().expect("a key").to_owned();
    assert!(!first.starts_with(&format!("{taken}:")));
    tx.rollback().await.expect("rollback");

    let mut claims = tokio::task::JoinSet::new();
    for peer in peers {
        let url = format!("{}/keys/{}", h.base_url, holder.id);
        claims.spawn(async move { call("GET", url, &peer.token, None).await.1 });
    }
    let mut got: Vec<String> = claims
        .join_all()
        .await
        .iter()
        .map(|body| body["one_time_key"].as_str().expect("a key").to_owned())
        .collect();
    got.push(first);
    got.sort();
    got.dedup();
    assert_eq!(got.len(), 8);
}

/// Signing in on a second device while the first one is connected, then
/// messaging a DM peer: the everyday path through all of the above.
#[tokio::test]
async fn second_sign_in_takes_over() {
    let h = setup().await;
    let a = account(&h.state, "dev").await;
    let b = account(&h.state, "pal").await;
    befriend(&h.state, a.id, b.id).await;
    let channel = dm(&h.state, a.id, b.id).await;
    let mut old = Gateway::open(&h, &a.token).await;
    let token = sign_in(&h.state, a.id, &a.username).await;
    assert_eq!(
        old.closed().await,
        Some(bysyc_common::protocol::CLOSE_SESSION_ENDED)
    );
    let url = format!("{}/channels/{channel}/messages", h.base_url);
    let body = || {
        Some(json!({"kind": "chat", "content": "AAAA", "reply_to": null, "attachment_id": null}))
    };
    assert_eq!(call("POST", url.clone(), &a.token, body()).await.0, 401);
    assert_eq!(call("POST", url, &token, body()).await.0, 200);
}

/// A device that is being replaced cannot put its identity key back, even when
/// its request was already under way.
#[tokio::test]
async fn a_replaced_device_cannot_set_the_identity() {
    let h = setup().await;
    let a = account(&h.state, "swap").await;
    let mut held = h.state.pg.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE")
        .bind(a.id)
        .execute(&mut *held)
        .await
        .expect("lock");
    let url = format!("{}/keys/identity", h.base_url);
    let body = json!({"identity_key": key(1)});
    let old = tokio::spawn({
        let token = a.token.clone();
        async move { call("PUT", url, &token, Some(body)).await.0 }
    });
    lock_waiters(&h.state.pg, 1).await;
    sign_in(&h.state, a.id, &a.username).await;
    held.commit().await.expect("release");
    assert_eq!(old.await.expect("request"), 401);
    let stored: String = sqlx::query_scalar("SELECT identity_key FROM accounts WHERE id = $1")
        .bind(a.id)
        .fetch_one(&h.state.pg)
        .await
        .expect("key");
    assert_eq!(stored, IDENTITY_KEY);
}
