//! Hermetic multi-account integration test: spins the bysyc-server router up
//! IN-PROCESS (no separate binary), backed by containerized postgres +
//! redis, then drives the real client stack (`net.rs`, `state.rs`,
//! `store.rs`, the Olm/Megolm engine) through [`common::Side`] against the
//! ephemeral port axum is bound to.
//!
//! Runs by default — NOT `#[ignore]`, NOT `BYSYC_E2E`-gated. Needs Docker
//! for the postgres/redis containers. If Docker is unavailable, `cargo test
//! -p bysyc-client` still runs every other (unit) test; this one fails to
//! acquire its containers and is skipped by filtering `--skip hermetic`.
//!
//! S3: the chat text path (`Envelope::Chat`) never touches S3, and
//! `bysyc_server::boot` constructs the S3 client lazily (no connection at
//! boot), so no localstack/minio container is started — `S3_ENDPOINT` points
//! at a placeholder that is never contacted.

mod common;

use std::time::Duration;

use bysyc_client::state::{accept_identity, guard};
use bysyc_client::store::Locked;
use bysyc_common::protocol::{
    AccountBrief, ChannelKind, CreateGuildInviteRequest, CreateGuildRequest, FriendList, GuildInfo,
    JoinGuildRequest, OpenDmRequest,
};
use bysyc_server::{AuthLimits, Config, boot, router_with, ws};
use eframe::egui::Context as EguiContext;
use rand::distr::{Alphanumeric, SampleString};
use testcontainers::{ImageExt, runners::AsyncRunner};
use testcontainers_modules::{postgres, redis};

use common::Side;

/// A fresh 22-char alphanumeric registration code, matching the format the
/// server's own `make_invite` mints (so the `registration_invites` row and
/// the auth register flow accept it verbatim).
fn invite_code() -> String {
    Alphanumeric.sample_string(&mut rand::rng(), 22)
}

/// The server under test with its containers; everything goes away on drop.
struct Instance {
    base: String,
    pg: sqlx::PgPool,
    server_task: tokio::task::JoinHandle<()>,
    _state: bysyc_server::AppState,
    _pg_container: testcontainers::ContainerAsync<postgres::Postgres>,
    _redis_container: testcontainers::ContainerAsync<redis::Redis>,
}

impl Instance {
    async fn start() -> Instance {
        // Tags are pinned: the module defaults (postgres 11, redis 5) predate
        // what the server needs — sessions rely on GETEX (redis 6.2+).
        let pg = postgres::Postgres::default().with_tag("16-alpine").start();
        let redis = redis::Redis::default().with_tag("7-alpine").start();
        let (pg_container, redis_container) = tokio::join!(pg, redis);
        let pg_container = pg_container.expect("start postgres container");
        let redis_container = redis_container.expect("start redis container");
        let pg_host = pg_container.get_host().await.expect("pg host");
        let pg_port = pg_container
            .get_host_port_ipv4(5432)
            .await
            .expect("pg port");
        let rd_host = redis_container.get_host().await.expect("redis host");
        let rd_port = redis_container
            .get_host_port_ipv4(6379)
            .await
            .expect("redis port");
        let redis_url = format!("redis://{rd_host}:{rd_port}/1");

        // S3 endpoint is a placeholder; the chat text path never reaches it.
        let config = Config {
            database_url: format!("postgres://postgres:postgres@{pg_host}:{pg_port}/postgres"),
            redis_url: redis_url.clone(),
            s3_endpoint: "http://127.0.0.1:8333".into(),
            s3_public_endpoint: "http://127.0.0.1:8333".into(),
            s3_access_key: "bysyc".into(),
            s3_secret_key: "bysyc".into(),
            s3_bucket: "bysyc".into(),
            turn_addr: "localhost:3478".into(),
            turn_secret: "bysyc".into(),
            attachment_max_bytes: 50 * 1024 * 1024,
            db_max_connections: 4,
        };
        let state = boot(&config).await.expect("boot in-process server");
        ws::start_event_bus(&redis_url, 2);
        // All accounts sign in from one address here.
        let app = router_with(state.clone(), AuthLimits::new(1000, 0));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral");
        let addr = listener.local_addr().expect("listener addr");
        let server_task = tokio::spawn(async move {
            // into_make_service_with_connect_info injects the peer SocketAddr
            // so the auth rate-limiter keys on the real client IP (matches
            // main.rs).
            let serve = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            );
            if let Err(e) = serve.await {
                eprintln!("hermetic: axum::serve exited: {e}");
            }
        });
        Instance {
            base: format!("http://{addr}"),
            pg: state.pg.clone(),
            server_task,
            _state: state,
            _pg_container: pg_container,
            _redis_container: redis_container,
        }
    }

    /// Mint a registration invite straight into the DB. The first account to
    /// register becomes the Instance admin.
    async fn invite(&self) -> String {
        let code = invite_code();
        sqlx::query("INSERT INTO registration_invites(code) VALUES ($1)")
            .bind(&code)
            .execute(&self.pg)
            .await
            .expect("insert invite");
        code
    }

    async fn register(&self, ctx: &EguiContext, name: &str) -> Side {
        let rt = tokio::runtime::Handle::current();
        let invite = self.invite().await;
        let name = format!("{name}_{}", rand::random::<u32>());
        Side::register(&rt, ctx, &self.base, &name, PASSWORD, &invite).await
    }

    /// Discard the one-time keys the server holds for an account.
    async fn drop_one_time_keys(&self, account_id: i64) {
        sqlx::query("DELETE FROM one_time_keys WHERE account_id = $1")
            .bind(account_id)
            .execute(&self.pg)
            .await
            .expect("delete one-time keys");
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        self.server_task.abort();
    }
}

const PASSWORD: &str = "herm-pass-correct-horse";

/// All scenarios share one Instance (the server's event bus is one per
/// process) and take turns.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scenarios_hermetic() {
    let instance = Instance::start().await;
    two_accounts_full_flow(&instance).await;
    every_member_gets_the_key_even_late(&instance).await;
    a_changed_identity_blocks_until_accepted(&instance).await;
}

async fn two_accounts_full_flow(instance: &Instance) {
    let base = instance.base.clone();
    let (invite_a, invite_b) = (instance.invite().await, instance.invite().await);

    // The flow mirrors tests/e2e.rs::two_accounts_full_flow.
    let rt = tokio::runtime::Handle::current();
    let ctx = EguiContext::default();

    let suffix = rand::random::<u32>();
    let name_a = format!("herm_a_{suffix}");
    let name_b = format!("herm_b_{suffix}");
    println!("hermetic: accounts {name_a} / {name_b} against {base}");

    let mut a = Side::register(&rt, &ctx, &base, &name_a, PASSWORD, &invite_a).await;
    let b = Side::register(&rt, &ctx, &base, &name_b, PASSWORD, &invite_b).await;
    let (a_id, b_id) = (a.account_id, b.account_id);
    println!("hermetic: both registered and Ready (a={a_id}, b={b_id})");

    // Friendship: a requests, b gets FriendRequested over WS, b accepts, a
    // sees FriendRequestAccepted over WS.
    a.net
        .send_friend_request(b_id)
        .await
        .expect("friend request");
    b.wait_until(
        "b receives FriendRequested via WS",
        || {
            b.with_main(|m| m.incoming_requests.iter().any(|x| x.id == a_id))
                .unwrap_or(false)
        },
        || {
            format!(
                "b's incoming_requests never contained a: {:?}",
                b.with_main(|m| m.incoming_requests.clone())
            )
        },
    )
    .await;
    b.net.accept_friend_request(a_id).await.expect("accept");
    a.wait_until(
        "a receives FriendRequestAccepted via WS",
        || {
            a.with_main(|m| m.friends.iter().any(|x| x.id == b_id))
                .unwrap_or(false)
        },
        || {
            format!(
                "a's friends never contained b: {:?}",
                a.with_main(|m| m.friends.clone())
            )
        },
    )
    .await;
    let FriendList {
        friends: b_friends, ..
    } = b.net.friends().await.expect("b /friends");
    assert!(
        b_friends.iter().any(|x| x.id == a_id),
        "b's friend list is missing a ({a_id}): {b_friends:?}"
    );

    // Presence edges: reconnect a (friendship now exists) so the server fans
    // out Presence{true}; then drop again to observe Presence{false}.
    a.drop_ws();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    a.respawn_ws(&rt, &ctx);
    a.wait_until(
        "a's reconnected socket reaches Ready",
        || a.connection_online(),
        || format!("{} never got Ready after respawn", name_a),
    )
    .await;
    b.wait_until(
        "b sees a online",
        || b.sees_online(a_id),
        || {
            format!(
                "b never saw {} online after reconnect (online={:?})",
                name_a,
                b.with_main(|m| m.online.clone()).unwrap_or_default()
            )
        },
    )
    .await;
    a.drop_ws();
    b.wait_until(
        "b sees a go offline",
        || !b.sees_online(a_id),
        || {
            format!(
                "b still saw {} online after the socket dropped (online={:?})",
                name_a,
                b.with_main(|m| m.online.clone()).unwrap_or_default()
            )
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    a.respawn_ws(&rt, &ctx);
    a.wait_until(
        "a's second reconnect reaches Ready",
        || a.connection_online(),
        || format!("{} never got Ready after the second respawn", name_a),
    )
    .await;

    // DM, both directions. a opens it; the UI-side push into the world is
    // replicated here (it lives in an egui closure in the real app).
    let dm = a
        .net
        .open_dm(&OpenDmRequest { account_id: b_id })
        .await
        .expect("open DM");
    let dm_ch = dm.channel.id;
    {
        let mut st = guard(&a.state);
        if let Some(m) = st.main_mut()
            && !m.dms.iter().any(|d| d.channel.id == dm_ch)
        {
            m.dms.push(dm.clone());
        }
    }
    let dm_b = b
        .net
        .open_dm(&OpenDmRequest { account_id: a_id })
        .await
        .expect("b open DM");
    assert_eq!(dm_b.channel.id, dm_ch, "open_dm must be idempotent");
    {
        let mut st = guard(&b.state);
        if let Some(m) = st.main_mut() {
            if !m.dms.iter().any(|d| d.channel.id == dm_ch) {
                m.dms.push(dm_b.clone());
            }
            if let Some(h) = m.net.as_ref() {
                h.heartbeat();
            }
        }
    }
    {
        let mut st = guard(&a.state);
        if let Some(m) = st.main_mut()
            && let Some(h) = m.net.as_ref()
        {
            h.heartbeat();
        }
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    // a → b through the real send path: Megolm session created, key shared
    // to b over Olm via the mailbox, message POSTed.
    let text1 = "hello herm";
    let dto1 = a.send_chat(dm_ch, text1).await;
    assert_ne!(dto1.content, text1, "message content must be ciphertext");
    b.wait_for_plaintext(dto1.id, dm_ch, text1, "b decrypts a's first DM")
        .await;
    assert!(
        b.with_main(|m| {
            m.messages
                .get(&dm_ch)
                .map(|v| v.iter().any(|x| x.id == dto1.id))
                .unwrap_or(false)
        })
        .unwrap_or(false),
        "b's live message cache must hold message {}",
        dto1.id
    );

    // b → a: b's first outbound Megolm session is shared to a over Olm.
    let text2 = "hi from b";
    let dto2 = b.send_chat(dm_ch, text2).await;
    a.wait_for_plaintext(dto2.id, dm_ch, text2, "a decrypts b's reply")
        .await;

    // Session reuse: a's second send rides the same outbound Megolm session
    // — same session id, no re-share, no rotation.
    let sid_after_first = a
        .engine()
        .and_then(|e| e.outbound_session_id(dm_ch))
        .expect("a must track the DM session id after the first send");
    let text3 = "hello again";
    let dto3 = a.send_chat(dm_ch, text3).await;
    let sid_after_third = a
        .engine()
        .and_then(|e| e.outbound_session_id(dm_ch))
        .expect("a must still track the DM session id");
    assert_eq!(
        sid_after_first, sid_after_third,
        "the DM session must not rotate between sends"
    );
    assert!(
        a.engine().expect("a engine").owed_shares(dm_ch).is_empty(),
        "no share may be pending after a reuse send"
    );
    b.wait_for_plaintext(
        dto3.id,
        dm_ch,
        text3,
        "b decrypts a's second DM (session reuse)",
    )
    .await;

    // Guild: b creates one (default text channel), invites a, a joins by
    // code. b's MemberJoined widens the share roster; a gets GuildJoined.
    let guild = b
        .net
        .create_guild(&CreateGuildRequest {
            name: format!("herm_g_{suffix}"),
        })
        .await
        .expect("create guild");
    let guild_id = guild.id;
    {
        let mut st = guard(&b.state);
        if let Some(m) = st.main_mut()
            && !m.guilds.iter().any(|g| g.id == guild_id)
        {
            m.guilds.push(guild.clone());
        }
    }
    let text_channel = guild
        .channels
        .iter()
        .find(|c| c.kind == ChannelKind::Text)
        .expect("guild has a default text channel");
    let invite = b
        .net
        .create_guild_invite(
            guild_id,
            &CreateGuildInviteRequest {
                max_uses: Some(1),
                ttl_secs: None,
            },
        )
        .await
        .expect("create guild invite");
    a.net
        .join_guild(&JoinGuildRequest { code: invite.code })
        .await
        .expect("join guild");
    {
        let mut st = guard(&a.state);
        if let Some(m) = st.main_mut()
            && let Some(h) = m.net.as_ref()
        {
            h.heartbeat();
        }
    }
    a.wait_until(
        "a receives GuildJoined via WS",
        || {
            a.with_main(|m| m.guilds.iter().any(|g| g.id == guild_id))
                .unwrap_or(false)
        },
        || format!("a's guilds never contained {guild_id}"),
    )
    .await;
    b.wait_until(
        "b sees MemberJoined(a) via WS",
        || {
            b.with_main(|m| {
                m.guild_members
                    .get(&guild_id)
                    .is_some_and(|roster| roster.contains(&a_id))
            })
            .unwrap_or(false)
        },
        || format!("b's roster for {guild_id} never contained a"),
    )
    .await;

    // b's first guild message: new Megolm session shared over the mailbox to
    // the newcomer a, who must decrypt it.
    let text4 = format!("guild hello {suffix}");
    let dto4 = b.send_chat(text_channel.id, &text4).await;
    a.wait_for_plaintext(
        dto4.id,
        text_channel.id,
        &text4,
        "a decrypts b's guild message",
    )
    .await;

    // Absence, restart, another device.
    // a loses the network. Meanwhile b deletes a message a holds and sends
    // new ones, the last of them in the guild.
    a.drop_ws();
    b.net
        .delete_message(dm_ch, dto2.id)
        .await
        .expect("b deletes its reply");
    let missed_dm = b.send_chat(dm_ch, "while you were out").await;
    let missed_guild = b.send_chat(text_channel.id, "guild, too").await;

    // a restarts the app offline: the world and old messages are there.
    let mut a = a.restart().await;
    assert!(!a.connection_online());
    assert!(
        a.with_main(|m| {
            m.friends.iter().any(|f| f.id == b_id)
                && m.dms.iter().any(|d| d.channel.id == dm_ch)
                && m.guilds.iter().any(|g| g.id == guild_id)
        })
        .unwrap(),
        "the cached world must open offline"
    );
    let held = |side: &Side, channel| -> Vec<i64> {
        let store = bysyc_client::state::guard(&side.store);
        let rows = store.messages_for(channel, None, 100);
        rows.iter().map(|m| m.id).collect()
    };
    assert_eq!(held(&a, dm_ch), [dto1.id, dto2.id, dto3.id]);

    // Back online, everything missed arrives, decrypted, exactly once.
    a.respawn_ws(&rt, &ctx);
    a.wait_for_plaintext(
        missed_dm.id,
        dm_ch,
        "while you were out",
        "a decrypts the DM sent during the absence",
    )
    .await;
    a.wait_for_plaintext(
        missed_guild.id,
        text_channel.id,
        "guild, too",
        "a decrypts the guild message sent during the absence",
    )
    .await;
    assert_eq!(held(&a, dm_ch), [dto1.id, dto3.id, missed_dm.id]);
    assert_eq!(held(&a, text_channel.id), [dto4.id, missed_guild.id]);
    assert!(
        a.with_main(|m| m.unread.contains(&dm_ch) && m.unread.contains(&text_channel.id))
            .unwrap(),
        "missed messages are unread"
    );

    // a signs in on another device: the first one is signed out for good, at
    // the latest when it reconnects.
    let a2 = Side::new_device(&rt, &ctx, &base, &name_a, PASSWORD).await;
    a.drop_ws();
    tokio::time::sleep(Duration::from_millis(200)).await;
    a.respawn_ws(&rt, &ctx);
    a.wait_until(
        "the first device signs out",
        || !a.is_logged_in(),
        || "a is still logged in".into(),
    )
    .await;
    assert_eq!(a2.account_id, a_id);
    a2.wait_until(
        "the new device is online",
        || a2.connection_online(),
        || "a2 never got Ready".into(),
    )
    .await;
    let a = a2;

    a.shutdown().await;
    b.shutdown().await;
    println!(
        "hermetic: FULL FLOW GREEN — friends, presence, DM E2EE both ways, \
         session reuse, guild share to newcomer"
    );
}

/// Sync the gateway's channel subscriptions, as the UI does after joining a
/// guild or opening a DM, and give it a moment to take effect.
async fn resubscribe(sides: &[&Side]) {
    for side in sides {
        side.wait_until(
            "an open connection",
            || side.connection_online(),
            || format!("{} is offline", side.username),
        )
        .await;
        side.with_main(|m| m.net.as_ref().expect("net handle").heartbeat());
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
}

/// `owner` creates a guild that `others` join.
async fn guild_of(owner: &Side, others: &[&Side]) -> GuildInfo {
    let guild = owner
        .net
        .create_guild(&CreateGuildRequest {
            name: "herm guild".into(),
        })
        .await
        .expect("create guild");
    guard(&owner.state)
        .main_mut()
        .expect("signed in")
        .upsert_guild(guild.clone());
    for side in others {
        let request = CreateGuildInviteRequest {
            max_uses: Some(1),
            ttl_secs: None,
        };
        let invite = owner
            .net
            .create_guild_invite(guild.id, &request)
            .await
            .expect("create guild invite");
        side.net
            .join_guild(&JoinGuildRequest { code: invite.code })
            .await
            .expect("join guild");
        side.wait_until(
            "GuildJoined",
            || {
                side.with_main(|m| m.guilds.iter().any(|g| g.id == guild.id))
                    .unwrap_or(false)
            },
            || format!("{} never saw the guild", side.username),
        )
        .await;
    }
    guild
}

fn brief(side: &Side) -> AccountBrief {
    AccountBrief {
        id: side.account_id,
        username: side.username.clone(),
        identity_key: side.engine().expect("engine").identity_key(),
        online: true,
    }
}

/// The owner restarts, so nothing but the member list says who else is in the
/// guild. One member's key cannot be delivered at first: their message waits,
/// also across a restart of theirs, and opens once the share gets through.
async fn every_member_gets_the_key_even_late(instance: &Instance) {
    let ctx = EguiContext::default();
    let owner = instance.register(&ctx, "owner").await;
    let bob = instance.register(&ctx, "bob").await;
    let carol = instance.register(&ctx, "carol").await;
    let guild = guild_of(&owner, &[&bob, &carol]).await;
    let ch = guild
        .channels
        .iter()
        .find(|c| c.kind == ChannelKind::Text)
        .expect("guild has a default text channel")
        .id;

    let owner = owner.restart().await;
    let members = [&owner, &bob, &carol];
    resubscribe(&members).await;
    instance.drop_one_time_keys(carol.account_id).await;

    let first = owner.send_chat(ch, "welcome").await;
    bob.wait_for_plaintext(first.id, ch, "welcome", "bob reads it")
        .await;
    carol
        .wait_until(
            "the message reaches carol",
            || {
                carol
                    .with_main(|m| m.messages.get(&ch).is_some_and(|v| !v.is_empty()))
                    .unwrap_or(false)
            },
            || "it never did".into(),
        )
        .await;
    assert_eq!(guard(&carol.store).plaintext(first.id), None);
    assert_eq!(guard(&carol.store).locked(first.id), Locked::WaitingForKey);
    let owed = |side: &Side| side.engine().expect("engine").owed_shares(ch);
    assert_eq!(owed(&owner).len(), 1, "carol's share stays on the list");

    // Publishes new one-time keys, so the owner's next try goes through.
    let carol = carol.restart().await;
    carol
        .wait_for_plaintext(first.id, ch, "welcome", "carol reads it at last")
        .await;
    assert!(owed(&owner).is_empty());

    // Bob leaves: the next message is under a key he does not have.
    let engine = owner.engine().expect("engine");
    let before = engine.outbound_session_id(ch);
    let leave = format!("{}/guilds/{}/leave", instance.base, guild.id);
    let left = reqwest::Client::new()
        .post(leave)
        .bearer_auth(bob.net.token())
        .send()
        .await
        .expect("leave guild");
    assert!(left.status().is_success());
    owner
        .wait_until(
            "MemberLeft",
            || {
                owner
                    .with_main(|m| m.channel_peer_ids(ch) == Some(vec![carol.account_id]))
                    .unwrap_or(false)
            },
            || "bob is still on the roster".into(),
        )
        .await;
    let second = owner.send_chat(ch, "just us").await;
    assert_ne!(engine.outbound_session_id(ch), before);
    carol
        .wait_for_plaintext(second.id, ch, "just us", "carol has the new key")
        .await;
    let bobs = bob.engine().expect("engine");
    assert!(
        bobs.megolm_decrypt(ch, owner.account_id, &second.content)
            .is_err()
    );

    owner.shutdown().await;
    bob.shutdown().await;
    carol.shutdown().await;
}

/// The peer reinstalls: nothing is encrypted to the new identity, and
/// nothing accepted from it, until the user accepts it. Then both directions
/// work, including what arrived in between.
async fn a_changed_identity_blocks_until_accepted(instance: &Instance) {
    let rt = tokio::runtime::Handle::current();
    let ctx = EguiContext::default();
    let mut alice = instance.register(&ctx, "alice").await;
    let bob = instance.register(&ctx, "bob").await;
    alice
        .net
        .send_friend_request(bob.account_id)
        .await
        .expect("friend request");
    bob.net
        .accept_friend_request(alice.account_id)
        .await
        .expect("accept");
    let open_dm = async |side: &Side, peer: i64| {
        let request = OpenDmRequest { account_id: peer };
        let dm = side.net.open_dm(&request).await.expect("open DM");
        let ch = dm.channel.id;
        if let Some(m) = guard(&side.state).main_mut()
            && !m.dms.iter().any(|d| d.channel.id == ch)
        {
            m.dms.push(dm);
        }
        ch
    };
    let ch = open_dm(&alice, bob.account_id).await;
    open_dm(&bob, alice.account_id).await;
    resubscribe(&[&alice, &bob]).await;
    let hello = alice.send_chat(ch, "hello").await;
    bob.wait_for_plaintext(hello.id, ch, "hello", "bob reads it")
        .await;
    let old_key = brief(&bob).identity_key;

    let bob = Side::new_device(&rt, &ctx, &instance.base, &bob.username, PASSWORD).await;
    let new_key = brief(&bob).identity_key;
    assert_ne!(old_key, new_key);
    open_dm(&bob, alice.account_id).await;

    // Alice learns of the new key with the next Ready.
    alice.drop_ws();
    tokio::time::sleep(Duration::from_millis(300)).await;
    alice.respawn_ws(&rt, &ctx);
    let blocked = |alice: &Side| {
        alice
            .with_main(|m| m.trust.is_blocked(bob.account_id))
            .unwrap_or(false)
    };
    alice
        .wait_until(
            "the new key is noticed",
            || blocked(&alice),
            || "it never was".into(),
        )
        .await;
    // Nor does an offline start take the key in the cached world for granted.
    alice.drop_ws();
    let mut alice = alice.restart().await;
    assert!(!alice.connection_online());
    assert!(blocked(&alice));
    alice.respawn_ws(&rt, &ctx);
    resubscribe(&[&alice, &bob]).await;
    assert!(blocked(&alice));
    let refused = alice.try_send_chat(ch, "secret").await;
    assert!(refused.is_err(), "sent to a key nobody accepted");
    let while_blocked = bob.send_chat(ch, "it is me").await;
    alice
        .wait_until(
            "bob's mail is kept",
            || !guard(&alice.store).held_mail().is_empty(),
            || "it never arrived".into(),
        )
        .await;
    assert_eq!(guard(&alice.store).plaintext(while_blocked.id), None);

    assert!(accept_identity(
        &alice.state,
        &alice.store,
        &ctx,
        &rt,
        bob.account_id,
        &new_key
    ));
    alice
        .wait_for_plaintext(while_blocked.id, ch, "it is me", "the kept share opens")
        .await;
    let secret = alice.send_chat(ch, "secret").await;
    bob.wait_for_plaintext(secret.id, ch, "secret", "bob reads alice again")
        .await;

    // The decision holds: a reconnect does not ask again.
    alice.drop_ws();
    tokio::time::sleep(Duration::from_millis(300)).await;
    alice.respawn_ws(&rt, &ctx);
    resubscribe(&[&alice]).await;
    assert!(!blocked(&alice));

    alice.shutdown().await;
    bob.shutdown().await;
}
