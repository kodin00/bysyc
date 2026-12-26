//! Shared integration-test harness for the server crate.
//!
//! One set of ephemeral backing services (Postgres, Redis, LocalStack S3) is
//! started via testcontainers ONCE per test binary, on a dedicated tokio
//! runtime that outlives every `#[tokio::test]` (which dies with its test).
//! The WS event bus is installed on that same long-lived runtime so its
//! Redis subscriber workers survive individual test runtimes.
//!
//! Each test then boots its own server against the shared containers: its own
//! AppState, its own `127.0.0.1:0` port, its own per-IP auth rate limiter.
//! Concurrent tests stay isolated because every account/guild/channel gets a
//! globally unique auto-increment id, so the derived Redis topics
//! (`acct:{id}`, `chan:{id}`) never collide across tests.

// Each test binary uses a different subset of these helpers (the REST-only
// binary never touches ws_url; the voice binary never calls register/login).
// Suppress the per-binary "never used" warnings that would otherwise fail
// `cargo clippy -- -D warnings` on the binaries that don't touch a given
// helper.
#![allow(dead_code)]

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bysyc_common::PROTOCOL_VERSION;
use bysyc_common::protocol::{
    AccountInfo, ApiError, ErrorCode, LoginRequest, RegisterRequest, TokenResponse, WsClientBody,
    WsClientMsg, WsServerBody, decode_ws_server_msg, encode_ws_client_msg,
};
use futures_util::{SinkExt, StreamExt};
use testcontainers::{
    GenericImage, ImageExt,
    core::{IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};
use tokio_tungstenite::tungstenite::Message;

use bysyc_server::ws;
use bysyc_server::{AppState, AuthLimits, Config, boot, router_with, session};

/// A well-formed identity key (32 zero bytes).
pub const IDENTITY_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// How long a readiness poll keeps retrying before giving up. First runs pay
/// the image pull; warm runs finish in a second or two.
const READINESS_TIMEOUT: Duration = Duration::from_secs(120);

// ---------------------------------------------------------------------------
// Backing services (one set per test binary, on a dedicated runtime)
// ---------------------------------------------------------------------------

/// Connection URLs for the shared backing services.
struct EnvUrls {
    database_url: String,
    redis_url: String,
    s3_endpoint: String,
}

static ENV: OnceLock<EnvUrls> = OnceLock::new();

/// Gateway liveness intervals for this test binary; production defaults
/// unless a binary sets it before its first [`setup`].
pub static GATEWAY_TIMING: OnceLock<ws::Timing> = OnceLock::new();

/// The running containers, held by the infra thread until the process exits.
type Containers = [testcontainers::ContainerAsync<GenericImage>; 3];

/// Asks the infra thread to remove the containers.
static TEARDOWN: tokio::sync::Notify = tokio::sync::Notify::const_new();
/// Set by the infra thread once they are gone.
static TORN_DOWN: AtomicBool = AtomicBool::new(false);

/// Runs when the test process exits, whether its tests passed or panicked:
/// statics are never dropped, so nothing else would remove the containers.
/// Only plain sleeping and atomics here; thread locals may be gone already.
extern "C" fn remove_containers() {
    TEARDOWN.notify_one();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !TORN_DOWN.load(Ordering::Acquire) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Resolves when the test run is interrupted (Ctrl-C, or a time limit).
async fn stop_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate()).expect("signal handler");
    let mut interrupt = signal(SignalKind::interrupt()).expect("signal handler");
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
}

/// Start (once) and return the backing-service URLs.
fn env() -> &'static EnvUrls {
    ENV.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .expect("build infra runtime");
        let (tx, rx) = std::sync::mpsc::channel::<EnvUrls>();
        std::thread::Builder::new()
            .name("bysyc-test-infra".into())
            .spawn(move || {
                let (urls, containers) = rt
                    .block_on(start_backing_services())
                    .expect("start backing services");
                // Install the WS event bus on THIS runtime: its subscriber
                // workers must outlive every test, and a per-test runtime is
                // torn down with its test. It spawns, so it needs the runtime
                // entered — this thread is outside `block_on` here.
                let _guard = rt.enter();
                let timing = GATEWAY_TIMING.get_or_init(ws::Timing::default);
                ws::start_event_bus_with(&urls.redis_url, 2, *timing);
                // SAFETY: registers a function that takes nothing and does
                // not unwind.
                let registered = unsafe { libc::atexit(remove_containers) };
                assert_eq!(registered, 0, "register container teardown");
                tx.send(urls).expect("send env urls");
                // The runtime, the containers, and the bus workers stay alive
                // until the process exits.
                rt.block_on(async move {
                    let interrupted = tokio::select! {
                        _ = TEARDOWN.notified() => false,
                        _ = stop_signal() => true,
                    };
                    let removals = containers.map(|c| tokio::spawn(c.rm()));
                    for removal in removals {
                        if let Ok(Err(e)) = removal.await {
                            eprintln!("could not remove a test container: {e}");
                        }
                    }
                    TORN_DOWN.store(true, Ordering::Release);
                    if interrupted {
                        std::process::exit(130);
                    }
                });
            })
            .expect("spawn infra thread");
        rx.recv().expect("backing services started")
    })
}

async fn start_backing_services()
-> Result<(EnvUrls, Containers), Box<dyn std::error::Error + Send + Sync>> {
    let pg = GenericImage::new("postgres", "16")
        .with_exposed_port(5432.tcp())
        .with_wait_for(WaitFor::message_on_stderr(
            "database system is ready to accept connections",
        ))
        .with_env_var("POSTGRES_USER", "bysyc")
        .with_env_var("POSTGRES_PASSWORD", "bysyc")
        .with_env_var("POSTGRES_DB", "bysyc")
        .start()
        .await?;
    let redis = GenericImage::new("redis", "7")
        .with_exposed_port(6379.tcp())
        .with_wait_for(WaitFor::message_on_stdout("Ready to accept connections"))
        .start()
        .await?;
    // Pinned: 4.14.0 is the last release that runs without an auth token.
    let s3 = GenericImage::new("localstack/localstack", "4.14.0")
        .with_exposed_port(4566.tcp())
        .with_env_var("SERVICES", "s3")
        .start()
        .await?;

    let pg_port = pg.get_host_port_ipv4(5432).await?;
    let redis_port = redis.get_host_port_ipv4(6379).await?;
    let s3_port = s3.get_host_port_ipv4(4566).await?;

    // The log waits above are the fast path; these probes are the
    // authoritative readiness check (and cover a log-format drift).
    let database_url = format!("postgres://bysyc:bysyc@127.0.0.1:{pg_port}/bysyc");
    let redis_url = format!("redis://127.0.0.1:{redis_port}");
    let s3_endpoint = format!("http://127.0.0.1:{s3_port}");
    wait_for_pg(&database_url).await?;
    wait_for_tcp(&format!("127.0.0.1:{redis_port}")).await?;
    wait_for_http_200(&format!("{s3_endpoint}/_localstack/health")).await?;

    Ok((
        EnvUrls {
            database_url,
            redis_url,
            s3_endpoint,
        },
        [pg, redis, s3],
    ))
}

async fn wait_for_pg(url: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let deadline = Instant::now() + READINESS_TIMEOUT;
    loop {
        if Instant::now() > deadline {
            return Err(format!("postgres never became ready at {url}").into());
        }
        if sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(url)
            .await
            .is_ok()
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn wait_for_tcp(addr: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let deadline = Instant::now() + READINESS_TIMEOUT;
    loop {
        if Instant::now() > deadline {
            return Err(format!("tcp {addr} never became ready").into());
        }
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

async fn wait_for_http_200(url: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let client = reqwest::Client::builder().build()?;
    let deadline = Instant::now() + READINESS_TIMEOUT;
    loop {
        if Instant::now() > deadline {
            return Err(format!("HTTP 200 never observed at {url}").into());
        }
        if let Ok(resp) = client.get(url).send().await
            && resp.status().is_success()
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

// ---------------------------------------------------------------------------
// Per-test harness
// ---------------------------------------------------------------------------

/// One booted server: HTTP base URL, WS URL, direct-DB AppState, and the
/// serving task (aborted on drop). Backing services are shared, the server
/// is per-test. `ws_url` is read by the WS/voice test binaries; REST-only
/// binaries leave it untouched (hence the allow).
pub struct Harness {
    pub base_url: String,
    #[allow(dead_code)]
    pub ws_url: String,
    pub state: AppState,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// Boot a fresh server against the shared backing services and bind it to an
/// ephemeral loopback port. Runs migrations (idempotent after the first
/// boot), registers no routes beyond the production router.
pub async fn setup() -> Harness {
    setup_with(AuthLimits::from_env()).await
}

/// [`setup`] with explicit auth limits.
pub async fn setup_with(limits: AuthLimits) -> Harness {
    let env = env();
    start(&env.database_url, &env.redis_url, &env.s3_endpoint, limits).await
}

/// [`setup`] with object storage that accepts connections and never answers.
pub async fn setup_with_stalled_s3() -> Harness {
    let env = env();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let s3 = format!("http://{}", listener.local_addr().expect("address"));
    tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            open.push(socket);
        }
    });
    start(
        &env.database_url,
        &env.redis_url,
        &s3,
        AuthLimits::from_env(),
    )
    .await
}

/// Environment for running the server binary on the shared services.
pub fn server_env() -> Vec<(&'static str, String)> {
    let env = env();
    vec![
        ("DATABASE_URL", env.database_url.clone()),
        ("REDIS_URL", env.redis_url.clone()),
        ("S3_ENDPOINT", env.s3_endpoint.clone()),
        ("S3_ACCESS_KEY", "test".into()),
        ("S3_SECRET_KEY", "test".into()),
        ("TURN_SECRET", "t".repeat(32)),
    ]
}

/// [`setup_with`] on an empty database of its own (and its own Redis database,
/// since account ids start over), for what happens before any account exists.
pub async fn setup_fresh(limits: AuthLimits) -> Harness {
    static FRESH: AtomicU64 = AtomicU64::new(1);
    let n = FRESH.fetch_add(1, Ordering::Relaxed);
    let env = env();
    let admin = sqlx::PgPool::connect(&env.database_url)
        .await
        .expect("connect");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE fresh_{n}")))
        .execute(&admin)
        .await
        .expect("create database");
    let (server, _) = env.database_url.rsplit_once('/').expect("database name");
    let database_url = format!("{server}/fresh_{n}");
    let redis_url = format!("{}/{n}", env.redis_url);
    start(&database_url, &redis_url, &env.s3_endpoint, limits).await
}

async fn start(
    database_url: &str,
    redis_url: &str,
    s3_endpoint: &str,
    limits: AuthLimits,
) -> Harness {
    let config = Config {
        database_url: database_url.to_owned(),
        redis_url: redis_url.to_owned(),
        s3_endpoint: s3_endpoint.to_owned(),
        s3_public_endpoint: s3_endpoint.to_owned(),
        s3_access_key: "test".into(),
        s3_secret_key: "test".into(),
        s3_bucket: "bysyc".into(),
        turn_addr: "localhost:3478".into(),
        turn_secret: "bysyc".into(),
        attachment_max_bytes: 50 * 1024 * 1024,
        db_max_connections: 4,
    };
    let state = boot(&config).await.expect("boot");
    let app = router_with(state.clone(), limits);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    Harness {
        base_url: format!("http://127.0.0.1:{port}"),
        ws_url: format!("ws://127.0.0.1:{port}/ws"),
        state,
        server,
    }
}

// ---------------------------------------------------------------------------
// Fixtures and REST helpers
// ---------------------------------------------------------------------------

/// Unique-suffix counter: usernames and invite codes minted straight into
/// the DB only need to be unique within this process.
static NAME_COUNTER: AtomicU64 = AtomicU64::new(1);

/// A username unique across all tests in this binary (`u{tag}_{n}`).
pub fn unique_name(tag: &str) -> String {
    format!("u{}_{}", tag, NAME_COUNTER.fetch_add(1, Ordering::Relaxed))
}

/// Mint a registration invite directly in the DB. This bypasses
/// `db::bootstrap`/`db::make_invite` (both print the code to stdout instead
/// of returning it). The first account to register on a fresh database
/// becomes the Instance admin (see `auth::register`).
pub async fn mint_invite(state: &AppState) -> String {
    let code = format!("inv{}", NAME_COUNTER.fetch_add(1, Ordering::Relaxed));
    sqlx::query("INSERT INTO registration_invites(code) VALUES ($1)")
        .bind(&code)
        .execute(&state.pg)
        .await
        .unwrap_or_else(|e| panic!("mint invite: {e}"));
    code
}

/// Direct-DB-insert an admin account and mint a session token for it.
/// Avoids the "first registrant becomes admin" race when tests run
/// concurrently against the shared DB: this account is admin by row, not
/// by being first. The password hash is a dummy (`'x'`) — never log in via
/// REST; use the returned token for direct API calls.
pub async fn mint_admin(state: &AppState) -> (String, i64) {
    let username = unique_name("admin");
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO accounts(username, password_hash, identity_key, is_admin) \
         VALUES ($1, 'x', $2, true) RETURNING id",
    )
    .bind(&username)
    .bind(IDENTITY_KEY)
    .fetch_one(&state.pg)
    .await
    .unwrap_or_else(|e| panic!("mint admin: {e}"));
    let info = AccountInfo {
        id,
        username,
        identity_key: IDENTITY_KEY.to_string(),
        created_at_ms: 0,
        is_admin: true,
    };
    let token = session::create(&state.redis, id, &info)
        .await
        .map_err(|e| format!("session create: {:?} {}", e.code, e.message))
        .unwrap();
    (token, id)
}

/// Register an account; panics unless it succeeds. Returns (token, id).
pub async fn register(base: &str, username: &str, password: &str, invite: &str) -> (String, i64) {
    let resp = reqwest::Client::new()
        .post(format!("{base}/auth/register"))
        .json(&RegisterRequest {
            username: username.to_string(),
            password: password.to_string(),
            invite_code: invite.to_string(),
            identity_key: IDENTITY_KEY.to_string(),
        })
        .send()
        .await
        .unwrap_or_else(|e| panic!("register {username}: {e}"));
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        panic!("register {username}: expected success, got {status}: {body}");
    }
    let tr: TokenResponse = resp
        .json()
        .await
        .unwrap_or_else(|e| panic!("register {username}: decode response: {e}"));
    (tr.token, tr.account.id)
}

/// Register and return the outcome instead of panicking, for the
/// expected-failure cases (bad or already-used invite).
pub async fn register_status(
    base: &str,
    username: &str,
    password: &str,
    invite: &str,
) -> (reqwest::StatusCode, Option<ApiError>) {
    let resp = reqwest::Client::new()
        .post(format!("{base}/auth/register"))
        .json(&RegisterRequest {
            username: username.to_string(),
            password: password.to_string(),
            invite_code: invite.to_string(),
            identity_key: IDENTITY_KEY.to_string(),
        })
        .send()
        .await
        .unwrap_or_else(|e| panic!("register {username}: {e}"));
    let status = resp.status();
    let err = if status.is_success() {
        None
    } else {
        resp.json::<ApiError>().await.ok()
    };
    (status, err)
}

/// Log in; panics unless it succeeds. Returns (token, id).
pub async fn login(base: &str, username: &str, password: &str) -> (String, i64) {
    let resp = reqwest::Client::new()
        .post(format!("{base}/auth/login"))
        .json(&LoginRequest {
            username: username.to_string(),
            password: password.to_string(),
        })
        .send()
        .await
        .unwrap_or_else(|e| panic!("login {username}: {e}"));
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        panic!("login {username}: expected success, got {status}: {body}");
    }
    let tr: TokenResponse = resp
        .json()
        .await
        .unwrap_or_else(|e| panic!("login {username}: decode response: {e}"));
    (tr.token, tr.account.id)
}

// ---------------------------------------------------------------------------
// Fixtures straight in the database (no registration, no rate-limit budget)
// ---------------------------------------------------------------------------

/// An ordinary account with a live session.
pub struct Account {
    pub id: i64,
    pub username: String,
    pub token: String,
}

pub async fn account(state: &AppState, tag: &str) -> Account {
    let username = unique_name(tag);
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO accounts(username, password_hash, identity_key) \
         VALUES ($1, 'x', $2) RETURNING id",
    )
    .bind(&username)
    .bind(IDENTITY_KEY)
    .fetch_one(&state.pg)
    .await
    .expect("insert account");
    let token = sign_in(state, id, &username).await;
    Account {
        id,
        username,
        token,
    }
}

/// A new session for the account, as a sign-in creates it: the previous one
/// ends.
pub async fn sign_in(state: &AppState, id: i64, username: &str) -> String {
    let info = AccountInfo {
        id,
        username: username.to_owned(),
        identity_key: IDENTITY_KEY.to_owned(),
        created_at_ms: 0,
        is_admin: false,
    };
    session::create(&state.redis, id, &info)
        .await
        .expect("session create")
}

pub async fn befriend(state: &AppState, a: i64, b: i64) {
    sqlx::query("INSERT INTO friends(a, b) VALUES (LEAST($1,$2), GREATEST($1,$2))")
        .bind(a)
        .bind(b)
        .execute(&state.pg)
        .await
        .expect("insert friends");
}

/// Two Friends' DM channel.
pub async fn dm(state: &AppState, a: i64, b: i64) -> i64 {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO channels(guild_id, kind, name) VALUES (NULL, 'text', '') RETURNING id",
    )
    .fetch_one(&state.pg)
    .await
    .expect("insert channel");
    sqlx::query(
        "INSERT INTO dm_channels(channel_id, a, b) VALUES ($1, LEAST($2,$3), GREATEST($2,$3))",
    )
    .bind(id)
    .bind(a)
    .bind(b)
    .execute(&state.pg)
    .await
    .expect("insert dm pair");
    id
}

pub struct Guild {
    pub id: i64,
    pub text: i64,
    pub voice: i64,
}

/// A guild owned by the first of `members`, with one text and one voice
/// channel.
pub async fn guild(state: &AppState, members: &[i64]) -> Guild {
    let id: i64 =
        sqlx::query_scalar("INSERT INTO guilds(name, owner_id) VALUES ('crew', $1) RETURNING id")
            .bind(members[0])
            .fetch_one(&state.pg)
            .await
            .expect("insert guild");
    sqlx::query("INSERT INTO guild_members(guild_id, account_id) SELECT $1, unnest($2::bigint[])")
        .bind(id)
        .bind(members)
        .execute(&state.pg)
        .await
        .expect("insert members");
    let mut channels = [0, 0];
    for (slot, kind) in channels.iter_mut().zip(["text", "voice"]) {
        *slot = sqlx::query_scalar(
            "INSERT INTO channels(guild_id, kind, name) VALUES ($1, $2, 'general') RETURNING id",
        )
        .bind(id)
        .bind(kind)
        .fetch_one(&state.pg)
        .await
        .expect("insert channel");
    }
    let [text, voice] = channels;
    Guild { id, text, voice }
}

/// Wait until `n` statements of this database are waiting for a lock.
pub async fn lock_waiters(pg: &sqlx::PgPool, n: i64) {
    let waiting = "SELECT COUNT(*) FROM pg_stat_activity \
                   WHERE datname = current_database() AND wait_event_type = 'Lock'";
    let deadline = Instant::now() + Duration::from_secs(20);
    while sqlx::query_scalar::<_, i64>(waiting)
        .fetch_one(pg)
        .await
        .expect("waiting")
        < n
    {
        assert!(Instant::now() < deadline, "nobody waits for the lock");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---------------------------------------------------------------------------
// REST calls
// ---------------------------------------------------------------------------

/// One request as `token` with an optional JSON body: status and body (`Null`
/// when empty or not JSON).
pub async fn call(
    method: &str,
    url: String,
    token: &str,
    body: Option<serde_json::Value>,
) -> (u16, serde_json::Value) {
    let mut req = reqwest::Client::new()
        .request(method.parse().expect("method"), &url)
        .timeout(Duration::from_secs(30));
    if !token.is_empty() {
        req = req.bearer_auth(token);
    }
    if let Some(body) = body {
        req = req.json(&body);
    }
    let resp = req
        .send()
        .await
        .unwrap_or_else(|e| panic!("{method} {url}: {e}"));
    let status = resp.status().as_u16();
    let bytes = resp.bytes().await.expect("body");
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

// ---------------------------------------------------------------------------
// Gateway client
// ---------------------------------------------------------------------------

/// How long a gateway test waits for something that must happen.
const GATEWAY_TIMEOUT: Duration = Duration::from_secs(10);

/// What a gateway socket yields next.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Got {
    Event(WsServerBody),
    /// The server closed: its close code, if it sent one.
    Closed(Option<u16>),
}

/// A gateway connection past its `Ready` frame.
pub struct Gateway {
    pub ws: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    pub ready: WsServerBody,
}

impl Gateway {
    pub async fn open(h: &Harness, token: &str) -> Self {
        Self::open_at(&h.ws_url, token).await
    }

    pub async fn open_at(ws_url: &str, token: &str) -> Self {
        let url = format!("{ws_url}?token={token}&protocol={PROTOCOL_VERSION}");
        let (ws, _) = tokio_tungstenite::connect_async(url)
            .await
            .expect("ws connect");
        let mut gateway = Self {
            ws,
            ready: WsServerBody::Unknown,
        };
        match gateway.next().await {
            Got::Event(ready @ WsServerBody::Ready { .. }) => gateway.ready = ready,
            other => panic!("first frame must be Ready, got {other:?}"),
        }
        gateway
    }

    pub async fn send(&mut self, id: u64, body: WsClientBody) {
        let frame = encode_ws_client_msg(&WsClientMsg { id, body });
        self.ws
            .send(Message::Binary(frame.into()))
            .await
            .expect("ws send");
    }

    pub async fn next(&mut self) -> Got {
        tokio::time::timeout(GATEWAY_TIMEOUT, async {
            loop {
                match self.ws.next().await {
                    Some(Ok(Message::Binary(data))) => {
                        let msg = decode_ws_server_msg(&data).expect("msgpack decode");
                        return Got::Event(msg.body);
                    }
                    Some(Ok(Message::Close(frame))) => {
                        return Got::Closed(frame.map(|f| f.code.into()));
                    }
                    None | Some(Err(_)) => return Got::Closed(None),
                    Some(Ok(_)) => {}
                }
            }
        })
        .await
        .expect("nothing arrived in time")
    }

    /// The next event; the connection must still be open.
    pub async fn event(&mut self) -> WsServerBody {
        self.wait_for(Some).await
    }

    /// The next event `pick` returns something for; others are skipped.
    pub async fn wait_for<T>(&mut self, mut pick: impl FnMut(WsServerBody) -> Option<T>) -> T {
        loop {
            match self.next().await {
                Got::Event(body) => {
                    if let Some(found) = pick(body) {
                        return found;
                    }
                }
                Got::Closed(code) => panic!("closed ({code:?}) while waiting for an event"),
            }
        }
    }

    /// The error answering client message `id`.
    pub async fn error_for(&mut self, id: u64) -> ErrorCode {
        self.wait_for(|body| match body {
            WsServerBody::Error {
                reply_to: Some(to),
                code,
                ..
            } if to == id => Some(code),
            _ => None,
        })
        .await
    }

    /// Read until the server closes; its close code.
    pub async fn closed(&mut self) -> Option<u16> {
        loop {
            if let Got::Closed(code) = self.next().await {
                return code;
            }
        }
    }

    /// Everything that arrives within `window`.
    pub async fn drain(&mut self, window: Duration) -> Vec<WsServerBody> {
        let mut events = Vec::new();
        let _ = tokio::time::timeout(window, async {
            loop {
                match self.next().await {
                    Got::Event(body) => events.push(body),
                    Got::Closed(code) => panic!("closed ({code:?}) while draining"),
                }
            }
        })
        .await;
        events
    }
}
