//! The WebSocket gateway (`GET /ws`) — owned by S4.
//!
//! # Connection lifecycle
//!
//! 1. **Pre-upgrade checks** (failures stay inside the REST error envelope):
//!    `protocol` must equal [`PROTOCOL_VERSION`] (else HTTP 400 +
//!    `ErrorCode::ProtocolVersion`) and the session token must validate to an
//!    account (else 401). The token comes in `Authorization: Bearer`, or in
//!    the `token` query parameter; it is never logged.
//! 2. **Opening** ([`open`]), in this order: subscribe to the account's
//!    topics and wait until Redis confirms; check that the session is still
//!    live; claim the account (below); fan out `Presence{online:true}`; take
//!    the `Ready` snapshot. Whatever is published from the subscription on is
//!    buffered and follows `Ready`, so nothing falls between the two.
//! 3. **Task layout** (single writer):
//!
//!    ```text
//!    [forwarder task] ---msgpack frames--> [out mpsc] --> [writer task] --> socket
//!    [connection loop] --direct replies-----^
//!    ```
//!
//!    `Ready` is queued before the forwarder starts, so it is always the
//!    first frame.
//! 4. **Event delivery — shared subscriber workers.** Instead of one Redis
//!    pub/sub connection per WebSocket connection, a small pool of workers
//!    (`WS_EVENT_WORKERS`, default 4; spawned once in `main`) owns every
//!    Redis subscription in the process. Connections are homed
//!    round-robin to one worker; that worker's single Redis connection
//!    holds the union of its homed connections' topics, so a connection
//!    sees its every topic (`acct:{me}`, `ctl:{me}`, plus `chan:{c}` for each
//!    channel `me` can read) arrive on one ordered stream, preserving
//!    cross-topic publish order. Topic sets are refcounted per worker
//!    in the [`EventBus`]; a worker's first holder of a topic subscribes
//!    it, its last holder out unsubscribes. Workers forward events into
//!    per-worker `tokio::sync::broadcast` rings (transcoding each JSON payload
//!    to a binary MessagePack frame once, so every connection homed on the
//!    worker reuses the same frame bytes); each connection's forwarder task
//!    filters its home ring by its own topics and forwards the frame verbatim.
//!
//!    A connection never skips events silently: one that lags its ring, or
//!    whose worker lost its Redis connection, is closed, and the client
//!    reconnects to a fresh `Ready` and backfills history over REST.
//!
//!    Gaining or losing channels while connected needs no client action.
//!    On [`Control::ChannelsGranted`] the forwarder subscribes to the new
//!    channels and catches up on what was sent there in the meantime
//!    ([`CatchUp`]); on [`Control::ChannelsRevoked`] it stops forwarding at
//!    once. A `Heartbeat` recomputes the topic set, in case a grant got lost.
//!
//!    Voice state is not part of `Ready`: a `VoiceState` for every occupied
//!    voice channel follows it, and one for every voice channel gained later.
//!    They go through Redis (`voice::send_snapshots`), in order with changes.
//! 5. **Liveness**: the server pings every [`Timing::tick`] and closes a
//!    connection it has not heard from (any frame counts, pongs included) for
//!    [`Timing::idle_timeout`]. The same tick refreshes presence and re-checks
//!    the session, which also slides the session's TTL while connected.
//! 6. **Disconnect** (every exit path): give up presence if this connection
//!    still holds it (then fan out `Presence{online:false}`), leave the Calls
//!    this connection joined, publish their `VoiceState`. The REST session
//!    survives. A stopping server does this for all connections
//!    ([`close_all`]).
//!
//! # One live connection per account
//!
//! Every connection has a random id. The newest one stores its id in
//! `presence:{account}` (EX 90s) and announces it with
//! [`Control::Connected`]; older ones close. Presence is refreshed and removed
//! only by the connection whose id it holds, and voice participations carry
//! the id of the connection that joined, so however late an old connection
//! goes away it cannot take its successor's state along (ADR-0007).
//!
//! When a session ends, by logout or a newer sign-in, its connection is closed
//! with [`CLOSE_SESSION_ENDED`]. [`Control`] messages travel over Redis, so
//! all of this holds across server processes; the tick covers a message that
//! got lost.
//!
//! # Limits
//!
//! Frames over [`MAX_CLIENT_FRAME`] are answered with an `Error` (only
//! [`HARD_FRAME_LIMIT`] ends the connection), at most [`MAX_ACK_IDS`] mailbox
//! items are acknowledged at a time, and a client sending faster than
//! [`FRAMES_PER_SEC`] after a burst of [`FRAME_BURST`] is read more slowly.
//!
//! # Schema (S1's migration, landed)
//!
//! - `accounts(id, username, password_hash, identity_key NULLABLE,
//!   created_at TIMESTAMPTZ)` — timestamps are read via
//!   `EXTRACT(EPOCH ...)::bigint` because this sqlx build has no chrono
//!   feature; a NULL identity_key is reported as an empty string
//! - `friends(a, b)`, `friend_requests(from_id, to_id)`
//! - `guilds(id, name, owner_id)`, `guild_members(guild_id, account_id)`
//! - `channels(id, guild_id NULL, kind 'text'|'voice', name)` — DM
//!   channels are `guild_id IS NULL` rows paired in
//!   `dm_channels(channel_id, a, b)` and reported as `ChannelKind::Dm`
//!   on the wire
//! - `mailbox(id, recipient_id, sender_id, content, created_at)`
//! - `voice_participants(channel_id, account_id)`

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::ws::{CloseFrame, Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use axum::response::Response;
use axum::routing::get;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use redis::aio::ConnectionManager;
use sqlx::{PgPool, Row};
use tokio::sync::{Notify, broadcast, mpsc, oneshot, watch};
use tokio::time::Instant;

use bysyc_common::PROTOCOL_VERSION;
use bysyc_common::protocol::{
    AccountBrief, AccountInfo, CLOSE_SESSION_ENDED, ChannelInfo, ChannelKind, DmChannel, ErrorCode,
    GuildInfo, WsClientBody, WsClientMsg, WsServerBody, WsServerMsg, decode_ws_client_msg,
    encode_ws_server_msg,
};

use crate::db::AppState;
use crate::error::ApiError;
use crate::events::{Control, control_publish};
use crate::session;

/// Presence key TTL in seconds; refreshed by client heartbeats and by the
/// server-side tick.
const PRESENCE_TTL_SECS: u64 = 90;
/// Outgoing frame queue depth per connection before backpressure kicks in.
const OUT_QUEUE_DEPTH: usize = 256;
/// Broadcast ring size for the shared event bus; also how far a connection
/// may lag before it is closed.
const EVENT_BUS_CAPACITY: usize = 1024;
/// How long opening a connection waits for Redis to confirm its topics.
const SUBSCRIBE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long one frame may take to leave for the client.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a closing connection waits for the client's side of the closing
/// handshake; dropping the socket earlier could lose the close code.
const CLOSE_GRACE: Duration = Duration::from_secs(5);

/// Largest client frame that is processed: a sealed call signal at the
/// ciphertext cap plus its envelope fits.
const MAX_CLIENT_FRAME: usize = 128 * 1024;
/// Largest client frame that is received at all.
const HARD_FRAME_LIMIT: usize = 512 * 1024;
/// Most mailbox ids in one `AckMailbox`.
const MAX_ACK_IDS: usize = 1024;
/// Most messages a connection catches up on when it gains channels. Usually
/// it is a handful of milliseconds' worth; past this, it starts over.
const MAX_CATCH_UP: usize = 500;
/// Client frames read back to back before pacing sets in: enough for the
/// signaling burst of joining a full Call.
const FRAME_BURST: u32 = 100;
/// Client frames read per second after that.
const FRAMES_PER_SEC: u32 = 20;

/// Liveness intervals of the gateway.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// Cadence of the server's ping, presence refresh and session check.
    pub tick: Duration,
    /// Silence after which a connection counts as dead.
    pub idle_timeout: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            tick: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(75),
        }
    }
}

pub fn router() -> axum::Router<AppState> {
    axum::Router::new().route("/ws", get(ws_upgrade))
}

/// GET /ws?protocol=<version>, with the session token as a bearer header or
/// `token=` in the query — validate before upgrading so failures land in the
/// documented REST error envelope, then hand the socket to the connection
/// task.
async fn ws_upgrade(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let offered = params
        .get("protocol")
        .ok_or_else(|| ApiError::bad(ErrorCode::ProtocolVersion, "missing protocol version"))?;
    let offered: u32 = offered.parse().map_err(|_| {
        ApiError::bad(
            ErrorCode::ProtocolVersion,
            format!("protocol must be {PROTOCOL_VERSION}"),
        )
    })?;
    if offered != PROTOCOL_VERSION {
        return Err(ApiError::bad(
            ErrorCode::ProtocolVersion,
            format!("server speaks protocol {PROTOCOL_VERSION}, client offered {offered}"),
        ));
    }

    let token = match headers.get(AUTHORIZATION) {
        Some(value) => session::bearer_token(Some(value))?,
        None => params
            .get("token")
            .ok_or_else(|| ApiError::unauthorized("missing session token"))?
            .clone(),
    };
    let session = session::session_id(&token);
    let account_id = session::validate_id(&state.redis, &session).await?;

    Ok(ws
        .max_message_size(HARD_FRAME_LIMIT)
        .max_frame_size(HARD_FRAME_LIMIT)
        .on_failed_upgrade(move |e| {
            tracing::warn!(account_id, "websocket upgrade failed: {e}");
        })
        .on_upgrade(move |socket| async move {
            run_connection(&state, socket, Conn::new(account_id, session)).await;
        }))
}

// ---------------------------------------------------------------------------
// Shared event bus (replaces one Redis pub/sub connection per connection)
// ---------------------------------------------------------------------------

/// What the workers put on their rings.
#[derive(Debug)]
enum BusEvent {
    /// An event for clients: the Redis topic it was published to plus the
    /// already-encoded binary frame. The payload arrives from
    /// [`crate::events`] as a JSON `WsServerMsg`; the worker transcodes it
    /// once so every connection homed there shares the same frame bytes.
    Push {
        topic: Arc<str>,
        frame: WsMessage,
        kind: PushKind,
    },
    /// An instruction to the connections holding this `ctl:` topic.
    Control { topic: Arc<str>, control: Control },
    /// The worker's Redis connection broke: anything may have been missed.
    Gap,
}

/// What the forwarder needs to know about the event inside a frame.
#[derive(Clone, Copy, Debug, PartialEq)]
enum PushKind {
    /// A `MailboxAppend` of this item (see [`Mailbox`]).
    MailboxItem(i64),
    /// A `Message` with this id (see [`CatchUp`]).
    Message(i64),
    VoiceState,
    Other,
}

/// Interpret one Redis pub/sub payload. Returns `None` (and logs) for one
/// that does not parse: only this server's publishers write these topics, so
/// that is a bug, not a client error.
fn bus_event(topic: &str, payload: &str) -> Option<BusEvent> {
    let parsed = if topic.starts_with("ctl:") {
        serde_json::from_str(payload).map(|control| BusEvent::Control {
            topic: topic.into(),
            control,
        })
    } else {
        serde_json::from_str::<WsServerMsg>(payload).map(|msg| BusEvent::Push {
            topic: topic.into(),
            kind: match &msg.body {
                WsServerBody::MailboxAppend(item) => PushKind::MailboxItem(item.id),
                WsServerBody::Message(message) => PushKind::Message(message.id),
                WsServerBody::VoiceState { .. } => PushKind::VoiceState,
                _ => PushKind::Other,
            },
            frame: frame_msg(msg),
        })
    };
    parsed
        .inspect_err(|e| tracing::warn!("ignoring undecodable pub/sub payload: {e}"))
        .ok()
}

/// Topic-management command from the registry to one subscriber worker.
#[derive(Debug)]
enum WorkerCmd {
    /// These topics gained their first interested connection on this worker.
    Add(Vec<Arc<str>>),
    /// These topics lost their last interested connection on this worker.
    Remove(Vec<Arc<str>>),
    /// Answer once every command queued before this one is in effect.
    Sync(oneshot::Sender<()>),
}

/// The process-wide fan-out point between Redis pub/sub and every live
/// gateway connection. Connections are sharded round-robin over a small
/// pool of subscriber workers; each worker owns ONE Redis pub/sub
/// connection holding the union of its homed connections' topics and feeds
/// its own broadcast ring. Because every topic a connection cares about
/// rides that single Redis connection, the connection observes events in
/// Redis publish order, which clients rely on (e.g. a Megolm session share
/// published to `acct:{id}` must arrive before the message it unlocks on
/// `chan:{id}`).
struct EventBus {
    /// Per worker: command channel + that worker's broadcast ring.
    workers: Vec<WorkerHandle>,
    /// Per worker: live topic -> holder count (connections homed there).
    /// Commands are queued while this is locked, so a worker sees them in the
    /// order the counts changed.
    registry: Mutex<Vec<HashMap<Arc<str>, usize>>>,
    next_worker: AtomicUsize,
    timing: Timing,
}

struct WorkerHandle {
    /// Unbounded so queueing never waits; what can pile up during a Redis
    /// outage is bounded by the connections opening and closing.
    cmd_tx: mpsc::UnboundedSender<WorkerCmd>,
    events: broadcast::Sender<Arc<BusEvent>>,
}

/// AppState/router state are owned by other files, so the bus rides in a
/// module static installed by [`start_event_bus`] from `main` before the
/// listener binds.
static EVENT_BUS: OnceLock<EventBus> = OnceLock::new();

/// Start `workers` shared subscriber workers and install the process-wide
/// bus. No-op if called twice.
pub fn start_event_bus(redis_url: &str, workers: usize) {
    start_event_bus_with(redis_url, workers, Timing::default());
}

/// [`start_event_bus`] with explicit liveness intervals.
pub fn start_event_bus_with(redis_url: &str, workers: usize, timing: Timing) {
    if EVENT_BUS.get().is_some() {
        return;
    }
    let (bus, worker_rxs) = EventBus::with_workers(workers, timing);
    for (id, cmd_rx) in worker_rxs.into_iter().enumerate() {
        let ring = bus.workers[id].events.clone();
        tokio::spawn(run_event_worker(redis_url.to_owned(), id, cmd_rx, ring));
    }
    let _ = EVENT_BUS.set(bus);
}

impl EventBus {
    fn with_workers(
        workers: usize,
        timing: Timing,
    ) -> (Self, Vec<mpsc::UnboundedReceiver<WorkerCmd>>) {
        let mut handles = Vec::with_capacity(workers);
        let mut worker_rxs = Vec::with_capacity(workers);
        let mut registry = Vec::with_capacity(workers);
        for _ in 0..workers.max(1) {
            let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
            let (events, _) = broadcast::channel(EVENT_BUS_CAPACITY);
            handles.push(WorkerHandle { cmd_tx, events });
            worker_rxs.push(cmd_rx);
            registry.push(HashMap::new());
        }
        (
            Self {
                workers: handles,
                registry: Mutex::new(registry),
                next_worker: AtomicUsize::new(0),
                timing,
            },
            worker_rxs,
        )
    }

    /// Home worker for a new connection (round-robin).
    fn assign(&self) -> usize {
        self.next_worker.fetch_add(1, Ordering::Relaxed) % self.workers.len()
    }

    /// Queue a command for `worker`. Only fails if the worker task is gone;
    /// workers outlive every connection by design.
    fn command(&self, worker: usize, cmd: WorkerCmd) {
        if let Err(e) = self.workers[worker].cmd_tx.send(cmd) {
            tracing::error!("event worker command dropped: {e}");
        }
    }

    /// Move one connection homed at `worker` from `current` topics to
    /// `desired`: the worker's first holder of a topic subscribes it on its
    /// Redis connection, its last holder out unsubscribes. An unchanged set
    /// is a no-op. `current` is updated to `desired`.
    fn set_topics(
        &self,
        worker: usize,
        current: &mut HashSet<Arc<str>>,
        desired: HashSet<Arc<str>>,
    ) {
        if *current == desired {
            return;
        }
        let mut add = Vec::new();
        let mut remove = Vec::new();
        let mut registry = lock(&self.registry);
        let topics = &mut registry[worker];
        for topic in desired.difference(current) {
            let holders = topics.entry(Arc::clone(topic)).or_insert(0);
            *holders += 1;
            if *holders == 1 {
                add.push(Arc::clone(topic));
            }
        }
        for topic in current.difference(&desired) {
            if let Some(holders) = topics.get_mut(topic) {
                *holders -= 1;
                if *holders == 0 {
                    topics.remove(topic);
                    remove.push(Arc::clone(topic));
                }
            }
        }
        if !add.is_empty() {
            self.command(worker, WorkerCmd::Add(add));
        }
        if !remove.is_empty() {
            self.command(worker, WorkerCmd::Remove(remove));
        }
        drop(registry);
        *current = desired;
    }
}

/// One connection's share of the bus: its view of the home worker's ring and
/// the topics it holds there, released on drop.
struct Subscription {
    bus: &'static EventBus,
    home: usize,
    events: broadcast::Receiver<Arc<BusEvent>>,
    topics: HashSet<Arc<str>>,
}

impl Subscription {
    fn new(bus: &'static EventBus) -> Self {
        let home = bus.assign();
        Self {
            bus,
            home,
            events: bus.workers[home].events.subscribe(),
            topics: HashSet::new(),
        }
    }

    fn set(&mut self, desired: HashSet<Arc<str>>) {
        self.bus.set_topics(self.home, &mut self.topics, desired);
    }

    /// Wait until Redis confirmed every topic set so far: events published
    /// after this returns reach [`Self::events`].
    async fn confirmed(&self) -> Result<(), ApiError> {
        let (done, confirmed) = oneshot::channel();
        self.bus.command(self.home, WorkerCmd::Sync(done));
        match tokio::time::timeout(SUBSCRIBE_TIMEOUT, confirmed).await {
            Ok(Ok(())) => Ok(()),
            _ => Err(ApiError::internal("event subscription not confirmed")),
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.set(HashSet::new());
    }
}

/// One shared Redis pub/sub connection holding the union of the topics its
/// homed connections care about. Reconnects with backoff and re-establishes
/// its whole held set; commands queued meanwhile apply once connected. Every
/// received payload goes into its broadcast ring, and so does a
/// [`BusEvent::Gap`] whenever an established connection is lost.
async fn run_event_worker(
    redis_url: String,
    id: usize,
    mut cmd_rx: mpsc::UnboundedReceiver<WorkerCmd>,
    bus_tx: broadcast::Sender<Arc<BusEvent>>,
) {
    let client = match redis::Client::open(redis_url.as_str()) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("invalid redis url for pub/sub: {e}");
            return;
        }
    };

    let mut held: HashSet<Arc<str>> = HashSet::new();
    let mut backoff = Duration::from_secs(1);
    loop {
        // Connect and (re)establish this worker's entire held set.
        let connected = async {
            let mut pubsub = client.get_async_pubsub().await?;
            if !held.is_empty() {
                pubsub.subscribe(names(&held)).await?;
            }
            Ok::<_, redis::RedisError>(pubsub)
        };
        let mut pubsub = match connected.await {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(id, "pub/sub connect failed, retrying in {backoff:?}: {e}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        backoff = Duration::from_secs(1);

        loop {
            // The message stream mutably borrows `pubsub` (and is not
            // Unpin — hence the pin). Binding it per iteration and dropping
            // it before the handlers run lets the command handlers retake
            // the connection between iterations.
            let mut messages = Box::pin(pubsub.on_message());
            let step = tokio::select! {
                cmd = cmd_rx.recv() => Step::Cmd(cmd),
                msg = messages.next() => Step::Msg(msg),
            };
            drop(messages);
            match step {
                Step::Cmd(Some(WorkerCmd::Add(topics))) => {
                    // Record intent first so a failed subscribe is healed
                    // by the reconnect's full resubscribe.
                    held.extend(topics.iter().cloned());
                    if let Err(e) = pubsub.subscribe(names(&topics)).await {
                        tracing::warn!(id, "pub/sub subscribe failed, reconnecting: {e}");
                        break;
                    }
                }
                Step::Cmd(Some(WorkerCmd::Remove(topics))) => {
                    for topic in &topics {
                        held.remove(topic);
                    }
                    if let Err(e) = pubsub.unsubscribe(names(&topics)).await {
                        tracing::warn!(id, "pub/sub unsubscribe failed, reconnecting: {e}");
                        break;
                    }
                }
                Step::Cmd(Some(WorkerCmd::Sync(done))) => {
                    let _ = done.send(()); // the connection may have given up
                }
                Step::Cmd(None) => return, // bus is gone: process shutdown
                Step::Msg(Some(m)) => {
                    if let Ok(payload) = m.get_payload::<String>()
                        && let Some(event) = bus_event(m.get_channel_name(), &payload)
                    {
                        // A send error just means no live receivers right
                        // now — the publish already happened, move on.
                        let _ = bus_tx.send(Arc::new(event));
                    }
                }
                Step::Msg(None) => {
                    tracing::warn!(id, "pub/sub stream ended, reconnecting");
                    break;
                }
            }
        }
        let _ = bus_tx.send(Arc::new(BusEvent::Gap));
    }
}

/// Topic names as a Redis command argument.
fn names<'a>(topics: impl IntoIterator<Item = &'a Arc<str>>) -> Vec<&'a str> {
    topics.into_iter().map(|t| t.as_ref()).collect()
}

/// One resolved event of the worker loop (avoids borrowing `pubsub` inside
/// the select handlers).
enum Step {
    Cmd(Option<WorkerCmd>),
    Msg(Option<redis::Msg>),
}

// ---------------------------------------------------------------------------
// Connection body
// ---------------------------------------------------------------------------

/// What the tasks of one gateway connection share.
struct Conn {
    me: i64,
    /// Random id of this connection (see "One live connection per account").
    id: String,
    /// Id of the session it was opened with.
    session: String,
    mailbox: Mutex<Mailbox>,
    /// Asks the forwarder to recompute the topic set.
    resync: Notify,
}

/// Mailbox delivery on this connection. The `mailbox` table is the source of
/// truth; this only tracks what already went out here.
#[derive(Default)]
struct Mailbox {
    /// Ids sent on this connection and not acknowledged yet.
    sent: HashSet<i64>,
    /// More items are waiting in the table than were sent. While set, live
    /// pushes are held back: those items are in the table too, and arrive in
    /// order with the next page.
    backlog: bool,
}

/// Channels a connection has just gained. The grant reaches it after the fact,
/// so what was sent there before its subscription was in place comes from the
/// database, and live events of these channels wait their turn behind that.
///
/// All of it is held until the connection has received its own
/// [`Control::CaughtUp`], published after the database was read. Everything
/// published before those messages were stored has arrived by then, in
/// particular the session keys that open them, which travel on `acct:{me}`.
struct CatchUp {
    ticket: u64,
    channels: Vec<i64>,
    topics: HashSet<Arc<str>>,
    /// Messages from the database: topic, id and frame.
    stored: Vec<(Arc<str>, i64, WsMessage)>,
    /// Live events held back.
    live: Vec<Arc<BusEvent>>,
}

impl Conn {
    fn new(me: i64, session: String) -> Self {
        Self {
            me,
            id: hex::encode(rand::random::<[u8; 16]>()),
            session,
            mailbox: Mutex::default(),
            resync: Notify::new(),
        }
    }

    /// Whether a live push of mailbox item `id` should go out now.
    fn takes_mailbox_push(&self, id: i64) -> bool {
        let mut mailbox = lock(&self.mailbox);
        !mailbox.backlog && mailbox.sent.insert(id)
    }
}

/// No code panics while holding these locks, and the state stays usable if
/// some ever does.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Why a connection ends.
#[derive(Clone, Copy, Debug, PartialEq)]
enum End {
    /// The client closed the socket or stopped taking frames.
    ClientGone,
    /// Nothing heard for [`Timing::idle_timeout`].
    Idle,
    /// The session behind it ended.
    SessionEnded,
    /// The account opened a newer connection.
    Replaced,
    /// Events were missed; the client has to start over from `Ready`.
    Behind,
    /// The connection could not be set up.
    Failed,
    /// The server is stopping.
    Stopping,
}

impl End {
    fn close_frame(self) -> CloseFrame {
        let (code, reason) = match self {
            End::ClientGone => (1000, ""),
            End::Idle => (1001, "idle"),
            End::SessionEnded => (CLOSE_SESSION_ENDED, "session ended"),
            End::Replaced => (1000, "replaced by a newer connection"),
            End::Behind => (1013, "events missed, reconnect"),
            End::Failed => (1011, "could not open the gateway connection"),
            End::Stopping => (1012, "server restarting"),
        };
        CloseFrame {
            code,
            reason: reason.into(),
        }
    }
}

/// Set once the server is stopping.
static STOPPING: LazyLock<watch::Sender<bool>> = LazyLock::new(|| watch::Sender::new(false));
/// Number of gateway connections in this process, cleanup included.
static OPEN: LazyLock<watch::Sender<usize>> = LazyLock::new(|| watch::Sender::new(0));

/// Counted in [`OPEN`] while it exists.
struct OpenConnection;

impl OpenConnection {
    fn new() -> Self {
        OPEN.send_modify(|n| *n += 1);
        Self
    }
}

impl Drop for OpenConnection {
    fn drop(&mut self) {
        OPEN.send_modify(|n| *n -= 1);
    }
}

/// Close every gateway connection of this process, and any that still comes
/// in, for good. Returns once all of them are cleaned up.
pub async fn close_all() {
    STOPPING.send_replace(true);
    let _ = OPEN.subscribe().wait_for(|open| *open == 0).await;
}

async fn run_connection(state: &AppState, socket: WebSocket, conn: Conn) {
    let _open = OpenConnection::new();
    let conn = Arc::new(conn);
    let me = conn.me;
    let (sink, mut stream) = socket.split();
    let (out, out_rx) = mpsc::channel::<WsMessage>(OUT_QUEUE_DEPTH);
    let (close, close_rx) = oneshot::channel();
    let mut writer = tokio::spawn(write_loop(sink, out_rx, close_rx));

    let mut end = serve(state, &conn, &mut stream, &out).await;
    // A newer sign-in replaces the connection and ends the session; whichever
    // notice came first, the client must learn about the session.
    if end == End::Replaced && session_ended(state, &conn).await {
        end = End::SessionEnded;
    }
    tracing::debug!(me, "gateway connection ends: {end:?}");

    // Tell the client first, then undo what the connection set up: neither
    // waits for a client that no longer responds.
    let _ = close.send(end.close_frame());
    disconnect_cleanup(state, &conn).await;
    let handshake = async {
        let _ = (&mut writer).await;
        while let Some(Ok(_)) = stream.next().await {}
    };
    if tokio::time::timeout(CLOSE_GRACE, handshake).await.is_err() {
        writer.abort();
    }
}

/// Open the connection and run it until it ends.
async fn serve(
    state: &AppState,
    conn: &Arc<Conn>,
    stream: &mut SplitStream<WebSocket>,
    out: &mpsc::Sender<WsMessage>,
) -> End {
    let me = conn.me;
    let Some(bus) = EVENT_BUS.get() else {
        tracing::error!("event bus not started (start_event_bus must run before serving)");
        return End::Failed;
    };
    let subscription = match open(state, bus, conn, out).await {
        Ok(subscription) => subscription,
        Err(e) if e.code == ErrorCode::Unauthorized => return End::SessionEnded,
        Err(e) => {
            tracing::warn!(me, "gateway connection failed to open: {}", e.message);
            return End::Failed;
        }
    };
    let mut forwarder = tokio::spawn(forward_events(
        state.clone(),
        subscription,
        Arc::clone(conn),
        out.clone(),
    ));

    let Timing { tick, idle_timeout } = bus.timing;
    let mut ticker = tokio::time::interval_at(Instant::now() + tick, tick);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_heard = Instant::now();
    let mut pace = Pace::new(Instant::now());
    let mut stopping = std::pin::pin!(async {
        let _ = STOPPING.subscribe().wait_for(|stopping| *stopping).await;
    });
    let end = loop {
        let next_frame = async {
            tokio::time::sleep_until(pace.next_frame_at()).await;
            stream.next().await
        };
        tokio::select! {
            ended = &mut forwarder => break ended.unwrap_or(End::Behind),
            _ = out.closed() => break End::ClientGone,
            _ = tokio::time::sleep_until(last_heard + idle_timeout) => break End::Idle,
            _ = &mut stopping => break End::Stopping,
            _ = ticker.tick() => {
                // A full queue has frames to probe the client with already.
                let _ = out.try_send(WsMessage::Ping(Bytes::new()));
                if session_ended(state, conn).await {
                    break End::SessionEnded;
                }
                if !still_live(state, conn).await {
                    break End::Replaced;
                }
            }
            frame = next_frame => {
                let now = Instant::now();
                last_heard = now;
                pace.frame_read(now);
                match frame {
                    Some(Ok(WsMessage::Binary(data))) => {
                        if !handle_frame(state, conn, out, &data).await {
                            break End::Replaced;
                        }
                    }
                    Some(Ok(WsMessage::Text(_))) => send_error(
                        out,
                        None,
                        ErrorCode::InvalidRequest,
                        "the gateway takes binary MessagePack frames",
                    ),
                    // Pings are answered by axum itself.
                    Some(Ok(WsMessage::Ping(_) | WsMessage::Pong(_))) => {}
                    Some(Ok(WsMessage::Close(_))) | None => break End::ClientGone,
                    Some(Err(e)) => {
                        tracing::debug!(me, "socket read error: {e}");
                        break End::ClientGone;
                    }
                }
            }
        }
    };
    forwarder.abort(); // releases its bus topics
    end
}

/// Bring a connection up and queue `Ready` (see the module docs for why the
/// steps come in this order). The returned subscription has buffered
/// everything published since it was confirmed.
async fn open(
    state: &AppState,
    bus: &'static EventBus,
    conn: &Conn,
    out: &mpsc::Sender<WsMessage>,
) -> Result<Subscription, ApiError> {
    let me = conn.me;
    let mut subscription = Subscription::new(bus);
    let mut channels = my_channels(&state.pg, me).await?;
    subscription.set(topic_names(me, &channels));
    subscription.confirmed().await?;

    // Had the session ended before the subscription was in place, its notice
    // went unheard.
    session::validate_id(&state.redis, &conn.session).await?;
    claim_presence(state, conn).await?;
    crate::voice::sweep_stale(state, me, &conn.id).await?;
    fan_out_presence(state, me, true).await?;

    let ready = loop {
        let ready = ready_snapshot(state, me).await?;
        let in_snapshot: HashSet<i64> = ready
            .guilds
            .iter()
            .flat_map(|g| g.channels.iter().map(|c| c.id))
            .chain(ready.dm_channels.iter().map(|d| d.channel.id))
            .collect();
        if in_snapshot.is_subset(&channels) {
            break ready;
        }
        // A channel appeared since we subscribed: cover it and look again.
        channels = in_snapshot;
        subscription.set(topic_names(me, &channels));
        subscription.confirmed().await?;
    };
    *lock(&conn.mailbox) = Mailbox {
        sent: ready.mailbox.iter().map(|item| item.id).collect(),
        backlog: ready.mailbox_backlog,
    };
    let _ = out
        .send(frame_msg(WsServerMsg {
            body: WsServerBody::Ready {
                account: ready.account,
                friends: ready.friends,
                incoming_requests: ready.incoming_requests,
                outgoing_requests: ready.outgoing_requests,
                guilds: ready.guilds,
                dm_channels: ready.dm_channels,
                mailbox: ready.mailbox,
            },
        }))
        .await;
    crate::voice::send_snapshots(state, me, None).await?;
    Ok(subscription)
}

/// Per-connection pump between its home worker's broadcast ring and the
/// writer task: filters the ring down to this connection's topics, forwards
/// client events verbatim and acts on [`Control`] messages.
async fn forward_events(
    state: AppState,
    mut subscription: Subscription,
    conn: Arc<Conn>,
    out: mpsc::Sender<WsMessage>,
) -> End {
    // Set once our own `Connected` comes by. One seen before that is from a
    // connection we replaced, one after it from the connection replacing us.
    let mut announced = false;
    let mut catch_ups: Vec<CatchUp> = Vec::new();
    let mut tickets = 0..;
    // A step that fails leaves events missing: start over.
    let behind = |e: ApiError| {
        tracing::warn!(conn.me, "gateway connection fell behind: {}", e.message);
        End::Behind
    };
    loop {
        let event = tokio::select! {
            _ = conn.resync.notified() => {
                if let Err(e) = resync(&state, &conn, &mut subscription).await {
                    return behind(e);
                }
                continue;
            }
            event = subscription.events.recv() => event,
        };
        let Ok(event) = event else {
            return End::Behind; // lagged the ring
        };
        match &*event {
            BusEvent::Gap => return End::Behind,
            BusEvent::Push { topic, .. } | BusEvent::Control { topic, .. }
                if !subscription.topics.contains(topic) => {}
            BusEvent::Push { topic, frame, kind } => {
                if let Some(catch_up) = catch_ups.iter_mut().find(|c| c.topics.contains(topic)) {
                    catch_up.live.push(Arc::clone(&event));
                    continue;
                }
                let wanted = match kind {
                    PushKind::MailboxItem(id) => conn.takes_mailbox_push(*id),
                    _ => true,
                };
                if wanted && out.send(frame.clone()).await.is_err() {
                    return End::ClientGone;
                }
            }
            BusEvent::Control { control, .. } => match control {
                Control::SessionEnded { session } if *session == conn.session => {
                    return End::SessionEnded;
                }
                Control::SessionEnded { .. } => {}
                Control::Connected { conn: id } if *id == conn.id => announced = true,
                Control::Connected { .. } if announced => return End::Replaced,
                Control::Connected { .. } => {}
                Control::ChannelsRevoked { channels } => {
                    let mut topics = subscription.topics.clone();
                    for channel in channels {
                        topics.remove(&channel_topic(*channel));
                    }
                    subscription.set(topics);
                }
                Control::ChannelsGranted { channels, since } => {
                    let ticket = tickets.next().unwrap_or_default();
                    match CatchUp::start(&state, &conn, &mut subscription, ticket, channels, *since)
                        .await
                    {
                        Ok(catch_up) => catch_ups.push(catch_up),
                        Err(e) => return behind(e),
                    }
                }
                Control::CaughtUp { conn: id, ticket } => {
                    let done = catch_ups
                        .iter()
                        .position(|c| *id == conn.id && c.ticket == *ticket);
                    let Some(done) = done else { continue };
                    let catch_up = catch_ups.remove(done);
                    let channels = catch_up.channels.clone();
                    for frame in catch_up.finish(&subscription.topics) {
                        if out.send(frame).await.is_err() {
                            return End::ClientGone;
                        }
                    }
                    let snapshots = crate::voice::send_snapshots(&state, conn.me, Some(&channels));
                    if let Err(e) = snapshots.await {
                        return behind(e);
                    }
                }
            },
        }
    }
}

impl CatchUp {
    /// Subscribe to `channels`, as far as the account can still read them, and
    /// collect the messages stored there after id `since`.
    async fn start(
        state: &AppState,
        conn: &Conn,
        subscription: &mut Subscription,
        ticket: u64,
        channels: &[i64],
        since: i64,
    ) -> Result<Self, ApiError> {
        let readable = my_channels(&state.pg, conn.me).await?;
        subscription.set(topic_names(conn.me, &readable));
        subscription.confirmed().await?;
        let channels: Vec<i64> = channels
            .iter()
            .copied()
            .filter(|c| readable.contains(c))
            .collect();
        let messages =
            crate::messages::posted_since(&state.pg, &channels, since, MAX_CATCH_UP + 1).await?;
        if messages.len() > MAX_CATCH_UP {
            return Err(ApiError::internal("too many messages to catch up on"));
        }
        let caught_up = Control::CaughtUp {
            conn: conn.id.clone(),
            ticket,
        };
        crate::events::FanOut::new()
            .control(conn.me, &caught_up)
            .flush(&state.redis_events)
            .await?;
        Ok(Self {
            ticket,
            topics: channels.iter().map(|c| channel_topic(*c)).collect(),
            channels,
            stored: messages
                .into_iter()
                .map(|message| {
                    let (topic, id) = (channel_topic(message.channel_id), message.id);
                    let body = WsServerBody::Message(message);
                    (topic, id, frame_msg(WsServerMsg { body }))
                })
                .collect(),
            live: Vec::new(),
        })
    }

    /// The frames to forward now, each message once, leaving out channels no
    /// longer among `topics`. Voice state is left to the snapshots that follow
    /// a catch-up: one from before could overwrite a newer one sent directly.
    fn finish(self, topics: &HashSet<Arc<str>>) -> Vec<WsMessage> {
        let stored: HashSet<i64> = self.stored.iter().map(|(_, id, _)| *id).collect();
        let live = self.live.iter().filter_map(|event| match &**event {
            BusEvent::Push { topic, frame, kind } if topics.contains(topic) => match kind {
                PushKind::Message(id) if stored.contains(id) => None,
                PushKind::VoiceState => None,
                _ => Some(frame.clone()),
            },
            _ => None,
        });
        self.stored
            .iter()
            .filter(|(topic, ..)| topics.contains(topic))
            .map(|(.., frame)| frame.clone())
            .chain(live)
            .collect()
    }
}

/// Undo everything the connection set up: presence, voice participation,
/// offline fan-out. The REST session intentionally survives — only the
/// gateway goes away.
async fn disconnect_cleanup(state: &AppState, conn: &Conn) {
    let me = conn.me;
    if let Err(e) = crate::voice::leave_all(state, me, &conn.id).await {
        tracing::warn!(me, "voice cleanup failed: {}", e.message);
    }
    match release_presence(&state.redis, conn).await {
        Ok(true) => {
            if let Err(e) = fan_out_presence(state, me, false).await {
                tracing::warn!(me, "offline fan-out failed: {}", e.message);
            }
        }
        Ok(false) => {} // a newer connection keeps the account online
        Err(e) => tracing::warn!(me, "presence release failed: {e}"),
    }
}

/// Whether the session behind `conn` is over. A Redis failure is no answer,
/// so it does not end the connection.
async fn session_ended(state: &AppState, conn: &Conn) -> bool {
    match session::validate_id(&state.redis, &conn.session).await {
        Ok(_) => false,
        Err(e) => e.code == ErrorCode::Unauthorized,
    }
}

/// Paces how fast client frames are read: a token bucket of [`FRAME_BURST`]
/// frames refilled at [`FRAMES_PER_SEC`]. A flooding client is slowed down by
/// TCP backpressure; nothing it sent is lost.
struct Pace {
    /// When the bucket would be full again if no more frames came.
    full_at: Instant,
}

impl Pace {
    const FRAME_COST: Duration = Duration::from_millis(1000 / FRAMES_PER_SEC as u64);

    fn new(now: Instant) -> Self {
        Self { full_at: now }
    }

    /// When the next frame may be read (in the past: right away).
    fn next_frame_at(&self) -> Instant {
        (self.full_at + Self::FRAME_COST)
            .checked_sub(Self::FRAME_COST * FRAME_BURST)
            .unwrap_or(self.full_at)
    }

    fn frame_read(&mut self, now: Instant) {
        self.full_at = self.full_at.max(now) + Self::FRAME_COST;
    }
}

// ---------------------------------------------------------------------------
// Client message handling
// ---------------------------------------------------------------------------

/// Act on one binary client frame. False when it turned out that a newer
/// connection has replaced this one.
async fn handle_frame(
    state: &AppState,
    conn: &Conn,
    out: &mpsc::Sender<WsMessage>,
    data: &[u8],
) -> bool {
    let me = conn.me;
    if data.len() > MAX_CLIENT_FRAME {
        send_error(
            out,
            None,
            ErrorCode::InvalidRequest,
            format!("message exceeds {MAX_CLIENT_FRAME} bytes"),
        );
        return true;
    }
    let msg: WsClientMsg = match decode_ws_client_msg(data) {
        Ok(m) => m,
        Err(e) => {
            send_error(
                out,
                None,
                ErrorCode::InvalidRequest,
                format!("malformed message: {e}"),
            );
            return true;
        }
    };

    match msg.body {
        WsClientBody::Heartbeat => {
            // Refresh liveness and re-sync the subscription set (see module
            // docs). It also moves a mailbox backlog along for a client that
            // has nothing to acknowledge.
            if !still_live(state, conn).await {
                return false;
            }
            conn.resync.notify_one();
            deliver_backlog(state, conn, out).await;
        }
        WsClientBody::Typing { channel_id } => {
            match crate::messages::can_post(&state.pg, me, channel_id).await {
                Ok(true) => {
                    if let Err(e) = crate::events::publish_to_channel(
                        &state.redis_events,
                        channel_id,
                        WsServerBody::Typing {
                            channel_id,
                            account_id: me,
                        },
                    )
                    .await
                    {
                        tracing::warn!(me, channel_id, "typing fan-out failed: {e}");
                    }
                }
                Ok(false) => {
                    let e = crate::messages::cannot_post();
                    send_error(out, Some(msg.id), e.code, e.message);
                }
                Err(e) => {
                    tracing::error!(me, "typing membership check failed: {e:#}");
                    send_error(out, Some(msg.id), ErrorCode::Internal, "database error");
                }
            }
        }
        WsClientBody::AckMailbox { ids } => {
            if ids.is_empty() {
                return true;
            }
            if ids.len() > MAX_ACK_IDS {
                send_error(
                    out,
                    Some(msg.id),
                    ErrorCode::InvalidRequest,
                    format!("at most {MAX_ACK_IDS} ids per ack"),
                );
                return true;
            }
            if let Err(e) =
                sqlx::query("DELETE FROM mailbox WHERE recipient_id = $1 AND id = ANY($2)")
                    .bind(me)
                    .bind(&ids)
                    .execute(&state.pg)
                    .await
            {
                tracing::error!(me, "mailbox ack failed: {e:#}");
                send_error(out, Some(msg.id), ErrorCode::Internal, "database error");
                return true;
            }
            {
                let mut mailbox = lock(&conn.mailbox);
                for id in &ids {
                    mailbox.sent.remove(id);
                }
            }
            deliver_backlog(state, conn, out).await;
        }
        WsClientBody::VoiceJoin { channel_id } => {
            match crate::voice::join(state, channel_id, me, &conn.id).await {
                Ok(_) => {
                    // The joiner learns the participants even if its
                    // subscription has not caught up with a freshly joined
                    // guild yet.
                    let joined = [channel_id];
                    let sent = crate::voice::send_snapshots(state, me, Some(&joined)).await;
                    if let Err(e) = sent {
                        tracing::warn!(me, channel_id, "voice snapshot failed: {}", e.message);
                    }
                }
                Err(e) => send_error(out, Some(msg.id), e.code, e.message),
            }
        }
        WsClientBody::VoiceLeave => {
            // The wire message carries no channel id: leave every Call this
            // connection is in. None is fine (no error, no event). The
            // updated VoiceState reaches the leaver through their
            // still-active chan:{id} subscription.
            if let Err(e) = crate::voice::leave_all(state, me, &conn.id).await {
                send_error(out, Some(msg.id), e.code, e.message);
            }
        }
        WsClientBody::CallSignal { call_id, to, kind } => {
            if let Err(e) = crate::voice::relay_signal(state, call_id, me, to, kind).await {
                send_error(out, Some(msg.id), e.code, e.message);
            }
        }
        // `WsClientBody` is `#[non_exhaustive]` with a `#[serde(other)] Unknown`
        // fallback; the wire contract is "server logs and ignores, never errors
        // for an unknown tag", so unknown variants (and any future variant this
        // version does not know) are dropped here without a reply.
        _ => tracing::debug!(me, "ignoring unrecognized ws client body"),
    }
    true
}

/// Send the next page of a mailbox too large for `Ready`, if there is one.
/// On failure the backlog stays marked, so the next ack or heartbeat retries.
async fn deliver_backlog(state: &AppState, conn: &Conn, out: &mpsc::Sender<WsMessage>) {
    let sent: Vec<i64> = {
        let mut mailbox = lock(&conn.mailbox);
        if !mailbox.backlog {
            return;
        }
        // Live pushes flow again before the table is read: an item stored
        // too late for the page below still gets its push.
        mailbox.backlog = false;
        mailbox.sent.iter().copied().collect()
    };
    let more = match crate::mailbox::next_page(&state.pg, conn.me, &sent).await {
        Ok((items, more)) => {
            for item in items {
                if lock(&conn.mailbox).sent.insert(item.id) {
                    let body = WsServerBody::MailboxAppend(item);
                    let _ = out.send(frame_msg(WsServerMsg { body })).await;
                }
            }
            more
        }
        Err(e) => {
            tracing::error!(conn.me, "mailbox page failed: {e:#}");
            true
        }
    };
    if more {
        lock(&conn.mailbox).backlog = true;
    }
}

fn send_error(
    out: &mpsc::Sender<WsMessage>,
    reply_to: Option<u64>,
    code: ErrorCode,
    message: impl Into<String>,
) {
    let msg = WsServerMsg {
        body: WsServerBody::Error {
            reply_to,
            code,
            message: message.into(),
        },
    };
    // try_send: never block the reader on a stalled client; if the queue
    // is full the socket is wedged anyway.
    let _ = out.try_send(frame_msg(msg));
}

// ---------------------------------------------------------------------------
// Subscription plumbing
// ---------------------------------------------------------------------------

/// Every channel id `me` can currently read: all channels of their guilds
/// (text AND voice — VoiceState/Typing ride the same `chan:{id}` topics)
/// plus their DM channels.
async fn my_channels(pg: &PgPool, me: i64) -> sqlx::Result<HashSet<i64>> {
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT c.id FROM channels c \
         JOIN guild_members gm ON gm.guild_id = c.guild_id \
         WHERE gm.account_id = $1 \
         UNION \
         SELECT dc.channel_id FROM dm_channels dc WHERE dc.a = $1 OR dc.b = $1",
    )
    .bind(me)
    .fetch_all(pg)
    .await?;
    Ok(ids.into_iter().collect())
}

/// The full pub/sub topic set for an account: its directed and control
/// topics plus one topic per readable channel. Topic strings are identical to
/// the ones [`crate::events`] publishes to.
fn topic_names(me: i64, channels: &HashSet<i64>) -> HashSet<Arc<str>> {
    [format!("acct:{me}"), format!("ctl:{me}")]
        .into_iter()
        .map(Arc::from)
        .chain(channels.iter().map(|c| channel_topic(*c)))
        .collect()
}

fn channel_topic(channel_id: i64) -> Arc<str> {
    format!("chan:{channel_id}").into()
}

/// Recompute the topic set from the database. A channel it brings in was
/// granted without the grant having arrived (yet), so its voice state is new to
/// the client too. A database failure keeps the current set until next time.
async fn resync(
    state: &AppState,
    conn: &Conn,
    subscription: &mut Subscription,
) -> Result<(), ApiError> {
    let channels = match my_channels(&state.pg, conn.me).await {
        Ok(channels) => channels,
        Err(e) => {
            tracing::warn!(conn.me, "subscription resync failed: {e:#}");
            return Ok(());
        }
    };
    let gained: Vec<i64> = channels
        .iter()
        .copied()
        .filter(|c| !subscription.topics.contains(&channel_topic(*c)))
        .collect();
    subscription.set(topic_names(conn.me, &channels));
    if gained.is_empty() {
        return Ok(());
    }
    subscription.confirmed().await?;
    crate::voice::send_snapshots(state, conn.me, Some(&gained)).await
}

// ---------------------------------------------------------------------------
// Presence
// ---------------------------------------------------------------------------

/// Refresh `KEYS[1]` for connection `ARGV[1]` unless another one holds it.
static REFRESH_PRESENCE: LazyLock<redis::Script> = LazyLock::new(|| {
    redis::Script::new(
        "local holder = redis.call('GET', KEYS[1]) \
         if holder and holder ~= ARGV[1] then return 0 end \
         redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2]) \
         return 1",
    )
});

/// Remove `KEYS[1]` for connection `ARGV[1]` unless another one holds it.
static RELEASE_PRESENCE: LazyLock<redis::Script> = LazyLock::new(|| {
    redis::Script::new(
        "local holder = redis.call('GET', KEYS[1]) \
         if holder and holder ~= ARGV[1] then return 0 end \
         redis.call('DEL', KEYS[1]) \
         return 1",
    )
});

/// Make `conn` the account's live connection. Taking presence and announcing
/// it is one transaction, so announcements come in the order of the claims.
async fn claim_presence(state: &AppState, conn: &Conn) -> Result<(), redis::RedisError> {
    let connected = Control::Connected {
        conn: conn.id.clone(),
    };
    let (topic, payload) = control_publish(conn.me, &connected);
    redis::pipe()
        .atomic()
        .cmd("SET")
        .arg(format!("presence:{}", conn.me))
        .arg(&conn.id)
        .arg("EX")
        .arg(PRESENCE_TTL_SECS)
        .ignore()
        .publish(topic, payload)
        .ignore()
        .query_async(&mut state.redis.clone())
        .await
}

/// Refresh presence; false when a newer connection has taken it over. A Redis
/// failure is no answer, so it counts as still live.
async fn still_live(state: &AppState, conn: &Conn) -> bool {
    REFRESH_PRESENCE
        .key(format!("presence:{}", conn.me))
        .arg(&conn.id)
        .arg(PRESENCE_TTL_SECS)
        .invoke_async(&mut state.redis.clone())
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(conn.me, "presence refresh failed: {e}");
            true
        })
}

/// Give presence up; false when a newer connection holds it.
async fn release_presence(
    redis: &ConnectionManager,
    conn: &Conn,
) -> Result<bool, redis::RedisError> {
    RELEASE_PRESENCE
        .key(format!("presence:{}", conn.me))
        .arg(&conn.id)
        .invoke_async(&mut redis.clone())
        .await
}

/// Accounts that should hear about `me`'s connectivity: friends plus every
/// co-member of `me`'s guilds.
async fn presence_audience(pg: &PgPool, me: i64) -> sqlx::Result<Vec<i64>> {
    sqlx::query_scalar(
        "SELECT CASE WHEN f.a = $1 THEN f.b ELSE f.a END AS other \
         FROM friends f WHERE f.a = $1 OR f.b = $1 \
         UNION \
         SELECT gm2.account_id \
         FROM guild_members gm1 \
         JOIN guild_members gm2 ON gm1.guild_id = gm2.guild_id \
         WHERE gm1.account_id = $1 AND gm2.account_id <> $1",
    )
    .bind(me)
    .fetch_all(pg)
    .await
}

async fn fan_out_presence(state: &AppState, me: i64, online: bool) -> Result<(), ApiError> {
    let audience = presence_audience(&state.pg, me).await?;
    // One pipelined round trip for the whole audience (see events.rs).
    if let Err(e) = crate::events::publish_to_accounts(
        &state.redis_events,
        &audience,
        WsServerBody::Presence {
            account_id: me,
            online,
        },
    )
    .await
    {
        tracing::warn!(me, "presence fan-out failed: {e}");
    }
    Ok(())
}

/// Set the online flag of every brief from `EXISTS presence:{id}`, in one
/// round trip. Best effort: on Redis failure everyone reads as offline (the
/// protocol explicitly allows stale snapshot presence; live pushes follow).
pub(crate) async fn stamp_presence<'a>(
    redis: &ConnectionManager,
    briefs: impl Iterator<Item = &'a mut AccountBrief>,
) {
    let mut briefs: Vec<&mut AccountBrief> = briefs.collect();
    if briefs.is_empty() {
        return;
    }
    let mut pipe = redis::pipe();
    for brief in &briefs {
        pipe.exists(format!("presence:{}", brief.id));
    }
    match pipe.query_async::<Vec<bool>>(&mut redis.clone()).await {
        Ok(online) => {
            for (brief, online) in briefs.iter_mut().zip(online) {
                brief.online = online;
            }
        }
        Err(e) => tracing::warn!("presence lookup failed, showing everyone offline: {e}"),
    }
}

// ---------------------------------------------------------------------------
// Ready snapshot
// ---------------------------------------------------------------------------

struct Ready {
    account: AccountInfo,
    friends: Vec<AccountBrief>,
    incoming_requests: Vec<AccountBrief>,
    outgoing_requests: Vec<AccountBrief>,
    guilds: Vec<GuildInfo>,
    dm_channels: Vec<DmChannel>,
    /// The first page of waiting items; `mailbox_backlog` if there are more.
    mailbox: Vec<bysyc_common::protocol::MailboxItem>,
    mailbox_backlog: bool,
}

async fn ready_snapshot(state: &AppState, me: i64) -> Result<Ready, ApiError> {
    let pg = &state.pg;

    // Wave 1: every snapshot query is independent — fan them out on the
    // pool instead of paying seven sequential round-trips. Only the
    // guild-channel and presence lookups in wave 2 depend on these results.
    let (
        account_row,
        friends_res,
        incoming_requests_res,
        outgoing_requests_res,
        guild_rows_res,
        dm_rows_res,
        mailbox_res,
    ) = tokio::join!(
        sqlx::query(
            "SELECT id, username, identity_key, \
                    (EXTRACT(EPOCH FROM created_at) * 1000)::bigint AS created_at_ms, \
                    is_admin \
             FROM accounts WHERE id = $1",
        )
        .bind(me)
        .fetch_one(pg),
        briefs(
            pg,
            "SELECT a.id, a.username, a.identity_key \
             FROM friends f \
             JOIN accounts a ON a.id = CASE WHEN f.a = $1 THEN f.b ELSE f.a END \
             WHERE f.a = $1 OR f.b = $1",
            me,
        ),
        briefs(
            pg,
            "SELECT a.id, a.username, a.identity_key \
             FROM friend_requests fr \
             JOIN accounts a ON a.id = fr.from_id \
             WHERE fr.to_id = $1",
            me,
        ),
        briefs(
            pg,
            "SELECT a.id, a.username, a.identity_key \
             FROM friend_requests fr \
             JOIN accounts a ON a.id = fr.to_id \
             WHERE fr.from_id = $1",
            me,
        ),
        sqlx::query(
            "SELECT g.id, g.name, g.owner_id \
             FROM guilds g \
             JOIN guild_members gm ON gm.guild_id = g.id \
             WHERE gm.account_id = $1",
        )
        .bind(me)
        .fetch_all(pg),
        sqlx::query(
            "SELECT dc.channel_id, \
                    a.id AS peer_id, a.username AS peer_username, a.identity_key AS peer_key \
             FROM dm_channels dc \
             JOIN accounts a ON a.id = CASE WHEN dc.a = $1 THEN dc.b ELSE dc.a END \
             WHERE dc.a = $1 OR dc.b = $1",
        )
        .bind(me)
        .fetch_all(pg),
        crate::mailbox::next_page(pg, me, &[]),
    );

    let row = account_row?;
    let account = AccountInfo {
        id: row.try_get("id")?,
        username: row.try_get("username")?,
        identity_key: row
            .try_get::<Option<String>, _>("identity_key")?
            .unwrap_or_default(),
        created_at_ms: row.try_get("created_at_ms")?,
        is_admin: row.try_get("is_admin")?,
    };
    let mut friends = friends_res?;
    let mut incoming_requests = incoming_requests_res?;
    let mut outgoing_requests = outgoing_requests_res?;

    let guild_rows = guild_rows_res?;
    let mut guilds: Vec<GuildInfo> = guild_rows
        .iter()
        .map(|r| -> Result<GuildInfo, sqlx::Error> {
            Ok(GuildInfo {
                id: r.try_get("id")?,
                name: r.try_get("name")?,
                owner_id: r.try_get("owner_id")?,
                channels: Vec::new(),
                members: Vec::new(),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let guild_ids: Vec<i64> = guilds.iter().map(|g| g.id).collect();

    let dm_rows = dm_rows_res?;
    let mut dm_channels = Vec::with_capacity(dm_rows.len());
    for r in dm_rows {
        let peer = AccountBrief {
            id: r.try_get("peer_id")?,
            username: r.try_get("peer_username")?,
            identity_key: r
                .try_get::<Option<String>, _>("peer_key")?
                .unwrap_or_default(),
            online: false,
        };
        // DM channel name is synthesized as the peer's username; clients
        // usually render the peer directly.
        let name = peer.username.clone();
        dm_channels.push(DmChannel {
            channel: ChannelInfo {
                id: r.try_get("channel_id")?,
                guild_id: None,
                kind: ChannelKind::Dm,
                name,
            },
            peer,
        });
    }

    let (mailbox, mailbox_backlog) = mailbox_res?;

    // Wave 2: the guild-channel query needs the guild ids and the presence
    // probe needs the briefs — independent of each other, so they share
    // one wait.
    let briefs = friends
        .iter_mut()
        .chain(incoming_requests.iter_mut())
        .chain(outgoing_requests.iter_mut())
        .chain(dm_channels.iter_mut().map(|d| &mut d.peer));
    let (chan_rows_res, ()) = tokio::join!(
        async {
            if guild_ids.is_empty() {
                Ok(Vec::new())
            } else {
                sqlx::query(
                    "SELECT id, guild_id, kind, name FROM channels WHERE guild_id = ANY($1)",
                )
                .bind(&guild_ids)
                .fetch_all(pg)
                .await
            }
        },
        stamp_presence(&state.redis, briefs),
    );
    // Build a guild_id -> index map once so per-channel attachment is O(1)
    // instead of an O(guilds.len()) linear scan per channel (the previous
    // `find` made snapshot assembly O(guilds * channels) on this loop).
    let guild_idx: HashMap<i64, usize> =
        guilds.iter().enumerate().map(|(i, g)| (g.id, i)).collect();
    for cr in chan_rows_res? {
        let guild_id: i64 = cr.try_get("guild_id")?;
        let Some(&idx) = guild_idx.get(&guild_id) else {
            continue;
        };
        guilds[idx].channels.push(ChannelInfo {
            id: cr.try_get("id")?,
            guild_id: Some(guild_id),
            kind: crate::messages::parse_channel_kind(&cr.try_get::<String, _>("kind")?)
                .ok_or_else(|| ApiError::internal("corrupt channel kind in database"))?,
            name: cr.try_get("name")?,
        });
    }
    crate::guilds::fill_members(state, &mut guilds).await?;

    Ok(Ready {
        account,
        friends,
        incoming_requests,
        outgoing_requests,
        guilds,
        dm_channels,
        mailbox,
        mailbox_backlog,
    })
}

async fn briefs(pg: &PgPool, sql: &'static str, me: i64) -> sqlx::Result<Vec<AccountBrief>> {
    let rows = sqlx::query(sql).bind(me).fetch_all(pg).await?;
    rows.iter()
        .map(|r| {
            Ok(AccountBrief {
                id: r.try_get("id")?,
                username: r.try_get("username")?,
                identity_key: r
                    .try_get::<Option<String>, _>("identity_key")?
                    .unwrap_or_default(),
                online: false,
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------

/// Write queued frames until told to close (which overtakes whatever is still
/// queued) or the client stops taking them.
async fn write_loop(
    mut sink: SplitSink<WebSocket, WsMessage>,
    mut rx: mpsc::Receiver<WsMessage>,
    mut close: oneshot::Receiver<CloseFrame>,
) {
    loop {
        let (msg, last) = tokio::select! {
            biased;
            frame = &mut close => (WsMessage::Close(frame.ok()), true),
            msg = rx.recv() => match msg {
                Some(msg) => (msg, false),
                None => (WsMessage::Close(None), true),
            },
        };
        let sent = tokio::time::timeout(WRITE_TIMEOUT, sink.send(msg)).await;
        if last || !matches!(sent, Ok(Ok(()))) {
            return;
        }
    }
}

/// Encode a server frame as a binary MessagePack message —
/// the gateway's only write format since protocol v2.
fn frame_msg(msg: WsServerMsg) -> WsMessage {
    WsMessage::Binary(encode_ws_server_msg(&msg).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topic_names_cover_direct_control_and_channel_topics() {
        let set = topic_names(7, &HashSet::from([10, 11]));
        assert_eq!(set, topic_set(&["acct:7", "ctl:7", "chan:10", "chan:11"]));
    }

    #[test]
    fn client_events_transcode_from_json_to_msgpack() {
        // The exact bytes `crate::events` puts on Redis (its pinned envelope).
        let payload = r#"{"body":{"presence":{"account_id":2,"online":true}}}"#;
        let Some(BusEvent::Push {
            topic,
            frame: WsMessage::Binary(data),
            kind: PushKind::Other,
        }) = bus_event("acct:1", payload)
        else {
            panic!("expected a binary push");
        };
        assert_eq!(&*topic, "acct:1");
        let parsed = bysyc_common::protocol::decode_ws_server_msg(&data).expect("decodes");
        assert_eq!(
            parsed.body,
            WsServerBody::Presence {
                account_id: 2,
                online: true,
            }
        );
        assert!(bus_event("acct:1", "not json").is_none());
    }

    #[test]
    fn control_messages_never_become_client_frames() {
        let control = Control::Connected { conn: "c".into() };
        let (topic, payload) = control_publish(1, &control);
        let Some(BusEvent::Control { control: got, .. }) = bus_event(&topic, &payload) else {
            panic!("expected a control event");
        };
        assert_eq!(got, control);
        assert!(bus_event("acct:1", &payload).is_none());
    }

    #[test]
    fn assign_is_round_robin_over_all_workers() {
        let (bus, _rxs) = EventBus::with_workers(4, Timing::default());
        let homes: Vec<usize> = (0..8).map(|_| bus.assign()).collect();
        assert_eq!(homes, vec![0, 1, 2, 3, 0, 1, 2, 3]);
        let (one, _rxs) = EventBus::with_workers(1, Timing::default());
        for _ in 0..5 {
            assert_eq!(one.assign(), 0);
        }
    }

    #[test]
    fn pace_allows_a_burst_then_a_steady_rate() {
        let t0 = Instant::now() + Duration::from_secs(60);
        let mut pace = Pace::new(t0);
        for _ in 0..FRAME_BURST {
            assert!(pace.next_frame_at() <= t0);
            pace.frame_read(t0);
        }
        // Bucket empty: one frame per refill interval.
        let step = Duration::from_secs(1) / FRAMES_PER_SEC;
        assert_eq!(pace.next_frame_at(), t0 + step);
        pace.frame_read(t0 + step);
        assert_eq!(pace.next_frame_at(), t0 + step * 2);
        // A quiet spell refills it, but never beyond one burst.
        let later = t0 + Duration::from_secs(3600);
        for _ in 0..FRAME_BURST {
            assert!(pace.next_frame_at() <= later);
            pace.frame_read(later);
        }
        assert!(pace.next_frame_at() > later);
    }

    #[test]
    fn mailbox_pushes_go_out_once_and_wait_for_a_backlog() {
        let conn = Conn::new(1, "session".into());
        lock(&conn.mailbox).sent.insert(5);
        assert!(!conn.takes_mailbox_push(5), "was in Ready already");
        assert!(conn.takes_mailbox_push(6));
        assert!(!conn.takes_mailbox_push(6));
        lock(&conn.mailbox).backlog = true;
        assert!(!conn.takes_mailbox_push(7), "comes with the next page");
    }

    fn topic_set(topics: &[&str]) -> HashSet<Arc<str>> {
        topics.iter().map(|t| Arc::from(*t)).collect()
    }

    #[test]
    fn bus_subscribes_on_first_holder_and_unsubscribes_on_last() {
        let (bus, mut worker_rxs) = EventBus::with_workers(1, Timing::default());
        let mut cmds = worker_rxs.remove(0);

        // First holder: everything gets subscribed.
        let desired = topic_set(&["acct:7", "chan:10"]);
        let mut first = HashSet::new();
        bus.set_topics(0, &mut first, desired.clone());
        assert_eq!(first, desired);
        let Ok(WorkerCmd::Add(added)) = cmds.try_recv() else {
            panic!("expected Add");
        };
        assert_eq!(added.into_iter().collect::<HashSet<_>>(), desired);

        // A second holder of the same topics must not touch the worker,
        // releasing it must not unsubscribe the first, and an unchanged set
        // short-circuits entirely.
        let mut second = HashSet::new();
        bus.set_topics(0, &mut second, desired.clone());
        bus.set_topics(0, &mut second, HashSet::new());
        bus.set_topics(0, &mut first, desired.clone());
        assert!(cmds.try_recv().is_err(), "no worker traffic expected");

        // Last holder out: everything gets unsubscribed.
        bus.set_topics(0, &mut first, HashSet::new());
        let Ok(WorkerCmd::Remove(removed)) = cmds.try_recv() else {
            panic!("expected Remove");
        };
        assert_eq!(removed.into_iter().collect::<HashSet<_>>(), desired);
        assert!(cmds.try_recv().is_err());
    }

    #[test]
    fn workers_track_their_holdings_independently() {
        // The same topic homed on two workers (two connections of different
        // homes both read it) is subscribed once per worker; the rings and
        // refcounts never bleed across workers.
        let (bus, mut worker_rxs) = EventBus::with_workers(2, Timing::default());
        let mut cmds0 = worker_rxs.remove(0);
        let mut cmds1 = worker_rxs.remove(0);

        let desired = topic_set(&["chan:10"]);
        let mut a = HashSet::new();
        let mut b = HashSet::new();
        bus.set_topics(0, &mut a, desired.clone());
        bus.set_topics(1, &mut b, desired.clone());
        assert!(matches!(cmds0.try_recv(), Ok(WorkerCmd::Add(_))));
        assert!(matches!(cmds1.try_recv(), Ok(WorkerCmd::Add(_))));

        // Releasing on one worker leaves the other's subscription intact.
        bus.set_topics(0, &mut a, HashSet::new());
        assert!(matches!(cmds0.try_recv(), Ok(WorkerCmd::Remove(_))));
        assert!(cmds1.try_recv().is_err(), "worker 1 must be untouched");

        bus.set_topics(1, &mut b, HashSet::new());
        assert!(matches!(cmds1.try_recv(), Ok(WorkerCmd::Remove(_))));
    }
}
