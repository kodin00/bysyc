//! A scriptable stand-in for an Instance, for unit tests of the session,
//! sync and key-upload logic: one Account, one DM, real HTTP and WebSocket.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use bysyc_common::protocol::{
    AccountBrief, AccountInfo, ApiError, ChannelInfo, ChannelKind, DmChannel, ErrorCode,
    LoginRequest, MessageDto, MessageKind, MessagePage, OtkCountResponse, RegisterRequest,
    TokenResponse, UploadOtkRequest, WsServerBody, WsServerMsg, encode_ws_server_msg,
};
use tokio::sync::broadcast;

use crate::accounts::DataDir;
use crate::session::{Credentials, Sessions};
use crate::state::{ClientState, guard};

/// The one channel of the stub, a DM with [`PEER`].
pub const DM: i64 = 10;
pub const PEER: i64 = 7;

/// A directory removed on drop.
pub struct Tmp(pub PathBuf);

impl Tmp {
    pub fn new(tag: &str) -> Tmp {
        let dir = std::env::temp_dir().join(format!("bysyc-unit-{tag}-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        Tmp(dir)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A client on the data directory `dir` that has not signed in yet.
pub fn client(dir: &Tmp) -> Sessions {
    Sessions {
        data: DataDir::open(&dir.0).unwrap(),
        state: Arc::new(Mutex::new(ClientState::new())),
        rt: tokio::runtime::Handle::current(),
        ctx: Default::default(),
    }
}

/// Wait for `done`, or fail naming `what`.
pub async fn eventually(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub fn message(id: i64) -> MessageDto {
    MessageDto {
        id,
        channel_id: DM,
        sender_id: PEER,
        kind: MessageKind::Chat,
        content: "ciphertext".into(),
        reply_to: None,
        attachment: None,
        created_at_ms: id,
    }
}

#[derive(Clone)]
enum Push {
    Msg(Box<WsServerMsg>),
    Close(u16),
}

/// What the stub knows and saw.
#[derive(Default)]
pub struct Facts {
    pub messages: BTreeMap<i64, MessageDto>,
    /// Token of the one valid session.
    pub token: Option<String>,
    pub identity: Option<String>,
    pub otks: Vec<String>,
    /// Answers to give instead of the real one, first match first:
    /// `("GET /ws", status, body)`.
    pub failures: Vec<(&'static str, u16, String)>,
    /// `METHOD /path` of every request, in order.
    pub log: Vec<String>,
    pub usernames: Vec<String>,
}

pub struct Stub {
    pub base: String,
    pub addr: SocketAddr,
    shared: Shared,
    server: tokio::task::JoinHandle<()>,
}

#[derive(Clone)]
struct Shared {
    facts: Arc<Mutex<Facts>>,
    push: broadcast::Sender<Push>,
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Stub {
    pub async fn start() -> Stub {
        Stub::start_on("127.0.0.1:0".parse().unwrap(), Facts::default()).await
    }

    /// Come up on a known address, e.g. one a client already retries.
    pub async fn start_on(addr: SocketAddr, facts: Facts) -> Stub {
        let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shared = Shared {
            facts: Arc::new(Mutex::new(facts)),
            push: broadcast::channel(64).0,
        };
        let app = axum::Router::new()
            .route("/ws", axum::routing::get(gateway))
            .fallback(rest)
            .with_state(shared.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Stub {
            base: format!("http://{addr}"),
            addr,
            shared,
            server,
        }
    }

    /// Go away; the address and what was known can be used to come back.
    pub fn stop(self) -> (SocketAddr, Facts) {
        self.server.abort();
        self.push(Push::Close(1001));
        (self.addr, std::mem::take(&mut self.facts()))
    }

    pub fn facts(&self) -> std::sync::MutexGuard<'_, Facts> {
        guard(&self.shared.facts)
    }

    pub fn fail(&self, request: &'static str, status: u16, body: impl Into<String>) {
        self.facts().failures.push((request, status, body.into()));
    }

    /// How often `request` was made.
    pub fn count(&self, request: &str) -> usize {
        self.facts().log.iter().filter(|r| *r == request).count()
    }

    /// Store a Message and deliver it to the connected client.
    pub fn say(&self, id: i64) {
        self.facts().messages.insert(id, message(id));
        self.push(Push::Msg(Box::new(WsServerMsg {
            body: WsServerBody::Message(message(id)),
        })));
    }

    /// Delete a Message and tell the connected client.
    pub fn delete(&self, id: i64) {
        self.facts().messages.remove(&id);
        self.push(Push::Msg(Box::new(WsServerMsg {
            body: WsServerBody::MessageDeleted {
                channel_id: DM,
                message_id: id,
            },
        })));
    }

    pub fn close(&self, code: u16) {
        self.push(Push::Close(code));
    }

    fn push(&self, push: Push) {
        let _ = self.shared.push.send(push);
    }

    pub fn credentials(&self, username: &str) -> Credentials {
        Credentials {
            instance: self.base.clone(),
            username: username.into(),
            password: "password".into(),
            invite_code: None,
        }
    }
}

/// Body of a failure as the Instance itself words it.
pub fn api_error(code: ErrorCode) -> String {
    serde_json::to_string(&ApiError {
        code,
        message: "stub says no".into(),
    })
    .unwrap()
}

/// Usernames map to stable Account ids.
fn account(username: &str) -> AccountInfo {
    AccountInfo {
        id: username.bytes().map(i64::from).sum(),
        username: username.into(),
        identity_key: String::new(),
        created_at_ms: 0,
        is_admin: false,
    }
}

fn scripted(shared: &Shared, method: &Method, path: &str) -> Option<Response> {
    let mut facts = guard(&shared.facts);
    let request = format!("{method} {path}");
    let hit = facts.failures.iter().position(|(r, ..)| *r == request);
    facts.log.push(request);
    let (_, status, body) = facts.failures.remove(hit?);
    Some((StatusCode::from_u16(status).unwrap(), body).into_response())
}

fn unauthorized() -> Response {
    (StatusCode::UNAUTHORIZED, api_error(ErrorCode::Unauthorized)).into_response()
}

fn sign_in(facts: &mut Facts, username: String) -> Response {
    let token = format!("token-{:08x}", rand::random::<u32>());
    facts.token = Some(token.clone());
    let account = account(&username);
    facts.usernames.push(username);
    axum::Json(TokenResponse { token, account }).into_response()
}

async fn rest(
    State(shared): State<Shared>,
    method: Method,
    uri: Uri,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(failure) = scripted(&shared, &method, uri.path()) {
        return failure;
    }
    let mut facts = guard(&shared.facts);
    match (method.as_str(), uri.path()) {
        ("POST", "/auth/login") => {
            let request: LoginRequest = serde_json::from_slice(&body).unwrap();
            return sign_in(&mut facts, request.username);
        }
        ("POST", "/auth/register") => {
            let request: RegisterRequest = serde_json::from_slice(&body).unwrap();
            facts.identity = Some(request.identity_key);
            return sign_in(&mut facts, request.username);
        }
        _ => {}
    }
    let bearer = headers.get("authorization").and_then(|v| v.to_str().ok());
    if facts.token.is_none()
        || bearer
            != facts
                .token
                .as_ref()
                .map(|t| format!("Bearer {t}"))
                .as_deref()
    {
        return unauthorized();
    }
    match (method.as_str(), uri.path()) {
        ("GET", "/auth/me") => axum::Json(account(facts.usernames.last().unwrap())).into_response(),
        ("POST", "/auth/logout") => {
            facts.token = None;
            StatusCode::NO_CONTENT.into_response()
        }
        ("PUT", "/keys/identity") => {
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            facts.identity = Some(body["identity_key"].as_str().unwrap().into());
            StatusCode::NO_CONTENT.into_response()
        }
        ("GET", "/keys/otk") => axum::Json(OtkCountResponse {
            count: facts.otks.len() as i64,
        })
        .into_response(),
        ("POST", "/keys/otk") => {
            let request: UploadOtkRequest = serde_json::from_slice(&body).unwrap();
            assert!(request.one_time_keys.len() <= 50);
            facts.otks.extend(request.one_time_keys);
            StatusCode::NO_CONTENT.into_response()
        }
        ("GET", "/channels/10/messages") => {
            let limit: usize = query["limit"].parse().unwrap();
            let before = query.get("before").map_or(i64::MAX, |b| b.parse().unwrap());
            let older: Vec<_> = facts.messages.range(..before).map(|(_, m)| m).collect();
            let skip = older.len().saturating_sub(limit);
            axum::Json(MessagePage {
                messages: older[skip..].iter().map(|m| (*m).clone()).collect(),
                has_more: skip > 0,
            })
            .into_response()
        }
        _ => (StatusCode::NOT_FOUND, api_error(ErrorCode::NotFound)).into_response(),
    }
}

async fn gateway(
    State(shared): State<Shared>,
    Query(query): Query<BTreeMap<String, String>>,
    upgrade: WebSocketUpgrade,
) -> Response {
    if let Some(failure) = scripted(&shared, &Method::GET, "/ws") {
        return failure;
    }
    let username = {
        let facts = guard(&shared.facts);
        if facts.token.is_none() || query.get("token") != facts.token.as_ref() {
            return unauthorized();
        }
        facts.usernames.last().unwrap().clone()
    };
    let pushes = shared.push.subscribe();
    upgrade.on_upgrade(move |socket| serve_socket(socket, username, pushes))
}

async fn serve_socket(
    mut socket: WebSocket,
    username: String,
    mut pushes: broadcast::Receiver<Push>,
) {
    let peer = AccountBrief {
        id: PEER,
        username: "peer".into(),
        identity_key: String::new(),
        online: false,
    };
    let ready = WsServerMsg {
        body: WsServerBody::Ready {
            account: account(&username),
            friends: vec![peer.clone()],
            incoming_requests: vec![],
            outgoing_requests: vec![],
            guilds: vec![],
            dm_channels: vec![DmChannel {
                channel: ChannelInfo {
                    id: DM,
                    guild_id: None,
                    kind: ChannelKind::Dm,
                    name: "dm".into(),
                },
                peer,
            }],
            mailbox: vec![],
        },
    };
    let _ = socket
        .send(Message::binary(encode_ws_server_msg(&ready)))
        .await;
    loop {
        tokio::select! {
            push = pushes.recv() => match push {
                Ok(Push::Msg(msg)) => {
                    let _ = socket.send(Message::binary(encode_ws_server_msg(&msg))).await;
                }
                Ok(Push::Close(code)) => {
                    let _ = socket
                        .send(Message::Close(Some(CloseFrame { code, reason: "".into() })))
                        .await;
                    return;
                }
                Err(_) => return,
            },
            frame = socket.recv() => if !matches!(frame, Some(Ok(_))) {
                return;
            },
        }
    }
}
