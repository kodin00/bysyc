//! Networking: the REST client ([`Net`]), the realtime gateway loop
//! ([`run_ws`]), and the clone-able [`NetHandle`] the rest of the client
//! uses for both.
//!
//! # REST surface (contract for the server crate)
//!
//! Paths pinned by `common/src/protocol.rs` are followed exactly:
//!
//! - `POST /friends/requests` `{"account_id":<i64>}` · `POST
//!   /friends/requests/{id}/accept` · `POST /friends/requests/{id}/decline`
//!   · `DELETE /friends/{id}`
//! - `GET /channels/{id}/messages?before=<id>&limit=<n>` ([`MessagePage`])
//! - `GET /attachments/{id}/download-url` ([`DownloadUrlResponse`])
//! - `GET /ws?token=...&protocol=3` (WebSocket; frames are binary MessagePack)
//!
//! The paths below are the client's assumed contract for endpoints whose
//! routes the server crate still owns (server modules are stubs at the time
//! of writing); they all live in this one file so realignment is one-line:
//!
//! | Method & path | Purpose |
//! |---|---|
//! | `POST /auth/register` | [`RegisterRequest`] → [`TokenResponse`] |
//! | `POST /auth/login` | [`LoginRequest`] → [`TokenResponse`] |
//! | `POST /auth/logout` | invalidate the session token |
//! | `GET /auth/me` | [`AccountInfo`] (session validation) |
//! | `POST /auth/invites` | admin-only: mint a single-use registration invite → `{ "code": <string> }` |
//! | `GET /accounts/by-username/{username}` | username lookup → [`AccountBrief`] |
//! | `GET /friends` | [`FriendList`] |
//! | `PUT /keys/identity` | `{"identity_key":<b64>}` → 204 (keep the published key fresh) |
//! | `POST /keys/otk` | [`UploadOtkRequest`] → 204 |
//! | `GET /keys/otk` | unclaimed one-time prekeys of ours → [`OtkCountResponse`] |
//! | `GET /keys/{account_id}` | atomically claim one OTK → [`ClaimedKeys`] |
//! | `POST /mailbox` | `{"to":<i64>,"content":<b64>}` → 204 (directed Olm items) |
//! | `GET /guilds` | `Vec<`[`GuildInfo`]`>` |
//! | `POST /guilds` | [`CreateGuildRequest`] → [`GuildInfo`] |
//! | `POST /guilds/{id}/channels` | [`CreateChannelRequest`] → [`ChannelInfo`] |
//! | `DELETE /channels/{id}` | delete a channel |
//! | `POST /guilds/{id}/invites` | [`CreateGuildInviteRequest`] → [`GuildInviteDto`] |
//! | `POST /guilds/join` | [`JoinGuildRequest`] → [`GuildInfo`] |
//! | `GET /dms` | `Vec<`[`DmChannel`]`>` |
//! | `POST /dms` | [`OpenDmRequest`] → [`DmChannel`] |
//! | `POST /channels/{id}/messages` | [`SendMessageRequest`] → [`MessageDto`] |
//! | `DELETE /channels/{id}/messages/{id}` | delete a message → 204 (every member is told via a WS `MessageDeleted` broadcast) |
//! | `GET /mailbox` | `Vec<`[`MailboxItem`]`>` |
//! | `POST /attachments` | [`CreateAttachmentRequest`] → [`CreateAttachmentResponse`] |
//! | `POST /attachments/image` | raw WebP body → [`ImageUploadResponse`] (server-side images) |
//! | `GET /turn` | [`TurnInfo`] for C5's calls |
//!
//! Errors: every failing REST response is parsed as [`ApiError`] and the
//! human-readable `message` is surfaced (as `Err(String)`); a body that is
//! not `ApiError` degrades to `Err("HTTP <status>")`. Calls whose caller
//! has to tell failures apart return [`NetError`] instead.
//!
//! No error text carries a URL: the gateway's holds the session token, and
//! presigned ones are credentials of their own.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use bysyc_common::PROTOCOL_VERSION;
use bysyc_common::protocol::{
    ApiError, CLOSE_SESSION_ENDED, ChannelKind, ClaimedKeys, CreateAttachmentRequest,
    CreateAttachmentResponse, CreateChannelRequest, CreateGuildInviteRequest, CreateGuildRequest,
    DmChannel, DownloadUrlResponse, ErrorCode, FriendList, GuildInfo, GuildInviteDto,
    JoinGuildRequest, LoginRequest, MailboxItem, MessageDto, MessagePage, OpenDmRequest,
    OtkCountResponse, RegisterRequest, SendMessageRequest, TokenResponse, TurnInfo,
    UploadOtkRequest, WsClientBody, WsClientMsg, WsServerBody, decode_ws_server_msg,
    encode_ws_client_msg,
};
use eframe::egui::Context;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::{Notify, mpsc};
use tokio_tungstenite::tungstenite;

use crate::crypto::Engine;
use crate::history::History;
use crate::state::{ClientState, Phase, apply_server_msg, guard};
use crate::store::Store;

static MSG_ID: AtomicU64 = AtomicU64::new(1);

/// Next client-chosen correlation id for [`WsClientMsg`].
pub fn next_msg_id() -> u64 {
    MSG_ID.fetch_add(1, Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// REST
// ---------------------------------------------------------------------------

/// The one HTTP pool every [`Net`] shares (login, session restore, WS
/// resync calls, background key publishes). Minting a `reqwest::Client`
/// per call site would give each its own connection pool and TLS session
/// cache, so the app would re-handshake with the Instance per flow; the
/// token is attached per request instead, so sharing never shares auth.
static HTTP: OnceLock<Arc<reqwest::Client>> = OnceLock::new();

/// Largest REST response body read into memory: a full history page of
/// maximum-size Messages stays below 10 MiB.
const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

fn shared_http() -> Arc<reqwest::Client> {
    HTTP.get_or_init(|| {
        let client = reqwest::Client::builder()
            // The API never redirects. Following one could repeat a request
            // with credentials to another host or without encryption.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .build()
            .expect("bysyc: build the HTTP client");
        Arc::new(client)
    })
    .clone()
}

/// Why a request failed, for callers that act on the difference.
#[derive(Clone, Debug, PartialEq)]
pub enum NetError {
    /// No complete answer: offline, DNS, TLS, timeout.
    Unreachable(String),
    /// The Instance (or a proxy before it) answered with a failing status.
    /// `code` is present when the body was the Instance's own [`ApiError`].
    Status {
        status: u16,
        code: Option<ErrorCode>,
        message: String,
    },
    /// A successful answer that cannot be used.
    BadResponse(String),
    /// The answer was fine; handling it here failed.
    Local(String),
}

impl NetError {
    fn unreachable(e: reqwest::Error) -> NetError {
        NetError::Unreachable(format!("network: {}", e.without_url()))
    }

    fn status(status: u16, body: &[u8]) -> NetError {
        match serde_json::from_slice::<ApiError>(body) {
            Ok(api) => NetError::Status {
                status,
                code: Some(api.code),
                message: api.message,
            },
            Err(_) => NetError::Status {
                status,
                code: None,
                message: match status {
                    300..=399 => {
                        "the Instance redirects elsewhere — check its URL (https:// or http://?)"
                            .into()
                    }
                    _ => format!("HTTP {status}"),
                },
            },
        }
    }

    /// The Instance itself says the session token is no longer valid. A
    /// proxy's 401 or any other failure does not end a session.
    pub fn is_session_end(&self) -> bool {
        matches!(
            self,
            NetError::Status {
                status: 401,
                code: Some(ErrorCode::Unauthorized),
                ..
            }
        )
    }

    /// Whether the same request may succeed later.
    pub fn is_transient(&self) -> bool {
        match self {
            NetError::Unreachable(_) => true,
            NetError::Status { status, .. } => matches!(status, 408 | 429 | 500..=599),
            NetError::BadResponse(_) | NetError::Local(_) => false,
        }
    }
}

impl std::fmt::Display for NetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetError::Unreachable(m)
            | NetError::BadResponse(m)
            | NetError::Local(m)
            | NetError::Status { message: m, .. } => f.write_str(m),
        }
    }
}

/// Read a response body, giving up once it exceeds `max` bytes.
pub(crate) async fn read_capped(
    mut resp: reqwest::Response,
    max: usize,
) -> Result<Vec<u8>, NetError> {
    let too_big = || NetError::BadResponse(format!("response larger than {max} bytes"));
    if resp.content_length().is_some_and(|len| len > max as u64) {
        return Err(too_big());
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(NetError::unreachable)? {
        if body.len() + chunk.len() > max {
            return Err(too_big());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// HTTP client for one Instance. Cheap to clone (`reqwest::Client` inside);
/// the token is the caller's session token.
#[derive(Clone)]
pub struct Net {
    base: String,
    token: String,
    http: Arc<reqwest::Client>,
}

impl Net {
    /// Unauthenticated client (register/login).
    pub fn new(base: &str) -> Self {
        Net {
            base: base.trim().trim_end_matches('/').to_string(),
            token: String::new(),
            http: shared_http(),
        }
    }

    /// Client carrying a session token for all calls.
    pub fn authenticated(base: &str, token: &str) -> Self {
        Net {
            token: token.to_string(),
            ..Net::new(base)
        }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    /// Request builder with the bearer token attached when present.
    fn authed(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let b = self.http.request(method, self.url(path));
        if self.token.is_empty() {
            b
        } else {
            b.bearer_auth(&self.token)
        }
    }

    /// Send a request and return the body of a successful answer.
    async fn send(&self, builder: reqwest::RequestBuilder) -> Result<Vec<u8>, NetError> {
        let resp = builder.send().await.map_err(NetError::unreachable)?;
        let status = resp.status();
        let body = read_capped(resp, MAX_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(NetError::status(status.as_u16(), &body));
        }
        Ok(body)
    }

    /// [`Net::send`], parsing the JSON body.
    async fn try_exec<T: serde::de::DeserializeOwned>(
        &self,
        builder: reqwest::RequestBuilder,
    ) -> Result<T, NetError> {
        let body = self.send(builder).await?;
        serde_json::from_slice(&body)
            .map_err(|e| NetError::BadResponse(format!("bad response: {e}")))
    }

    /// Send a request, map any failure to a human-readable string.
    async fn exec<T: serde::de::DeserializeOwned>(
        &self,
        builder: reqwest::RequestBuilder,
    ) -> Result<T, String> {
        self.try_exec(builder).await.map_err(|e| e.to_string())
    }

    /// [`Net::exec`] for endpoints that answer `204 No Content` (logout, key
    /// uploads, mailbox posts): nothing is parsed from the empty body.
    async fn exec_empty(&self, builder: reqwest::RequestBuilder) -> Result<(), String> {
        self.send(builder)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    // -- auth --------------------------------------------------------------

    pub async fn register(&self, req: &RegisterRequest) -> Result<TokenResponse, String> {
        self.exec(self.http.post(self.url("/auth/register")).json(req))
            .await
    }

    pub async fn login(&self, req: &LoginRequest) -> Result<TokenResponse, String> {
        self.exec(self.http.post(self.url("/auth/login")).json(req))
            .await
    }

    pub async fn logout(&self) -> Result<(), String> {
        self.exec_empty(self.authed(reqwest::Method::POST, "/auth/logout"))
            .await
    }

    pub async fn me(&self) -> Result<bysyc_common::protocol::AccountInfo, NetError> {
        self.try_exec(self.authed(reqwest::Method::GET, "/auth/me"))
            .await
    }

    /// Admin-only: mint a single-use registration invite code. Returns the
    /// bare code; non-admin callers get a 403 from the server.
    pub async fn create_invite(&self) -> Result<String, String> {
        let v: serde_json::Value = self
            .exec(self.authed(reqwest::Method::POST, "/auth/invites"))
            .await?;
        v.get("code")
            .and_then(|c| c.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| "invite response missing code".into())
    }

    /// Resolve a username to its [`AccountBrief`] (client-assumed endpoint —
    /// needed because friend requests take an account id).
    pub async fn lookup_username(
        &self,
        username: &str,
    ) -> Result<bysyc_common::protocol::AccountBrief, String> {
        self.exec(self.authed(
            reqwest::Method::GET,
            &format!("/accounts/by-username/{username}"),
        ))
        .await
    }

    // -- friends -----------------------------------------------------------

    pub async fn friends(&self) -> Result<FriendList, String> {
        self.exec(self.authed(reqwest::Method::GET, "/friends"))
            .await
    }

    pub async fn send_friend_request(&self, account_id: i64) -> Result<(), String> {
        // The server answers with the refreshed FriendList; the world is
        // updated from the WS events instead, so only error-check the body.
        self.exec::<serde_json::Value>(
            self.authed(reqwest::Method::POST, "/friends/requests")
                .json(&serde_json::json!({ "account_id": account_id })),
        )
        .await
        .map(|_| ())
    }

    pub async fn accept_friend_request(&self, account_id: i64) -> Result<(), String> {
        self.exec::<serde_json::Value>(self.authed(
            reqwest::Method::POST,
            &format!("/friends/requests/{account_id}/accept"),
        ))
        .await
        .map(|_| ())
    }

    pub async fn decline_friend_request(&self, account_id: i64) -> Result<(), String> {
        self.exec::<serde_json::Value>(self.authed(
            reqwest::Method::POST,
            &format!("/friends/requests/{account_id}/decline"),
        ))
        .await
        .map(|_| ())
    }

    pub async fn remove_friend(&self, account_id: i64) -> Result<(), String> {
        self.exec(self.authed(reqwest::Method::DELETE, &format!("/friends/{account_id}")))
            .await
    }

    // -- keys (Olm prekeys, C2/C3) --------------------------------------------

    /// Keep the Instance's copy of our identity key fresh (`PUT
    /// /keys/identity`, 204). Done after every login/register alongside the
    /// OTK upload; registration also carries the key in its body.
    pub async fn put_identity(&self, identity_key: &str) -> Result<(), String> {
        self.exec_empty(
            self.authed(reqwest::Method::PUT, "/keys/identity")
                .json(&serde_json::json!({ "identity_key": identity_key })),
        )
        .await
    }

    pub async fn upload_otks(&self, req: &UploadOtkRequest) -> Result<(), String> {
        self.exec_empty(self.authed(reqwest::Method::POST, "/keys/otk").json(req))
            .await
    }

    /// How many of our one-time prekeys are still unclaimed; `None` when the
    /// Instance does not know this endpoint.
    pub async fn otk_count(&self) -> Result<Option<i64>, NetError> {
        let answer: Result<OtkCountResponse, _> = self
            .try_exec(self.authed(reqwest::Method::GET, "/keys/otk"))
            .await;
        match answer {
            Ok(held) => Ok(Some(held.count)),
            Err(NetError::Status {
                status: 404 | 405, ..
            }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Claim a peer's identity key plus one one-time prekey. Destructive on
    /// the server: the OTK (if any) is handed out at most once.
    pub async fn claim_otk(&self, account_id: i64) -> Result<ClaimedKeys, String> {
        self.exec(self.authed(reqwest::Method::GET, &format!("/keys/{account_id}")))
            .await
    }

    // -- mailbox (directed Olm items) -----------------------------------------

    /// Queue one directed ciphertext item (a Megolm `SessionShare` in an Olm
    /// envelope) for a peer, online or offline (`POST /mailbox`, 204).
    pub async fn post_mailbox(&self, to: i64, content: &str) -> Result<(), String> {
        self.exec_empty(
            self.authed(reqwest::Method::POST, "/mailbox")
                .json(&serde_json::json!({ "to": to, "content": content })),
        )
        .await
    }

    // -- guilds / channels ---------------------------------------------------

    pub async fn guilds(&self) -> Result<Vec<GuildInfo>, String> {
        self.exec(self.authed(reqwest::Method::GET, "/guilds"))
            .await
    }

    pub async fn create_guild(&self, req: &CreateGuildRequest) -> Result<GuildInfo, String> {
        self.exec(self.authed(reqwest::Method::POST, "/guilds").json(req))
            .await
    }

    pub async fn create_channel(
        &self,
        guild_id: i64,
        req: &CreateChannelRequest,
    ) -> Result<bysyc_common::protocol::ChannelInfo, String> {
        self.exec(
            self.authed(
                reqwest::Method::POST,
                &format!("/guilds/{guild_id}/channels"),
            )
            .json(req),
        )
        .await
    }

    pub async fn delete_channel(&self, channel_id: i64) -> Result<(), String> {
        self.exec(self.authed(reqwest::Method::DELETE, &format!("/channels/{channel_id}")))
            .await
    }

    pub async fn create_guild_invite(
        &self,
        guild_id: i64,
        req: &CreateGuildInviteRequest,
    ) -> Result<GuildInviteDto, String> {
        self.exec(
            self.authed(
                reqwest::Method::POST,
                &format!("/guilds/{guild_id}/invites"),
            )
            .json(req),
        )
        .await
    }

    pub async fn join_guild(&self, req: &JoinGuildRequest) -> Result<GuildInfo, String> {
        self.exec(self.authed(reqwest::Method::POST, "/guilds/join").json(req))
            .await
    }

    // -- DMs -----------------------------------------------------------------

    pub async fn dms(&self) -> Result<Vec<DmChannel>, String> {
        self.exec(self.authed(reqwest::Method::GET, "/dms")).await
    }

    pub async fn open_dm(&self, req: &OpenDmRequest) -> Result<DmChannel, String> {
        self.exec(self.authed(reqwest::Method::POST, "/dms").json(req))
            .await
    }

    // -- messages --------------------------------------------------------------

    pub async fn channel_messages(
        &self,
        channel_id: i64,
        before: Option<i64>,
        limit: u32,
    ) -> Result<MessagePage, NetError> {
        let mut path = format!("/channels/{channel_id}/messages?limit={limit}");
        if let Some(b) = before {
            path.push_str(&format!("&before={b}"));
        }
        self.try_exec(self.authed(reqwest::Method::GET, &path))
            .await
    }

    pub async fn send_channel_message(
        &self,
        channel_id: i64,
        req: &SendMessageRequest,
    ) -> Result<MessageDto, String> {
        self.exec(
            self.authed(
                reqwest::Method::POST,
                &format!("/channels/{channel_id}/messages"),
            )
            .json(req),
        )
        .await
    }

    /// Delete one of my messages. The server answers `204` and broadcasts a
    /// `MessageDeleted` to every member (including us — the local removal
    /// done at send time just makes it instant, and is idempotent).
    pub async fn delete_message(&self, channel_id: i64, message_id: i64) -> Result<(), String> {
        self.exec_empty(self.authed(
            reqwest::Method::DELETE,
            &format!("/channels/{channel_id}/messages/{message_id}"),
        ))
        .await
    }

    // -- mailbox (C2 acks) -------------------------------------------------------

    pub async fn mailbox(&self) -> Result<Vec<MailboxItem>, String> {
        self.exec(self.authed(reqwest::Method::GET, "/mailbox"))
            .await
    }

    // -- attachments --------------------------------------------------------------

    pub async fn create_attachment(
        &self,
        req: &CreateAttachmentRequest,
    ) -> Result<CreateAttachmentResponse, String> {
        self.exec(self.authed(reqwest::Method::POST, "/attachments").json(req))
            .await
    }

    pub async fn attachment_download_url(
        &self,
        attachment_id: i64,
    ) -> Result<DownloadUrlResponse, String> {
        self.exec(self.authed(
            reqwest::Method::GET,
            &format!("/attachments/{attachment_id}/download-url"),
        ))
        .await
    }

    /// Upload a server-side (NOT client-encrypted) image: the raw WebP
    /// bytes are the request body — no multipart, no query parameters. The
    /// server validates the RIFF/WEBP magic bytes, stores the bytes under
    /// its own random name, and answers with the attachment metadata
    /// (`encrypted == false`, empty nonce); there is no presigned PUT for
    /// this path.
    pub async fn upload_image(
        &self,
        webp_bytes: &[u8],
    ) -> Result<bysyc_common::protocol::ImageUploadResponse, String> {
        self.exec(
            self.authed(reqwest::Method::POST, "/attachments/image")
                .header(reqwest::header::CONTENT_TYPE, "image/webp")
                .body(webp_bytes.to_vec()),
        )
        .await
    }

    // -- calls (C5) ------------------------------------------------------------------

    pub async fn turn_info(&self) -> Result<TurnInfo, String> {
        self.exec(self.authed(reqwest::Method::GET, "/turn")).await
    }
}

/// Send one message to a channel. Shared by the composer and (later) control
/// messages C2/C3 queue through the same path.
pub async fn send_message(
    net: &Net,
    channel_id: i64,
    req: &SendMessageRequest,
) -> Result<MessageDto, String> {
    net.send_channel_message(channel_id, req).await
}

/// One-time prekeys an Instance should hold for us. It accepts at most 50
/// per upload, and vodozemac keeps far more private halves than this.
const OTK_TARGET: usize = 50;
/// Top up once this many have been claimed.
const OTK_SLACK: usize = 10;
/// Setting naming the identity key whose one-time prekeys were uploaded.
const OTK_IDENTITY_SETTING: &str = "otks_uploaded_for";
/// How often the supply is checked while connected.
const OTK_CHECK_EVERY: Duration = Duration::from_secs(10 * 60);

/// Publish the identity key, then top up the one-time prekeys. Prekeys are
/// useless to peers under another identity key, so a failed first step
/// skips the second; the caller retries both.
pub async fn publish_keys(
    net: &Net,
    store: &Arc<Mutex<Store>>,
    engine: &Arc<Engine>,
) -> Result<(), String> {
    net.put_identity(&engine.identity_key())
        .await
        .map_err(|e| format!("identity key upload: {e}"))?;
    top_up_otks(net, store, engine).await
}

/// Bring the Instance's supply of our one-time prekeys back to
/// [`OTK_TARGET`]. Whatever it holds from before this identity key existed
/// cannot be used and does not count.
async fn top_up_otks(
    net: &Net,
    store: &Arc<Mutex<Store>>,
    engine: &Arc<Engine>,
) -> Result<(), String> {
    let identity = engine.identity_key();
    let known = guard(store).setting(OTK_IDENTITY_SETTING).as_ref() == Some(&identity);
    let missing = if !known {
        OTK_TARGET
    } else {
        match net.otk_count().await {
            Ok(Some(held)) => OTK_TARGET.saturating_sub(held.max(0) as usize),
            Ok(None) => 0, // this Instance cannot tell
            Err(e) => return Err(format!("one-time key count: {e}")),
        }
    };
    if missing < OTK_SLACK {
        return Ok(());
    }
    let (net, store, engine) = (net.clone(), Arc::clone(store), Arc::clone(engine));
    // On its own task: a disconnect cancels the caller, and keys that were
    // uploaded but not marked would be offered a second time.
    tokio::spawn(async move {
        let keys = engine
            .unpublished_otks(missing)
            .map_err(|e| format!("one-time keys: {e}"))?;
        net.upload_otks(&UploadOtkRequest {
            one_time_keys: keys,
        })
        .await
        .map_err(|e| format!("one-time key upload: {e}"))?;
        engine
            .mark_otks_published()
            .map_err(|e| format!("one-time keys: {e}"))?;
        guard(&store).set_setting(OTK_IDENTITY_SETTING, &identity)
    })
    .await
    .map_err(|e| format!("one-time key upload: {e}"))?
}

/// Keep our keys available on the Instance for the length of a connection:
/// publish once, then top up periodically and shortly after `claimed` says
/// a peer probably used a key.
async fn keep_keys_published(
    state: Arc<Mutex<ClientState>>,
    store: Arc<Mutex<Store>>,
    net: Net,
    claimed: Arc<Notify>,
) {
    let mut published = false;
    let mut wait = Duration::from_secs(5);
    loop {
        let engine = guard(&state).main().and_then(|m| m.engine.clone());
        let done = match &engine {
            None => Err("crypto engine not ready".to_string()),
            Some(engine) if !published => publish_keys(&net, &store, engine).await,
            Some(engine) => top_up_otks(&net, &store, engine).await,
        };
        match done {
            Ok(()) => {
                published = true;
                wait = Duration::from_secs(5);
                tokio::select! {
                    _ = tokio::time::sleep(OTK_CHECK_EVERY) => {}
                    // A burst of shares leads to one check.
                    _ = claimed.notified() => tokio::time::sleep(wait).await,
                }
            }
            Err(e) => {
                eprintln!("bysyc: publishing keys failed, will retry: {e}");
                tokio::time::sleep(jittered(wait)).await;
                wait = (wait * 2).min(Duration::from_secs(300));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Megolm session bootstrap (the C3 send path's network half)
// ---------------------------------------------------------------------------

/// Share the current outbound Megolm session of `channel_id` with `peer_ids`:
/// claim each peer's identity key + one OTK, wrap the session key
/// (`Engine::share_envelopes`), and mailbox each Olm envelope. Also refreshes
/// [`crate::state::MainState::identities`] from the claim responses.
///
/// Order matters (see the engine docs): this runs *before*
/// [`Engine::drain_pending_shares`], so a creation/rotation share still
/// carries its index-0 key. Returns how many peers received the share.
#[allow(clippy::type_complexity)] // (account, username, Option<(identity, signing)>) peer batch
pub async fn share_session_with_peers(
    state: &Arc<Mutex<ClientState>>,
    engine: &Arc<Engine>,
    net: &Net,
    channel_id: i64,
    peer_ids: Vec<i64>,
) -> usize {
    #[allow(clippy::type_complexity)]
    let mut with_keys: Vec<(i64, String, Option<(String, String)>)> = Vec::new();
    for peer in &peer_ids {
        match net.claim_otk(*peer).await {
            Ok(claimed) => {
                {
                    let mut st = guard(state);
                    if let Some(m) = st.main_mut() {
                        m.identities.insert(*peer, claimed.identity_key.clone());
                    }
                }
                let otk = claimed
                    .one_time_key
                    .as_deref()
                    .and_then(|s| s.split_once(':'))
                    .map(|(id, key)| (id.to_string(), key.to_string()));
                with_keys.push((*peer, claimed.identity_key, otk));
            }
            Err(e) => eprintln!("bysyc: claiming keys for peer {peer} failed: {e}"),
        }
    }

    let envelopes = engine.share_envelopes(channel_id, &with_keys);
    let mut delivered = 0usize;
    for (peer, ciphertext) in envelopes {
        match net.post_mailbox(peer, &ciphertext).await {
            Ok(()) => delivered += 1,
            Err(e) => eprintln!("bysyc: mailing session share to peer {peer} failed: {e}"),
        }
    }

    // Must be empty after a successful share loop; leftovers mean a share
    // nobody received (the queue is persisted, so the next send retries it).
    let leftover = engine.drain_pending_shares();
    if !leftover.is_empty() {
        eprintln!(
            "bysyc: {} pending megolm share(s) undelivered for channel {channel_id} \
             (will re-share on the next send)",
            leftover.len()
        );
    }
    delivered
}

/// Persist the outbound-Megolm channel set to the local store (drives
/// newcomer sharing after a restart).
pub fn persist_outbound(state: &Arc<Mutex<ClientState>>, store: &Arc<Mutex<Store>>) {
    let set = {
        let st = guard(state);
        st.main().map(|m| m.outbound.clone()).unwrap_or_default()
    };
    let s = guard(store);
    if let Err(e) = s.save_outbound_channels(&set) {
        eprintln!("bysyc: persisting outbound channel set failed: {e}");
    }
}

/// Share every guild text channel we hold an outbound session for with a
/// member who just joined, so they can decrypt from their join point onward
/// (ADR 0001). Spawned by [`drain_followups`] on `MemberJoined`.
async fn share_to_newcomer(
    state: Arc<Mutex<ClientState>>,
    store: Arc<Mutex<Store>>,
    net: Net,
    guild_id: i64,
    member: i64,
) {
    let (engine, channels) = {
        let st = guard(&state);
        let Some(m) = st.main() else { return };
        let Some(engine) = m.engine.clone() else {
            return;
        };
        let Some(g) = m.guilds.iter().find(|g| g.id == guild_id) else {
            return;
        };
        let channels: Vec<i64> = g
            .channels
            .iter()
            .filter(|c| c.kind == ChannelKind::Text && m.outbound.contains(&c.id))
            .map(|c| c.id)
            .collect();
        (engine, channels)
    };
    for ch in channels {
        share_session_with_peers(&state, &engine, &net, ch, vec![member]).await;
        persist_outbound(&state, &store);
    }
}

/// Act on follow-up work [`apply_server_msg`] queued: mailbox acks
/// (`AckMailbox`), and session shares for guild newcomers. Runs after every
/// applied server message inside the WS loop.
pub fn drain_followups(
    state: &Arc<Mutex<ClientState>>,
    store: &Arc<Mutex<Store>>,
    handle: &NetHandle,
) {
    let (acks, newcomers) = {
        let mut st = guard(state);
        match st.main_mut() {
            Some(m) => (
                std::mem::take(&mut m.outbox_acks),
                std::mem::take(&mut m.pending_newcomers),
            ),
            None => (Vec::new(), Vec::new()),
        }
    };
    if !acks.is_empty() {
        let _ = handle.out.try_send(WsClientMsg {
            id: next_msg_id(),
            body: WsClientBody::AckMailbox { ids: acks },
        });
    }
    for (guild_id, member) in newcomers {
        tokio::spawn(share_to_newcomer(
            Arc::clone(state),
            Arc::clone(store),
            handle.net.clone(),
            guild_id,
            member,
        ));
    }
}

// ---------------------------------------------------------------------------
// NetHandle
// ---------------------------------------------------------------------------

/// Clone-able handle for every part of the client that talks to the
/// Instance: `out` queues [`WsClientMsg`]s (typing, mailbox acks, voice
/// join/leave, call signals) — they are delivered on the current socket and
/// buffered while reconnecting — and `net` is the REST client.
#[derive(Clone)]
pub struct NetHandle {
    pub out: mpsc::Sender<WsClientMsg>,
    pub net: Net,
    /// Attachment cache of the Account this session belongs to.
    pub cache: Option<std::path::PathBuf>,
}

impl NetHandle {
    /// Ask the gateway to re-sync channel subscriptions now. The gateway
    /// docs make the client heartbeat the sync point after joining a guild
    /// or opening a DM; without this nudge, live events on the new channel
    /// lag behind by up to the 30 s periodic heartbeat.
    pub fn heartbeat(&self) {
        let _ = self.out.try_send(WsClientMsg {
            id: next_msg_id(),
            body: WsClientBody::Heartbeat,
        });
    }
}

// ---------------------------------------------------------------------------
// WebSocket gateway
// ---------------------------------------------------------------------------

/// Derive the WS gateway URL from the REST base URL, percent-encoding the
/// token (tokens are opaque and may contain URL-sensitive bytes).
pub fn ws_url_from_base(base: &str, token: &str) -> String {
    let trimmed = base.trim().trim_end_matches('/');
    let host = if let Some(h) = trimmed.strip_prefix("https://") {
        format!("wss://{h}")
    } else if let Some(h) = trimmed.strip_prefix("http://") {
        format!("ws://{h}")
    } else {
        format!("ws://{trimmed}")
    };
    format!(
        "{host}/ws?token={}&protocol={PROTOCOL_VERSION}",
        pct_encode(token)
    )
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Create the outgoing queue + [`NetHandle`], then spawn [`run_ws`] on the
/// runtime. The returned task runs until the session's generation is bumped
/// (logout or a superseding login).
pub fn spawn_ws(
    rt: &tokio::runtime::Handle,
    state: Arc<Mutex<ClientState>>,
    store: Arc<Mutex<Store>>,
    ctx: Context,
    base: String,
    token: String,
) -> tokio::task::JoinHandle<()> {
    let (tx, rx) = mpsc::channel::<WsClientMsg>(256);
    let handle = NetHandle {
        out: tx,
        net: Net::authenticated(&base, &token),
        cache: guard(&store).attachment_cache(),
    };
    let generation = guard(&state).ws_generation;
    rt.spawn(run_ws(
        state, store, ctx, base, token, generation, handle, rx,
    ))
}

/// Whether this loop is still the session's WS task.
fn alive(state: &Arc<Mutex<ClientState>>, generation: u64) -> bool {
    let st = guard(state);
    // ws_generation is bumped on reconnect/logout; this loop captured
    // `generation` at spawn, so a mismatch means a newer loop superseded us
    // (or we logged out) — exit at the next check instead of racing it.
    st.ws_generation == generation && !matches!(st.phase, Phase::Disconnected)
}

/// Surface reconnect status without dropping the logged-in world.
fn set_connecting(state: &Arc<Mutex<ClientState>>, ctx: &Context, msg: String) {
    let mut st = guard(state);
    match &mut st.phase {
        Phase::LoggedIn(m) => m.connection = crate::state::ConnStatus::Reconnecting(msg),
        Phase::Connecting(s) => *s = msg,
        Phase::Disconnected => {}
    }
    drop(st);
    ctx.request_repaint();
}

/// Shown when the session was ended from elsewhere (ADR 0007).
const SIGNED_IN_ELSEWHERE: &str = "Signed out: your account was signed in on another device. Your messages and keys are still here.";
const SESSION_EXPIRED: &str = "Session expired — sign in again";
const OUTDATED: &str = "this app and the Instance speak different protocol versions — \
     update bysyc to the latest version, then restart it";

/// End the session on this device: the state first (the generation bump
/// stops this loop), then the saved token. Keys and messages stay. Does
/// nothing if another session took over meanwhile.
fn end_session(
    state: &Arc<Mutex<ClientState>>,
    store: &Arc<Mutex<Store>>,
    ctx: &Context,
    generation: u64,
    token: &str,
    reason: &str,
) {
    {
        let mut st = guard(state);
        if st.ws_generation != generation {
            return;
        }
        st.sign_out_local(reason);
    }
    let home = guard(store).home().cloned();
    if let Some(home) = home {
        home.end_session(Some(token));
    }
    ctx.request_repaint();
}

/// The Instance speaks another protocol version. The session stays valid,
/// so the world remains on screen; without one, say so in the login view.
fn show_outdated(state: &Arc<Mutex<ClientState>>, ctx: &Context) {
    let mut st = guard(state);
    match &mut st.phase {
        Phase::LoggedIn(m) => {
            m.connection = crate::state::ConnStatus::Reconnecting(OUTDATED.into());
        }
        _ => st.sign_out_local(OUTDATED),
    }
    drop(st);
    ctx.request_repaint();
}

/// Chat frames drained off one socket before a single transactional
/// insert ([`Store::insert_live`]); the drain also fires on any
/// non-message frame, every heartbeat tick, and when the session ends —
/// whichever ends the burst first.
const WS_INSERT_BATCH: usize = 32;

/// Insert the WS receive-path message batch in one transaction. A
/// per-frame autocommit INSERT paid a WAL fsync per message whenever a
/// burst (history replay, a busy channel) landed.
fn flush_pending(
    state: &Arc<Mutex<ClientState>>,
    store: &Arc<Mutex<Store>>,
    pending: &mut Vec<MessageDto>,
) {
    if pending.is_empty() {
        return;
    }
    let dtos = std::mem::take(pending);
    let synced = guard(state)
        .main()
        .map(|m| m.history.channels.clone())
        .unwrap_or_default();
    if let Err(e) = guard(store).insert_live(&dtos, &synced) {
        eprintln!("bysyc: caching {} ws message(s) failed: {e}", dtos.len());
    }
}

/// ±30% spread on each reconnect sleep: every client dropped by the same
/// Instance restart would otherwise retry in lockstep.
pub(crate) fn jittered(d: Duration) -> Duration {
    use rand::RngExt;
    d.mul_f64(rand::rng().random_range(0.7..=1.3))
}

/// A session must have carried a Ready and stayed up at least this long
/// before the reconnect backoff resets. Anything shorter keeps the backoff
/// growing, so a flapping Instance that completes the handshake and then
/// drops us is retried with real spacing instead of every second.
const MIN_SESSION_UPTIME: Duration = Duration::from_secs(10);

/// Whether a just-ended session earns a backoff reset: only one that carried
/// a `Ready` AND stayed up at least [`MIN_SESSION_UPTIME`]. A flapping
/// Instance that completes the handshake then drops us keeps the backoff
/// growing instead of resetting to 1 s per TCP success. Factored out of
/// `run_ws` so the gate is unit-testable without driving a real socket.
fn earns_backoff_reset(saw_ready: bool, uptime: Duration) -> bool {
    saw_ready && uptime >= MIN_SESSION_UPTIME
}

/// How long connecting to the gateway may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// A socket that delivers nothing for this long, not even answers to our
/// pings, is dead (sleep, network change) even if no error says so.
const SILENCE_LIMIT: Duration = Duration::from_secs(75);

/// Why the gateway refused or never answered.
#[derive(Debug, PartialEq)]
enum ConnectError {
    /// HTTP 401. Only [`Net::me`] can tell whether the Instance meant it.
    Unauthorized,
    Outdated,
    /// Worth retrying; the text is safe to show.
    Other(String),
}

impl From<tungstenite::Error> for ConnectError {
    fn from(e: tungstenite::Error) -> Self {
        match e {
            tungstenite::Error::Http(resp) => {
                let body = resp.body().as_deref().unwrap_or_default();
                match NetError::status(resp.status().as_u16(), body) {
                    NetError::Status { status: 401, .. } => ConnectError::Unauthorized,
                    NetError::Status {
                        status: 400,
                        code: Some(ErrorCode::ProtocolVersion),
                        ..
                    } => ConnectError::Outdated,
                    _ => ConnectError::Other(format!("the Instance answered {}", resp.status())),
                }
            }
            tungstenite::Error::Io(e) => ConnectError::Other(format!("connection failed: {e}")),
            tungstenite::Error::Tls(e) => {
                ConnectError::Other(format!("secure connection failed: {e}"))
            }
            // Others can quote the URL, and with it the token.
            _ => ConnectError::Other("cannot reach the Instance".into()),
        }
    }
}

/// Why a session on an open socket ended.
#[derive(Debug, PartialEq)]
enum Disconnect {
    Lost,
    /// The Instance ended the session; the token is void.
    SessionOver(String),
}

fn close_reason(frame: Option<tungstenite::protocol::CloseFrame>) -> Disconnect {
    match frame {
        Some(f) if u16::from(f.code) == CLOSE_SESSION_ENDED => {
            Disconnect::SessionOver(SIGNED_IN_ELSEWHERE.into())
        }
        _ => Disconnect::Lost,
    }
}

/// Aborts a task that must not outlive its connection.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn ws_frame(body: WsClientBody) -> tungstenite::Message {
    tungstenite::Message::binary(encode_ws_client_msg(&WsClientMsg {
        id: next_msg_id(),
        body,
    }))
}

/// Keep the world for the next start, unless `last` already holds it.
pub(crate) fn save_world(
    state: &Arc<Mutex<ClientState>>,
    store: &Arc<Mutex<Store>>,
    last: &mut Option<String>,
) {
    let Some(world) = guard(state).main().map(|m| m.world()) else {
        return;
    };
    let Ok(json) = serde_json::to_string(&world) else {
        return;
    };
    if last.as_ref() == Some(&json) {
        return;
    }
    match guard(store).set_setting(WORLD_SETTING, &json) {
        Ok(()) => *last = Some(json),
        Err(e) => eprintln!("bysyc: caching the world failed: {e}"),
    }
}

/// Setting holding the [`crate::state::World`] as JSON.
pub(crate) const WORLD_SETTING: &str = "world";

/// The realtime gateway task: connect → apply `Ready` → stream deltas,
/// reconnecting with exponential backoff (1 s → 30 s cap, each sleep
/// jittered ±30%; the backoff only resets after a session that carried a
/// Ready stayed up [`MIN_SESSION_UPTIME`]). It ends when the session does:
/// signed out here, ended by the Instance, or a protocol version mismatch.
/// Queued outgoing messages are drained once a socket is up. Every `Ready`
/// starts a history catch-up ([`History::catch_up`]) and the key upkeep; on
/// reconnects the friend graph and guild list are re-GET-ed too.
#[allow(clippy::too_many_arguments)]
pub async fn run_ws(
    state: Arc<Mutex<ClientState>>,
    store: Arc<Mutex<Store>>,
    ctx: Context,
    base: String,
    token: String,
    generation: u64,
    handle: NetHandle,
    mut outgoing: mpsc::Receiver<WsClientMsg>,
) {
    static CONNECTION: AtomicU64 = AtomicU64::new(1);

    let net = handle.net.clone();
    let mut backoff = Duration::from_secs(1);
    let mut first_connect = true;
    let mut saved_world = None;

    loop {
        if !alive(&state, generation) {
            return;
        }
        let url = ws_url_from_base(&base, &token);
        let connected = match tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio_tungstenite::connect_async(url.as_str()),
        )
        .await
        {
            Ok(result) => result.map_err(ConnectError::from),
            Err(_) => Err(ConnectError::Other("connection timed out".into())),
        };
        if !alive(&state, generation) {
            return;
        }
        let status = match connected {
            Ok((stream, _response)) => {
                let connected_at = Instant::now();
                let mut saw_ready = false;
                let (mut write, mut read) = stream.split();
                let mut heartbeat = tokio::time::interval(Duration::from_secs(30));
                heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                heartbeat.tick().await; // the first tick completes immediately
                let mut heard_at = Instant::now();

                // Chat frames waiting for one transactional insert
                // (see `flush_pending`).
                let mut pending: Vec<MessageDto> = Vec::new();
                // Work that belongs to this connection.
                let mut tasks: Vec<AbortOnDrop> = Vec::new();
                let claimed = Arc::new(Notify::new());

                let ended = loop {
                    tokio::select! {
                        // biased: poll the heartbeat first so a flood of
                        // outgoing or incoming frames cannot starve the
                        // presence TTL refresh past its 90s window.
                        biased;
                        _ = heartbeat.tick() => {
                            // The periodic tick also bounds how long a
                            // partial batch can sit uncached.
                            flush_pending(&state, &store, &mut pending);
                            if !alive(&state, generation) {
                                return;
                            }
                            save_world(&state, &store, &mut saved_world);
                            if heard_at.elapsed() > SILENCE_LIMIT
                                || write.feed(ws_frame(WsClientBody::Heartbeat)).await.is_err()
                                || write
                                    .send(tungstenite::Message::Ping(Default::default()))
                                    .await
                                    .is_err()
                            {
                                break Disconnect::Lost;
                            }
                        }
                        queued = outgoing.recv() => {
                            match queued {
                                Some(msg) => {
                                    if write
                                        .send(tungstenite::Message::binary(
                                            encode_ws_client_msg(&msg),
                                        ))
                                        .await
                                        .is_err()
                                    {
                                        break Disconnect::Lost;
                                    }
                                }
                                // All NetHandles dropped (session torn down).
                                None => {
                                    flush_pending(&state, &store, &mut pending);
                                    return;
                                }
                            }
                        }
                        frame = read.next() => {
                            heard_at = Instant::now();
                            match frame {
                                None | Some(Err(_)) => break Disconnect::Lost,
                                Some(Ok(msg)) => match msg {
                                    tungstenite::Message::Binary(data) => {
                                        match decode_ws_server_msg(&data) {
                                            Ok(msg) => {
                                                if let WsServerBody::Error {
                                                    code: ErrorCode::Unauthorized,
                                                    message,
                                                    ..
                                                } = &msg.body
                                                {
                                                    break Disconnect::SessionOver(message.clone());
                                                }
                                                if matches!(msg.body, WsServerBody::Ready { .. }) {
                                                    saw_ready = true;
                                                    flush_pending(&state, &store, &mut pending);
                                                    let new_device = {
                                                        let s = guard(&store);
                                                        // Before any newer message is stored.
                                                        if let Err(e) = s.mark_unsynced_channels() {
                                                            eprintln!("bysyc: marking channels failed: {e}");
                                                        }
                                                        s.setting(WORLD_SETTING).is_none()
                                                    };
                                                    apply_server_msg(&state, &store, &ctx, msg);
                                                    let connection =
                                                        CONNECTION.fetch_add(1, Ordering::Relaxed);
                                                    if let Some(m) = guard(&state).main_mut() {
                                                        m.net = Some(handle.clone());
                                                        m.history.connection = Some(connection);
                                                        m.history.channels.clear();
                                                        m.history.deleted.clear();
                                                    }
                                                    save_world(&state, &store, &mut saved_world);
                                                    drain_followups(&state, &store, &handle);
                                                    let history = History {
                                                        state: Arc::clone(&state),
                                                        store: Arc::clone(&store),
                                                        ctx: ctx.clone(),
                                                        net: net.clone(),
                                                    };
                                                    tasks.clear();
                                                    tasks.push(AbortOnDrop(tokio::spawn(
                                                        history.catch_up(connection, new_device),
                                                    )));
                                                    tasks.push(AbortOnDrop(tokio::spawn(
                                                        keep_keys_published(
                                                            Arc::clone(&state),
                                                            Arc::clone(&store),
                                                            net.clone(),
                                                            Arc::clone(&claimed),
                                                        ),
                                                    )));
                                                    if !first_connect {
                                                        resync(&net, &state).await;
                                                    }
                                                    first_connect = false;
                                                } else {
                                                    if let WsServerBody::Message(ref dto) = msg.body {
                                                        if dto.kind != bysyc_common::protocol::MessageKind::Control {
                                                            pending.push(dto.clone());
                                                            if pending.len() >= WS_INSERT_BATCH {
                                                                flush_pending(&state, &store, &mut pending);
                                                            }
                                                        }
                                                    } else {
                                                        // Any other frame
                                                        // type ends the
                                                        // burst.
                                                        flush_pending(&state, &store, &mut pending);
                                                    }
                                                    if let WsServerBody::MessageDeleted { message_id, .. } = msg.body
                                                        && let Some(m) = guard(&state).main_mut()
                                                    {
                                                        m.history.deleted.insert(message_id);
                                                    }
                                                    // A share from a peer usually
                                                    // cost us a one-time key.
                                                    if matches!(msg.body, WsServerBody::MailboxAppend(_)) {
                                                        claimed.notify_one();
                                                    }
                                                    apply_server_msg(&state, &store, &ctx, msg);
                                                    drain_followups(&state, &store, &handle);
                                                }
                                                if !alive(&state, generation) {
                                                    flush_pending(&state, &store, &mut pending);
                                                    return;
                                                }
                                            }
                                            Err(e) => {
                                                eprintln!("bysyc: undecodable ws frame: {e}")
                                            }
                                        }
                                    }
                                    tungstenite::Message::Close(frame) => {
                                        break close_reason(frame);
                                    }
                                    // Ping/Pong are answered by the transport
                                    // itself; since protocol v2 the gateway
                                    // speaks binary MessagePack frames only,
                                    // so a text frame never arrives.
                                    _ => {}
                                },
                            }
                        }
                    }
                };
                flush_pending(&state, &store, &mut pending);
                if !alive(&state, generation) {
                    return;
                }
                save_world(&state, &store, &mut saved_world);
                if let Some(m) = guard(&state).main_mut() {
                    m.history = Default::default();
                }
                if let Disconnect::SessionOver(reason) = ended {
                    end_session(&state, &store, &ctx, generation, &token, &reason);
                    return;
                }
                // A completed handshake is not a session: reset the backoff
                // only for one that carried a Ready and stayed up. A
                // connection that dies within seconds keeps the backoff
                // growing instead of resetting to 1 s per TCP success.
                if earns_backoff_reset(saw_ready, connected_at.elapsed()) {
                    backoff = Duration::from_secs(1);
                }
                "connection lost — reconnecting…".to_string()
            }
            Err(ConnectError::Outdated) => {
                show_outdated(&state, &ctx);
                return;
            }
            Err(ConnectError::Unauthorized) => {
                if net.me().await.is_err_and(|e| e.is_session_end()) {
                    end_session(&state, &store, &ctx, generation, &token, SESSION_EXPIRED);
                    return;
                }
                "reconnecting: the Instance refused the connection".to_string()
            }
            Err(ConnectError::Other(why)) => format!("reconnecting: {why}"),
        };
        if !alive(&state, generation) {
            return;
        }
        set_connecting(&state, &ctx, status);
        tokio::time::sleep(jittered(backoff)).await;
        backoff = std::cmp::min(backoff * 2, Duration::from_secs(30));
    }
}

/// Cheap reconnect resync: fresh friend graph + guild list over REST.
async fn resync(net: &Net, state: &Arc<Mutex<ClientState>>) {
    if let Ok(fl) = net.friends().await
        && let Some(m) = guard(state).main_mut()
    {
        m.resync_friends(fl);
    }
    if let Ok(guilds) = net.guilds().await
        && let Some(m) = guard(state).main_mut()
    {
        m.resync_guilds(guilds);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_url_from_base_scheme_slash_and_token() {
        // http → ws, https → wss, no scheme → ws prefix, trailing slash
        // trimmed, token percent-encoded, protocol version appended.
        let url = ws_url_from_base("http://127.0.0.1:8080", "tok");
        assert_eq!(url, "ws://127.0.0.1:8080/ws?token=tok&protocol=3");
        let url = ws_url_from_base("https://example.com/", "tok");
        assert_eq!(url, "wss://example.com/ws?token=tok&protocol=3");
        let url = ws_url_from_base("http://localhost:8080/", "a b%+");
        assert_eq!(url, "ws://localhost:8080/ws?token=a%20b%25%2B&protocol=3");
        // A bare host (no scheme) is treated as http → ws.
        let url = ws_url_from_base("127.0.0.1:8080", "tok");
        assert_eq!(url, "ws://127.0.0.1:8080/ws?token=tok&protocol=3");
    }

    #[test]
    fn pct_encode_passes_unreserved_and_escapes_rest() {
        // Unreserved set (RFC 3986) passes through verbatim.
        assert_eq!(pct_encode("AZaz09-_.~"), "AZaz09-_.~");
        // The four characters most likely in an opaque token.
        assert_eq!(pct_encode("%"), "%25");
        assert_eq!(pct_encode("+"), "%2B");
        assert_eq!(pct_encode(" "), "%20");
        // Multibyte UTF-8 is encoded byte-wise (é = 0xC3 0xA9).
        assert_eq!(pct_encode("é"), "%C3%A9");
        // Empty in, empty out.
        assert!(pct_encode("").is_empty());
    }

    /// `jittered` must stay within the ±30% band for every draw; a fixed
    /// input keeps the floor and ceiling derivable from it.
    #[test]
    fn jittered_stays_in_band() {
        let base = Duration::from_millis(1000);
        let lo = Duration::from_millis(700);
        let hi = Duration::from_millis(1300);
        for _ in 0..256 {
            let j = jittered(base);
            assert!(j >= lo && j <= hi, "jittered out of band: {j:?}");
        }
    }

    /// The backoff reset gate fires only past `MIN_SESSION_UPTIME` AND when a
    /// Ready was carried; a 401-dance reconnect or a flapping handshake never
    /// earns a reset.
    #[test]
    fn earns_backoff_reset_gate() {
        // No Ready → never, regardless of uptime.
        assert!(!earns_backoff_reset(false, Duration::from_secs(60)));
        // Ready but short → not yet.
        assert!(!earns_backoff_reset(true, Duration::from_secs(0)));
        assert!(!earns_backoff_reset(true, Duration::from_millis(9_999)));
        // Ready AND at the threshold (>=) → reset.
        assert!(earns_backoff_reset(true, Duration::from_secs(10)));
        assert!(earns_backoff_reset(true, Duration::from_secs(60)));
    }

    #[test]
    fn only_the_instances_own_401_is_a_session_end() {
        let body = |code| crate::testing::api_error(code).into_bytes();
        assert!(NetError::status(401, &body(ErrorCode::Unauthorized)).is_session_end());
        assert!(!NetError::status(401, b"<html>").is_session_end());
        assert!(!NetError::status(403, &body(ErrorCode::Forbidden)).is_session_end());
        assert!(!NetError::status(500, &body(ErrorCode::Internal)).is_session_end());
        assert!(!NetError::Unreachable("offline".into()).is_session_end());
        assert!(NetError::status(429, b"").is_transient());
        assert!(!NetError::status(403, b"").is_transient());
    }

    #[test]
    fn close_codes_tell_an_ended_session_from_a_lost_one() {
        let frame = |code: u16| {
            Some(tungstenite::protocol::CloseFrame {
                code: code.into(),
                reason: "".into(),
            })
        };
        assert!(matches!(
            close_reason(frame(CLOSE_SESSION_ENDED)),
            Disconnect::SessionOver(_)
        ));
        assert_eq!(close_reason(frame(1001)), Disconnect::Lost);
        assert_eq!(close_reason(None), Disconnect::Lost);
    }

    /// The gateway URL holds the token, presigned ones a signature.
    #[tokio::test]
    async fn error_texts_carry_no_url() {
        let base = {
            let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", free.local_addr().unwrap())
        };
        let url = ws_url_from_base(&base, "s3cret");
        for url in [url.as_str(), "ws://no-such-host.invalid/ws?token=s3cret"] {
            let error = tokio_tungstenite::connect_async(url).await.unwrap_err();
            let shown = format!("{:?}", ConnectError::from(error));
            assert!(
                !shown.contains("s3cret") && !shown.contains("/ws"),
                "{shown}"
            );
        }
        let error = Net::authenticated(&base, "s3cret").me().await.unwrap_err();
        assert!(matches!(error, NetError::Unreachable(_)));
        assert!(!error.to_string().contains(&base), "{error}");
    }

    /// A signed-in client whose upkeep is not running: the tests drive it.
    async fn key_setup(
        stub: &crate::testing::Stub,
        dir: &crate::testing::Tmp,
    ) -> (Net, Arc<Mutex<Store>>, Arc<Engine>) {
        let ann = crate::testing::client(dir);
        ann.sign_in(stub.credentials("ann")).await;
        crate::testing::eventually("sign-in", || guard(&ann.state).is_logged_in()).await;
        let (store, engine) = {
            let st = guard(&ann.state);
            let engine = st.main().unwrap().engine.clone().unwrap();
            (st.store.clone().unwrap(), engine)
        };
        crate::testing::eventually("first upload", || stub.facts().otks.len() == OTK_TARGET).await;
        let net = crate::session::saved_net(&store).unwrap();
        guard(&ann.state).sign_out_local("");
        stub.close(1001);
        (net, store, engine)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn one_time_keys_are_topped_up_to_the_target() {
        let stub = crate::testing::Stub::start().await;
        let dir = crate::testing::Tmp::new("otks");
        let (net, store, engine) = key_setup(&stub, &dir).await;

        // A few claims are not worth a request; many are replaced.
        stub.facts().otks.truncate(OTK_TARGET - OTK_SLACK + 1);
        top_up_otks(&net, &store, &engine).await.unwrap();
        assert_eq!(stub.facts().otks.len(), OTK_TARGET - OTK_SLACK + 1);
        stub.facts().otks.truncate(5);
        top_up_otks(&net, &store, &engine).await.unwrap();
        assert_eq!(stub.facts().otks.len(), OTK_TARGET);

        // An Instance without the count: leave it alone.
        stub.facts().otks.clear();
        stub.fail("GET /keys/otk", 404, "");
        top_up_otks(&net, &store, &engine).await.unwrap();
        assert!(stub.facts().otks.is_empty());

        // A failed upload offers the same keys again.
        stub.fail("POST /keys/otk", 500, "");
        top_up_otks(&net, &store, &engine).await.unwrap_err();
        let offered = engine.unpublished_otks(OTK_TARGET).unwrap();
        top_up_otks(&net, &store, &engine).await.unwrap();
        assert_eq!(stub.facts().otks, offered);

        // Keys of an identity we no longer have are useless to peers.
        guard(&store)
            .set_setting(OTK_IDENTITY_SETTING, "old")
            .unwrap();
        top_up_otks(&net, &store, &engine).await.unwrap();
        assert_eq!(stub.facts().otks.len(), 2 * OTK_TARGET);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn one_time_keys_wait_for_the_identity_key() {
        let stub = crate::testing::Stub::start().await;
        let dir = crate::testing::Tmp::new("identity");
        let (net, store, engine) = key_setup(&stub, &dir).await;
        stub.facts().otks.clear();
        stub.facts().log.clear();
        stub.fail("PUT /keys/identity", 500, "");
        publish_keys(&net, &store, &engine).await.unwrap_err();
        assert!(stub.facts().otks.is_empty());
        publish_keys(&net, &store, &engine).await.unwrap();
        let log = stub.facts().log.clone();
        assert_eq!(
            log,
            [
                "PUT /keys/identity",
                "PUT /keys/identity",
                "GET /keys/otk",
                "POST /keys/otk"
            ]
        );
    }
}
