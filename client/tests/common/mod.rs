//! Shared test harness for the client integration tests.
//!
//! [`Side`] is one fully-connected account on its own temp data directory,
//! signed in through [`Sessions`] exactly like the app, with the production
//! WS task pushing every server event into [`ClientState`]. It reaches the
//! Instance through a [`Link`] that can be cut, so "offline" is a real lost
//! connection. Both `tests/e2e.rs` (the
//! live dev-Instance flow) and `tests/hermetic.rs` (the in-process flow
//! against `bysyc_server`) drive real client code paths through this helper,
//! so their assertions line up.
//!
//! `Side::register` takes the base URL and an invite code, so each test
//! supplies its own codes (the e2e test mints them via the server binary; the
//! hermetic test inserts them straight into the DB).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bysyc_client::accounts::DataDir;
use bysyc_client::crypto::Envelope;
use bysyc_client::net::Net;
use bysyc_client::session::{Credentials, Sessions, sign_out};
use bysyc_client::state::{ClientState, ConnStatus, MainState, guard};
use bysyc_client::store::Store;
use bysyc_client::views;
use bysyc_common::protocol::MessageDto;
use eframe::egui::Context as EguiContext;
use tokio::sync::watch;

/// How long to wait for a WS-driven condition before failing.
pub const WAIT_SECS: u64 = 20;

// ---------------------------------------------------------------------------
// TempDir
// ---------------------------------------------------------------------------

/// Directory removed recursively on drop — each side's store lives in one,
/// so reruns never touch a real database.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> TempDir {
        let path = std::env::temp_dir().join(format!(
            "bysyc-test-{}-{tag}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        TempDir(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---------------------------------------------------------------------------
// Link
// ---------------------------------------------------------------------------

/// A TCP forwarder in front of the Instance, one per [`Side`], that can be
/// cut and restored.
struct Link {
    base: String,
    up: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Link {
    async fn to(base: &str) -> Link {
        let target = base
            .strip_prefix("http://")
            .expect("tests talk to a plain http:// Instance")
            .trim_end_matches('/')
            .to_string();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind link");
        let base = format!("http://{}", listener.local_addr().expect("link addr"));
        let (up, cut) = watch::channel(true);
        let task = tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let (target, mut cut) = (target.clone(), cut.clone());
                tokio::spawn(async move {
                    if !*cut.borrow() {
                        return;
                    }
                    let Ok(mut server) = tokio::net::TcpStream::connect(target).await else {
                        return;
                    };
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
                        _ = cut.wait_for(|up| !up) => {}
                    }
                });
            }
        });
        Link { base, up, task }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// ---------------------------------------------------------------------------
// Side
// ---------------------------------------------------------------------------

/// One fully-connected account: own data directory, session token, and the
/// production WS task pushing every server event into `state`.
pub struct Side {
    pub username: String,
    pub account_id: i64,
    pub state: Arc<Mutex<ClientState>>,
    pub store: Arc<Mutex<Store>>,
    pub net: Net,
    sessions: Sessions,
    link: Link,
    _dir: TempDir,
}

impl Side {
    /// Register a fresh account and wait until it is online.
    pub async fn register(
        rt: &tokio::runtime::Handle,
        ctx: &EguiContext,
        base: &str,
        username: &str,
        password: &str,
        invite_code: &str,
    ) -> Side {
        Side::connect(rt, ctx, base, username, password, Some(invite_code)).await
    }

    /// Sign in to an existing account on a new device.
    #[allow(dead_code)] // only the hermetic test uses a second device
    pub async fn new_device(
        rt: &tokio::runtime::Handle,
        ctx: &EguiContext,
        base: &str,
        username: &str,
        password: &str,
    ) -> Side {
        Side::connect(rt, ctx, base, username, password, None).await
    }

    async fn connect(
        rt: &tokio::runtime::Handle,
        ctx: &EguiContext,
        base: &str,
        username: &str,
        password: &str,
        invite_code: Option<&str>,
    ) -> Side {
        let dir = TempDir::new(username);
        let link = Link::to(base).await;
        let sessions = Sessions {
            data: DataDir::open(dir.path()).expect("open temp data dir"),
            state: Arc::new(Mutex::new(ClientState::new())),
            rt: rt.clone(),
            ctx: ctx.clone(),
        };
        sessions
            .sign_in(Credentials {
                instance: link.base.clone(),
                username: username.to_string(),
                password: password.to_string(),
                invite_code: invite_code.map(str::to_string),
            })
            .await;
        Side::attach(username, sessions, link, dir).await
    }

    /// Quit the app and start it again on the same data directory. With the
    /// link cut this is an offline start.
    #[allow(dead_code)] // only the hermetic test restarts
    pub async fn restart(self) -> Side {
        // A quit revokes nothing; the bump only retires the old tasks.
        guard(&self.state).sign_out_local("");
        let sessions = Sessions {
            state: Arc::new(Mutex::new(ClientState::new())),
            ..self.sessions
        };
        sessions.restore().await;
        Side::attach(&self.username, sessions, self.link, self._dir).await
    }

    async fn attach(username: &str, sessions: Sessions, link: Link, dir: TempDir) -> Side {
        let (store, error) = {
            let st = guard(&sessions.state);
            (st.store.clone(), st.login_error.clone())
        };
        let store = store.unwrap_or_else(|| panic!("sign in {username}: {error:?}"));
        let home = guard(&store).home().cloned().expect("an Account's store");
        let token = home.token().expect("a saved session");
        let side = Side {
            username: username.to_string(),
            account_id: home.account.id,
            state: Arc::clone(&sessions.state),
            store,
            net: Net::authenticated(&link.base, &token),
            sessions,
            link,
            _dir: dir,
        };
        side.wait_until(
            "a world to show",
            || side.is_logged_in(),
            || format!("{} never reached LoggedIn", side.username),
        )
        .await;
        assert!(side.engine().is_some(), "engine must be attached");
        side
    }

    pub fn is_logged_in(&self) -> bool {
        guard(&self.state).is_logged_in()
    }

    pub fn engine(&self) -> Option<Arc<bysyc_client::crypto::Engine>> {
        guard(&self.state).main().and_then(|m| m.engine.clone())
    }

    /// Run a read-only query against this side's live world.
    pub fn with_main<T>(&self, f: impl FnOnce(&MainState) -> T) -> Option<T> {
        guard(&self.state).main().map(f)
    }

    /// `true` when `id` is in the online set (Ready + Presence events).
    pub fn sees_online(&self, id: i64) -> bool {
        self.with_main(|m| m.online.contains(&id)).unwrap_or(false)
    }

    /// Send chat text through the REAL send path — the same
    /// `encrypt_share_and_send` the composer uses (Megolm encrypt, share
    /// first when needed, POST, persist own plaintext, reconcile temp row).
    pub async fn send_chat(&self, channel_id: i64, text: &str) -> MessageDto {
        self.try_send_chat(channel_id, text)
            .await
            .unwrap_or_else(|e| panic!("{}: send_chat on {channel_id} failed: {e}", self.username))
    }

    /// [`Side::send_chat`] for sends that may be refused.
    pub async fn try_send_chat(&self, channel_id: i64, text: &str) -> Result<MessageDto, String> {
        let engine = self
            .engine()
            .expect("crypto engine attached (sending is impossible without it)");
        let envelope = Envelope::Chat {
            text: text.to_string(),
            reply_to: None,
        };
        views::attachments::encrypt_share_and_send(
            &self.state,
            &self.store,
            &self.net,
            &engine,
            channel_id,
            &envelope,
            -1,
            None,
        )
        .await
    }

    /// Lose the network: the socket drops (the server fans out
    /// `Presence{false}` to friends) and nothing gets through until
    /// [`Side::respawn_ws`].
    pub fn drop_ws(&mut self) {
        self.link.up.send_replace(false);
        if let Some(m) = guard(&self.state).main_mut() {
            m.connection = ConnStatus::Reconnecting("test: network lost".into());
        }
    }

    /// `true` once a socket is live again (Ready applied → Online).
    pub fn connection_online(&self) -> bool {
        self.with_main(|m| matches!(m.connection, ConnStatus::Online))
            .unwrap_or(false)
    }

    /// The network is back; the client's own reconnect loop does the rest.
    pub fn respawn_ws(&mut self, _rt: &tokio::runtime::Handle, _ctx: &EguiContext) {
        self.link.up.send_replace(true);
    }

    /// Sign out, invalidating the session. The data goes away via Drop.
    pub async fn shutdown(self) {
        let _ = self.net.logout().await;
        sign_out(&self.state, &self.store, &self.sessions.rt);
    }

    /// Poll `cond` every 100 ms up to [`WAIT_SECS`]; on timeout fail with
    /// `what` diverged plus `diag` (recomputed at the deadline).
    pub async fn wait_until(
        &self,
        what: &str,
        mut cond: impl FnMut() -> bool,
        diag: impl Fn() -> String,
    ) {
        let deadline = Instant::now() + Duration::from_secs(WAIT_SECS);
        loop {
            if cond() {
                return;
            }
            if Instant::now() > deadline {
                panic!(
                    "test: timed out after {WAIT_SECS}s waiting for {what} — {}",
                    diag()
                );
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Wait until this side's store holds `expected` as the decrypted
    /// plaintext of `msg_id`. The write only happens inside
    /// `apply_server_msg` (WS receive path), so success proves the whole
    /// wire → WS → state → Megolm-decrypt → store chain.
    pub async fn wait_for_plaintext(
        &self,
        msg_id: i64,
        channel_id: i64,
        expected: &str,
        what: &str,
    ) {
        self.wait_until(
            what,
            || {
                guard(&self.store)
                    .plaintext(msg_id)
                    .is_some_and(|p| p == expected)
            },
            || self.plaintext_diag(msg_id, channel_id, expected),
        )
        .await;
    }

    /// Failure detail for a message that never decrypted: everything the
    /// receiver holds for that channel, plus world-state context.
    fn plaintext_diag(&self, msg_id: i64, channel_id: i64, expected: &str) -> String {
        let mut out = format!(
            "{} never decrypted message {msg_id} (expected {expected:?}) in channel {channel_id}\n",
            self.username
        );
        {
            let s = guard(&self.store);
            for m in s.messages_for(channel_id, None, 50) {
                out.push_str(&format!(
                    "  store: id={} sender={} plaintext={:?} content={:?}\n",
                    m.id,
                    m.sender_id,
                    s.plaintext(m.id),
                    if m.content.len() > 40 {
                        format!("{}…", &m.content[..40])
                    } else {
                        m.content.clone()
                    }
                ));
            }
        }
        self.with_main(|m| {
            out.push_str(&format!(
                "  state: cached_msgs={} held_mail={} locked={:?} online={:?} notice={:?}\n",
                m.messages.get(&channel_id).map(|v| v.len()).unwrap_or(0),
                guard(&self.store).held_mail().len(),
                guard(&self.store).locked(msg_id),
                m.online,
                m.notice
            ));
        });
        out
    }
}

// ---------------------------------------------------------------------------
// .env parsing (live e2e only)
// ---------------------------------------------------------------------------

/// Minimal `.env` parser: `KEY=VALUE` lines, comments/blank lines skipped.
/// Used by the live e2e test's `make-invite` spawn (the hermetic test mints
/// codes straight into the DB and never reads `.env`).
#[allow(dead_code)] // only the live e2e test reads .env
pub fn dotenv_vars(path: &Path) -> Vec<(String, String)> {
    let text =
        std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    text.lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let (k, v) = l.split_once('=')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}
