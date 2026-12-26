//! Signing in, restoring a saved session, and signing out.
//!
//! Local data is opened only once the Instance has said which Account this
//! is, so a failed or mistyped sign-in changes nothing on disk. A saved
//! session opens without asking the Instance: the cached world is shown at
//! once and the gateway loop ([`crate::net::run_ws`]) decides whether the
//! token still holds.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bysyc_common::protocol::{LoginRequest, RegisterRequest, TokenResponse};
use eframe::egui::Context;

use crate::accounts::{DataDir, LegacySession, LocalAccount, random_hex32};
use crate::crypto::Engine;
use crate::net::{self, Net, WORLD_SETTING, jittered};
use crate::state::trust::Trust;
use crate::state::{ClientState, MainState, Phase, World, guard};
use crate::store::{KeyStoreImpl, Store, bootstrap_engine};

/// Shortest password accepted for a new Account.
pub const MIN_PASSWORD_CHARS: usize = 8;

/// What every step of a session's start needs.
#[derive(Clone)]
pub struct Sessions {
    pub data: DataDir,
    pub state: Arc<Mutex<ClientState>>,
    pub rt: tokio::runtime::Handle,
    pub ctx: Context,
}

/// The sign-in form.
pub struct Credentials {
    /// Canonical Instance URL ([`crate::accounts::normalize_instance`]).
    pub instance: String,
    pub username: String,
    pub password: String,
    /// Registration Invite code; `Some` creates the Account.
    pub invite_code: Option<String>,
}

/// The local side of an Account, opened.
struct Local {
    store: Arc<Mutex<Store>>,
    engine: Arc<Engine>,
}

impl Sessions {
    /// Sign in (or register), then open the Account and go online. Failures
    /// end up in the login view.
    pub async fn sign_in(&self, credentials: Credentials) {
        let generation = self.show_connecting("Signing in…");
        if let Err(e) = self.try_sign_in(credentials, generation).await {
            self.fail(generation, e);
        }
    }

    async fn try_sign_in(&self, form: Credentials, generation: u64) -> Result<(), String> {
        let net = Net::new(&form.instance);
        let (answer, identity) = match form.invite_code {
            Some(invite_code) => {
                let identity = blocking(NewIdentity::generate).await??;
                let request = RegisterRequest {
                    username: form.username,
                    password: form.password,
                    invite_code,
                    identity_key: identity.key.clone(),
                };
                (net.register(&request).await?, Some(identity))
            }
            None => {
                let request = LoginRequest {
                    username: form.username,
                    password: form.password,
                };
                (net.login(&request).await?, None)
            }
        };
        let TokenResponse { token, account } = answer;
        let account = LocalAccount {
            instance: form.instance,
            id: account.id,
            username: account.username,
        };
        let net = Net::authenticated(&account.instance, &token);
        let opened = self.open_local(&account, identity).await;
        if opened.is_err() || !self.is_current(generation) {
            // Nobody will use this token.
            let _ = net.logout().await;
            return opened.map(|_| ());
        }
        let local = opened?;
        if let Err(e) = self.data.save_session(&account, &token) {
            eprintln!("bysyc: the session will not survive a restart: {e}");
        }
        // Peers can reach us as soon as we are online; the gateway loop
        // retries what fails here.
        if let Err(e) = net::publish_keys(&net, &local.store, &local.engine).await {
            eprintln!("bysyc: publishing keys failed, will retry: {e}");
        }
        let store = Arc::clone(&local.store);
        if !self.start(generation, account, token.clone(), local) {
            // Cancelled meanwhile: don't come back signed in after a restart.
            if let Some(home) = guard(&store).home() {
                home.end_session(Some(&token));
            }
            let _ = net.logout().await;
        }
        Ok(())
    }

    /// Resume the session saved on this device, if there is one.
    pub async fn restore(&self) {
        let generation = self.show_connecting("Restoring session…");
        let restored = match self.data.saved_session() {
            Ok(Some((account, token))) => self.resume(generation, account, token).await,
            Ok(None) => match self.data.legacy_session() {
                Ok(Some(legacy)) => self.adopt(generation, legacy).await,
                Ok(None) => Err(String::new()),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        if let Err(e) = restored {
            self.fail(generation, e);
        }
    }

    async fn resume(
        &self,
        generation: u64,
        account: LocalAccount,
        token: String,
    ) -> Result<(), String> {
        let local = self.open_local(&account, None).await?;
        self.start(generation, account, token, local);
        Ok(())
    }

    /// Resume a session from a version that did not record the Account id:
    /// only the Instance knows it, so this waits until it answers.
    async fn adopt(&self, generation: u64, legacy: LegacySession) -> Result<(), String> {
        let net = Net::authenticated(&legacy.instance, &legacy.token);
        let mut wait = Duration::from_secs(1);
        let me = loop {
            match net.me().await {
                Ok(me) => break me,
                Err(e) if e.is_session_end() => {
                    self.data.end_legacy_session(&legacy.username)?;
                    return Err("Session expired — sign in again".into());
                }
                Err(e) => {
                    if !self.is_current(generation) {
                        return Ok(());
                    }
                    guard(&self.state).phase =
                        Phase::Connecting(format!("Cannot reach the Instance, retrying… ({e})"));
                    self.ctx.request_repaint();
                    tokio::time::sleep(jittered(wait)).await;
                    wait = (wait * 2).min(Duration::from_secs(30));
                }
            }
            if !self.is_current(generation) {
                return Ok(());
            }
        };
        let account = LocalAccount {
            instance: legacy.instance,
            id: me.id,
            username: me.username,
        };
        let local = self.open_local(&account, None).await?;
        self.data.save_session(&account, &legacy.token)?;
        self.start(generation, account, legacy.token, local);
        Ok(())
    }

    /// Open the Account's store and crypto engine (a slow KDF, so off the
    /// async threads). `identity` is the one a registration announced.
    async fn open_local(
        &self,
        account: &LocalAccount,
        identity: Option<NewIdentity>,
    ) -> Result<Local, String> {
        let (data, account) = (self.data.clone(), account.clone());
        blocking(move || {
            let store = data.open_store(&account)?;
            let fresh = !store.has_keys()?;
            let store = Arc::new(Mutex::new(store));
            let engine = bootstrap_engine(&store, &account.username)?;
            // Keys already here win: an Instance that was reset can hand out
            // an id again, and publishing corrects the announced key.
            if let Some(identity) = identity.filter(|_| fresh) {
                identity.install(&engine)?;
            }
            Ok(Local { store, engine })
        })
        .await?
    }

    /// Show the cached world, if any, and connect. `false` if the user has
    /// cancelled in the meantime.
    fn start(&self, generation: u64, account: LocalAccount, token: String, local: Local) -> bool {
        let Local { store, engine } = local;
        {
            let mut st = guard(&self.state);
            if st.ws_generation != generation {
                return false;
            }
            let (world, audio_input, audio_output) = {
                let s = guard(&store);
                let world = s
                    .setting(WORLD_SETTING)
                    .and_then(|json| serde_json::from_str::<World>(&json).ok());
                (world, s.audio_input(), s.audio_output())
            };
            st.login_error = None;
            st.store = Some(Arc::clone(&store));
            let status = "connecting…".to_string();
            match world {
                Some(world) => {
                    let mut m = MainState::from_world(world, engine, Trust::load(&store), status);
                    m.audio_input = audio_input;
                    m.audio_output = audio_output;
                    st.phase = Phase::LoggedIn(m);
                }
                None => {
                    st.pending_engine = Some(engine);
                    st.phase = Phase::Connecting(status);
                }
            }
        }
        net::spawn_ws(
            &self.rt,
            Arc::clone(&self.state),
            store,
            self.ctx.clone(),
            account.instance,
            token,
        );
        self.ctx.request_repaint();
        true
    }

    fn show_connecting(&self, status: &str) -> u64 {
        let mut st = guard(&self.state);
        st.login_error = None;
        st.phase = Phase::Connecting(status.into());
        st.ws_generation
    }

    fn is_current(&self, generation: u64) -> bool {
        guard(&self.state).ws_generation == generation
    }

    fn fail(&self, generation: u64, why: String) {
        let mut st = guard(&self.state);
        if st.ws_generation == generation {
            st.sign_out_local(&why);
        }
        drop(st);
        self.ctx.request_repaint();
    }
}

/// End the session everywhere. Keys and messages stay on this device.
pub fn sign_out(
    state: &Arc<Mutex<ClientState>>,
    store: &Arc<Mutex<Store>>,
    rt: &tokio::runtime::Handle,
) {
    let net = saved_net(store);
    net::save_world(state, store, &mut None);
    // The generation bump makes the gateway loop stop reconnecting.
    guard(state).sign_out_local("Signed out.");
    if let Some(home) = guard(store).home() {
        home.end_session(None);
    }
    if let Some(net) = net {
        rt.spawn(async move {
            let _ = net.logout().await;
        });
    }
}

/// REST client for the session saved in `store`, connected or not.
pub fn saved_net(store: &Arc<Mutex<Store>>) -> Option<Net> {
    let store = guard(store);
    let home = store.home()?;
    Some(Net::authenticated(&home.account.instance, &home.token()?))
}

/// An identity made for a registration request, before the Instance has
/// assigned the Account id that decides where it is stored.
struct NewIdentity {
    key: String,
    export: String,
    passphrase: String,
}

impl NewIdentity {
    fn generate() -> Result<NewIdentity, String> {
        let store = Arc::new(Mutex::new(Store::open(std::path::Path::new(":memory:"))?));
        let passphrase = random_hex32();
        let engine = Engine::new(Arc::new(KeyStoreImpl(store)), passphrase.clone())
            .map_err(|e| format!("cannot create encryption keys: {e}"))?;
        let export = engine
            .export_identity(&passphrase)
            .map_err(|e| format!("cannot create encryption keys: {e}"))?;
        Ok(NewIdentity {
            key: engine.identity_key(),
            export,
            passphrase,
        })
    }

    fn install(&self, engine: &Engine) -> Result<(), String> {
        engine
            .import_identity(&self.export, &self.passphrase)
            .map_err(|e| format!("cannot store the encryption keys: {e}"))
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| format!("worker: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::ConnStatus;
    use crate::testing::{DM, Stub, Tmp, api_error, client, eventually};
    use bysyc_common::protocol::{CLOSE_SESSION_ENDED, ErrorCode};

    fn online(client: &Sessions) -> bool {
        guard(&client.state)
            .main()
            .is_some_and(|m| matches!(m.connection, ConnStatus::Online))
    }

    fn signed_out(client: &Sessions) -> bool {
        matches!(guard(&client.state).phase, Phase::Disconnected)
    }

    fn shown_error(client: &Sessions) -> String {
        guard(&client.state).login_error.clone().unwrap_or_default()
    }

    fn identity(client: &Sessions) -> String {
        let st = guard(&client.state);
        let engine = st.main().and_then(|m| m.engine.as_ref());
        engine.expect("signed in with an engine").identity_key()
    }

    async fn sign_in(client: &Sessions, stub: &Stub, username: &str) {
        client.sign_in(stub.credentials(username)).await;
        eventually("sign-in", || online(client)).await;
    }

    /// Stop like a quit does: nothing is revoked, nothing cleared.
    fn quit(client: Sessions) {
        let store = guard(&client.state).store.clone().unwrap();
        net::save_world(&client.state, &store, &mut None);
        guard(&client.state).sign_out_local("");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn failed_sign_ins_leave_local_data_alone() {
        let (stub, dir) = (Stub::start().await, Tmp::new("failed"));
        let ann = client(&dir);
        sign_in(&ann, &stub, "ann").await;
        let key = identity(&ann);
        let secrets = std::fs::read(dir.0.join("secrets.json")).unwrap();
        quit(ann);

        let bob = client(&dir);
        stub.fail("POST /auth/login", 401, api_error(ErrorCode::Unauthorized));
        bob.sign_in(stub.credentials("bob")).await;
        assert!(signed_out(&bob));
        assert_eq!(shown_error(&bob), "stub says no");
        assert_eq!(std::fs::read(dir.0.join("secrets.json")).unwrap(), secrets);
        assert_eq!(
            std::fs::read_dir(dir.0.join("accounts")).unwrap().count(),
            1
        );

        // A successful one gets its own keys, and ann's survive it.
        sign_in(&bob, &stub, "bob").await;
        assert_ne!(identity(&bob), key);
        quit(bob);
        let ann = client(&dir);
        sign_in(&ann, &stub, "ann").await;
        assert_eq!(identity(&ann), key);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn registration_keeps_the_identity_it_announced() {
        let (stub, dir) = (Stub::start().await, Tmp::new("register"));
        let ann = client(&dir);
        // The identity upload fails: only the registration told the Instance.
        stub.fail("PUT /keys/identity", 500, "");
        let mut form = stub.credentials("ann");
        form.invite_code = Some("code".into());
        ann.sign_in(form).await;
        eventually("registration", || online(&ann)).await;
        let announced = stub.facts().identity.clone().unwrap();
        assert_eq!(identity(&ann), announced);
        quit(ann);

        let ann = client(&dir);
        ann.restore().await;
        eventually("restore", || online(&ann)).await;
        assert_eq!(identity(&ann), announced);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn offline_start_shows_the_cached_world_and_catches_up_later() {
        let (stub, dir) = (Stub::start().await, Tmp::new("offline"));
        let ann = client(&dir);
        stub.facts().messages.insert(1, crate::testing::message(1));
        sign_in(&ann, &stub, "ann").await;
        eventually("first catch-up", || caught_up(&ann)).await;
        quit(ann);
        let (addr, mut facts) = stub.stop();

        let ann = client(&dir);
        ann.restore().await;
        {
            let st = guard(&ann.state);
            let m = st.main().expect("the cached world opens offline");
            assert_eq!(m.dms.len(), 1);
            assert!(matches!(m.connection, ConnStatus::Reconnecting(_)));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!signed_out(&ann), "being offline is not a sign-out");

        facts.messages.insert(2, crate::testing::message(2));
        let _stub = Stub::start_on(addr, facts).await;
        eventually("reconnect", || online(&ann) && caught_up(&ann)).await;
        let st = guard(&ann.state);
        assert!(st.main().unwrap().unread.contains(&DM), "missed is unread");
        let held = guard(st.store.as_ref().unwrap()).messages_for(DM, None, 10);
        assert_eq!(held.iter().map(|m| m.id).collect::<Vec<_>>(), [1, 2]);
    }

    fn caught_up(client: &Sessions) -> bool {
        guard(&client.state)
            .main()
            .is_some_and(|m| m.history.channels.contains(&DM))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn only_the_instance_itself_ends_a_session() {
        let (stub, dir) = (Stub::start().await, Tmp::new("unauthorized"));
        let ann = client(&dir);
        sign_in(&ann, &stub, "ann").await;
        quit(ann);

        // A proxy's 401, then a ban-like 403: both are retried.
        stub.fail("GET /ws", 401, "<html>login</html>");
        stub.fail("GET /auth/me", 401, "<html>login</html>");
        stub.fail("GET /ws", 401, api_error(ErrorCode::Unauthorized));
        stub.fail("GET /auth/me", 403, api_error(ErrorCode::Forbidden));
        let ann = client(&dir);
        ann.restore().await;
        eventually("retry until accepted", || online(&ann)).await;
        assert_eq!(stub.count("GET /auth/me"), 2);
        let key = identity(&ann);
        quit(ann);

        // The token was revoked.
        stub.facts().token = None;
        let ann = client(&dir);
        ann.restore().await;
        eventually("sign-out", || signed_out(&ann)).await;
        assert_eq!(shown_error(&ann), "Session expired — sign in again");
        eventually("token removal", || {
            ann.data.saved_session().unwrap().is_none()
        })
        .await;
        sign_in(&ann, &stub, "ann").await;
        assert_eq!(identity(&ann), key, "keys outlive the session");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_session_ended_by_the_instance_does_not_reconnect() {
        let (stub, dir) = (Stub::start().await, Tmp::new("replaced"));
        let ann = client(&dir);
        sign_in(&ann, &stub, "ann").await;
        stub.close(CLOSE_SESSION_ENDED);
        eventually("sign-out", || signed_out(&ann)).await;
        assert!(shown_error(&ann).contains("another device"));
        eventually("token removal", || {
            ann.data.saved_session().unwrap().is_none()
        })
        .await;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(stub.count("GET /ws"), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn other_closes_reconnect() {
        let (stub, dir) = (Stub::start().await, Tmp::new("closed"));
        let ann = client(&dir);
        sign_in(&ann, &stub, "ann").await;
        stub.close(1001);
        eventually("second connection", || {
            stub.count("GET /ws") == 2 && online(&ann)
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_protocol_mismatch_asks_for_an_update_and_stops() {
        let (stub, dir) = (Stub::start().await, Tmp::new("outdated"));
        stub.fail("GET /ws", 400, api_error(ErrorCode::ProtocolVersion));
        let ann = client(&dir);
        ann.sign_in(stub.credentials("ann")).await;
        eventually("sign-out", || signed_out(&ann)).await;
        assert!(shown_error(&ann).contains("update bysyc"));
        assert!(ann.data.saved_session().unwrap().is_some());

        // With a cached world the world stays on screen.
        ann.restore().await;
        eventually("sign-in", || online(&ann)).await;
        quit(ann);
        stub.fail("GET /ws", 400, api_error(ErrorCode::ProtocolVersion));
        let ann = client(&dir);
        ann.restore().await;
        eventually("the hint", || {
            guard(&ann.state).main().is_some_and(|m| {
                matches!(&m.connection, ConnStatus::Reconnecting(why) if why.contains("update bysyc"))
            })
        })
        .await;
        let connects = stub.count("GET /ws");
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(stub.count("GET /ws"), connects);
    }

    /// The upgrade path of an existing install, started without a network.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_session_from_an_older_version_survives_an_offline_start() {
        let (stub, dir) = (Stub::start().await, Tmp::new("adopt"));
        let ann = client(&dir);
        sign_in(&ann, &stub, "ann").await;
        let token = stub.facts().token.clone().unwrap();
        quit(ann);
        let base = stub.base.clone();
        let (addr, facts) = stub.stop();

        let old = Tmp::new("adopt-old");
        let store = Store::open(&old.0.join("bysyc.db")).unwrap();
        store.set_setting("server_url", &base).unwrap();
        store.set_setting("username", "ann").unwrap();
        drop(store);
        let secrets = serde_json::json!({ "bysyc-session/ann": token });
        std::fs::write(old.0.join("secrets.json"), secrets.to_string()).unwrap();

        let ann = client(&old);
        let restoring = ann.clone();
        tokio::spawn(async move { restoring.restore().await });
        eventually(
            "offline notice",
            || matches!(&guard(&ann.state).phase, Phase::Connecting(s) if s.contains("retrying")),
        )
        .await;
        let _stub = Stub::start_on(addr, facts).await;
        eventually("adoption", || online(&ann)).await;
        assert_eq!(ann.data.saved_session().unwrap().unwrap().1, token);
        assert!(!old.0.join("accounts").exists(), "data is used in place");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn signing_out_revokes_the_token_and_keeps_the_keys() {
        let (stub, dir) = (Stub::start().await, Tmp::new("signout"));
        let ann = client(&dir);
        sign_in(&ann, &stub, "ann").await;
        let key = identity(&ann);
        let store = guard(&ann.state).store.clone().unwrap();
        sign_out(&ann.state, &store, &ann.rt);
        assert!(signed_out(&ann));
        assert!(ann.data.saved_session().unwrap().is_none());
        eventually("revocation", || stub.facts().token.is_none()).await;
        sign_in(&ann, &stub, "ann").await;
        assert_eq!(identity(&ann), key);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn cancelling_a_sign_in_discards_its_result() {
        let (stub, dir) = (Stub::start().await, Tmp::new("cancel"));
        let ann = client(&dir);
        let generation = ann.show_connecting("Signing in…");
        guard(&ann.state).sign_out_local("");
        ann.try_sign_in(stub.credentials("ann"), generation)
            .await
            .unwrap();
        assert!(signed_out(&ann));
        assert!(ann.data.saved_session().unwrap().is_none());
        assert_eq!(stub.facts().token, None, "the unused token was revoked");
    }
}
