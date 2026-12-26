//! What this device keeps per Account, and where (ADR 0011).
//!
//! Local data belongs to one Account on one Instance ([`LocalAccount`]).
//! Everything lives under one private directory ([`DataDir`], mode 0700):
//!
//! ```text
//! data_dir/
//!   secrets.json                     session token + pickle passphrase per Account (0600)
//!   accounts/<instance>-<id>/bysyc.db   one store per Account
//!   bysyc.db                         store of the Account that predates this layout
//! ```
//!
//! Signing in to another Account opens another store, so switching never
//! touches the keys of the previous one. A `bysyc.db` at the top level is
//! from a version that kept a single store: it is used in place by the
//! Account it belongs to, and never moved or copied.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::crypto::Engine;
use crate::state::guard;
use crate::store::{KeyStoreImpl, Store};

/// Session tokens live under this service key in the secrets file.
const TOKEN_SERVICE: &str = "bysyc-session";
/// Separate service for the pickle passphrase (ADR 0001: the passphrase
/// never lives in the SQLite file it protects).
const PICKLE_SERVICE: &str = "bysyc-pickle";
/// Key of the Account that signed in last. It outlives a sign-out, so the
/// login view can offer the same Instance again.
const LAST_ACCOUNT: &str = "bysyc-last-account";

const STORE_FILE: &str = "bysyc.db";
/// Setting naming the Account a top-level store belongs to.
const OWNER_SETTING: &str = "account";

/// Serializes read-modify-write cycles on the secrets file.
static SECRETS: Mutex<()> = Mutex::new(());

// ---------------------------------------------------------------------------
// Instance URLs
// ---------------------------------------------------------------------------

/// Canonical form of an Instance URL (lowercase host, no default port, no
/// trailing slash), or why it cannot be used. Local data is keyed by this.
pub fn normalize_instance(input: &str) -> Result<String, String> {
    const HINT: &str = "the Instance URL must look like https://chat.example.com";
    let mut url = reqwest::Url::parse(input.trim()).map_err(|_| HINT.to_string())?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none_or(str::is_empty) {
        return Err(HINT.into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("the Instance URL must not contain a username or password".into());
    }
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// Whether requests to `instance` cross a network without encryption: plain
/// `http://` to anything but this machine.
pub fn sends_in_clear(instance: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(instance) else {
        return false;
    };
    let host = url.host_str().unwrap_or_default();
    let loopback = host == "localhost"
        || host.ends_with(".localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    url.scheme() == "http" && !loopback
}

// ---------------------------------------------------------------------------
// Accounts
// ---------------------------------------------------------------------------

/// The Account local data belongs to: an id on one Instance. The username is
/// carried for display and to recognize data from older versions.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LocalAccount {
    /// Canonical Instance URL ([`normalize_instance`]).
    pub instance: String,
    pub id: i64,
    pub username: String,
}

impl LocalAccount {
    fn is(&self, other: &LocalAccount) -> bool {
        self.instance == other.instance && self.id == other.id
    }

    fn secret_key(&self, service: &str) -> String {
        format!("{service}/{}#{}", self.instance, self.id)
    }

    /// One path component that no other Account maps to, also on
    /// case-insensitive filesystems.
    fn dir_name(&self) -> String {
        let mut out = String::new();
        for b in self.instance.bytes() {
            match b {
                b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' => out.push(b as char),
                _ => out.push_str(&format!("_{b:02x}")),
            }
        }
        format!("{out}-{}", self.id)
    }
}

/// A session saved by a version that did not record the Account id.
pub struct LegacySession {
    pub instance: String,
    pub username: String,
    pub token: String,
}

// ---------------------------------------------------------------------------
// DataDir
// ---------------------------------------------------------------------------

/// The client's private data directory.
#[derive(Clone, Debug)]
pub struct DataDir {
    root: PathBuf,
}

impl DataDir {
    /// The platform data dir (`ProjectDirs::from("", "", "bysyc")`).
    pub fn open_default() -> Result<DataDir, String> {
        let dirs = directories::ProjectDirs::from("", "", "bysyc")
            .ok_or("cannot determine the platform data directory")?;
        DataDir::open(dirs.data_dir())
    }

    /// Open (creating if needed) an explicit directory and make sure only
    /// the owner can enter it.
    pub fn open(root: &Path) -> Result<DataDir, String> {
        create_private_dir(root)?;
        let data = DataDir {
            root: root.to_path_buf(),
        };
        restrict_file(&data.secrets_path())?;
        Ok(data)
    }

    fn secrets_path(&self) -> PathBuf {
        self.root.join("secrets.json")
    }

    /// The Instance to offer in the login view.
    pub fn last_instance(&self) -> Option<String> {
        let secrets = read_secrets(&self.secrets_path()).ok()?;
        if let Some(account) = last_account(&secrets) {
            return Some(account.instance);
        }
        self.legacy_store().ok()??.setting("server_url")
    }

    /// The Account signed in on this device and its token, if any.
    pub fn saved_session(&self) -> Result<Option<(LocalAccount, String)>, String> {
        let secrets = read_secrets(&self.secrets_path())?;
        Ok(last_account(&secrets).and_then(|account| {
            let token = secrets.get(&account.secret_key(TOKEN_SERVICE))?.clone();
            Some((account, token))
        }))
    }

    /// Record `account` as signed in. Token and Account land in one atomic
    /// write; tokens of other sessions are dropped, passphrases never are.
    pub fn save_session(&self, account: &LocalAccount, token: &str) -> Result<(), String> {
        let last = serde_json::to_string(account).map_err(|e| format!("secrets: {e}"))?;
        update_secrets(&self.secrets_path(), |secrets| {
            secrets.retain(|key, _| !key.starts_with(TOKEN_SERVICE));
            secrets.insert(account.secret_key(TOKEN_SERVICE), token.to_string());
            secrets.insert(LAST_ACCOUNT.into(), last);
            Ok(())
        })
    }

    /// The session an older version left behind, if this version has not
    /// signed in yet.
    pub fn legacy_session(&self) -> Result<Option<LegacySession>, String> {
        let secrets = read_secrets(&self.secrets_path())?;
        if last_account(&secrets).is_some() {
            return Ok(None);
        }
        let Some(store) = self.legacy_store()? else {
            return Ok(None);
        };
        let (Some(url), Some(username)) = (store.setting("server_url"), store.setting("username"))
        else {
            return Ok(None);
        };
        let Some(token) = secrets.get(&format!("{TOKEN_SERVICE}/{username}")) else {
            return Ok(None);
        };
        Ok(Some(LegacySession {
            instance: normalize_instance(&url)?,
            token: token.clone(),
            username,
        }))
    }

    /// Forget a [`LegacySession`] the Instance no longer accepts.
    pub fn end_legacy_session(&self, username: &str) -> Result<(), String> {
        update_secrets(&self.secrets_path(), |secrets| {
            secrets.remove(&format!("{TOKEN_SERVICE}/{username}"));
            Ok(())
        })
    }

    /// Open the store of `account`, creating an empty one the first time.
    pub fn open_store(&self, account: &LocalAccount) -> Result<Store, String> {
        let mut home = Home {
            data: self.clone(),
            account: account.clone(),
            legacy: false,
        };
        let accounts = self.root.join("accounts");
        let own = accounts.join(account.dir_name());
        if !own.join(STORE_FILE).exists()
            && let Some(store) = self.legacy_store()?
        {
            let store = Arc::new(Mutex::new(store));
            if self.owns_legacy(&store, account)? {
                drop(store);
                home.legacy = true;
                return Ok(Store::open(&self.root.join(STORE_FILE))?.with_home(home));
            }
        }
        create_private_dir(&accounts)?;
        create_private_dir(&own)?;
        Ok(Store::open(&own.join(STORE_FILE))?.with_home(home))
    }

    fn legacy_store(&self) -> Result<Option<Store>, String> {
        let path = self.root.join(STORE_FILE);
        if !path.exists() {
            return Ok(None);
        }
        Store::open(&path).map(Some)
    }

    /// Whether the top-level store belongs to `account`. The first time its
    /// owner signs in the answer is recorded in the store itself, in one
    /// write: nothing moves, so an interruption leaves it as it was.
    fn owns_legacy(
        &self,
        store: &Arc<Mutex<Store>>,
        account: &LocalAccount,
    ) -> Result<bool, String> {
        let setting = |key| guard(store).setting(key);
        if let Some(owner) = setting(OWNER_SETTING) {
            return serde_json::from_str::<LocalAccount>(&owner)
                .map(|owner| owner.is(account))
                .map_err(|e| format!("local store names no valid owner: {e}"));
        }
        let same_instance = setting("server_url")
            .and_then(|url| normalize_instance(&url).ok())
            .is_some_and(|url| url == account.instance);
        if !same_instance {
            return Ok(false);
        }
        // Older versions forgot the username at sign-out, so the proof of
        // ownership is the passphrase: only the owner's opens the keys.
        let owned = if guard(store).has_keys() {
            let secrets = read_secrets(&self.secrets_path())?;
            secrets
                .get(&format!("{PICKLE_SERVICE}/{}", account.username))
                .is_some_and(|passphrase| {
                    Engine::new(Arc::new(KeyStoreImpl(store.clone())), passphrase.clone()).is_ok()
                })
        } else {
            setting("username").is_some_and(|name| name == account.username)
        };
        if owned {
            let owner = serde_json::to_string(account).map_err(|e| format!("settings: {e}"))?;
            guard(store).set_setting(OWNER_SETTING, &owner)?;
        }
        Ok(owned)
    }
}

/// Ties an open [`Store`] to its Account and that Account's secrets.
#[derive(Clone, Debug)]
pub struct Home {
    data: DataDir,
    pub account: LocalAccount,
    /// The store predates per-Account data; its passphrase may still sit
    /// under the bare username.
    legacy: bool,
}

impl Home {
    /// The passphrase protecting this Account's pickles, generated on first
    /// use. Losing it means losing the identity (ADR 0001), so when keys
    /// exist without one this fails instead of starting over.
    pub(crate) fn passphrase(&self, has_keys: bool) -> Result<String, String> {
        let key = self.account.secret_key(PICKLE_SERVICE);
        let mut found = None;
        update_secrets(&self.data.secrets_path(), |secrets| {
            let old_key = format!("{PICKLE_SERVICE}/{}", self.account.username);
            let known = secrets
                .get(&key)
                .or_else(|| secrets.get(&old_key).filter(|_| self.legacy))
                .cloned();
            let passphrase = match known {
                Some(p) => p,
                None if has_keys => {
                    return Err(format!(
                        "{} holds no passphrase for the encryption keys of {}",
                        self.data.secrets_path().display(),
                        self.account.username
                    ));
                }
                None => random_hex32(),
            };
            secrets.insert(key.clone(), passphrase.clone());
            found = Some(passphrase);
            Ok(())
        })?;
        found.ok_or_else(|| "secrets: no passphrase".into())
    }

    /// The token of this Account's saved session.
    pub fn token(&self) -> Option<String> {
        read_secrets(&self.data.secrets_path())
            .ok()?
            .remove(&self.account.secret_key(TOKEN_SERVICE))
    }

    /// Forget the saved session; keys and messages stay. With `token`, only
    /// if that is still the saved one: a late failure of an old session must
    /// not end the one that replaced it.
    pub fn end_session(&self, token: Option<&str>) {
        let key = self.account.secret_key(TOKEN_SERVICE);
        let done = update_secrets(&self.data.secrets_path(), |secrets| {
            if token.is_none_or(|t| secrets.get(&key).is_some_and(|saved| saved == t)) {
                secrets.remove(&key);
            }
            Ok(())
        });
        if let Err(e) = done {
            eprintln!("bysyc: forgetting the saved session failed: {e}");
        }
    }
}

// ---------------------------------------------------------------------------
// Secrets file
// ---------------------------------------------------------------------------

type Secrets = BTreeMap<String, String>;

fn last_account(secrets: &Secrets) -> Option<LocalAccount> {
    serde_json::from_str(secrets.get(LAST_ACCOUNT)?).ok()
}

/// Read the secrets map. A missing file is an empty map; an unreadable one
/// is an error, because treating it as empty would let the next write
/// replace every passphrase in it.
fn read_secrets(path: &Path) -> Result<Secrets, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text)
            // The parser's message can quote the input; keep it out.
            .map_err(|_| format!("{} is not a valid secrets file", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Secrets::new()),
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}

/// Apply `change` to the secrets map and write it back if it differs.
fn update_secrets(
    path: &Path,
    change: impl FnOnce(&mut Secrets) -> Result<(), String>,
) -> Result<(), String> {
    let _lock = guard(&SECRETS);
    let before = read_secrets(path)?;
    let mut secrets = before.clone();
    change(&mut secrets)?;
    if secrets == before {
        return Ok(());
    }
    let json = serde_json::to_string_pretty(&secrets).map_err(|e| format!("secrets: {e}"))?;
    replace_private_file(path, json.as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))
}

// ---------------------------------------------------------------------------
// Private files
// ---------------------------------------------------------------------------

/// Create a file only the owner can read; fails if the path exists.
pub(crate) fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// Replace `path` atomically with a 0600 file: readers see the old contents
/// or the new ones, and an interrupted write leaves the old file alone.
fn replace_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = create_private_file(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Create `dir` (and its parents) and restrict it to the owner (0700).
pub(crate) fn create_private_dir(dir: &Path) -> Result<(), String> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(dir)
        .and_then(|()| restrict(dir, 0o700))
        .map_err(|e| format!("create {}: {e}", dir.display()))
}

/// Restrict an existing file to its owner (0600); a missing one is fine.
pub(crate) fn restrict_file(path: &Path) -> Result<(), String> {
    match restrict(path, 0o600) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("restrict {}: {e}", path.display()))
        }
        _ => Ok(()),
    }
}

#[cfg(unix)]
fn restrict(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if std::fs::metadata(path)?.permissions().mode() & 0o777 == mode {
        return Ok(());
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn restrict(_path: &Path, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

/// 32 random bytes as 64 hex chars (OS entropy via `rand`).
pub(crate) fn random_hex32() -> String {
    use rand::Rng;
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::bootstrap_engine;
    use crate::testing::Tmp;

    fn account(instance: &str, id: i64, username: &str) -> LocalAccount {
        LocalAccount {
            instance: instance.into(),
            id,
            username: username.into(),
        }
    }

    fn identity(data: &DataDir, account: &LocalAccount) -> String {
        let store = Arc::new(Mutex::new(data.open_store(account).unwrap()));
        let (engine, _) = bootstrap_engine(&store, &account.username).unwrap();
        engine.identity_key()
    }

    /// The files a version with a single store left behind, returning the
    /// identity key inside.
    fn legacy_install(root: &Path, username: &str, signed_in: bool) -> String {
        std::fs::create_dir_all(root).unwrap();
        let store = Store::open(&root.join(STORE_FILE)).unwrap();
        store
            .set_setting("server_url", "http://chat.lan:8080/")
            .unwrap();
        if signed_in {
            store.set_setting("username", username).unwrap();
        }
        let store = Arc::new(Mutex::new(store));
        let engine = Engine::new(Arc::new(KeyStoreImpl(store)), "old-pass".into()).unwrap();
        let mut secrets = Secrets::new();
        secrets.insert(format!("{PICKLE_SERVICE}/{username}"), "old-pass".into());
        if signed_in {
            secrets.insert(format!("{TOKEN_SERVICE}/{username}"), "old-token".into());
        }
        std::fs::write(
            root.join("secrets.json"),
            serde_json::to_string(&secrets).unwrap(),
        )
        .unwrap();
        engine.identity_key()
    }

    #[test]
    fn instance_urls_normalize_or_explain() {
        let ok = |s| normalize_instance(s).unwrap();
        assert_eq!(
            ok(" HTTPS://Chat.Example.com:443/ "),
            "https://chat.example.com"
        );
        assert_eq!(ok("http://127.0.0.1:8080"), "http://127.0.0.1:8080");
        assert_eq!(ok("https://h/chat/?a=1#b"), "https://h/chat");
        for bad in [
            "",
            "chat.example.com",
            "ftp://h",
            "https://u:p@h",
            "file:///x",
        ] {
            assert!(normalize_instance(bad).is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn only_loopback_may_skip_encryption() {
        for safe in [
            "https://chat.example.com",
            "http://localhost:8080",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
        ] {
            assert!(!sends_in_clear(safe), "{safe}");
        }
        for clear in [
            "http://chat.example.com",
            "http://192.168.1.4:8080",
            "http://localhost.example.com",
            "http://127.0.0.1.example.com",
        ] {
            assert!(sends_in_clear(clear), "{clear}");
        }
    }

    #[test]
    fn accounts_keep_their_own_keys_when_switching() {
        let tmp = Tmp::new("accounts");
        let data = DataDir::open(&tmp.0).unwrap();
        // Same id and username on two Instances, and a second Account on one.
        let accounts = [
            account("https://one.example", 1, "ana"),
            account("https://two.example", 1, "ana"),
            account("https://one.example", 2, "ben"),
        ];
        let first: Vec<String> = accounts.iter().map(|a| identity(&data, a)).collect();
        let again: Vec<String> = accounts.iter().map(|a| identity(&data, a)).collect();
        assert_eq!(first, again, "returning to an Account finds its keys");
        assert_eq!(
            first.iter().collect::<std::collections::HashSet<_>>().len(),
            3
        );
    }

    #[test]
    fn legacy_store_is_used_in_place_by_its_owner_only() {
        for signed_in in [true, false] {
            let tmp = Tmp::new("accounts");
            let key = legacy_install(&tmp.0, "ana", signed_in);
            let data = DataDir::open(&tmp.0).unwrap();
            // Other Accounts never see it, whoever signs in first.
            let stranger = account("http://chat.lan:8080", 9, "ben");
            let elsewhere = account("https://other.example", 7, "ana");
            assert_ne!(identity(&data, &stranger), key);
            assert_ne!(identity(&data, &elsewhere), key);
            let owner = account("http://chat.lan:8080", 7, "ana");
            assert_eq!(identity(&data, &owner), key);
            assert_eq!(identity(&data, &owner), key, "and again after the claim");
            assert_ne!(identity(&data, &stranger), key);
        }
    }

    /// Every point the adoption can stop at still finds the keys.
    #[test]
    fn interrupted_adoption_keeps_the_keys() {
        let owner = account("http://chat.lan:8080", 7, "ana");
        // Stopped before the claim was recorded, and after it but before the
        // passphrase was filed under the new name.
        for claimed in [false, true] {
            let tmp = Tmp::new("accounts");
            let key = legacy_install(&tmp.0, "ana", true);
            let data = DataDir::open(&tmp.0).unwrap();
            if claimed {
                drop(data.open_store(&owner).unwrap());
            }
            assert_eq!(identity(&data, &owner), key);
        }
    }

    #[test]
    fn legacy_session_is_offered_until_a_sign_in_replaces_it() {
        let tmp = Tmp::new("accounts");
        legacy_install(&tmp.0, "ana", true);
        let data = DataDir::open(&tmp.0).unwrap();
        let old = data.legacy_session().unwrap().expect("legacy session");
        assert_eq!(
            (
                old.instance.as_str(),
                old.username.as_str(),
                old.token.as_str()
            ),
            ("http://chat.lan:8080", "ana", "old-token")
        );
        let owner = account("http://chat.lan:8080", 7, "ana");
        data.save_session(&owner, "new-token").unwrap();
        assert!(data.legacy_session().unwrap().is_none());
        assert_eq!(
            data.saved_session().unwrap(),
            Some((owner, "new-token".to_string()))
        );
        let text = std::fs::read_to_string(tmp.0.join("secrets.json")).unwrap();
        assert!(!text.contains("old-token"), "replaced tokens are dropped");
        assert!(text.contains("old-pass"), "passphrases never are");
    }

    #[test]
    fn ending_a_session_keeps_the_keys_and_spares_a_newer_one() {
        let tmp = Tmp::new("accounts");
        let data = DataDir::open(&tmp.0).unwrap();
        let ana = account("https://one.example", 1, "ana");
        let key = identity(&data, &ana);
        data.save_session(&ana, "second").unwrap();
        let store = data.open_store(&ana).unwrap();
        let home = store.home().unwrap();
        home.end_session(Some("first"));
        assert_eq!(home.token().as_deref(), Some("second"));
        home.end_session(Some("second"));
        assert!(data.saved_session().unwrap().is_none());
        assert_eq!(data.last_instance().as_deref(), Some("https://one.example"));
        assert_eq!(identity(&data, &ana), key);
    }

    #[test]
    fn unreadable_secrets_are_never_overwritten() {
        let tmp = Tmp::new("accounts");
        let data = DataDir::open(&tmp.0).unwrap();
        let path = tmp.0.join("secrets.json");
        std::fs::write(&path, "{ \"half\": ").unwrap();
        let ana = account("https://one.example", 1, "ana");
        assert!(data.save_session(&ana, "t").is_err());
        assert!(data.saved_session().is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{ \"half\": ");
    }

    /// Keys without their passphrase are reported, not replaced.
    #[test]
    fn a_missing_passphrase_does_not_reset_the_identity() {
        let tmp = Tmp::new("accounts");
        let data = DataDir::open(&tmp.0).unwrap();
        let ana = account("https://one.example", 1, "ana");
        identity(&data, &ana);
        std::fs::remove_file(tmp.0.join("secrets.json")).unwrap();
        let store = Arc::new(Mutex::new(data.open_store(&ana).unwrap()));
        assert!(bootstrap_engine(&store, "ana").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn everything_on_disk_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let tmp = Tmp::new("accounts");
        // An install whose files were created with wide permissions.
        legacy_install(&tmp.0, "ana", true);
        let wide = std::fs::Permissions::from_mode(0o644);
        std::fs::set_permissions(tmp.0.join("secrets.json"), wide.clone()).unwrap();
        std::fs::set_permissions(tmp.0.join(STORE_FILE), wide).unwrap();
        std::fs::set_permissions(&tmp.0, std::fs::Permissions::from_mode(0o755)).unwrap();

        let data = DataDir::open(&tmp.0).unwrap();
        assert_eq!(mode(&tmp.0), 0o700);
        assert_eq!(mode(&tmp.0.join("secrets.json")), 0o600);

        let owner = account("http://chat.lan:8080", 7, "ana");
        let other = account("https://two.example", 1, "ben");
        for (acct, dir) in [
            (&owner, tmp.0.clone()),
            (&other, tmp.0.join("accounts").join(other.dir_name())),
        ] {
            let store = data.open_store(acct).unwrap();
            store.set_setting("k", "v").unwrap(); // makes the wal and shm exist
            assert_eq!(mode(&dir), 0o700);
            for file in ["bysyc.db", "bysyc.db-wal", "bysyc.db-shm"] {
                assert_eq!(mode(&dir.join(file)), 0o600, "{file}");
            }
        }
        data.save_session(&owner, "t").unwrap();
        assert_eq!(mode(&tmp.0.join("secrets.json")), 0o600);
    }
}
