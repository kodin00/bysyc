//! Distribution of Megolm session keys (ADR 0001) over the mailbox.
//!
//! The engine records which key it owes to whom ([`Engine::prepare_outbound`])
//! and keeps that record until the Instance accepted the mailbox item. This
//! module does the network half: [`encrypt_for_channel`] on every send, and
//! one background loop ([`kick`]) that keeps retrying whatever is still owed
//! and retires sessions held by somebody who left.
//!
//! Keys only ever go to the pinned Identity Key of a current recipient
//! (ADR 0009); a claim that answers with any other key blocks that account.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::StreamExt;

use crate::crypto::Engine;
use crate::net::{Net, NetError, jittered};
use crate::state::trust::normalized;
use crate::state::{ClientState, Recipients, guard};

/// Bound on one claim or mailbox request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a send waits for its key shares before the message goes out
/// anyway; recipients who miss the key show the message as waiting for it.
const SEND_PATIENCE: Duration = Duration::from_secs(5);
/// Backoff between rounds of the background loop.
const RETRY_MIN: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(5 * 60);
/// Pauses after claims that yielded no one-time key, the last one repeating.
/// The Instance hands out only a few keys per peer and hour and counts every
/// attempt.
const CLAIM_PAUSES: [Duration; 5] = [
    Duration::from_secs(3),
    Duration::from_secs(30),
    Duration::from_secs(5 * 60),
    Duration::from_secs(20 * 60),
    Duration::from_secs(40 * 60),
];
/// Peers served at a time.
const PARALLEL_PEERS: usize = 4;

/// One-time keys claimed while learning a peer's identity: peer → wire key.
type Claimed = HashMap<i64, String>;
/// `(peer, identity, session id)`, see [`Engine::owed_shares`].
type Share = (i64, String, String);

/// Until when an account's keys are not claimed again.
pub struct ClaimWait {
    /// Claims in a row that yielded no one-time key.
    misses: usize,
    until: Instant,
    /// The Instance does not let us have this account's keys at all.
    refused: bool,
}

impl ClaimWait {
    fn after(previous: Option<&ClaimWait>, refused: bool) -> ClaimWait {
        let misses = previous.map_or(0, |w| w.misses);
        let pause = CLAIM_PAUSES[misses.min(CLAIM_PAUSES.len() - 1)];
        ClaimWait {
            misses: misses + 1,
            until: Instant::now() + pause,
            refused,
        }
    }
}

/// The Instance will not relay between us and this account (no Friend, no
/// co-member), so there is no point in trying again.
fn is_final(e: &NetError) -> bool {
    matches!(
        e,
        NetError::Status {
            status: 403 | 404,
            ..
        }
    )
}

/// Encrypt one message for everybody who may read `channel_id` right now.
/// The session is replaced first if somebody who left holds it, and its key
/// goes out ahead of the message to everyone who lacks it. Whatever cannot
/// be delivered in time is left to the background loop.
pub async fn encrypt_for_channel(
    state: &Arc<Mutex<ClientState>>,
    engine: &Arc<Engine>,
    net: &Net,
    channel_id: i64,
    plaintext: &str,
) -> Result<String, String> {
    let lock = channel_lock(state, channel_id)?;
    let _held = lock.lock().await;

    let claimed = tokio::time::timeout(SEND_PATIENCE, learn_unknown(state, net, channel_id))
        .await
        .unwrap_or_default();
    let to = recipients(state, channel_id)?.ok_or("no such channel (any more)")?;
    if to.is_dm && !to.blocked.is_empty() {
        return Err("their identity key changed — check and accept the new one first".into());
    }
    if to.trusted.is_empty() && !(to.unknown.is_empty() && to.blocked.is_empty()) {
        return Err("no trusted key for anyone in this channel".into());
    }

    let before: HashSet<Share> = engine.owed_shares(channel_id).into_iter().collect();
    engine
        .prepare_outbound(channel_id, &to.trusted)
        .map_err(|e| format!("encrypt: {e}"))?;
    let fresh: Vec<Share> = engine
        .owed_shares(channel_id)
        .into_iter()
        .filter(|share| !before.contains(share))
        .collect();
    let _ = tokio::time::timeout(
        SEND_PATIENCE,
        deliver(state, engine, net, channel_id, fresh, claimed),
    )
    .await;
    if !to.unknown.is_empty() || !engine.owed_shares(channel_id).is_empty() {
        // A running loop may be past this channel already.
        let retrying = guard(state).main_mut().is_some_and(|m| {
            m.share_more |= m.share_retrying;
            m.share_retrying
        });
        if !retrying {
            kick(state, net, &tokio::runtime::Handle::current());
        }
    }
    engine
        .megolm_encrypt(channel_id, plaintext)
        .map(|(_, ciphertext)| ciphertext)
        .map_err(|e| format!("encrypt: {e}"))
}

/// (Re)start the background loop: bring every outbound session in line with
/// its channel's current recipients and deliver what is owed, with growing
/// pauses until nothing is left. Called after every `Ready`, when a roster
/// changes and when a new identity was accepted; a newer loop replaces the
/// older one.
pub fn kick(state: &Arc<Mutex<ClientState>>, net: &Net, rt: &tokio::runtime::Handle) {
    let epoch = {
        let mut st = guard(state);
        let Some(m) = st.main_mut() else { return };
        m.share_epoch += 1;
        m.share_retrying = true;
        m.share_more = false;
        // We may have come to share a guild or friendship since.
        m.claim_waits.retain(|_, wait| !wait.refused);
        m.share_epoch
    };
    let state = Arc::clone(state);
    let net = net.clone();
    let generation = guard(&state).ws_generation;
    rt.spawn(async move {
        let current = |st: &ClientState| {
            st.ws_generation == generation && st.main().is_some_and(|m| m.share_epoch == epoch)
        };
        let mut pause = RETRY_MIN;
        loop {
            let engine = {
                let st = guard(&state);
                if !current(&st) {
                    return;
                }
                st.main().and_then(|m| m.engine.clone())
            };
            let mut settled = engine.is_some();
            if let Some(engine) = engine {
                for channel_id in engine.outbound_channels() {
                    if !current(&guard(&state)) {
                        return;
                    }
                    settled &= sync_channel(&state, &engine, &net, channel_id).await;
                }
            }
            if settled {
                let mut st = guard(&state);
                if current(&st)
                    && let Some(m) = st.main_mut()
                {
                    if std::mem::take(&mut m.share_more) {
                        pause = RETRY_MIN;
                        continue;
                    }
                    m.share_retrying = false;
                }
                return;
            }
            tokio::time::sleep(jittered(pause)).await;
            pause = (pause * 2).min(RETRY_MAX);
        }
    });
}

/// One background pass over one channel. `true` when nothing is owed.
async fn sync_channel(
    state: &Arc<Mutex<ClientState>>,
    engine: &Arc<Engine>,
    net: &Net,
    channel_id: i64,
) -> bool {
    let Ok(lock) = channel_lock(state, channel_id) else {
        return true;
    };
    let _held = lock.lock().await;
    let claimed = learn_unknown(state, net, channel_id).await;
    // A channel we can no longer see has no recipients: its session retires.
    let to = match recipients(state, channel_id) {
        Ok(to) => to.unwrap_or_default(),
        Err(_) => return true,
    };
    if let Err(e) = engine.sync_recipients(channel_id, &to.trusted) {
        eprintln!("bysyc: updating session recipients of channel {channel_id} failed: {e}");
        return false;
    }
    let owed = engine.owed_shares(channel_id);
    deliver(state, engine, net, channel_id, owed, claimed).await;
    let st = guard(state);
    let out_of_reach = |peer| {
        st.main()
            .and_then(|m| m.claim_waits.get(peer))
            .is_some_and(|wait| wait.refused)
    };
    to.unknown.iter().all(out_of_reach) && engine.owed_shares(channel_id).is_empty()
}

/// Serializes key distribution (and the send that depends on it) per channel.
fn channel_lock(
    state: &Arc<Mutex<ClientState>>,
    channel_id: i64,
) -> Result<Arc<tokio::sync::Mutex<()>>, String> {
    let mut st = guard(state);
    let m = st.main_mut().ok_or("signed out")?;
    Ok(Arc::clone(m.share_locks.entry(channel_id).or_default()))
}

/// `Ok(None)`: no such channel.
fn recipients(
    state: &Arc<Mutex<ClientState>>,
    channel_id: i64,
) -> Result<Option<Recipients>, String> {
    let st = guard(state);
    Ok(st.main().ok_or("signed out")?.recipients(channel_id))
}

/// Claim keys for the channel's members whose Identity Key we have never
/// seen, which pins it.
async fn learn_unknown(state: &Arc<Mutex<ClientState>>, net: &Net, channel_id: i64) -> Claimed {
    let unknown = match recipients(state, channel_id) {
        Ok(Some(to)) => to.unknown,
        _ => return Claimed::new(),
    };
    let mut claimed = Claimed::new();
    for peer in unknown {
        match claim(state, net, peer).await {
            Ok((_, Some(otk))) => {
                claimed.insert(peer, otk);
            }
            Ok((_, None)) => {}
            Err(e) => eprintln!("bysyc: claiming keys of account {peer} failed: {e}"),
        }
    }
    claimed
}

/// Claim `(identity key, one-time key)` of a peer and check the former
/// against the pin. Asks the Instance only when [`ClaimWait`] allows it.
async fn claim(
    state: &Arc<Mutex<ClientState>>,
    net: &Net,
    peer: i64,
) -> Result<(String, Option<String>), NetError> {
    if let Some(wait) = guard(state).main().and_then(|m| m.claim_waits.get(&peer))
        && Instant::now() < wait.until
    {
        let message = "no keys to be had for now".to_string();
        return Err(if wait.refused {
            NetError::Status {
                status: 403,
                code: None,
                message,
            }
        } else {
            NetError::Local(message)
        });
    }
    let claimed = tokio::time::timeout(REQUEST_TIMEOUT, net.claim_otk(peer))
        .await
        .unwrap_or_else(|_| Err(NetError::Unreachable("timed out".into())));
    if let Some(m) = guard(state).main_mut() {
        let missed = match &claimed {
            Ok(keys) => {
                m.trust.observe(peer, &keys.identity_key);
                keys.one_time_key.is_none().then_some(false)
            }
            // Never got there: nothing was counted against us.
            Err(e) => matches!(e, NetError::Status { .. }).then(|| is_final(e)),
        };
        if let Some(refused) = missed {
            let wait = ClaimWait::after(m.claim_waits.get(&peer), refused);
            m.claim_waits.insert(peer, wait);
        } else if claimed.is_ok() {
            m.claim_waits.remove(&peer);
        }
    }
    claimed.map(|keys| {
        (
            normalized(&keys.identity_key).to_string(),
            keys.one_time_key,
        )
    })
}

/// Fetch and pin the Identity Key of an account we have never seen one of.
pub(crate) async fn learn_identity(
    state: &Arc<Mutex<ClientState>>,
    net: &Net,
    peer: i64,
) -> Result<(), NetError> {
    claim(state, net, peer).await.map(|_| ())
}

/// A one-time key to open an Olm session with `peer` under `identity`. Only
/// for when there is no session yet.
pub(crate) async fn claim_for(
    state: &Arc<Mutex<ClientState>>,
    net: &Net,
    peer: i64,
    identity: &str,
) -> Result<String, NetError> {
    let (presented, otk) = claim(state, net, peer).await?;
    if presented != identity {
        return Err(NetError::Local(
            "the account presents another identity key".into(),
        ));
    }
    otk.ok_or_else(|| NetError::Local("the account has no one-time keys left".into()))
}

/// Wrap and mail `shares`. Each one stays owed until the Instance took it,
/// or made clear that it never will.
async fn deliver(
    state: &Arc<Mutex<ClientState>>,
    engine: &Arc<Engine>,
    net: &Net,
    channel_id: i64,
    shares: Vec<Share>,
    claimed: Claimed,
) {
    let Some(me) = guard(state).main().map(|m| m.account.id) else {
        return;
    };
    let mut by_peer: BTreeMap<i64, Vec<(String, String)>> = BTreeMap::new();
    for (peer, identity, session_id) in shares {
        by_peer
            .entry(peer)
            .or_default()
            .push((identity, session_id));
    }
    let claimed = &claimed;
    futures_util::stream::iter(by_peer)
        .for_each_concurrent(PARALLEL_PEERS, |(peer, shares)| async move {
            for (identity, session_id) in shares {
                let sent: Result<(), NetError> = async {
                    let otk = if engine.has_olm_session(peer, &identity) {
                        None
                    } else if let Some(otk) = claimed.get(&peer) {
                        Some(otk.clone())
                    } else {
                        Some(claim_for(state, net, peer, &identity).await?)
                    };
                    let content = engine
                        .wrap_share(me, channel_id, peer, &session_id, otk.as_deref())
                        .map_err(|e| NetError::Local(e.to_string()))?;
                    tokio::time::timeout(REQUEST_TIMEOUT, net.post_mailbox(peer, &content))
                        .await
                        .map_err(|_| NetError::Unreachable("timed out".into()))?
                }
                .await;
                match sent {
                    Ok(()) => engine.share_accepted(channel_id, peer, &session_id),
                    Err(e) if is_final(&e) => {
                        engine.share_refused(channel_id, peer, &session_id);
                    }
                    Err(e) => {
                        eprintln!(
                            "bysyc: sharing the key of channel {channel_id} with account \
                             {peer} failed, will retry: {e}"
                        );
                        break;
                    }
                }
            }
        })
        .await;
}

/// Compare the Identity Key the Instance publishes for us with the one we
/// hold. Friends pin what the Instance shows them, so a difference that
/// survives our own upload after sign-in deserves a warning.
pub async fn check_own_identity(state: Arc<Mutex<ClientState>>, net: Net) {
    let mut mismatch = false;
    for wait in [5, 25] {
        tokio::time::sleep(Duration::from_secs(wait)).await;
        let Ok(published) = net.me().await else {
            return;
        };
        let engine = guard(&state).main().and_then(|m| m.engine.clone());
        let Some(engine) = engine else {
            return;
        };
        mismatch = normalized(&published.identity_key) != engine.identity_key();
        if !mismatch {
            break;
        }
    }
    if let Some(m) = guard(&state).main_mut() {
        m.own_key_mismatch = mismatch;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::crypto::MemKeyStore;
    use crate::state::apply_server_msg;
    use crate::store::Store;
    use bysyc_common::protocol::{
        AccountBrief, AccountInfo, ChannelInfo, ChannelKind, DmChannel, WsServerBody, WsServerMsg,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const ME: i64 = 1;
    pub(crate) const BOB: i64 = 2;
    pub(crate) const DM: i64 = 200;

    pub(crate) fn engine() -> Engine {
        Engine::new(Arc::new(MemKeyStore::default()), "pass".into()).unwrap()
    }

    /// An Instance that knows key claims and the mailbox.
    struct Instance {
        net: Net,
        seen: Arc<Mutex<Vec<&'static str>>>,
        /// `(status, body)` for a claim, status for a mailbox item.
        answers: Arc<Mutex<((u16, String), u16)>>,
    }

    impl Instance {
        async fn start(claim: (u16, String), mailbox: u16) -> Instance {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let net = Net::authenticated(
                &format!("http://{}", listener.local_addr().unwrap()),
                "token",
            );
            let seen: Arc<Mutex<Vec<&'static str>>> = Arc::default();
            let answers = Arc::new(Mutex::new((claim, mailbox)));
            let (log, ans) = (seen.clone(), answers.clone());
            tokio::spawn(async move {
                while let Ok((mut socket, _)) = listener.accept().await {
                    let mut request = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = socket.read(&mut buf).await.unwrap_or(0);
                        request.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&request).to_ascii_lowercase();
                        let whole = text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                            let length = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length: "))
                                .map_or(0, |v| v.trim().parse().unwrap());
                            body.len() >= length
                        });
                        if n == 0 || whole {
                            break;
                        }
                    }
                    let (status, body) = {
                        let ans = ans.lock().unwrap();
                        if request.starts_with(b"GET /keys/") {
                            log.lock().unwrap().push("claim");
                            ans.0.clone()
                        } else {
                            log.lock().unwrap().push("mail");
                            (ans.1, String::new())
                        }
                    };
                    let answer = format!(
                        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(answer.as_bytes()).await;
                }
            });
            Instance { net, seen, answers }
        }

        fn seen(&self) -> Vec<&'static str> {
            std::mem::take(&mut *self.seen.lock().unwrap())
        }
    }

    fn keys(bob: &Engine, with_otk: bool) -> (u16, String) {
        let otk = with_otk.then(|| bob.uploadable_otks(1).remove(0));
        let keys = serde_json::json!({
            "identity_key": bob.identity_key(),
            "one_time_key": otk,
        });
        (200, keys.to_string())
    }

    /// Signed in with a DM with Bob, whose identity is known.
    pub(crate) fn world(bob: &Engine) -> (Arc<Mutex<ClientState>>, Arc<Engine>) {
        let state: Arc<Mutex<ClientState>> = Arc::default();
        let mine = Arc::new(engine());
        guard(&state).pending_engine = Some(Arc::clone(&mine));
        let peer = AccountBrief {
            id: BOB,
            username: "bob".into(),
            identity_key: bob.identity_key(),
            online: true,
        };
        apply_server_msg(
            &state,
            &Arc::new(Mutex::new(
                Store::open(std::path::Path::new(":memory:")).unwrap(),
            )),
            &eframe::egui::Context::default(),
            WsServerMsg {
                body: WsServerBody::Ready {
                    account: AccountInfo {
                        id: ME,
                        username: "me".into(),
                        identity_key: String::new(),
                        created_at_ms: 0,
                        is_admin: false,
                    },
                    friends: vec![peer.clone()],
                    incoming_requests: vec![],
                    outgoing_requests: vec![],
                    guilds: vec![],
                    dm_channels: vec![DmChannel {
                        channel: ChannelInfo {
                            id: DM,
                            guild_id: None,
                            kind: ChannelKind::Dm,
                            name: String::new(),
                        },
                        peer,
                    }],
                    mailbox: vec![],
                },
            },
        );
        (state, mine)
    }

    /// The loop is past the channel when a send there leaves a share behind.
    #[tokio::test]
    async fn a_share_that_fails_during_a_round_is_retried_by_the_same_loop() {
        const OTHER: i64 = 300;
        let bob = engine();
        let (state, mine) = world(&bob);
        let instance = Instance::start(keys(&bob, true), 429).await;
        mine.prepare_outbound(OTHER, &[]).unwrap();
        let lock = channel_lock(&state, OTHER).unwrap();
        let round = lock.lock().await;
        kick(&state, &instance.net, &tokio::runtime::Handle::current());
        // On this one thread: the loop runs until it waits for the lock.
        tokio::task::yield_now().await;
        encrypt_for_channel(&state, &mine, &instance.net, DM, "x")
            .await
            .unwrap();
        assert_eq!(mine.owed_shares(DM).len(), 1);

        instance.answers.lock().unwrap().1 = 204;
        drop(round);
        crate::testing::eventually("the share", || mine.owed_shares(DM).is_empty()).await;
        crate::testing::eventually("the end of the loop", || {
            !guard(&state).main().unwrap().share_retrying
        })
        .await;
    }

    #[tokio::test]
    async fn a_share_stays_owed_until_the_mailbox_takes_it_and_claims_once() {
        let bob = engine();
        let (state, mine) = world(&bob);
        let instance = Instance::start(keys(&bob, true), 429).await;
        encrypt_for_channel(&state, &mine, &instance.net, DM, "x")
            .await
            .unwrap();
        assert_eq!(instance.seen()[..2], ["claim", "mail"]);
        assert_eq!(mine.owed_shares(DM).len(), 1, "a full mailbox: try again");
        instance.answers.lock().unwrap().1 = 204;
        assert!(sync_channel(&state, &mine, &instance.net, DM).await);
        assert!(mine.owed_shares(DM).is_empty());
        assert!(
            !instance.seen().contains(&"claim"),
            "the session of the first attempt is used again"
        );
    }

    #[tokio::test]
    async fn a_share_the_instance_will_never_relay_is_dropped() {
        let bob = engine();
        let (state, mine) = world(&bob);
        let instance = Instance::start(keys(&bob, true), 403).await;
        encrypt_for_channel(&state, &mine, &instance.net, DM, "x")
            .await
            .unwrap();
        assert!(mine.owed_shares(DM).is_empty());

        // The same when the claim is already refused, and it is not repeated.
        let (state, mine) = world(&bob);
        let instance = Instance::start((403, String::new()), 204).await;
        for _ in 0..2 {
            encrypt_for_channel(&state, &mine, &instance.net, DM, "x")
                .await
                .unwrap();
            assert!(mine.owed_shares(DM).is_empty());
        }
        assert_eq!(instance.seen(), ["claim"]);
    }

    #[tokio::test]
    async fn claims_without_a_key_are_spaced_out() {
        let bob = engine();
        let (state, mine) = world(&bob);
        let instance = Instance::start(keys(&bob, false), 204).await;
        let claim = || claim_for(&state, &instance.net, BOB, "");
        let _ = mine;
        for expected in CLAIM_PAUSES.iter().chain(&CLAIM_PAUSES[4..]) {
            for _ in 0..3 {
                assert!(claim().await.is_err());
            }
            assert_eq!(instance.seen(), ["claim"]);
            let mut st = guard(&state);
            let wait = st.main_mut().unwrap().claim_waits.get_mut(&BOB).unwrap();
            let left = wait.until - Instant::now();
            assert!(left <= *expected && left + Duration::from_secs(2) > *expected);
            wait.until = Instant::now();
        }
        instance.answers.lock().unwrap().0 = keys(&bob, true);
        assert!(
            claim_for(&state, &instance.net, BOB, &bob.identity_key())
                .await
                .is_ok()
        );
        assert!(guard(&state).main().unwrap().claim_waits.is_empty());
        // An Instance we cannot reach has counted nothing.
        let nowhere = Net::authenticated("http://127.0.0.1:1", "token");
        assert!(claim_for(&state, &nowhere, BOB, "").await.is_err());
        assert!(guard(&state).main().unwrap().claim_waits.is_empty());
    }
}
