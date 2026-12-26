//! Voice calls — owned by C5.
//!
//! One [`engine`] session per active call, owned by a dedicated OS thread
//! (str0m is sans-I/O; the thread drives it). This module is the session
//! registry: the frozen entry points create/teardown sessions, and the
//! [`ui`] overlay routes signaling (`state.pending_signals`) and voice
//! rosters into the live session each frame.
//!
//! `call_id` is the voice channel id for channel calls and the DM channel id
//! for private calls, matching what the server fan-outs `CallSignal` on.

pub mod audio;
pub mod engine;
pub mod signal;
pub mod turn;
pub mod ui;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use bysyc_common::protocol::{AccountBrief, CallSignalKind, WsClientBody, WsClientMsg};

use crate::net::{NetHandle, next_msg_id};
use crate::state::{ClientState, IncomingSignal, guard};
use engine::{CallKind, SessionCmd, SessionConfig, SessionHandle};
use signal::SignalSender;

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

/// A call offer that arrived while no session existed (incoming private
/// call, or a channel peer offering before we joined — the latter is simply
/// ignored since joining creates the session first).
pub struct Incoming {
    pub from: AccountBrief,
    pub call_id: i64,
    pub sdp: String,
    /// When the offer arrived; the overlay auto-declines once the ring
    /// window passes.
    pub arrived: Instant,
}

/// An ICE candidate that arrived while no session for its call existed: the
/// caller trickles them while we still ring.
struct EarlyCandidate {
    call_id: i64,
    from: i64,
    kind: CallSignalKind,
    arrived: Instant,
}

/// Bounds for [`Registry::early`]; a call that rings longer has given up.
const MAX_EARLY_CANDIDATES: usize = 64;
const EARLY_CANDIDATE_TTL: Duration = Duration::from_secs(60);

struct Active {
    handle: SessionHandle,
    /// Roster fingerprint (participant ids) last pushed to the engine.
    roster_fp: Vec<i64>,
}

struct Registry {
    active: Option<Active>,
    incoming: Option<Incoming>,
    early: Vec<EarlyCandidate>,
    /// `ws_generation` when the session started; a change (reconnect,
    /// logout) forces teardown because signaling is gone.
    ws_generation: u64,
}

static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

fn registry() -> &'static Mutex<Registry> {
    REGISTRY.get_or_init(|| {
        Mutex::new(Registry {
            active: None,
            incoming: None,
            early: Vec::new(),
            ws_generation: 0,
        })
    })
}

/// Snapshot for the overlay: which call is live and its UiState.
pub struct LiveCall {
    pub call_id: i64,
    pub ui: Arc<engine::UiState>,
}

/// The active session's call id and UI surface, if any.
pub fn live_call() -> Option<LiveCall> {
    let reg = registry().lock().unwrap_or_else(|p| p.into_inner());
    reg.active.as_ref().map(|a| LiveCall {
        call_id: a.handle.ui.call_id,
        ui: a.handle.ui.clone(),
    })
}

/// The pending incoming-call prompt, if any (cloned; cheap). None is shown
/// during another call.
pub fn incoming_call() -> Option<Incoming> {
    let reg = registry().lock().unwrap_or_else(|p| p.into_inner());
    if reg.active.is_some() {
        return None;
    }
    reg.incoming.as_ref().map(|i| Incoming {
        from: i.from.clone(),
        call_id: i.call_id,
        sdp: i.sdp.clone(),
        arrived: i.arrived,
    })
}

// ---------------------------------------------------------------------------
// Session lifecycle
// ---------------------------------------------------------------------------

/// End `old`, whose place a session of the kind `next` takes.
fn end_replaced(old: &Active, next: CallKind, rejoin: bool, net: &NetHandle) {
    // The others keep a hangup apart from a new start; when rejoining
    // it could only hit the session that takes over.
    old.handle.send(if rejoin {
        SessionCmd::Abandon
    } else {
        SessionCmd::Leave
    });
    // Joining another voice channel takes us off the old participant list; a
    // Private Call is nothing the Instance could tell that from.
    if old.handle.ui.kind == CallKind::Channel && next == CallKind::Private {
        let _ = net.out.try_send(WsClientMsg {
            id: next_msg_id(),
            body: WsClientBody::VoiceLeave,
        });
    }
}

fn replace_session(cfg: SessionConfig, ws_generation: u64) {
    let mut reg = registry().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(old) = reg.active.take() {
        end_replaced(&old, cfg.kind, cfg.rejoin, &cfg.net);
        // Old engine thread winds down on its own (channel drops below).
    }
    let call_id = cfg.call_id;
    reg.incoming.take_if(|i| i.call_id == call_id);
    let handle = engine::spawn_session(cfg);
    for early in std::mem::take(&mut reg.early) {
        if early.call_id == call_id && early.arrived.elapsed() < EARLY_CANDIDATE_TTL {
            handle.send(SessionCmd::Signal {
                from: early.from,
                kind: early.kind,
            });
        }
    }
    reg.active = Some(Active {
        handle,
        roster_fp: Vec::new(),
    });
    reg.ws_generation = ws_generation;
}

fn teardown(state: &Arc<Mutex<ClientState>>, rt: &tokio::runtime::Handle, send_voice_leave: bool) {
    let incoming = {
        let mut reg = registry().lock().unwrap_or_else(|p| p.into_inner());
        match reg.active.take() {
            Some(active) => {
                active.handle.send(SessionCmd::Leave);
                None // whoever is still ringing gets their prompt now
            }
            None => reg.incoming.take(),
        }
    };
    if send_voice_leave && let Some(net) = current_net(state) {
        if let Some(incoming) = incoming {
            // Decline a pending prompt so the caller stops ringing.
            hang_up(state, rt, &net, &incoming);
        }
        let _ = net.out.try_send(WsClientMsg {
            id: next_msg_id(),
            body: WsClientBody::VoiceLeave,
        });
    }
}

/// Tell a caller that nobody will answer.
fn hang_up(
    state: &Arc<Mutex<ClientState>>,
    rt: &tokio::runtime::Handle,
    net: &NetHandle,
    incoming: &Incoming,
) {
    SignalSender::new(state, net.clone(), rt).send(
        incoming.call_id,
        incoming.from.id,
        CallSignalKind::Hangup,
    );
}

fn current_net(state: &Arc<Mutex<ClientState>>) -> Option<NetHandle> {
    let st = state.lock().unwrap_or_else(|p| p.into_inner());
    if !st.is_logged_in() {
        return None;
    }
    st.main()?.net.clone()
}

// ---------------------------------------------------------------------------
// Frozen entry points
// ---------------------------------------------------------------------------

/// Join the call hosted by a guild voice channel (mesh; cap 6).
pub fn join_voice_channel(
    state: &Arc<Mutex<ClientState>>,
    rt: &tokio::runtime::Handle,
    channel_id: i64,
) {
    join(state, rt, channel_id, false, false);
}

/// Join the current voice channel anew. The Instance takes us off the
/// participant list when the gateway connection drops, and the others then
/// close their side; so after a reconnect we start over with everybody. A
/// Private Call needs no participant list and simply goes on.
pub fn rejoin_voice_channel(state: &Arc<Mutex<ClientState>>, rt: &tokio::runtime::Handle) {
    let current = {
        let reg = registry().lock().unwrap_or_else(|p| p.into_inner());
        reg.active.as_ref().and_then(|a| {
            let ui = &a.handle.ui;
            (ui.kind == CallKind::Channel && !ui.finished.load(Ordering::Relaxed))
                .then(|| (ui.call_id, ui.muted.load(Ordering::Relaxed)))
        })
    };
    if let Some((channel_id, muted)) = current {
        // Whatever list we hold dates from before.
        if let Some(m) = guard(state).main_mut() {
            m.voice.remove(&channel_id);
        }
        join(state, rt, channel_id, true, muted);
    }
}

/// `peer`'s new identity was accepted: if they are in our voice channel,
/// start over so that we connect to them after all.
pub fn identity_accepted(state: &Arc<Mutex<ClientState>>, rt: &tokio::runtime::Handle, peer: i64) {
    let Some(live) = live_call() else { return };
    let present = guard(state)
        .main()
        .and_then(|m| m.voice.get(&live.call_id))
        .is_some_and(|participants| participants.iter().any(|a| a.id == peer));
    if present {
        rejoin_voice_channel(state, rt);
    }
}

fn join(
    state: &Arc<Mutex<ClientState>>,
    rt: &tokio::runtime::Handle,
    channel_id: i64,
    rejoin: bool,
    muted: bool,
) {
    let st = state.lock().unwrap_or_else(|p| p.into_inner());
    if !st.is_logged_in() {
        return;
    }
    let Some(main) = st.main() else {
        return;
    };
    let me_id = main.account.id;
    let (audio_in, audio_out) = (main.audio_input_device(), main.audio_output_device());
    let Some(net) = main.net.clone() else {
        return;
    };
    let ws_generation = st.ws_generation;
    drop(st);

    let _ = net.out.try_send(WsClientMsg {
        id: next_msg_id(),
        body: WsClientBody::VoiceJoin { channel_id },
    });

    replace_session(
        SessionConfig {
            call_id: channel_id,
            kind: CallKind::Channel,
            me_id,
            private_peer: None,
            auto_offer_private: false,
            initial_offer: None,
            rejoin,
            muted,
            input: audio_in,
            output: audio_out,
            signals: SignalSender::new(state, net.clone(), rt),
            net,
            rt: Some(rt.clone()),
        },
        ws_generation,
    );
}

/// Leave whatever call we are currently in (voice channel or private).
pub fn leave_active_call(state: &Arc<Mutex<ClientState>>, rt: &tokio::runtime::Handle) {
    teardown(state, rt, true);
}

/// What pressing "Call" amounts to.
#[derive(Debug, PartialEq)]
enum Dial {
    /// We are in that call.
    Nothing,
    /// They are calling us: a second offer could leave both waiting for an
    /// answer.
    Accept,
    Start,
}

impl Registry {
    fn dial(&self, call_id: i64, peer: i64) -> Dial {
        let live = |a: &Active| {
            a.handle.ui.call_id == call_id && !a.handle.ui.finished.load(Ordering::Relaxed)
        };
        let ringing = |i: &Incoming| i.call_id == call_id && i.from.id == peer;
        if self.active.as_ref().is_some_and(live) {
            Dial::Nothing
        } else if self.incoming.as_ref().is_some_and(ringing) {
            Dial::Accept
        } else {
            Dial::Start
        }
    }
}

/// Start a private 1:1 call with a friend inside DM channel `dm_channel_id`,
/// or take the one they are just calling us with.
pub fn start_private_call(
    state: &Arc<Mutex<ClientState>>,
    rt: &tokio::runtime::Handle,
    peer: AccountBrief,
    dm_channel_id: i64,
) {
    let st = state.lock().unwrap_or_else(|p| p.into_inner());
    if !st.is_logged_in() {
        return;
    }
    let Some(main) = st.main() else {
        return;
    };
    if main.trust.is_blocked(peer.id) {
        let notice = format!(
            "cannot call {}: their identity key changed — check and accept the new one first",
            peer.username
        );
        drop(st);
        if let Some(m) = guard(state).main_mut() {
            m.notice = Some(notice);
        }
        return;
    }
    let me_id = main.account.id;
    let (audio_in, audio_out) = (main.audio_input_device(), main.audio_output_device());
    let Some(net) = main.net.clone() else {
        return;
    };
    let ws_generation = st.ws_generation;
    drop(st);

    let dial = {
        let reg = registry().lock().unwrap_or_else(|p| p.into_inner());
        reg.dial(dm_channel_id, peer.id)
    };
    match dial {
        Dial::Nothing => return,
        Dial::Accept => return accept_incoming(state, rt),
        Dial::Start => {}
    }
    replace_session(
        SessionConfig {
            call_id: dm_channel_id,
            kind: CallKind::Private,
            me_id,
            private_peer: Some(peer),
            // We dial: we offer. If the peer does the same before our offer
            // reaches them, the engine settles on one of the two.
            auto_offer_private: true,
            initial_offer: None,
            rejoin: false,
            muted: false,
            input: audio_in,
            output: audio_out,
            signals: SignalSender::new(state, net.clone(), rt),
            net,
            rt: Some(rt.clone()),
        },
        ws_generation,
    );
}

// ---------------------------------------------------------------------------
// Incoming-call prompt (driven by the overlay)
// ---------------------------------------------------------------------------

/// Accept the pending incoming call (overlay Accept button), leaving the one
/// we are in.
pub fn accept_incoming(state: &Arc<Mutex<ClientState>>, rt: &tokio::runtime::Handle) {
    let st = state.lock().unwrap_or_else(|p| p.into_inner());
    if !st.is_logged_in() {
        return;
    }
    let Some(main) = st.main() else {
        return;
    };
    let me_id = main.account.id;
    let (audio_in, audio_out) = (main.audio_input_device(), main.audio_output_device());
    let Some(net) = main.net.clone() else {
        return;
    };
    let ws_generation = st.ws_generation;
    drop(st);

    let incoming = {
        let mut reg = registry().lock().unwrap_or_else(|p| p.into_inner());
        reg.incoming.take()
    };
    let Some(Incoming {
        from,
        call_id,
        sdp,
        arrived: _,
    }) = incoming
    else {
        return;
    };
    let from_id = from.id;
    replace_session(
        SessionConfig {
            call_id,
            kind: CallKind::Private,
            me_id,
            private_peer: Some(from),
            auto_offer_private: false,
            initial_offer: Some((from_id, sdp)),
            rejoin: false,
            muted: false,
            input: audio_in,
            output: audio_out,
            signals: SignalSender::new(state, net.clone(), rt),
            net,
            rt: Some(rt.clone()),
        },
        ws_generation,
    );
}

/// Decline the pending incoming call (overlay Decline button).
pub fn decline_incoming(state: &Arc<Mutex<ClientState>>, rt: &tokio::runtime::Handle) {
    let mut reg = registry().lock().unwrap_or_else(|p| p.into_inner());
    let Some(incoming) = reg.incoming.take() else {
        return;
    };
    drop(reg);
    if let Some(net) = current_net(state) {
        hang_up(state, rt, &net, &incoming);
    }
}

// ---------------------------------------------------------------------------
// Overlay plumbing (called from ui::overlay each frame)
// ---------------------------------------------------------------------------

/// Route one drained signal: into the live session if the call matches,
/// into the incoming prompt for a fresh Offer, or nowhere.
pub fn route_signal(signal: IncomingSignal, state: &Arc<Mutex<ClientState>>) {
    let IncomingSignal {
        from,
        call_id,
        kind,
        sealed,
    } = signal;
    let mut reg = registry().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(active) = &reg.active
        && active.handle.ui.call_id == call_id
    {
        active.handle.send(if sealed {
            SessionCmd::Signal { from, kind }
        } else {
            SessionCmd::UnsealedHangup { from }
        });
        return;
    }
    // No (or different) live session for this call.
    match kind {
        CallSignalKind::Offer { sdp } => {
            // One at a time, but a caller who starts over gets a fresh ring.
            let taken = |i: &Incoming| (i.call_id, i.from.id) != (call_id, from);
            if !reg.incoming.as_ref().is_some_and(taken) {
                let from_name = {
                    let st = guard(state);
                    let Some(m) = st.main() else { return };
                    if m.guilds
                        .iter()
                        .any(|g| g.channels.iter().any(|c| c.id == call_id))
                    {
                        return; // a voice channel we are not in does not ring
                    }
                    m.account_name(from)
                };
                reg.incoming = Some(Incoming {
                    from: AccountBrief {
                        id: from,
                        username: from_name,
                        identity_key: String::new(),
                        online: true,
                    },
                    call_id,
                    sdp,
                    arrived: Instant::now(),
                });
            }
        }
        CallSignalKind::Hangup => {
            // Caller gave up while we were ringing.
            let clears = reg
                .incoming
                .as_ref()
                .is_some_and(|i| i.call_id == call_id && i.from.id == from);
            if clears {
                reg.incoming = None;
            }
            reg.early.retain(|c| c.call_id != call_id || c.from != from);
        }
        // Ahead of the prompt being answered (or of the prompt itself).
        CallSignalKind::Candidate { .. } => {
            reg.early
                .retain(|c| c.arrived.elapsed() < EARLY_CANDIDATE_TTL);
            if reg.early.len() < MAX_EARLY_CANDIDATES {
                reg.early.push(EarlyCandidate {
                    call_id,
                    from,
                    kind,
                    arrived: Instant::now(),
                });
            }
        }
        _ => {} // stray Answer with no session: ignore
    }
}

/// Push the current channel roster into the session when it changed
/// (VoiceState is a full snapshot, so fingerprinting ids is enough).
pub fn sync_roster(state: &Arc<Mutex<ClientState>>) {
    let st = state.lock().unwrap_or_else(|p| p.into_inner());
    let mut reg = registry().lock().unwrap_or_else(|p| p.into_inner());
    let Some(active) = reg.active.as_mut() else {
        return;
    };
    if active.handle.ui.kind != CallKind::Channel {
        return;
    }
    let call_id = active.handle.ui.call_id;
    let Some(participants) = st.main().and_then(|m| m.voice.get(&call_id)) else {
        return;
    };
    let fp: Vec<i64> = participants.iter().map(|a| a.id).collect();
    if fp == active.roster_fp {
        return;
    }
    active.roster_fp = fp;
    let handle = active.handle.cmd.clone();
    drop(reg);
    let _ = handle.send(SessionCmd::Roster(participants.clone()));
}

/// Tear the session down when the connection it was born on is gone.
pub fn teardown_if_disconnected(state: &Arc<Mutex<ClientState>>, rt: &tokio::runtime::Handle) {
    let st = state.lock().unwrap_or_else(|p| p.into_inner());
    let logged_in = st.is_logged_in();
    let generation = st.ws_generation;
    drop(st);
    if !logged_in {
        teardown(state, rt, false);
        return;
    }
    let reg = registry().lock().unwrap_or_else(|p| p.into_inner());
    let stale = reg.active.is_some() && reg.ws_generation != generation;
    drop(reg);
    if stale {
        teardown(state, rt, false);
    }
}

/// Tear the session down when the engine reports the call finished on its
/// own (peer hangup, ICE death, no-answer timeout, engine crash). Without
/// this the overlay would keep rendering live Mute/Leave buttons — or a
/// "connecting…" window — over a session whose thread is already gone.
pub fn teardown_if_finished(state: &Arc<Mutex<ClientState>>, rt: &tokio::runtime::Handle) {
    let finished = {
        let reg = registry().lock().unwrap_or_else(|p| p.into_inner());
        reg.active
            .as_ref()
            .is_some_and(|a| a.handle.ui.finished.load(Ordering::Relaxed))
    };
    if finished {
        teardown(state, rt, true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Phase;
    use bysyc_common::protocol::{
        AccountInfo, ChannelInfo, ChannelKind, GuildInfo, WsServerBody, WsServerMsg,
    };

    fn world() -> Arc<Mutex<ClientState>> {
        let state = Arc::new(Mutex::new(ClientState::new()));
        guard(&state).phase = Phase::Connecting(String::new());
        let keys = Arc::new(crate::crypto::MemKeyStore::default());
        guard(&state).pending_engine = Some(Arc::new(
            crate::crypto::Engine::new(keys, "pass".into()).unwrap(),
        ));
        let store = crate::store::Store::open(std::path::Path::new(":memory:")).unwrap();
        crate::state::apply_server_msg(
            &state,
            &Arc::new(Mutex::new(store)),
            &eframe::egui::Context::default(),
            WsServerMsg {
                body: WsServerBody::Ready {
                    account: AccountInfo {
                        id: 1,
                        username: "me".into(),
                        identity_key: String::new(),
                        created_at_ms: 0,
                        is_admin: false,
                    },
                    friends: vec![],
                    incoming_requests: vec![],
                    outgoing_requests: vec![],
                    guilds: vec![GuildInfo {
                        id: 100,
                        name: "g".into(),
                        owner_id: 2,
                        channels: vec![ChannelInfo {
                            id: 102,
                            guild_id: Some(100),
                            kind: ChannelKind::Voice,
                            name: "voice".into(),
                        }],
                        members: vec![],
                    }],
                    dm_channels: vec![],
                    mailbox: vec![],
                },
            },
        );
        state
    }

    /// The prompt and what is kept for it. One test, since the registry is
    /// one per process.
    #[test]
    fn ringing_keeps_candidates_and_ends_with_the_callers_hangup() {
        let state = world();
        let route = |from, call_id, kind| {
            let signal = IncomingSignal {
                from,
                call_id,
                kind,
                sealed: true,
            };
            route_signal(signal, &state);
        };
        let offer = || CallSignalKind::Offer { sdp: "v=0".into() };
        let candidate = || CallSignalKind::Candidate {
            candidate: "candidate:1".into(),
            mid: None,
        };
        let early = || registry().lock().unwrap().early.len();

        route(2, 102, offer());
        assert!(incoming_call().is_none(), "voice channels do not ring");

        route(2, 200, candidate());
        route(2, 200, offer());
        for _ in 0..2 * MAX_EARLY_CANDIDATES {
            route(2, 200, candidate());
        }
        assert_eq!(
            incoming_call().map(|i| (i.from.id, i.call_id)),
            Some((2, 200))
        );
        assert_eq!(early(), MAX_EARLY_CANDIDATES);

        // Calling them back takes their call; anyone else gets a new one.
        let dial = |call_id, peer| registry().lock().unwrap().dial(call_id, peer);
        assert_eq!(dial(200, 2), Dial::Accept);
        assert_eq!(dial(201, 3), Dial::Start);

        route(3, 200, CallSignalKind::Hangup);
        assert!(incoming_call().is_some(), "not their call");
        route(2, 200, CallSignalKind::Hangup);
        assert!(incoming_call().is_none());
        assert_eq!(early(), 0);
        assert_eq!(dial(200, 2), Dial::Start);

        // A voice channel, and the gateway connection is replaced: neither
        // the emptied participant list nor one without us ends it.
        let (cmd, commands) = std::sync::mpsc::channel();
        let ui = Arc::new(engine::UiState::new(102, CallKind::Channel));
        registry().lock().unwrap().active = Some(Active {
            handle: SessionHandle { cmd, ui },
            roster_fp: vec![1, 2],
        });
        guard(&state).main_mut().unwrap().voice.clear();
        let rt = tokio::runtime::Runtime::new().unwrap();
        sync_roster(&state);
        teardown_if_disconnected(&state, rt.handle());
        teardown_if_finished(&state, rt.handle());
        assert!(commands.try_recv().is_err());
        assert_eq!(live_call().map(|c| c.call_id), Some(102));
        assert_eq!(dial(102, 2), Dial::Nothing);

        // A friend rings meanwhile: calling them takes that call, and the
        // prompt shows once we have left ours.
        route(2, 200, offer());
        assert!(incoming_call().is_none());
        assert_eq!(dial(200, 2), Dial::Accept);
        leave_active_call(&state, rt.handle());
        assert!(matches!(commands.try_recv(), Ok(SessionCmd::Leave)));
        assert_eq!(incoming_call().map(|i| i.call_id), Some(200));
        decline_incoming(&state, rt.handle());
        assert!(incoming_call().is_none());
    }

    #[test]
    fn a_private_call_takes_us_off_the_voice_channels_participant_list() {
        let (out, mut sent) = tokio::sync::mpsc::channel(8);
        let net = NetHandle {
            out,
            net: crate::net::Net::authenticated("http://127.0.0.1:1", "token"),
            cache: None,
        };
        let mut left = |from, to| {
            let (cmd, commands) = std::sync::mpsc::channel();
            let ui = Arc::new(engine::UiState::new(102, from));
            let old = Active {
                handle: SessionHandle { cmd, ui },
                roster_fp: vec![],
            };
            end_replaced(&old, to, false, &net);
            assert!(matches!(commands.try_recv(), Ok(SessionCmd::Leave)));
            matches!(sent.try_recv(), Ok(m) if matches!(m.body, WsClientBody::VoiceLeave))
        };
        assert!(left(CallKind::Channel, CallKind::Private));
        // Here `VoiceJoin` was sent already; a leave after it would undo it.
        assert!(!left(CallKind::Channel, CallKind::Channel));
        assert!(!left(CallKind::Private, CallKind::Private));
    }
}
