//! Call session engine — one dedicated thread per active call.
//!
//! [`SessionCore`] holds all call state (one str0m [`Rtc`] per remote
//! participant, offer/answer bookkeeping, trickle candidates, the TURN
//! candidate set) and is deliberately free of I/O: commands in, signals
//! out, datagrams handed to a caller-provided sink one at a time. The
//! engine thread ([`spawn_session`]) owns the UDP socket,
//! the cpal streams and the TURN client, and drives the core.
//!
//! Signaling travels over the account WebSocket as sealed
//! `WsClientBody::CallSignal`s (see [`super::signal`]). The SDP inside names
//! the DTLS fingerprint of the peer, and str0m drops a connection whose
//! certificate does not match it; so media is as authentic as the signals.
//! `call_id` is the voice channel id (channel
//! calls) or the DM channel id (private calls). Role assignment uses the
//! total order on account ids: the lower id offers, which makes glare
//! impossible in the normal flow; the simultaneous-offer case is resolved by
//! the higher-id side discarding its pending offer and re-creating the
//! peer's `Rtc` to accept the lower-id side's offer.
//!
//! Media: one Opus encode per 20 ms microphone frame, written into every
//! connected peer's `StreamTx` under that peer's own SSRC/sequence/clock
//! (each peer is an independent DTLS-SRTP session). Inbound RTP is decoded
//! on arrival into per-peer playback sinks mixed by the output callback.
//!
//! Verified str0m 0.24 API points used here:
//! - `Rtc::builder().set_rtp_mode(true).clear_codecs().enable_opus(..).build(clock)`
//!   (RtcConfig methods take `self` by value; `codec_config()` is the
//!   low-level `&mut` escape hatch, not needed)
//! - `SdpApi::add_media(kind, dir, stream_id, track_id, simulcast) -> Mid`
//! - `SdpApi::apply() -> Option<(SdpOffer, SdpPendingOffer)>`
//! - `SdpApi::accept_offer(self, SdpOffer) -> Result<SdpAnswer, RtcError>`
//! - `SdpApi::accept_answer(self, SdpPendingOffer, SdpAnswer) -> Result<(), RtcError>`
//! - `DirectApi::declare_stream_tx(ssrc, rtx, mid, rid) -> &mut StreamTx`
//! - `DirectApi::stream_tx(&Ssrc) -> Option<&mut StreamTx>` +
//!   `StreamTx::write_rtp(RtpWrite)`
//! - `RtpWrite::new(pt, seq, time, wallclock, payload)` +
//!   `.ext_vals(ExtensionValues)` (builder; the field itself is private)
//! - `Rtc::is_alive()` (the `RtcState` enum is private in 0.24)

use std::cell::Cell;
use std::io::ErrorKind;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bysyc_common::protocol::{AccountBrief, CallSignalKind, TurnInfo};
use str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use str0m::media::{Direction, MediaKind, Mid, Pt};
use str0m::net::{Protocol, Receive};
use str0m::rtp::{ExtensionValues, RtpWrite, SeqNo, Ssrc};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc};

use super::audio::{AudioIo, FRAME_SAMPLES, MicEncoder, PeerDecoder, PeerSink, SpscRing};
use super::signal::SignalSender;
use super::turn::{TurnClient, credentials_expiry};
use crate::net::NetHandle;

/// Mesh participant cap (matches `VoiceChannelFull` on the server).
pub const MAX_PARTICIPANTS: usize = 6;
/// Main loop cadence floor; also the audio pump period (20 ms frames).
const TICK: Duration = Duration::from_millis(20);
/// Datagrams pulled off the socket per tick body: one blocking receive
/// waits out the tick budget, then the burst queued behind it is drained
/// without blocking (capped) so the tick body — drive, TURN, pump, UI —
/// runs once per batch instead of once per datagram.
const RECV_BATCH: usize = 64;
/// Roster/status refresh cadence. The overlay repaints at 100 ms, so
/// rebuilding it faster is invisible work.
const UI_REFRESH: Duration = Duration::from_millis(100);
/// How long an outgoing private call rings with nobody picking up before
/// the session ends with "no answer" (the callee's prompt auto-declines at
/// the same duration).
const NO_ANSWER_TIMEOUT: Duration = Duration::from_secs(30);
/// How long after joining a voice channel its participant list may still
/// come without us: a snapshot taken before the Instance added us.
const JOIN_GRACE: Duration = Duration::from_secs(15);
/// Candidates kept per peer until its offer or answer arrives (and in all
/// for peers not in the roster yet), and offers kept until their sender
/// shows up in the roster.
const MAX_EARLY_CANDIDATES: usize = 64;
const MAX_EARLY_OFFERS: usize = 16;
/// TURN credentials are fetched again this often, or a minute before they
/// expire if that is sooner.
const TURN_REFETCH: Duration = Duration::from_secs(10 * 60);
const TURN_EXPIRY_MARGIN: Duration = Duration::from_secs(60);
/// Opus payload type in str0m's default codec config; both endpoints run
/// this client, so the static PT is exactly negotiated.
const OPUS_PT: u8 = 111;

// ---------------------------------------------------------------------------
// Shared UI surface
// ---------------------------------------------------------------------------

/// Which kind of call a session hosts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CallKind {
    /// Guild voice channel call (mesh, up to [`MAX_PARTICIPANTS`]).
    Channel,
    /// 1:1 private call inside a DM channel.
    Private,
}

/// One row of the participant list the overlay renders.
#[derive(Clone, Debug)]
pub struct ParticipantUi {
    pub id: i64,
    pub name: String,
    pub connected: bool,
    pub speaking: bool,
}

/// Everything the overlay needs to render. The engine thread is the only
/// writer; the UI thread only reads.
pub struct UiState {
    pub call_id: i64,
    pub kind: CallKind,
    /// Shared with the audio input callback: true stops capture at source.
    pub muted: Arc<AtomicBool>,
    pub participants: Mutex<Vec<ParticipantUi>>,
    pub audio_error: Mutex<Option<String>>,
    /// Status line under the roster; empty when there is nothing to report
    /// (alone in the call — the roster placeholder covers it).
    pub status: Mutex<String>,
    /// True while TURN relays this call (status decoration).
    pub relayed: AtomicBool,
    /// True once the engine thread has left the session loop on ANY exit
    /// path (peer hangup, ICE death, no-answer timeout, startup failure,
    /// even a panic unwind). The overlay polls it and tears the registry
    /// entry down, so the chrome cannot linger over a dead session.
    pub finished: AtomicBool,
    /// Max round-trip time across peers (str0m PeerStats), published every
    /// stats interval; 0 until the first report arrives.
    pub rtt_ms: AtomicU64,
}

impl UiState {
    pub(super) fn new(call_id: i64, kind: CallKind) -> Self {
        UiState {
            call_id,
            kind,
            muted: Arc::new(AtomicBool::new(false)),
            participants: Mutex::new(Vec::new()),
            audio_error: Mutex::new(None),
            status: Mutex::new(String::new()),
            relayed: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            rtt_ms: AtomicU64::new(0),
        }
    }

    pub fn set_status(&self, s: impl Into<String>) {
        *self.status.lock().unwrap_or_else(|p| p.into_inner()) = s.into();
    }

    pub fn set_audio_error(&self, s: Option<String>) {
        *self.audio_error.lock().unwrap_or_else(|p| p.into_inner()) = s;
    }
}

// ---------------------------------------------------------------------------
// Commands / handle
// ---------------------------------------------------------------------------

/// Commands the overlay and entry points feed into a running session.
pub enum SessionCmd {
    /// One unsealed signaling message (already filtered to this call).
    Signal { from: i64, kind: CallSignalKind },
    /// The Instance says this peer's call is over; it cannot prove that the
    /// peer said so.
    UnsealedHangup { from: i64 },
    /// Complete participant snapshot for a channel call (includes us).
    Roster(Vec<AccountBrief>),
    /// Leave now; the engine sends Hangups and exits.
    Leave,
    /// Exit without a word: another session takes over this call.
    Abandon,
}

/// Handle held by the module registry; dropping it lets the engine exit on
/// its next tick (the channel is the thread's keepalive).
pub struct SessionHandle {
    pub cmd: std::sync::mpsc::Sender<SessionCmd>,
    pub ui: Arc<UiState>,
}

impl SessionHandle {
    pub fn send(&self, cmd: SessionCmd) {
        let _ = self.cmd.send(cmd);
    }
}

/// Everything a session needs beside the call identity itself.
pub struct SessionConfig {
    pub call_id: i64,
    pub kind: CallKind,
    pub me_id: i64,
    pub private_peer: Option<AccountBrief>,
    /// Private call caller: create the peer and offer at startup.
    pub auto_offer_private: bool,
    /// Offer that arrived before the session existed (incoming private call).
    pub initial_offer: Option<(i64, String)>,
    /// We were in this voice channel before: the others may still hold a
    /// connection to our previous session, so offer to everybody.
    pub rejoin: bool,
    /// Start muted.
    pub muted: bool,
    pub net: NetHandle,
    pub signals: SignalSender,
    pub rt: Option<tokio::runtime::Handle>,
    /// Preferred audio input device name (cpal), if any.
    pub input: Option<String>,
    /// Preferred audio output device name (cpal), if any.
    pub output: Option<String>,
}

/// Signal the core wants relayed to a peer.
pub struct OutSignal {
    pub to: i64,
    pub kind: CallSignalKind,
}

// ---------------------------------------------------------------------------
// Session core (I/O-free; unit-testable headlessly)
// ---------------------------------------------------------------------------

struct SendStream {
    ssrc: Ssrc,
    pt: Pt,
    seq: u16,
    time: u32,
}

struct Peer {
    account: AccountBrief,
    rtc: Rtc,
    pending: Option<SdpPendingOffer>,
    mid: Option<Mid>,
    send: Option<SendStream>,
    decoder: Option<PeerDecoder>,
    sink: Arc<PeerSink>,
    connected: bool,
    /// The DTLS handshake succeeded with the fingerprint from the SDP.
    secured: bool,
    /// Latest RTT from str0m PeerStats; None until the first report.
    rtt: Option<Duration>,
    /// Candidates received before negotiation completed; flushed by
    /// `open_send_stream`.
    remote_candidates: Vec<String>,
}

/// The call state machine. Transmits are handed to a caller-provided
/// sink one datagram at a time (the bytes need only live for the call),
/// and signals append to caller-provided vectors — no I/O in here, so
/// tests can loop two cores together with collecting sinks.
pub struct SessionCore {
    me_id: i64,
    kind: CallKind,
    clock0: Instant,
    peers: Vec<Peer>,
    roster: Vec<AccountBrief>,
    private_peer: Option<AccountBrief>,
    /// Offers and candidates that arrived from accounts not yet known
    /// (roster lag).
    deferred_offers: Vec<(i64, String)>,
    early_candidates: Vec<(i64, String)>,
    /// Until when a roster without us is taken for an old one.
    join_by: Option<Instant>,
    /// Offer to every participant, whatever the id order says.
    offer_to_all: bool,
    local_addr: Option<SocketAddr>,
    host_candidates: Vec<SocketAddr>,
    turn_relay: Option<SocketAddr>,
    turn_mapped: Option<SocketAddr>,
    encoder: Option<MicEncoder>,
    frame_acc: Vec<f32>,
    /// Reused Opus packet buffer for the send path (encode_frame_into).
    tx_packet: Vec<u8>,
    /// Sinks created since the last take (engine registers them for mixing).
    new_sinks: Vec<Arc<PeerSink>>,
    /// Sinks removed since the last take (engine unsubscribes them).
    dropped_sinks: Vec<Arc<PeerSink>>,
    /// Outgoing private call we dialed that has not connected yet; drives
    /// the no-answer timeout. Cleared by the first connected peer.
    awaiting_answer: bool,
    ended: bool,
    /// Status line the engine shows when the session ends on its own
    /// (`None` → the generic "call ended").
    end_status: Option<&'static str>,
}

impl SessionCore {
    pub fn new(me_id: i64, kind: CallKind, clock0: Instant) -> Self {
        SessionCore {
            me_id,
            kind,
            clock0,
            peers: Vec::new(),
            roster: Vec::new(),
            private_peer: None,
            deferred_offers: Vec::new(),
            early_candidates: Vec::new(),
            join_by: Some(clock0 + JOIN_GRACE),
            offer_to_all: false,
            local_addr: None,
            host_candidates: Vec::new(),
            turn_relay: None,
            turn_mapped: None,
            encoder: MicEncoder::new().ok(),
            frame_acc: Vec::new(),
            tx_packet: Vec::new(),
            new_sinks: Vec::new(),
            dropped_sinks: Vec::new(),
            awaiting_answer: false,
            ended: false,
            end_status: None,
        }
    }

    /// See [`SessionConfig::rejoin`].
    pub fn offer_to_all(&mut self) {
        self.offer_to_all = true;
    }

    pub fn me_id(&self) -> i64 {
        self.me_id
    }

    pub fn ended(&self) -> bool {
        self.ended
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    pub fn connected_count(&self) -> usize {
        self.peers.iter().filter(|p| p.connected).count()
    }

    pub fn is_connected_to(&self, peer_id: i64) -> bool {
        self.peers
            .iter()
            .any(|p| p.account.id == peer_id && p.connected)
    }

    /// Advertise our socket addresses (host candidates) to current peers.
    pub fn set_local(&mut self, addrs: &[SocketAddr], out: &mut Vec<OutSignal>) {
        self.local_addr = addrs.first().copied();
        self.host_candidates = addrs.to_vec();
        for addr in addrs {
            if let Ok(c) = Candidate::host(*addr, "udp") {
                self.add_local_candidate_all(&c, out);
            }
        }
    }

    fn add_local_candidate_all(&mut self, cand: &Candidate, out: &mut Vec<OutSignal>) {
        for peer in &mut self.peers {
            peer.rtc.add_local_candidate(cand.clone());
            out.push(OutSignal {
                to: peer.account.id,
                kind: CallSignalKind::Candidate {
                    candidate: cand.to_sdp_string(),
                    mid: None,
                },
            });
        }
    }

    /// TURN allocation succeeded: advertise relay (and srflx when the server
    /// reported one) to every peer.
    pub fn turn_ready(
        &mut self,
        relay: SocketAddr,
        mapped: Option<SocketAddr>,
        out: &mut Vec<OutSignal>,
    ) {
        self.turn_relay = Some(relay);
        self.turn_mapped = mapped;
        let base = self.local_addr.unwrap_or(relay);
        if let Some(m) = mapped
            && let Ok(c) = Candidate::server_reflexive(m, base, "udp")
        {
            self.add_local_candidate_all(&c, out);
        }
        if let Ok(c) = Candidate::relayed(relay, base, "udp") {
            self.add_local_candidate_all(&c, out);
        }
    }

    pub fn relay_addr(&self) -> Option<SocketAddr> {
        self.turn_relay
    }

    /// Private-call bootstrap: create the peer, offering if we initiated.
    pub fn start_private(&mut self, peer: &AccountBrief, offer: bool, out: &mut Vec<OutSignal>) {
        if self.kind != CallKind::Private {
            return;
        }
        self.private_peer = Some(peer.clone());
        // Only the dialing side rings; the callee's session is answering.
        self.awaiting_answer = offer;
        self.create_peer(peer, offer, out);
    }

    /// Feed the offer that arrived before the session existed.
    pub fn take_initial_offer(&mut self, from: i64, sdp: &str, out: &mut Vec<OutSignal>) {
        if self.kind != CallKind::Private {
            return;
        }
        self.handle_offer(from, sdp, out);
    }

    /// Index of the new peer; `None` if the Call is full or has them already.
    fn create_peer(
        &mut self,
        account: &AccountBrief,
        offer: bool,
        out: &mut Vec<OutSignal>,
    ) -> Option<usize> {
        if self.peers.len() >= MAX_PARTICIPANTS.saturating_sub(1)
            || self.peers.iter().any(|p| p.account.id == account.id)
        {
            return None;
        }
        let rtc = Rtc::builder()
            .set_rtp_mode(true)
            .clear_codecs()
            .enable_opus(true, false)
            .set_stats_interval(Some(std::time::Duration::from_secs(1)))
            .build(self.clock0);
        let sink = PeerSink::new();
        let mut peer = Peer {
            account: account.clone(),
            rtc,
            pending: None,
            mid: None,
            send: None,
            decoder: None,
            sink: sink.clone(),
            connected: false,
            secured: false,
            rtt: None,
            remote_candidates: Vec::new(),
        };
        self.early_candidates.retain_mut(|(from, line)| {
            let theirs = *from == account.id;
            if theirs {
                peer.remote_candidates.push(std::mem::take(line));
            }
            !theirs
        });
        seed_candidates(
            &mut peer,
            &self.host_candidates,
            self.turn_relay,
            self.turn_mapped,
            self.local_addr,
        );
        self.new_sinks.push(sink);
        self.peers.push(peer);
        let idx = self.peers.len() - 1;
        // The offer first: it is what makes the other side ready for the
        // candidates.
        if offer {
            self.send_offer(idx, out);
        }
        // Late candidates advertised to earlier peers must also reach this
        // one; re-emit host + turn candidates for it specifically.
        self.emit_existing_candidates(idx, out);
        Some(idx)
    }

    /// After creating a peer, tell it about candidates the other peers
    /// already know (host list + TURN addresses).
    fn emit_existing_candidates(&mut self, idx: usize, out: &mut Vec<OutSignal>) {
        let to = self.peers[idx].account.id;
        let mut lines: Vec<String> = Vec::new();
        for a in &self.host_candidates {
            if let Ok(c) = Candidate::host(*a, "udp") {
                lines.push(c.to_sdp_string());
            }
        }
        if let (Some(relay), Some(base)) = (self.turn_relay, self.local_addr) {
            if let Ok(c) = Candidate::relayed(relay, base, "udp") {
                lines.push(c.to_sdp_string());
            }
            if let Some(m) = self.turn_mapped
                && let Ok(c) = Candidate::server_reflexive(m, base, "udp")
            {
                lines.push(c.to_sdp_string());
            }
        }
        for line in lines {
            out.push(OutSignal {
                to,
                kind: CallSignalKind::Candidate {
                    candidate: line,
                    mid: None,
                },
            });
        }
    }

    fn send_offer(&mut self, idx: usize, out: &mut Vec<OutSignal>) {
        let peer = &mut self.peers[idx];
        let applied = {
            let mut api = peer.rtc.sdp_api();
            let mid = api.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None);
            // str0m only emits Event::MediaAdded for m-lines arriving in an
            // OFFER (apply_answer passes is_offer=false); the offerer learns
            // its mid here and opens the send stream in handle_answer.
            peer.mid = Some(mid);
            api.apply()
        };
        if let Some((offer, pending)) = applied {
            let sdp = offer.to_sdp_string();
            peer.pending = Some(pending);
            out.push(OutSignal {
                to: peer.account.id,
                kind: CallSignalKind::Offer { sdp },
            });
        }
    }

    /// Replace a peer's Rtc with a fresh one (glare resolution: the peer's
    /// offer wins over our pending offer; or the peer started over). Keeps
    /// candidates that arrived ahead of the offer.
    fn reset_peer(&mut self, idx: usize) {
        let account = self.peers[idx].account.clone();
        self.dropped_sinks.push(self.peers[idx].sink.clone());
        let rtc = Rtc::builder()
            .set_rtp_mode(true)
            .clear_codecs()
            .enable_opus(true, false)
            .set_stats_interval(Some(std::time::Duration::from_secs(1)))
            .build(self.clock0);
        let sink = PeerSink::new();
        let mut peer = Peer {
            account,
            rtc,
            pending: None,
            mid: None,
            send: None,
            decoder: None,
            sink: sink.clone(),
            connected: false,
            secured: false,
            rtt: None,
            remote_candidates: std::mem::take(&mut self.peers[idx].remote_candidates),
        };
        seed_candidates(
            &mut peer,
            &self.host_candidates,
            self.turn_relay,
            self.turn_mapped,
            self.local_addr,
        );
        self.new_sinks.push(sink);
        self.peers[idx] = peer;
    }

    /// Full-participant snapshot (channel calls): reconcile peers and the
    /// roster. Peers absent from the roster are dropped; offers that arrived
    /// early are accepted once the account shows up. We ourselves missing
    /// from the snapshot ends the session (kicked, channel deleted, …),
    /// unless it may date from before we joined.
    pub fn apply_roster(&mut self, participants: &[AccountBrief], out: &mut Vec<OutSignal>) {
        if self.kind != CallKind::Channel {
            return;
        }
        if !participants.iter().any(|a| a.id == self.me_id) {
            self.ended = self.join_by.is_none();
            return;
        }
        self.join_by = None;
        self.roster = participants.to_vec();
        // Drop departures, first: in a full Call they make room.
        let ids: Vec<i64> = participants.iter().map(|a| a.id).collect();
        self.peers.retain(|p| {
            let keep = ids.contains(&p.account.id);
            if !keep {
                self.dropped_sinks.push(p.sink.clone());
            }
            keep
        });
        // Add new arrivals (offer when we hold the lower id).
        let current: Vec<i64> = self.peers.iter().map(|p| p.account.id).collect();
        for account in participants {
            if account.id == self.me_id || current.contains(&account.id) {
                continue;
            }
            self.create_peer(account, self.offer_to_all || self.me_id < account.id, out);
        }
        // Whoever arrives from here on starts from nothing, as usual.
        self.offer_to_all = false;
        // Deferred offers now resolvable.
        if !self.deferred_offers.is_empty() {
            let deferred = std::mem::take(&mut self.deferred_offers);
            for (from, sdp) in deferred {
                self.handle_offer(from, &sdp, out);
            }
        }
    }

    /// One relayed signal for this call.
    pub fn handle_signal(&mut self, from: i64, kind: CallSignalKind, out: &mut Vec<OutSignal>) {
        match kind {
            CallSignalKind::Offer { sdp } => self.handle_offer(from, &sdp, out),
            CallSignalKind::Answer { sdp } => self.handle_answer(from, &sdp),
            CallSignalKind::Candidate { candidate, .. } => {
                match self.peers.iter_mut().find(|p| p.account.id == from) {
                    Some(peer) if peer.send.is_some() => {
                        if let Ok(c) = Candidate::from_sdp_string(&candidate) {
                            peer.rtc.add_remote_candidate(c);
                        }
                    }
                    // Not negotiated yet: keep until it is.
                    Some(peer) => {
                        if peer.remote_candidates.len() < MAX_EARLY_CANDIDATES {
                            peer.remote_candidates.push(candidate);
                        }
                    }
                    None => {
                        if self.early_candidates.len() < MAX_EARLY_CANDIDATES {
                            self.early_candidates.push((from, candidate));
                        }
                    }
                }
            }
            CallSignalKind::Hangup => {
                if self.kind == CallKind::Private {
                    self.ended = true;
                }
                self.peers.retain(|p| {
                    let keep = p.account.id != from;
                    if !keep {
                        self.dropped_sinks.push(p.sink.clone());
                    }
                    keep
                });
            }
            // Forward-compat `Unknown` (or a newer peer's signal this client
            // does not know): drop silently. The wire contract is "log and
            // ignore, never tear the call down"; see the `#[serde(other)]`
            // notes on [`CallSignalKind`].
            _ => {}
        }
    }

    /// See [`SessionCmd::UnsealedHangup`]: enough to stop ringing, not to
    /// cut a connection that authenticated the peer. Who takes part in a
    /// voice channel is up to the roster.
    pub fn handle_unsealed_hangup(&mut self, from: i64, out: &mut Vec<OutSignal>) {
        let secured = self.peers.iter().any(|p| p.account.id == from && p.secured);
        if self.kind == CallKind::Private && !secured {
            self.handle_signal(from, CallSignalKind::Hangup, out);
        }
    }

    fn handle_offer(&mut self, from: i64, sdp: &str, out: &mut Vec<OutSignal>) {
        match self.peers.iter().position(|p| p.account.id == from) {
            Some(idx) => {
                if self.peers[idx].pending.is_some() {
                    if from < self.me_id {
                        // Their offer outranks ours: fresh Rtc, accept it.
                        self.reset_peer(idx);
                        self.accept_offer(idx, sdp, out);
                    }
                    // else: our offer wins; drop theirs silently.
                } else {
                    if self.peers[idx].send.is_some() {
                        // We never renegotiate, so the peer started over.
                        self.reset_peer(idx);
                    }
                    self.accept_offer(idx, sdp, out);
                }
            }
            None => {
                let known = match self.kind {
                    CallKind::Private => {
                        self.private_peer.as_ref().filter(|p| p.id == from).cloned()
                    }
                    CallKind::Channel => self.roster.iter().find(|a| a.id == from).cloned(),
                };
                match known.and_then(|peer| self.create_peer(&peer, false, out)) {
                    Some(idx) => self.accept_offer(idx, sdp, out),
                    // Not listed yet, or no room until somebody is off the list.
                    None if self.kind == CallKind::Channel => {
                        self.deferred_offers.retain(|(id, _)| *id != from);
                        if self.deferred_offers.len() < MAX_EARLY_OFFERS {
                            self.deferred_offers.push((from, sdp.to_string()));
                        }
                    }
                    None => {}
                }
            }
        }
    }

    fn accept_offer(&mut self, idx: usize, sdp: &str, out: &mut Vec<OutSignal>) {
        let Ok(offer) = SdpOffer::from_sdp_string(sdp) else {
            return;
        };
        let to = self.peers[idx].account.id;
        let answer = self.peers[idx].rtc.sdp_api().accept_offer(offer);
        if let Ok(answer) = answer {
            out.push(OutSignal {
                to,
                kind: CallSignalKind::Answer {
                    sdp: answer.to_sdp_string(),
                },
            });
        }
    }

    fn handle_answer(&mut self, from: i64, sdp: &str) {
        let Some(idx) = self.peers.iter().position(|p| p.account.id == from) else {
            return;
        };
        let Some(pending) = self.peers[idx].pending.take() else {
            return;
        };
        if let Ok(answer) = SdpAnswer::from_sdp_string(sdp)
            && self.peers[idx]
                .rtc
                .sdp_api()
                .accept_answer(pending, answer)
                .is_ok()
        {
            // The m-line now exists in the Rtc (apply_answer ran before
            // returning); safe to declare our outgoing stream.
            SessionCore::open_send_stream(&mut self.peers[idx]);
        }
    }

    /// Feed one datagram from the network to whichever peers accept it.
    /// Events are handled inline; transmits are handed to `send` as they
    /// are polled.
    pub fn deliver_packet(
        &mut self,
        now: Instant,
        source: SocketAddr,
        data: &[u8],
        send: &mut dyn FnMut(SocketAddr, SocketAddr, &[u8]),
    ) {
        let dest = self.local_addr.unwrap_or(source);
        let mut deadline = None;
        for peer in &mut self.peers {
            let Ok(recv) = Receive::new(Protocol::Udp, source, dest, data) else {
                return;
            };
            let input = Input::Receive(now, recv);
            if peer.rtc.accepts(&input) {
                if peer.rtc.handle_input(input).is_err() {
                    continue;
                }
                SessionCore::drive_peer(peer, now, send, &mut deadline);
            }
        }
    }

    /// Advance time on every peer, handling events inline and handing
    /// transmits to `send`. Returns the earliest next-timeout across
    /// peers.
    pub fn drive(
        &mut self,
        now: Instant,
        send: &mut dyn FnMut(SocketAddr, SocketAddr, &[u8]),
    ) -> Option<Instant> {
        let mut deadline: Option<Instant> = None;
        for peer in &mut self.peers {
            let _ = peer.rtc.handle_input(Input::Timeout(now));
            SessionCore::drive_peer(peer, now, send, &mut deadline);
        }
        self.prune_dead(now);
        deadline
    }

    /// Poll one peer to completion, handling events inline. Associated fn
    /// (no `&mut self`) so it can run while `self.peers` is iterated.
    /// Transmits are handed to `send` one at a time — the datagram bytes
    /// (str0m's `DatagramSend` derefs to a slice) need only live for the
    /// call, so the sink can push them straight out a socket with no
    /// per-packet copy or queue.
    fn drive_peer(
        peer: &mut Peer,
        now: Instant,
        send: &mut dyn FnMut(SocketAddr, SocketAddr, &[u8]),
        deadline: &mut Option<Instant>,
    ) {
        loop {
            match peer.rtc.poll_output() {
                Ok(Output::Timeout(at)) => {
                    *deadline = Some(match *deadline {
                        Some(d) if d < at => d,
                        _ => at,
                    });
                    break;
                }
                Ok(Output::Transmit(t)) => send(t.source, t.destination, &t.contents),
                Ok(Output::Event(ev)) => SessionCore::handle_event(peer, now, ev),
                Err(_) => break,
            }
        }
    }

    /// Create the outgoing RTP stream on an existing m-line, plus the inbound
    /// decoder, and flush any candidates buffered while negotiation was in
    /// flight. Idempotent per peer.
    ///
    /// Applying the SDP already auto-declares a `StreamTx` per negotiated
    /// m-line, and str0m's poller resolves mid -> stream by iteration order
    /// over the stream map. Declaring a *second* stream on the same mid would
    /// race that lookup: the poller can keep landing on the auto stream
    /// (whose queue stays empty) while our writes pile up unseen in the other
    /// one, wedging all RTP egress for the peer. So adopt the stream that
    /// already exists for the mid — the exact object the poller resolves —
    /// and only declare a fresh one when the mid has none.
    fn open_send_stream(peer: &mut Peer) {
        if peer.send.is_some() {
            return;
        }
        let Some(mid) = peer.mid else { return };
        let ssrc = match peer.rtc.direct_api().stream_tx_by_mid(mid, None) {
            Some(existing) => existing.ssrc(),
            None => {
                let ssrc = Ssrc::new();
                peer.rtc
                    .direct_api()
                    .declare_stream_tx(ssrc, None, mid, None);
                ssrc
            }
        };
        peer.send = Some(SendStream {
            ssrc,
            pt: Pt::new_with_value(OPUS_PT),
            seq: rand::random::<u16>(),
            time: rand::random::<u32>(),
        });
        if peer.decoder.is_none() {
            peer.decoder = PeerDecoder::new(peer.sink.clone()).ok();
        }
        let buffered = std::mem::take(&mut peer.remote_candidates);
        for line in buffered {
            if let Ok(c) = Candidate::from_sdp_string(&line) {
                peer.rtc.add_remote_candidate(c);
            }
        }
    }

    fn handle_event(peer: &mut Peer, now: Instant, ev: Event) {
        match ev {
            Event::MediaAdded(ma) if ma.kind == MediaKind::Audio => {
                peer.mid = Some(ma.mid);
                SessionCore::open_send_stream(peer);
            }
            Event::Connected => {
                peer.connected = true;
                peer.secured = true;
                if peer.decoder.is_none() {
                    peer.decoder = PeerDecoder::new(peer.sink.clone()).ok();
                }
            }
            Event::IceConnectionStateChange(s) => match s {
                // is-0.11.1 has no Failed/Closed variants; Disconnected is
                // the "lost the peer" signal.
                IceConnectionState::Disconnected => {
                    peer.connected = false;
                }
                IceConnectionState::Connected | IceConnectionState::Completed => {
                    // Back on another path (the first time, DTLS comes next).
                    peer.connected = peer.secured;
                }
                _ => {}
            },
            Event::RtpPacket(pkt) => {
                if let Some(dec) = peer.decoder.as_mut() {
                    dec.decode(&pkt.payload);
                }
                #[cfg(test)]
                {
                    if let Some(log) = RX_LOG.with(|l| l.borrow_mut().clone()) {
                        log.lock()
                            .unwrap()
                            .push((pkt.header.sequence_number, pkt.header.timestamp));
                    }
                }
            }
            Event::Closed => {
                peer.connected = false;
            }
            Event::PeerStats(p) => {
                if let Some(rtt) = p.rtt {
                    peer.rtt = Some(rtt);
                }
            }
            _ => {}
        }
        let _ = now;
    }

    /// Remove peers whose Rtc has closed. In a private call losing the only
    /// peer ends the session, and an outgoing call that never connected
    /// ends with "no answer" once the ring window passes.
    fn prune_dead(&mut self, now: Instant) {
        if self.peers.iter().any(|p| p.connected) {
            // Media flowed; the ring window no longer applies.
            self.awaiting_answer = false;
        }
        self.peers.retain(|p| {
            let dead = !p.rtc.is_alive();
            if dead {
                self.dropped_sinks.push(p.sink.clone());
            }
            !dead
        });
        if self.kind != CallKind::Private {
            if self.join_by.is_some_and(|at| now > at) {
                self.end_status = Some("could not join");
                self.ended = true;
            }
            return;
        }
        let elapsed = now.duration_since(self.clock0);
        if self.awaiting_answer && elapsed > NO_ANSWER_TIMEOUT {
            // We dialed and nobody picked up within the ring window.
            self.awaiting_answer = false;
            self.end_status = Some("no answer");
            self.ended = true;
        } else if self.peers.is_empty() && elapsed > Duration::from_secs(15) {
            // The peer connection died without a Hangup signal; end the
            // private call after the ICE grace period.
            if self.awaiting_answer {
                self.end_status = Some("no answer");
            }
            self.ended = true;
        }
    }

    /// 20 ms media pump: drain the mic ring, encode once, write into every
    /// connected peer's send stream.
    pub fn pump_audio(&mut self, now: Instant, mic: &SpscRing) {
        if self.encoder.is_none() {
            return;
        }
        let any_listener = self.peers.iter().any(|p| p.connected && p.send.is_some());
        let mut scratch = [0f32; 4096];
        loop {
            let n = mic.pop_into(&mut scratch);
            if n == 0 {
                break;
            }
            if any_listener {
                self.frame_acc.extend_from_slice(&scratch[..n]);
            }
        }
        if !any_listener {
            // Nobody to send to: drop anything buffered so unmuted audio
            // never starts with stale microphone data.
            self.frame_acc.clear();
            return;
        }
        // Cut frames through a stack buffer: copy the head out, then drop
        // it from the accumulator, no fresh Vec per 20 ms frame. The Opus
        // packet scratch is reused across frames; `RtpWrite::new` takes
        // `impl Into<Arc<[u8]>>`, so the encoded bytes are shared once per
        // frame via an `Arc<[u8]>` and each peer does a refcount-only clone
        // instead of a byte copy on the 20 ms send path.
        let mut frame = [0f32; FRAME_SAMPLES];
        let mut packet = std::mem::take(&mut self.tx_packet);
        while self.frame_acc.len() >= FRAME_SAMPLES {
            frame.copy_from_slice(&self.frame_acc[..FRAME_SAMPLES]);
            self.frame_acc.drain(..FRAME_SAMPLES);
            if self
                .encoder
                .as_mut()
                .unwrap()
                .encode_frame_into(&frame, &mut packet)
                .is_err()
            {
                break; // stop the burst on encoder failure; mic data is lost
            }
            // One Arc conversion per frame; the per-peer clones below are
            // cheap refcount bumps, not byte copies.
            let shared: Arc<[u8]> = Arc::from(packet.as_slice());
            for peer in &mut self.peers {
                if !peer.connected {
                    continue;
                }
                let Some(ss) = peer.send.as_ref() else {
                    continue;
                };
                let (ssrc, pt, seq, time, mid) = (ss.ssrc, ss.pt, ss.seq, ss.time, peer.mid);
                let ext = ExtensionValues {
                    mid,
                    ..Default::default()
                };
                let write = RtpWrite::new(pt, SeqNo::from(seq as u64), time, now, shared.clone())
                    .ext_vals(ext);
                if let Some(stream) = peer.rtc.direct_api().stream_tx(&ssrc) {
                    stream.write_rtp(write);
                }
                if let Some(ss) = peer.send.as_mut() {
                    ss.seq = ss.seq.wrapping_add(1);
                    ss.time = ss.time.wrapping_add(FRAME_SAMPLES as u32);
                }
            }
        }
        self.tx_packet = packet;
    }

    /// Peer playback sinks created since the last call; the engine
    /// subscribes them to the output mixer.
    pub fn take_new_sinks(&mut self) -> Vec<Arc<PeerSink>> {
        std::mem::take(&mut self.new_sinks)
    }

    /// Peer playback sinks removed since the last call; the engine
    /// unsubscribes them from the output mixer.
    pub fn take_dropped_sinks(&mut self) -> Vec<Arc<PeerSink>> {
        std::mem::take(&mut self.dropped_sinks)
    }

    /// Hangup to every peer + end.
    pub fn shutdown(&mut self, out: &mut Vec<OutSignal>) {
        for peer in &mut self.peers {
            out.push(OutSignal {
                to: peer.account.id,
                kind: CallSignalKind::Hangup,
            });
            peer.rtc.disconnect();
        }
        self.peers.clear();
        self.ended = true;
    }

    pub fn participants_ui(&self) -> Vec<ParticipantUi> {
        self.peers
            .iter()
            .map(|p| ParticipantUi {
                id: p.account.id,
                name: p.account.username.clone(),
                connected: p.connected,
                speaking: p.sink.level() > 60,
            })
            .collect()
    }

    /// Test hook: access a peer's sink.
    pub fn peer_sink(&self, peer_id: i64) -> Option<Arc<PeerSink>> {
        self.peers
            .iter()
            .find(|p| p.account.id == peer_id)
            .map(|p| p.sink.clone())
    }
}

/// Seed a fresh peer's Rtc with every local candidate we know.
fn seed_candidates(
    peer: &mut Peer,
    hosts: &[SocketAddr],
    relay: Option<SocketAddr>,
    mapped: Option<SocketAddr>,
    local: Option<SocketAddr>,
) {
    for a in hosts {
        if let Ok(c) = Candidate::host(*a, "udp") {
            peer.rtc.add_local_candidate(c);
        }
    }
    if let (Some(relay), Some(base)) = (relay, local) {
        if let Ok(c) = Candidate::relayed(relay, base, "udp") {
            peer.rtc.add_local_candidate(c);
        }
        if let Some(m) = mapped
            && let Ok(c) = Candidate::server_reflexive(m, base, "udp")
        {
            peer.rtc.add_local_candidate(c);
        }
    }
}

#[cfg(test)]
type RxLog = std::cell::RefCell<Option<Arc<Mutex<Vec<(u16, u32)>>>>>;

#[cfg(test)]
thread_local! {
    static RX_LOG: RxLog = const { std::cell::RefCell::new(None) };
}

// ---------------------------------------------------------------------------
// Engine thread
// ---------------------------------------------------------------------------

/// Spawn the session thread. Returns immediately; all further interaction
/// happens through the command channel and `UiState`.
pub fn spawn_session(cfg: SessionConfig) -> SessionHandle {
    let (tx, rx) = std::sync::mpsc::channel::<SessionCmd>();
    let ui = Arc::new(UiState::new(cfg.call_id, cfg.kind));
    ui.muted.store(cfg.muted, Ordering::Relaxed);
    // TURN credential fetches happen off the call thread, for as long as it
    // holds the receiver.
    let (turn_tx, turn_rx) = tokio::sync::mpsc::channel(1);
    if let Some(rt) = &cfg.rt {
        rt.spawn(fetch_turn(cfg.net.clone(), turn_tx));
    }
    let ui_thread = ui.clone();
    let spawned = std::thread::Builder::new()
        .name("bysyc-call".to_string())
        .spawn(move || run(cfg, rx, turn_rx, ui_thread));
    if spawned.is_err() {
        // No thread to raise the flag via the drop guard: publish the end
        // here so the overlay tears the entry down instead of showing a
        // dead call window forever.
        ui.set_status("call failed to start");
        ui.finished.store(true, Ordering::Relaxed);
    }
    SessionHandle { cmd: tx, ui }
}

/// Fetch TURN credentials now and again before they expire, until the
/// session is gone.
async fn fetch_turn(net: NetHandle, tx: tokio::sync::mpsc::Sender<Result<TurnInfo, String>>) {
    let mut retry = Duration::from_secs(30);
    loop {
        let res = tokio::time::timeout(Duration::from_secs(10), net.net.turn_info())
            .await
            .unwrap_or_else(|_| Err("timed out".into()));
        let next = match &res {
            Ok(info) => {
                retry = Duration::from_secs(30);
                refetch_in(&info.username, crate::state::now_ms())
            }
            Err(_) => {
                retry = (retry * 2).min(TURN_REFETCH);
                retry / 2
            }
        };
        if tx.send(res).await.is_err() {
            return;
        }
        tokio::select! {
            _ = tokio::time::sleep(next) => {}
            _ = tx.closed() => return,
        }
    }
}

fn refetch_in(username: &str, now_ms: i64) -> Duration {
    let now = Duration::from_millis(now_ms.max(0) as u64);
    match credentials_expiry(username) {
        Some(expiry) => expiry
            .saturating_sub(now + TURN_EXPIRY_MARGIN)
            .clamp(TURN_EXPIRY_MARGIN / 2, TURN_REFETCH),
        None => TURN_REFETCH,
    }
}

/// Sets [`UiState::finished`] when dropped, so that every exit from `run`
/// — early return, loop break, even a panic unwind — publishes that the
/// call is over and the registry entry may be torn down.
struct FinishOnDrop(Arc<UiState>);

impl Drop for FinishOnDrop {
    fn drop(&mut self) {
        self.0.finished.store(true, Ordering::Relaxed);
    }
}

/// Local ips without a NIC-enumeration crate: the UDP-connect trick plus
/// loopback.
fn local_ips() -> Vec<std::net::IpAddr> {
    let mut ips = Vec::new();
    let probe = UdpSocket::bind("0.0.0.0:0").and_then(|s| {
        s.connect("8.8.8.8:80")?;
        s.local_addr()
    });
    if let Ok(addr) = probe {
        ips.push(addr.ip());
    }
    let lo: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    if !ips.contains(&lo) {
        ips.push(lo);
    }
    ips
}

/// Route one datagram the core produced: straight to the destination, or
/// wrapped for the TURN relay when the relayed candidate is the source
/// (`source` may be the relay address when ICE selected it). The direct
/// path sends the polled bytes as-is; the TURN wrap allocates inside
/// `TurnClient::wrap_outgoing`, which is not ours to change.
fn send_datagram(
    socket: &UdpSocket,
    turn: Option<&mut TurnClient>,
    relay: Option<SocketAddr>,
    source: SocketAddr,
    destination: SocketAddr,
    contents: &[u8],
) {
    let via_relay = turn.is_some() && relay == Some(source);
    if via_relay {
        if let Some(t) = turn {
            let wrapped = t.wrap_outgoing(destination, contents);
            let _ = socket.send_to(&wrapped, t.server());
        }
    } else {
        let _ = socket.send_to(contents, destination);
    }
}

fn run(
    cfg: SessionConfig,
    rx: std::sync::mpsc::Receiver<SessionCmd>,
    mut turn_rx: tokio::sync::mpsc::Receiver<Result<TurnInfo, String>>,
    ui: Arc<UiState>,
) {
    // Publishes `finished` on every exit path below (including this
    // function's early returns and any panic unwind). Declared first so it
    // is dropped LAST: the socket, audio streams, and core release before
    // `finished` flips true, so the overlay's teardown (which polls
    // `finished`) never races a still-live engine.
    let _finished = FinishOnDrop(ui.clone());

    // Socket every peer and the TURN client share.
    let socket = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) => {
            ui.set_status("call failed");
            ui.set_audio_error(Some(format!("call socket: {e}")));
            return;
        }
    };
    let port = socket.local_addr().map(|a| a.port()).unwrap_or(0);
    let mut local_addrs: Vec<SocketAddr> = local_ips()
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect();
    if local_addrs.is_empty() {
        local_addrs.push(SocketAddr::new("127.0.0.1".parse().unwrap(), port));
    }

    // Audio graph. The mute flag is owned by the UiState and shared with the
    // input callback, so the overlay toggle takes effect at the source.
    let audio = match AudioIo::open(ui.muted.clone(), cfg.input.clone(), cfg.output.clone()) {
        Ok(a) => {
            ui.set_audio_error(None);
            Some(a)
        }
        Err(e) => {
            ui.set_audio_error(Some(e));
            None
        }
    };

    let mut core = SessionCore::new(cfg.me_id, cfg.kind, Instant::now());
    if cfg.rejoin {
        core.offer_to_all();
    }
    let mut signals: Vec<OutSignal> = Vec::new();
    {
        let mut out = Vec::new();
        core.set_local(&local_addrs, &mut out);
        signals.extend(out);
        if cfg.kind == CallKind::Private {
            if let Some(peer) = &cfg.private_peer {
                let mut out = Vec::new();
                core.start_private(peer, cfg.auto_offer_private, &mut out);
                signals.extend(out);
            }
            if let Some((from, sdp)) = &cfg.initial_offer {
                let mut out = Vec::new();
                core.take_initial_offer(*from, sdp, &mut out);
                signals.extend(out);
            }
        }
    }
    flush_signals(&cfg, &mut signals);

    let mut turn: Option<TurnClient> = None;
    let mut next_pump = Instant::now();
    let mut buf = vec![0u8; 2048];
    // Last read timeout programmed into the socket (ZERO = none yet);
    // setting it is a syscall, so only do so when the wait budget moved.
    let mut read_timeout = Duration::ZERO;
    // str0m's earliest next-timeout, carried from the previous tick body
    // to size the blocking socket wait below.
    let mut deadline: Option<Instant> = None;
    // Mirror of the core's relay address, for the transmit sink: it is
    // read mid-drive while the core is mutably borrowed, so its own
    // `relay_addr()` is unreachable there.
    let relay_addr = Cell::new(None::<SocketAddr>);
    let mut next_ui = Instant::now();
    let mut status_key: Option<StatusKey> = None;

    loop {
        let now = Instant::now();

        // --- commands ---
        let mut leave = false;
        let mut channel_dead = false;
        loop {
            match rx.try_recv() {
                Ok(SessionCmd::Signal { from, kind }) => {
                    let mut out = Vec::new();
                    core.handle_signal(from, kind, &mut out);
                    signals.extend(out);
                }
                Ok(SessionCmd::UnsealedHangup { from }) => {
                    core.handle_unsealed_hangup(from, &mut signals);
                }
                Ok(SessionCmd::Roster(participants)) => {
                    let mut out = Vec::new();
                    core.apply_roster(&participants, &mut out);
                    signals.extend(out);
                }
                Ok(SessionCmd::Leave) => leave = true,
                Ok(SessionCmd::Abandon) => return,
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    channel_dead = true;
                    break;
                }
            }
        }

        // --- TURN lifecycle ---
        if let Ok(res) = turn_rx.try_recv() {
            match (&mut turn, res) {
                (Some(t), Ok(info)) => t.update_credentials(info.username, info.credential),
                (Some(_), Err(_)) => {} // the allocation we have goes on
                (None, res) => turn = init_turn(res, &socket, &ui),
            }
        }

        if leave || channel_dead || core.ended() {
            break;
        }

        // --- socket wait + drain ---
        let mut wait = TICK;
        if let Some(d) = deadline {
            wait = if d > now {
                wait.min(d - now)
            } else {
                Duration::from_millis(1)
            };
        }
        let wait = wait.max(Duration::from_millis(1));
        if wait != read_timeout {
            let _ = socket.set_read_timeout(Some(wait));
            read_timeout = wait;
        }
        // Hand one received datagram to the TURN client (server traffic)
        // or the peers, routing whatever transmits it provokes straight
        // onto the socket.
        let mut receive = |from: SocketAddr, data: &[u8]| {
            let mut from_turn = false;
            if let Some(t) = turn.as_mut()
                && from == t.server()
            {
                from_turn = true;
                // Gather everything from `t` first so its borrow of
                // `turn` ends: the send sink below re-borrows `turn`
                // per datagram.
                let unwrapped = t.handle_input(data).map(|p| (p.from, p.payload));
                // The first allocation, or a new one replacing it.
                let allocated = t.ready() && core.relay_addr() != t.relay_addr();
                let (relay, mapped) = if allocated {
                    (t.relay_addr(), t.mapped_addr())
                } else {
                    (None, None)
                };
                if let Some((peer_from, payload)) = unwrapped {
                    core.deliver_packet(now, peer_from, &payload, &mut |s, d, c| {
                        send_datagram(&socket, turn.as_mut(), relay_addr.get(), s, d, c);
                    });
                }
                if allocated {
                    // The allocation may have just completed.
                    let mut out = Vec::new();
                    core.turn_ready(relay.unwrap(), mapped, &mut out);
                    relay_addr.set(relay);
                    ui.relayed.store(true, Ordering::Relaxed);
                    signals.extend(out);
                }
            }
            if !from_turn {
                core.deliver_packet(now, from, data, &mut |s, d, c| {
                    send_datagram(&socket, turn.as_mut(), relay_addr.get(), s, d, c);
                });
            }
        };
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                receive(from, &buf[..n]);
                // Drain the burst queued behind the first datagram without
                // blocking, so one tick body handles the whole batch.
                let _ = socket.set_nonblocking(true);
                for _ in 0..RECV_BATCH {
                    match socket.recv_from(&mut buf) {
                        Ok((n, from)) => receive(from, &buf[..n]),
                        // WouldBlock: the burst is drained; any other error
                        // is transient. Both mean "back to the tick body".
                        Err(_) => break,
                    }
                }
                let _ = socket.set_nonblocking(false);
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {}
            Err(_) => {} // transient; keep going
        }

        // --- tick body (once per batch) ---
        // TURN timers / retransmits.
        if let Some(t) = turn.as_mut() {
            t.tick(now);
        }

        // Audio pump, then drive: pump writes RTP into the peers' streams
        // and drive turns it (and any due timers) into transmits, sent
        // inline. `deadline` sizes the next socket wait.
        if let Some(a) = audio.as_ref()
            && now >= next_pump
        {
            core.pump_audio(now, &a.mic);
            next_pump = now + TICK;
        }
        deadline = core.drive(now, &mut |s, d, c| {
            send_datagram(&socket, turn.as_mut(), relay_addr.get(), s, d, c);
        });
        if core.ended() {
            break;
        }

        // --- TURN outbox (retransmits / permissions / binds queued this
        // tick) ---
        if let Some(t) = turn.as_mut() {
            for b in t.take_sends() {
                let _ = socket.send_to(&b, t.server());
            }
        }

        // --- audio sink bookkeeping ---
        if let Some(a) = audio.as_ref() {
            for sink in core.take_new_sinks() {
                a.add_sink(sink);
            }
            for sink in core.take_dropped_sinks() {
                a.remove_sink(&sink);
            }
        } else {
            let _ = core.take_new_sinks();
            let _ = core.take_dropped_sinks();
        }

        flush_signals(&cfg, &mut signals);
        // Roster rebuilds clone every username and the status line is a
        // fresh String; the overlay only repaints every UI_REFRESH, so
        // gate the whole refresh on the same cadence.
        if now >= next_ui {
            next_ui = now + UI_REFRESH;
            refresh_ui(
                &core,
                &ui,
                turn.as_ref().is_some_and(|t| t.ready()),
                audio.is_some(),
                &mut status_key,
            );
        }
    }

    // Graceful teardown: hangup signals to everyone, stop audio.
    let mut out = Vec::new();
    core.shutdown(&mut out);
    flush_signals(&cfg, &mut out);
    drop(audio);
    ui.set_status(core.end_status.unwrap_or("call ended"));
}

/// Inputs the status line is a pure function of; when none of them move
/// the standing string is still truthful and is left untouched.
#[derive(Clone, Copy, PartialEq, Eq)]
struct StatusKey {
    have_audio: bool,
    relay: bool,
    peers: usize,
    connected: usize,
}

/// The status line for a [`StatusKey`] (see [`refresh_ui`]).
fn status_line(k: &StatusKey) -> String {
    let status = if !k.have_audio {
        "no audio device — text only".to_string()
    } else if k.peers == 0 {
        String::new()
    } else if k.connected == 0 {
        "connecting…".to_string()
    } else {
        format!("{} connected", k.connected)
    };
    // Decorate only a non-empty status: alone means nothing to report,
    // not even the relay note.
    if k.relay && !status.is_empty() {
        format!("{status} · relay")
    } else {
        status
    }
}

/// Push the peer roster and a single truthful status line to the UI.
/// With no peers at all there is nothing to connect to, so the status is
/// empty — the roster placeholder in the call window ("waiting for
/// participants…") already covers that case. With peers it is
/// "connecting…" while ICE is in flight and "N connected" once up; a
/// missing capture device always reports "no audio device — text only".
/// The roster (speaking flags move constantly) is rebuilt every call;
/// the status string only when its inputs changed since `last_key`.
fn refresh_ui(
    core: &SessionCore,
    ui: &UiState,
    relay: bool,
    have_audio: bool,
    last_key: &mut Option<StatusKey>,
) {
    let parts = core.participants_ui();
    let key = StatusKey {
        have_audio,
        relay,
        peers: parts.len(),
        connected: parts.iter().filter(|p| p.connected).count(),
    };
    *ui.participants.lock().unwrap_or_else(|p| p.into_inner()) = parts;
    let max_rtt_ms = core
        .peers
        .iter()
        .filter_map(|p| p.rtt.as_ref().map(|d| d.as_millis() as u64))
        .max()
        .unwrap_or(0);
    ui.rtt_ms.store(max_rtt_ms, Ordering::Relaxed);
    if *last_key == Some(key) {
        return;
    }
    ui.set_status(status_line(&key));
    *last_key = Some(key);
}

fn flush_signals(cfg: &SessionConfig, signals: &mut Vec<OutSignal>) {
    for s in signals.drain(..) {
        cfg.signals.send(cfg.call_id, s.to, s.kind);
    }
}

fn init_turn(
    res: Result<TurnInfo, String>,
    socket: &UdpSocket,
    ui: &UiState,
) -> Option<TurnClient> {
    match res {
        Ok(info) => {
            let url = info.urls.first().cloned().unwrap_or_default();
            let host_port = url
                .trim_start_matches("turn:")
                .trim_start_matches("turns:")
                .split('?') // "…?transport=udp", which is all we speak
                .next()
                .unwrap_or_default()
                .to_string();
            let addr = resolve_turn_addr(&host_port)?;
            let mut client = TurnClient::new(addr, info.username, info.credential);
            for b in client.start() {
                let _ = socket.send_to(&b, addr);
            }
            Some(client)
        }
        Err(e) => {
            ui.set_status(format!("direct only (relay unavailable: {e})"));
            None
        }
    }
}

/// `host[:port]` → socket address (default TURN port 3478).
fn resolve_turn_addr(host_port: &str) -> Option<SocketAddr> {
    let with_port = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:3478")
    };
    if let Ok(addr) = with_port.parse() {
        return Some(addr);
    }
    with_port.to_socket_addrs().ok()?.next()
}

// ---------------------------------------------------------------------------
// Tests: two cores looped together, no sockets
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn account(id: i64, name: &str) -> AccountBrief {
        AccountBrief {
            id,
            username: name.to_string(),
            identity_key: String::new(),
            online: true,
        }
    }

    /// Loop two cores until they are connected (or iterations run out):
    /// exchange signals and datagrams bidirectionally each round.
    struct Pair {
        a: SessionCore,
        b: SessionCore,
        addr_a: SocketAddr,
        addr_b: SocketAddr,
        id_a: i64,
        id_b: i64,
        t0: Instant,
        /// Current simulated millisecond; advanced by each round.
        step: u64,
        /// Signals produced outside rounds (e.g. the initial offer) waiting
        /// to flow a → b on the next round.
        pending_ab: Vec<OutSignal>,
        /// Same, b → a.
        pending_ba: Vec<OutSignal>,
    }

    impl Pair {
        fn new(id_a: i64, id_b: i64) -> Pair {
            let t0 = Instant::now();
            let addr_a: SocketAddr = "127.0.0.1:41001".parse().unwrap();
            let addr_b: SocketAddr = "127.0.0.1:41002".parse().unwrap();
            let mut a = SessionCore::new(id_a, CallKind::Private, t0);
            let mut b = SessionCore::new(id_b, CallKind::Private, t0);
            a.set_local(&[addr_a], &mut Vec::new());
            b.set_local(&[addr_b], &mut Vec::new());
            Pair {
                a,
                b,
                addr_a,
                addr_b,
                id_a,
                id_b,
                t0,
                step: 0,
                pending_ab: Vec::new(),
                pending_ba: Vec::new(),
            }
        }

        /// Both sides learn the private peer; the lower id offers. Returns
        /// whether the initial exchange produced an offer.
        fn begin_private(&mut self, me_a: &AccountBrief, me_b: &AccountBrief) -> bool {
            let mut out = Vec::new();
            self.a.start_private(me_b, self.id_a < self.id_b, &mut out);
            let mut out_b = Vec::new();
            self.b
                .start_private(me_a, self.id_b < self.id_a, &mut out_b);
            let offered = out
                .iter()
                .any(|s| matches!(s.kind, CallSignalKind::Offer { .. }));
            self.pending_ab.extend(out);
            self.pending_ba.extend(out_b);
            offered
        }

        fn now(&self, step: u64) -> Instant {
            self.t0 + Duration::from_millis(step)
        }

        /// One exchange round at the next simulated millisecond; returns
        /// whether both sides report connected.
        fn round(&mut self) -> bool {
            type Dgram = (SocketAddr, SocketAddr, Vec<u8>);
            let step = self.step;
            self.step += 1;
            let now = self.now(step);
            let mut sig_b = Vec::new();
            let mut sends_a: Vec<Dgram> = Vec::new();
            let mut sends_b: Vec<Dgram> = Vec::new();
            self.a
                .drive(now, &mut |s, d, b| sends_a.push((s, d, b.to_vec())));
            self.b
                .drive(now, &mut |s, d, b| sends_b.push((s, d, b.to_vec())));
            // Datagrams both ways, cascading: handling a packet (e.g. a STUN
            // connectivity check) produces replies that must flow back in the
            // same round, not get dropped on the floor.
            let mut to_b = sends_a;
            let mut to_a = sends_b;
            let mut guard = 0;
            while guard < 32 && !(to_b.is_empty() && to_a.is_empty()) {
                guard += 1;
                let mut resp_a: Vec<Dgram> = Vec::new();
                for (src, dst, bytes) in std::mem::take(&mut to_b) {
                    if src == self.addr_a && dst == self.addr_b {
                        self.b.deliver_packet(now, src, &bytes, &mut |s, d, b| {
                            resp_a.push((s, d, b.to_vec()));
                        });
                    }
                }
                let mut resp_b: Vec<Dgram> = Vec::new();
                for (src, dst, bytes) in std::mem::take(&mut to_a) {
                    if src == self.addr_b && dst == self.addr_a {
                        self.a.deliver_packet(now, src, &bytes, &mut |s, d, b| {
                            resp_b.push((s, d, b.to_vec()));
                        });
                    }
                }
                to_b = resp_b; // transmits from A are destined for B
                to_a = resp_a;
            }
            // Signals both ways, cascading like the datagram exchange: a
            // signal handled on one side (e.g. an Offer) produces replies
            // (Answer, candidates) that flow back within the same round.
            let mut to_b = std::mem::take(&mut self.pending_ab);
            let mut to_a = std::mem::take(&mut self.pending_ba);
            let mut guard = 0;
            while guard < 16 && !(to_b.is_empty() && to_a.is_empty()) {
                guard += 1;
                for s in std::mem::take(&mut to_b) {
                    self.b.handle_signal(self.id_a, s.kind, &mut sig_b);
                }
                let mut resp_a = Vec::new();
                for s in std::mem::take(&mut to_a) {
                    self.a.handle_signal(self.id_b, s.kind, &mut resp_a);
                }
                to_b = resp_a; // A's new replies head to B
                to_a = sig_b; // and B's head to A
                sig_b = Vec::new();
            }
            self.pending_ab = to_b;
            self.pending_ba = to_a;
            self.a.connected_count() > 0 && self.b.connected_count() > 0
        }

        fn connect(&mut self) {
            while self.step < 3000 {
                if self.round() {
                    return;
                }
            }
            panic!("cores failed to connect within 3000 rounds");
        }
    }

    #[test]
    fn private_call_offer_answer_connect() {
        let me_a = account(1, "alice");
        let me_b = account(2, "bob");
        let mut p = Pair::new(me_a.id, me_b.id);
        // A (id 1 < 2) initiates; the deterministic role rule guarantees it.
        assert!(p.begin_private(&me_a, &me_b));
        p.connect();
        assert!(p.a.is_connected_to(me_b.id));
        assert!(p.b.is_connected_to(me_a.id));
        // Both sides set up playback sinks for the mixer.
        assert!(!p.a.take_new_sinks().is_empty());
        assert!(!p.b.take_new_sinks().is_empty());
    }

    #[test]
    fn hangup_ends_private_session() {
        let me_a = account(1, "alice");
        let me_b = account(2, "bob");
        let mut p = Pair::new(me_a.id, me_b.id);
        p.begin_private(&me_a, &me_b);
        p.connect();
        assert!(p.b.take_dropped_sinks().is_empty());
        p.b.handle_signal(me_a.id, CallSignalKind::Hangup, &mut Vec::new());
        assert!(p.b.ended());
        assert_eq!(p.b.take_dropped_sinks().len(), 1);
    }

    #[test]
    fn unanswered_private_call_times_out() {
        let t0 = Instant::now();
        let peer = account(2, "b");
        let mut core = SessionCore::new(1, CallKind::Private, t0);
        core.set_local(&["127.0.0.1:47001".parse().unwrap()], &mut Vec::new());
        core.start_private(&peer, true, &mut Vec::new()); // we dialed
        core.drive(t0 + Duration::from_secs(5), &mut |_, _, _| {});
        assert!(!core.ended());
        core.drive(
            t0 + NO_ANSWER_TIMEOUT + Duration::from_secs(1),
            &mut |_, _, _| {},
        );
        assert!(core.ended());
        assert_eq!(core.end_status, Some("no answer"));
    }

    #[test]
    fn ring_timeout_applies_only_to_the_caller() {
        // The answering side never rings, so it must not time out.
        let t0 = Instant::now();
        let peer = account(1, "a");
        let mut core = SessionCore::new(2, CallKind::Private, t0);
        core.set_local(&["127.0.0.1:48001".parse().unwrap()], &mut Vec::new());
        core.start_private(&peer, false, &mut Vec::new());
        core.drive(
            t0 + NO_ANSWER_TIMEOUT + Duration::from_secs(1),
            &mut |_, _, _| {},
        );
        assert!(!core.ended());
        assert_eq!(core.end_status, None);
    }

    #[test]
    fn answered_private_call_escapes_ring_timeout() {
        let me_a = account(1, "alice");
        let me_b = account(2, "bob");
        let mut p = Pair::new(me_a.id, me_b.id);
        p.begin_private(&me_a, &me_b);
        p.connect();
        // Long past the ring window the caller is still in the call.
        p.a.drive(
            p.t0 + NO_ANSWER_TIMEOUT + Duration::from_secs(5),
            &mut |_, _, _| {},
        );
        assert!(!p.a.ended());
        assert_eq!(p.a.end_status, None);
    }

    #[test]
    fn finish_guard_marks_ui_finished() {
        let ui = Arc::new(UiState::new(1, CallKind::Private));
        assert!(!ui.finished.load(Ordering::Relaxed));
        {
            let _guard = FinishOnDrop(ui.clone());
            assert!(!ui.finished.load(Ordering::Relaxed));
        }
        assert!(ui.finished.load(Ordering::Relaxed));
    }

    #[test]
    fn channel_roster_creates_offers_by_id_order() {
        let t0 = Instant::now();
        let a = account(10, "a");
        let b = account(20, "b");
        let c = account(30, "c");
        let mut core = SessionCore::new(10, CallKind::Channel, t0);
        core.set_local(&["127.0.0.1:42001".parse().unwrap()], &mut Vec::new());
        let mut out = Vec::new();
        core.apply_roster(&[a.clone(), b.clone(), c.clone()], &mut out);
        // 10 < 20 and 10 < 30: we offer to both, nobody offers to us.
        let offers: Vec<i64> = out
            .iter()
            .filter(|s| matches!(s.kind, CallSignalKind::Offer { .. }))
            .map(|s| s.to)
            .collect();
        assert_eq!(offers, vec![20, 30]);
        assert_eq!(core.peer_count(), 2);

        // A peer leaving the roster drops its connection.
        let mut out = Vec::new();
        core.apply_roster(&[a.clone(), c.clone()], &mut out);
        assert_eq!(core.peer_count(), 1);
        assert_eq!(core.take_dropped_sinks().len(), 1);

        // We ourselves vanishing from the snapshot ends the call.
        let mut out = Vec::new();
        core.apply_roster(std::slice::from_ref(&c), &mut out);
        assert!(core.ended());
    }

    /// Both press "Call" before either offer arrives, whoever is quicker.
    #[test]
    fn calling_each_other_at_once_connects() {
        for (id_a, id_b) in [(1, 2), (2, 1)] {
            let (a, b) = (account(id_a, "a"), account(id_b, "b"));
            let mut p = Pair::new(id_a, id_b);
            p.a.start_private(&b, true, &mut p.pending_ab);
            p.b.start_private(&a, true, &mut p.pending_ba);
            p.connect();
            let late = p.t0 + NO_ANSWER_TIMEOUT + Duration::from_secs(5);
            p.a.drive(late, &mut |_, _, _| {});
            p.b.drive(late, &mut |_, _, _| {});
            assert!(!p.a.ended() && !p.b.ended());
        }
    }

    #[test]
    fn lower_id_offer_wins_glare() {
        // Both sides somehow offered; the lower id's offer must survive and
        // the higher id side resets onto it.
        let t0 = Instant::now();
        let a = account(5, "a");
        let b = account(6, "b");
        let mut core = SessionCore::new(6, CallKind::Private, t0);
        core.set_local(&["127.0.0.1:43001".parse().unwrap()], &mut Vec::new());
        core.start_private(&a, true, &mut Vec::new()); // we offered (we are 6)
        // Meanwhile 5 also offered and their offer arrives.
        let foreign = {
            let mut lower = SessionCore::new(5, CallKind::Private, t0);
            lower.set_local(&["127.0.0.1:43002".parse().unwrap()], &mut Vec::new());
            let mut o2 = Vec::new();
            lower.start_private(&b, true, &mut o2);
            // Candidate signals precede the offer in `o2`; find the offer.
            o2.into_iter()
                .find_map(|s| match s.kind {
                    CallSignalKind::Offer { sdp } => Some(sdp),
                    _ => None,
                })
                .expect("lower-id side must emit an offer")
        };
        let mut out = Vec::new();
        core.handle_signal(5, CallSignalKind::Offer { sdp: foreign }, &mut out);
        // We answered their offer (accepted theirs, dropped our pending).
        assert!(
            out.iter()
                .any(|s| matches!(s.kind, CallSignalKind::Answer { .. }))
        );
    }

    #[test]
    fn packetizer_sequences_rtp_per_peer() {
        // Connect a pair, then pump synthetic mic frames and inspect the RTP
        // arriving at the far end: sequence numbers increment by one and
        // timestamps by 960 per 20 ms frame.
        let me_a = account(1, "alice");
        let me_b = account(2, "bob");
        let mut p = Pair::new(me_a.id, me_b.id);
        p.begin_private(&me_a, &me_b);
        p.connect();

        let log = Arc::new(Mutex::new(Vec::<(u16, u32)>::new()));
        RX_LOG.with(|l| *l.borrow_mut() = Some(log.clone()));

        let ring = SpscRing::new();
        let tone = 0.3f32;
        // Continue seamlessly from wherever connect() stopped so neither
        // side's ICE consent window sees a traffic gap; drive BOTH sides
        // each round (one-way driving lets the far side's responses — and
        // with them the candidate pair — go stale).
        for _i in 0..40 {
            ring.push_slice(&vec![tone; FRAME_SAMPLES]);
            let now = p.now(p.step);
            p.a.pump_audio(now, &ring);
            p.b.pump_audio(now, &ring);
            p.round();
        }
        // A few idle rounds so the last in-flight frames surface as
        // RtpPacket events on the receiving side.
        for _ in 0..5 {
            p.round();
        }
        RX_LOG.with(|l| *l.borrow_mut() = None);

        let entries = log.lock().unwrap().clone();
        assert!(
            entries.len() >= 5,
            "want >=5 rtp packets, got {}",
            entries.len()
        );
        for w in entries.windows(2) {
            assert_eq!(w[1].0.wrapping_sub(w[0].0), 1, "seq jump: {:?}", entries);
            assert_eq!(w[1].1.wrapping_sub(w[0].1), FRAME_SAMPLES as u32);
        }
        // The far end also decoded a healthy amount of audio.
        let sink = p.b.peer_sink(me_a.id).expect("sink");
        assert!(
            sink.ring_len() > FRAME_SAMPLES,
            "expected decoded audio, got {}",
            sink.ring_len()
        );
    }

    #[test]
    fn turn_ready_advertises_relay_to_all_peers() {
        let t0 = Instant::now();
        let b = account(20, "b");
        let mut core = SessionCore::new(10, CallKind::Channel, t0);
        core.set_local(&["127.0.0.1:44001".parse().unwrap()], &mut Vec::new());
        core.apply_roster(&[account(10, "a"), b], &mut Vec::new());
        let mut out = Vec::new();
        core.turn_ready(
            "198.51.100.9:49160".parse().unwrap(),
            Some("203.0.113.5:5000".parse().unwrap()),
            &mut out,
        );
        // Candidates: srflx + relay, each signalled once.
        let cands: Vec<&CallSignalKind> = out
            .iter()
            .map(|s| &s.kind)
            .filter(|k| matches!(k, CallSignalKind::Candidate { .. }))
            .collect();
        assert_eq!(cands.len(), 2);
        assert!(
            cands.iter().any(|k| matches!(k, CallSignalKind::Candidate { candidate, .. } if candidate.contains("typ relay")))
        );
        assert!(
            cands.iter().any(|k| matches!(k, CallSignalKind::Candidate { candidate, .. } if candidate.contains("typ srflx")))
        );
    }

    /// An offer as `from` would send it in a voice channel.
    fn channel_offer(from: i64, to: i64) -> String {
        let mut core = SessionCore::new(from, CallKind::Channel, Instant::now());
        core.set_local(&["127.0.0.1:45002".parse().unwrap()], &mut Vec::new());
        core.offer_to_all();
        let mut out = Vec::new();
        core.apply_roster(&[account(from, "x"), account(to, "y")], &mut out);
        out.into_iter()
            .find_map(|s| match s.kind {
                CallSignalKind::Offer { sdp } => Some(sdp),
                _ => None,
            })
            .expect("an offer")
    }

    #[test]
    fn someone_can_take_a_place_in_a_full_call() {
        let me = 30;
        let list = |ids: &[i64]| ids.iter().map(|&id| account(id, "p")).collect::<Vec<_>>();
        let mut core = SessionCore::new(me, CallKind::Channel, Instant::now());
        core.set_local(&["127.0.0.1:45001".parse().unwrap()], &mut Vec::new());
        core.apply_roster(&list(&[me, 1, 2, 3, 4, 5]), &mut Vec::new());
        assert_eq!(core.peer_count(), MAX_PARTICIPANTS - 1);

        // 5 leaves and 6 joins; one list tells both.
        let mut out = Vec::new();
        core.apply_roster(&list(&[me, 1, 2, 3, 4, 6]), &mut out);
        let peers: Vec<i64> = core.peers.iter().map(|p| p.account.id).collect();
        assert_eq!(peers, [1, 2, 3, 4, 6]);

        // A list beyond the limit: the offer waits for room, and nobody
        // else's connection takes it.
        core.apply_roster(&list(&[me, 1, 2, 3, 4, 6, 7]), &mut out);
        out.clear();
        let sdp = channel_offer(7, me);
        core.handle_signal(7, CallSignalKind::Offer { sdp }, &mut out);
        assert!(out.is_empty());
        core.apply_roster(&list(&[me, 1, 2, 3, 4, 7]), &mut out);
        let answered = |s: &OutSignal| matches!(s.kind, CallSignalKind::Answer { .. });
        let answers: Vec<i64> = out.iter().filter(|s| answered(s)).map(|s| s.to).collect();
        assert_eq!(answers, [7]);
    }

    #[test]
    fn deferred_offer_accepted_when_roster_arrives() {
        let t0 = Instant::now();
        let mut core = SessionCore::new(30, CallKind::Channel, t0);
        core.set_local(&["127.0.0.1:45001".parse().unwrap()], &mut Vec::new());
        // An offer from 10 arrives before any roster.
        core.handle_signal(
            10,
            CallSignalKind::Offer {
                sdp: "v=0\r\n".into(),
            },
            &mut Vec::new(),
        );
        assert_eq!(core.peer_count(), 0); // deferred, not created
        let roster = vec![account(10, "a"), account(30, "c")];
        let mut out = Vec::new();
        core.apply_roster(&roster, &mut out);
        // The roster creates the peer; the deferred offer is then answered
        // (the dummy sdp fails parsing, but the peer exists).
        assert_eq!(core.peer_count(), 1);
    }

    #[test]
    fn pump_without_listener_discards_capture() {
        // With no connected listener the pump must discard buffered mic data
        // so unmuted audio never plays stale content.
        let t0 = Instant::now();
        let peer = account(2, "b");
        let mut core = SessionCore::new(1, CallKind::Private, t0);
        core.set_local(&["127.0.0.1:46001".parse().unwrap()], &mut Vec::new());
        core.start_private(&peer, false, &mut Vec::new());
        assert_eq!(core.peer_count(), 1);
        let ring = SpscRing::new();
        ring.push_slice(&vec![0.5f32; FRAME_SAMPLES * 3]);
        core.pump_audio(t0 + Duration::from_millis(20), &ring);
        // Not connected: everything discarded.
        assert!(ring.is_empty());
    }

    #[test]
    fn refresh_ui_status_is_single_and_truthful() {
        fn status_of(ui: &UiState) -> String {
            ui.status.lock().unwrap_or_else(|p| p.into_inner()).clone()
        }
        let t0 = Instant::now();
        let mut core = SessionCore::new(10, CallKind::Channel, t0);
        core.set_local(&["127.0.0.1:49001".parse().unwrap()], &mut Vec::new());
        let ui = UiState::new(1, CallKind::Channel);

        // Before the first refresh there is nothing to report either.
        assert_eq!(status_of(&ui), "");

        // Alone in the channel: no peers, nothing to connect to — the
        // status stays empty even when the relay is ready, so the roster
        // placeholder ("waiting for participants…") speaks alone.
        let mut key = None;
        refresh_ui(&core, &ui, false, true, &mut key);
        assert_eq!(status_of(&ui), "");
        refresh_ui(&core, &ui, true, true, &mut key);
        assert_eq!(status_of(&ui), "");

        // A peer arrives but ICE is still in flight.
        core.apply_roster(&[account(10, "a"), account(20, "b")], &mut Vec::new());
        refresh_ui(&core, &ui, false, true, &mut key);
        assert_eq!(status_of(&ui), "connecting…");

        // A missing capture device outranks the peer states, as before.
        refresh_ui(&core, &ui, false, false, &mut key);
        assert_eq!(status_of(&ui), "no audio device — text only");

        // Once connected: the count, plus the relay decoration.
        let me_a = account(1, "alice");
        let me_b = account(2, "bob");
        let mut p = Pair::new(me_a.id, me_b.id);
        p.begin_private(&me_a, &me_b);
        p.connect();
        let ui_a = UiState::new(2, CallKind::Private);
        let mut key_a = None;
        refresh_ui(&p.a, &ui_a, false, true, &mut key_a);
        assert_eq!(status_of(&ui_a), "1 connected");
        refresh_ui(&p.a, &ui_a, true, true, &mut key_a);
        assert_eq!(status_of(&ui_a), "1 connected · relay");

        // Same inputs again: the standing status line is left untouched.
        ui_a.set_status("sentinel");
        refresh_ui(&p.a, &ui_a, true, true, &mut key_a);
        assert_eq!(status_of(&ui_a), "sentinel");
    }

    /// Change one digit of the certificate fingerprint in an SDP.
    fn tamper(sdp: &str) -> String {
        let at = sdp.find("a=fingerprint:sha-256 ").expect("fingerprint") + 22;
        let digit = if &sdp[at..=at] == "0" { "1" } else { "0" };
        format!("{}{digit}{}", &sdp[..at], &sdp[at + 1..])
    }

    /// The fingerprint in the (sealed) SDP is what the DTLS handshake is
    /// held to: whoever answers with another certificate is cut off.
    #[test]
    fn a_wrong_dtls_fingerprint_never_connects() {
        let (me_a, me_b) = (account(1, "alice"), account(2, "bob"));
        let mut p = Pair::new(me_a.id, me_b.id);
        p.begin_private(&me_a, &me_b);
        for s in &mut p.pending_ab {
            if let CallSignalKind::Offer { sdp } = &mut s.kind {
                *sdp = tamper(sdp);
            }
        }
        for _ in 0..3000 {
            p.round();
            assert!(!p.b.is_connected_to(me_a.id));
        }
        assert_eq!(p.b.peer_count(), 0, "the connection was dropped");

        // The answering side's certificate is checked just the same.
        let mut p = Pair::new(me_a.id, me_b.id);
        p.begin_private(&me_a, &me_b);
        let mut answers = Vec::new();
        for s in std::mem::take(&mut p.pending_ab) {
            p.b.handle_signal(me_a.id, s.kind, &mut answers);
        }
        let mut tampered = 0;
        for s in answers {
            let kind = match s.kind {
                CallSignalKind::Answer { sdp } => {
                    tampered += 1;
                    CallSignalKind::Answer { sdp: tamper(&sdp) }
                }
                other => other,
            };
            p.a.handle_signal(me_b.id, kind, &mut Vec::new());
        }
        assert_eq!(tampered, 1);
        for _ in 0..3000 {
            p.round();
            assert!(!p.a.is_connected_to(me_b.id));
        }
        assert_eq!(p.a.peer_count(), 0);
    }

    #[test]
    fn candidates_ahead_of_the_offer_are_kept() {
        let (me_a, me_b) = (account(1, "alice"), account(2, "bob"));
        let mut p = Pair::new(me_a.id, me_b.id);
        p.begin_private(&me_a, &me_b);
        // Worst order: every candidate first, the offer last.
        p.pending_ab
            .sort_by_key(|s| matches!(s.kind, CallSignalKind::Offer { .. }));
        assert!(p.pending_ab.len() > 1);
        // B must reach A through them: A never hears a candidate of B.
        p.pending_ba.clear();
        p.connect();
    }

    #[test]
    fn candidates_of_a_participant_not_listed_yet_are_kept_within_bounds() {
        let mut core = SessionCore::new(30, CallKind::Channel, Instant::now());
        core.set_local(&["127.0.0.1:45002".parse().unwrap()], &mut Vec::new());
        let candidate = |n: usize| CallSignalKind::Candidate {
            candidate: format!("candidate:1 1 udp 1 127.0.0.1 {} typ host", 1000 + n),
            mid: None,
        };
        for n in 0..MAX_EARLY_CANDIDATES + 5 {
            core.handle_signal(10, candidate(n), &mut Vec::new());
        }
        assert_eq!(core.early_candidates.len(), MAX_EARLY_CANDIDATES);
        core.apply_roster(&[account(10, "a"), account(30, "c")], &mut Vec::new());
        assert!(core.early_candidates.is_empty());
        assert_eq!(core.peers[0].remote_candidates.len(), MAX_EARLY_CANDIDATES);
        core.handle_signal(10, candidate(99), &mut Vec::new());
        assert_eq!(core.peers[0].remote_candidates.len(), MAX_EARLY_CANDIDATES);
    }

    #[test]
    fn an_unsealed_hangup_only_ends_a_call_that_is_not_connected() {
        let (me_a, me_b) = (account(1, "alice"), account(2, "bob"));
        let mut p = Pair::new(me_a.id, me_b.id);
        p.begin_private(&me_a, &me_b);
        p.connect();
        p.a.handle_unsealed_hangup(me_b.id, &mut Vec::new());
        assert!(!p.a.ended() && p.a.is_connected_to(me_b.id));

        let mut p = Pair::new(me_a.id, me_b.id);
        p.begin_private(&me_a, &me_b);
        p.a.handle_unsealed_hangup(me_b.id, &mut Vec::new());
        assert!(p.a.ended(), "still ringing");
    }

    /// One side lost its session (gateway reconnect, restart) and offers
    /// again; the other still holds the old connection.
    #[test]
    fn a_peer_that_starts_over_connects_again() {
        for (id_a, id_b) in [(1, 2), (2, 1)] {
            let (me_a, me_b) = (account(id_a, "alice"), account(id_b, "bob"));
            let mut p = Pair::new(id_a, id_b);
            for core in [&mut p.a, &mut p.b] {
                core.kind = CallKind::Channel;
            }
            let roster = [me_a.clone(), me_b.clone()];
            p.a.apply_roster(&roster, &mut p.pending_ab);
            p.b.apply_roster(&roster, &mut p.pending_ba);
            p.connect();

            let mut again = SessionCore::new(id_a, CallKind::Channel, p.now(p.step));
            again.offer_to_all();
            again.set_local(&[p.addr_a], &mut Vec::new());
            again.apply_roster(&roster, &mut p.pending_ab);
            p.a = again;
            p.b.take_dropped_sinks();
            p.round();
            assert_eq!(p.b.take_dropped_sinks().len(), 1, "b let go of the old one");
            p.connect();
        }
    }

    #[test]
    fn a_roster_from_before_we_joined_does_not_end_the_call() {
        let t0 = Instant::now();
        let others = [account(20, "b")];
        let mut core = SessionCore::new(10, CallKind::Channel, t0);
        core.set_local(&["127.0.0.1:42002".parse().unwrap()], &mut Vec::new());
        core.apply_roster(&others, &mut Vec::new());
        assert!(!core.ended());
        assert_eq!(core.peer_count(), 0);
        core.apply_roster(&[account(10, "a"), account(20, "b")], &mut Vec::new());
        assert_eq!(core.peer_count(), 1);
        core.apply_roster(&others, &mut Vec::new());
        assert!(core.ended(), "now it means we are out");

        // Never listed at all: give up instead of waiting forever.
        let mut core = SessionCore::new(10, CallKind::Channel, t0);
        core.drive(t0 + JOIN_GRACE, &mut |_, _, _| {});
        assert!(!core.ended());
        core.drive(
            t0 + JOIN_GRACE + Duration::from_millis(1),
            &mut |_, _, _| {},
        );
        assert!(core.ended());
        assert_eq!(core.end_status, Some("could not join"));
    }

    /// Audio stops while ICE looks for another path and resumes on it, but
    /// never before the DTLS handshake.
    #[test]
    fn audio_resumes_after_an_ice_interruption() {
        let (me_a, me_b) = (account(1, "alice"), account(2, "bob"));
        let mut p = Pair::new(me_a.id, me_b.id);
        p.begin_private(&me_a, &me_b);
        let now = p.t0;
        let ice = |core: &mut SessionCore, state| {
            let peer = &mut core.peers[0];
            SessionCore::handle_event(peer, now, Event::IceConnectionStateChange(state));
            peer.connected
        };
        assert!(!ice(&mut p.a, IceConnectionState::Connected));
        p.connect();
        assert!(!ice(&mut p.a, IceConnectionState::Disconnected));
        assert!(ice(&mut p.a, IceConnectionState::Connected));
    }

    #[test]
    fn turn_credentials_are_fetched_again_before_they_expire() {
        let now_ms = 1_000_000_000_000;
        let at = |secs: i64| refetch_in(&format!("{}:7", 1_000_000_000 + secs), now_ms);
        assert_eq!(at(3600), TURN_REFETCH);
        assert_eq!(at(300), Duration::from_secs(240));
        assert_eq!(at(10), Duration::from_secs(30), "never a busy loop");
        assert_eq!(at(-10), Duration::from_secs(30));
        assert_eq!(refetch_in("bysyc", now_ms), TURN_REFETCH);
    }
}
