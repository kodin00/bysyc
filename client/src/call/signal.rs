//! Outgoing call signals, sealed end to end (ADR 0009).
//!
//! An offer or answer carries the DTLS fingerprint that authenticates the
//! media, so every signal is Olm-encrypted for the pinned identity of the
//! peer it is meant for. That may first take a one-time key from the
//! Instance; it happens here on the runtime, in one ordered task per peer,
//! so neither the UI nor the call thread ever waits for the network.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bysyc_common::protocol::{CallSignalKind, WsClientBody, WsClientMsg};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::crypto::Envelope;
use crate::net::{NetHandle, next_msg_id};
use crate::sharing::{claim_for, learn_identity};
use crate::state::{ClientState, guard, now_ms};

/// How long one signal is retried while the peer's keys cannot be fetched.
/// The callee stops ringing after 30 s anyway.
const GIVE_UP_AFTER: Duration = Duration::from_secs(20);
const RETRY_EVERY: Duration = Duration::from_secs(2);

struct Outgoing {
    call_id: i64,
    to: i64,
    kind: CallSignalKind,
}

/// Queue of signals to seal and send, in order per peer. Signals already
/// queued still go out after the last handle is dropped.
#[derive(Clone)]
pub struct SignalSender(mpsc::UnboundedSender<Outgoing>);

impl SignalSender {
    pub fn new(
        state: &Arc<Mutex<ClientState>>,
        net: NetHandle,
        rt: &tokio::runtime::Handle,
    ) -> SignalSender {
        let (tx, mut rx) = mpsc::unbounded_channel::<Outgoing>();
        let state = Arc::clone(state);
        rt.spawn(async move {
            let mut peers: HashMap<i64, mpsc::UnboundedSender<Outgoing>> = HashMap::new();
            while let Some(signal) = rx.recv().await {
                let peer = peers.entry(signal.to).or_insert_with(|| {
                    let (tx, rx) = mpsc::unbounded_channel();
                    tokio::spawn(send_in_order(Arc::clone(&state), net.clone(), rx));
                    tx
                });
                let _ = peer.send(signal);
            }
        });
        SignalSender(tx)
    }

    pub fn send(&self, call_id: i64, to: i64, kind: CallSignalKind) {
        let _ = self.0.send(Outgoing { call_id, to, kind });
    }
}

async fn send_in_order(
    state: Arc<Mutex<ClientState>>,
    net: NetHandle,
    mut rx: mpsc::UnboundedReceiver<Outgoing>,
) {
    while let Some(signal) = rx.recv().await {
        let give_up = Instant::now() + GIVE_UP_AFTER;
        let sealed = loop {
            match seal(&state, &net, &signal).await {
                Err(Unsent::Retry(e)) if Instant::now() + RETRY_EVERY < give_up => {
                    eprintln!("bysyc: sealing a call signal failed, will retry: {e}");
                    tokio::time::sleep(RETRY_EVERY).await;
                }
                done => break done,
            }
        };
        match sealed {
            Ok(content) => {
                let _ = net
                    .out
                    .send(WsClientMsg {
                        id: next_msg_id(),
                        body: WsClientBody::CallSignal {
                            call_id: signal.call_id,
                            to: signal.to,
                            kind: CallSignalKind::Sealed { content },
                        },
                    })
                    .await;
            }
            // One notice per attempt to connect, not one per candidate.
            Err(e) if matches!(signal.kind, CallSignalKind::Offer { .. }) => {
                if let Some(m) = guard(&state).main_mut() {
                    let name = m.account_name(signal.to);
                    m.notice = Some(match e {
                        Unsent::Blocked => format!(
                            "cannot call {name}: their identity key changed — check and accept \
                             the new one first"
                        ),
                        Unsent::Retry(e) => format!("cannot call {name} securely: {e}"),
                    });
                }
            }
            Err(_) => {}
        }
    }
}

enum Unsent {
    /// The peer presents an identity the user has not accepted.
    Blocked,
    Retry(String),
}

async fn seal(
    state: &Arc<Mutex<ClientState>>,
    net: &NetHandle,
    signal: &Outgoing,
) -> Result<String, Unsent> {
    let to = signal.to;
    let known = guard(state)
        .main()
        .is_some_and(|m| m.trust.pin(to).is_some());
    if !known {
        learn_identity(state, &net.net, to)
            .await
            .map_err(|e| Unsent::Retry(e.to_string()))?;
    }
    let (me, engine, identity) = {
        let st = guard(state);
        let m = st
            .main()
            .ok_or_else(|| Unsent::Retry("signed out".into()))?;
        let engine = m
            .engine
            .clone()
            .ok_or_else(|| Unsent::Retry("crypto engine unavailable".into()))?;
        let identity = m.trust.key(to).ok_or(Unsent::Blocked)?.to_string();
        (m.account.id, engine, identity)
    };
    let otk = if engine.has_olm_session(to, &identity) {
        None
    } else {
        Some(
            claim_for(state, &net.net, to, &identity)
                .await
                .map_err(|e| Unsent::Retry(e.to_string()))?,
        )
    };
    Envelope::CallSignal {
        call_id: signal.call_id,
        from: me,
        to,
        sent_at_ms: now_ms(),
        kind: signal.kind.clone(),
    }
    .to_json()
    .and_then(|json| engine.olm_encrypt_to(to, &identity, otk.as_deref(), &json))
    .map_err(|e| Unsent::Retry(e.to_string()))
}
