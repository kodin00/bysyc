//! The plaintext payload format carried inside every encrypted blob.
//!
//! All content the app exchanges — chat text, file descriptors, Megolm
//! session shares, delete notices — is serialized to one of these
//! [`Envelope`] variants as JSON before encryption:
//!
//! - [`Envelope::Chat`], [`Envelope::File`], [`Envelope::Delete`] ride the
//!   *Megolm* channel sessions (guild text channels; see ADR 0001).
//! - [`Envelope::SessionShare`] rides the *pairwise Olm* sessions through
//!   the directed mailbox (the WhatsApp sender-key bootstrap).
//! - [`Envelope::CallSignal`] rides the same Olm sessions through the
//!   gateway, inside `CallSignalKind::Sealed` (ADR 0009).
//!
//! The two Olm variants name their sender and recipient, so an envelope
//! cannot be passed off as one between other accounts.
//!
//! The enum follows the wire conventions of `bysyc_common::protocol`:
//! snake_case fields, externally tagged variants, so a serialized
//! [`Envelope::Chat`] looks like
//! `{"chat":{"text":"hi","reply_to":null}}`.

use bysyc_common::protocol::CallSignalKind;
use serde::{Deserialize, Serialize};

/// How far a sealed call signal's timestamp may be from our clock. Covers
/// ordinary clock drift between two desktops.
pub const MAX_SIGNAL_SKEW_MS: u64 = 5 * 60 * 1000;

/// The plaintext inside a Message or mailbox ciphertext.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Envelope {
    /// Human-visible text Message.
    Chat {
        /// Message body.
        text: String,
        /// Id of the Message this replies to, if any.
        reply_to: Option<i64>,
    },
    /// A file attachment, uploaded encrypted out-of-band.
    File {
        /// Original file name chosen by the sender.
        name: String,
        /// Ciphertext size in bytes.
        size: i64,
        /// Base64 AES-GCM nonce of the attachment (see [`crate::crypto::Engine::encrypt_file`]).
        nonce: String,
        /// Base64 AES-256-GCM content key; only readable inside this envelope.
        key: String,
        /// Server-assigned attachment id the ciphertext was stored under.
        attachment_id: i64,
    },
    /// A Megolm `session_key` hand-off to one peer over Olm (mailbox).
    SessionShare {
        /// Channel the Megolm session encrypts.
        channel_id: i64,
        /// Id of the shared Megolm session. Megolm messages do not carry
        /// their session id, so receivers need it alongside the key.
        session_id: String,
        /// Base64 `SessionKey` exported from the sender's outbound session.
        session_key: String,
        /// Sending account. `None` only from clients that predate the field.
        #[serde(default)]
        from: Option<i64>,
        /// Receiving account. `None` only from clients that predate the field.
        #[serde(default)]
        to: Option<i64>,
    },
    /// One call signal, sealed for the peer it negotiates with.
    CallSignal {
        /// Call the signal belongs to; must equal the relayed `call_id`.
        call_id: i64,
        /// Sending account.
        from: i64,
        /// Receiving account.
        to: i64,
        /// When it was sealed, Unix epoch milliseconds; see
        /// [`Envelope::open_call_signal`].
        sent_at_ms: i64,
        /// The offer, answer, candidate or hangup itself.
        kind: CallSignalKind,
    },
    /// Sender asks peers to locally delete a Message they can see.
    Delete {
        /// Id of the target Message.
        target: i64,
    },
}

impl Envelope {
    /// Serialize to the compact JSON string that gets encrypted.
    pub fn to_json(&self) -> anyhow::Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    /// Unwrap a decrypted call signal, checking it was made for exactly this
    /// relay: same call, same sender, addressed to us, and recent. Olm
    /// already refuses a second delivery of the same ciphertext; the time
    /// window is what stops a withheld one from being delivered later.
    pub fn open_call_signal(
        self,
        relayed_call: i64,
        relayed_from: i64,
        me: i64,
        now_ms: i64,
    ) -> Result<CallSignalKind, &'static str> {
        let Envelope::CallSignal {
            call_id,
            from,
            to,
            sent_at_ms,
            kind,
        } = self
        else {
            return Err("not a call signal");
        };
        if call_id != relayed_call || from != relayed_from || to != me {
            return Err("made for another call or account");
        }
        if now_ms.abs_diff(sent_at_ms) > MAX_SIGNAL_SKEW_MS {
            return Err("too old (or the clocks disagree)");
        }
        match kind {
            CallSignalKind::Offer { .. }
            | CallSignalKind::Answer { .. }
            | CallSignalKind::Candidate { .. }
            | CallSignalKind::Hangup => Ok(kind),
            _ => Err("unknown kind"),
        }
    }

    /// Parse the JSON string produced by [`Envelope::to_json`].
    pub fn from_json(json: &str) -> anyhow::Result<Envelope> {
        Ok(serde_json::from_str(json)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signal(kind: CallSignalKind) -> Envelope {
        Envelope::CallSignal {
            call_id: 200,
            from: 1,
            to: 2,
            sent_at_ms: 10_000_000,
            kind,
        }
    }

    #[test]
    fn call_signal_only_opens_for_the_relay_it_was_made_for() {
        let open = |call, from, me, now| {
            signal(CallSignalKind::Hangup).open_call_signal(call, from, me, now)
        };
        assert_eq!(open(200, 1, 2, 10_000_000), Ok(CallSignalKind::Hangup));
        assert!(open(201, 1, 2, 10_000_000).is_err(), "another call");
        assert!(open(200, 3, 2, 10_000_000).is_err(), "another sender");
        assert!(open(200, 1, 3, 10_000_000).is_err(), "another recipient");
        let skew = MAX_SIGNAL_SKEW_MS as i64;
        assert!(open(200, 1, 2, 10_000_000 + skew).is_ok());
        assert!(open(200, 1, 2, 10_000_001 + skew).is_err(), "withheld");
        assert!(
            open(200, 1, 2, 9_999_999 - skew).is_err(),
            "from the future"
        );
        // A sealed signal never contains another sealed or unknown one.
        let nested = CallSignalKind::Sealed {
            content: String::new(),
        };
        assert!(
            signal(nested)
                .open_call_signal(200, 1, 2, 10_000_000)
                .is_err()
        );
        assert!(
            Envelope::Delete { target: 1 }
                .open_call_signal(200, 1, 2, 10_000_000)
                .is_err()
        );
    }

    /// A share written before `from`/`to` existed still parses.
    #[test]
    fn session_share_without_addresses_parses() {
        let json = r#"{"session_share":{"channel_id":7,"session_id":"a","session_key":"b"}}"#;
        assert!(matches!(
            Envelope::from_json(json).unwrap(),
            Envelope::SessionShare {
                from: None,
                to: None,
                ..
            }
        ));
    }

    #[test]
    fn all_variants_roundtrip() {
        let variants = vec![
            Envelope::Chat {
                text: "hello".into(),
                reply_to: None,
            },
            Envelope::Chat {
                text: "hello again".into(),
                reply_to: Some(42),
            },
            Envelope::File {
                name: "cat.png".into(),
                size: 4096,
                nonce: "bm9uY2U=".into(),
                key: "a2V5".into(),
                attachment_id: 300,
            },
            Envelope::SessionShare {
                channel_id: 7,
                session_id: "cWVjaW9uSWQ".into(),
                session_key: "c2Vzc2lvbktleQ".into(),
                from: Some(1),
                to: Some(2),
            },
            signal(CallSignalKind::Candidate {
                candidate: "candidate:1".into(),
                mid: None,
            }),
            Envelope::Delete { target: 123 },
        ];
        for v in variants {
            let json = v.to_json().unwrap();
            assert_eq!(Envelope::from_json(&json).unwrap(), v, "json: {json}");
        }
    }

    #[test]
    fn wire_shape_is_externally_tagged_snake_case() {
        let json = Envelope::Chat {
            text: "hi".into(),
            reply_to: None,
        }
        .to_json()
        .unwrap();
        assert_eq!(json, r#"{"chat":{"text":"hi","reply_to":null}}"#);

        let json = Envelope::Delete { target: 9 }.to_json().unwrap();
        assert_eq!(json, r#"{"delete":{"target":9}}"#);
    }
}
