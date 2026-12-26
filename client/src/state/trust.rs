//! Identity pinning: which Identity Key belongs to which Account (ADR 0009).
//!
//! The Instance hands out identity keys, so it could hand out its own. The
//! first key seen for an account is therefore pinned, and everything
//! encrypted to that account, or accepted from it, goes by the pin. When the
//! Instance presents another key (normally: the peer reinstalled), the
//! account is *blocked* until the user accepts the new key.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::store::Store;

use super::guard;

/// What we know about one account's Identity Key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    /// Base64 key we trust.
    pub key: String,
    /// The user compared fingerprints with the peer. Never survives a change
    /// of key.
    pub verified: bool,
    /// A different key the Instance now presents, waiting for the user.
    pub presented: Option<String>,
}

impl Pin {
    pub fn new(key: &str) -> Pin {
        Pin {
            key: key.into(),
            verified: false,
            presented: None,
        }
    }
}

/// Every pin, cached from the store and written through to it.
#[derive(Default)]
pub struct Trust {
    pins: HashMap<i64, Pin>,
    /// `None` keeps the pins in memory only (tests).
    store: Option<Arc<Mutex<Store>>>,
    /// The pins could not be read, so nobody can be trusted.
    unavailable: bool,
}

impl Trust {
    /// Load the pins persisted in `store`. If that fails no account has a
    /// usable key: starting over would trust whatever is presented next.
    pub fn load(store: &Arc<Mutex<Store>>) -> Trust {
        let pins = guard(store).pins();
        if let Err(e) = &pins {
            eprintln!("bysyc: reading pinned identities failed: {e}");
        }
        Trust {
            unavailable: pins.is_err(),
            pins: pins.unwrap_or_default().into_iter().collect(),
            store: Some(Arc::clone(store)),
        }
    }

    /// The Instance says `key` is this account's Identity Key: pin it if it
    /// is the first one we see, block the account if it is not the pinned
    /// one. Presenting the pinned key again lifts the block.
    pub fn observe(&mut self, account_id: i64, key: &str) {
        let key = normalized(key);
        if key.is_empty() || self.unavailable {
            return;
        }
        match self.pins.get_mut(&account_id) {
            None => {
                self.pins.insert(account_id, Pin::new(key));
            }
            Some(pin) => {
                let presented = (pin.key != key).then(|| key.to_string());
                if pin.presented == presented {
                    return;
                }
                pin.presented = presented;
            }
        }
        self.save(account_id);
    }

    /// The user accepts `key` as the account's new identity. `false` if that
    /// is not the key being presented (any more).
    pub fn accept(&mut self, account_id: i64, key: &str) -> bool {
        match self.pins.get_mut(&account_id) {
            Some(pin) if pin.presented.as_deref() == Some(key) => *pin = Pin::new(key),
            _ => return false,
        }
        self.save(account_id);
        true
    }

    /// The user compared `key`'s fingerprint with the peer (or takes that
    /// back). Ignored if the pin changed in the meantime.
    pub fn set_verified(&mut self, account_id: i64, key: &str, verified: bool) {
        match self.pins.get_mut(&account_id) {
            Some(pin) if pin.key == key && pin.presented.is_none() => pin.verified = verified,
            _ => return,
        }
        self.save(account_id);
    }

    /// The key to encrypt to, and to accept calls from. `None` while the
    /// account is unknown or blocked.
    pub fn key(&self, account_id: i64) -> Option<&str> {
        self.pins
            .get(&account_id)
            .filter(|p| p.presented.is_none())
            .map(|p| p.key.as_str())
    }

    pub fn pin(&self, account_id: i64) -> Option<&Pin> {
        self.pins.get(&account_id)
    }

    /// Whether the account presents a key the user has not accepted.
    pub fn is_blocked(&self, account_id: i64) -> bool {
        self.pin(account_id).is_some_and(|p| p.presented.is_some())
    }

    fn save(&self, account_id: i64) {
        if let (Some(store), Some(pin)) = (&self.store, self.pins.get(&account_id))
            && let Err(e) = guard(store).put_pin(account_id, pin)
        {
            eprintln!("bysyc: persisting an identity pin failed: {e}");
        }
    }
}

/// Keys are compared the way vodozemac writes them: without padding.
pub fn normalized(key: &str) -> &str {
    key.trim().trim_end_matches('=')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Arc<Mutex<Store>> {
        Arc::new(Mutex::new(
            Store::open(std::path::Path::new(":memory:")).expect("open store"),
        ))
    }

    #[test]
    fn the_first_key_is_pinned_and_another_one_blocks() {
        let mut t = Trust::default();
        assert_eq!(t.key(2), None);
        assert!(!t.is_blocked(2), "unknown is not blocked");
        t.observe(2, "");
        assert!(t.pin(2).is_none(), "an empty key is no key");

        t.observe(2, "first");
        t.observe(2, " first= ");
        assert_eq!(t.key(2), Some("first"));

        t.observe(2, "second");
        assert_eq!(t.key(2), None, "no key to encrypt to while blocked");
        assert!(t.is_blocked(2));
        assert_eq!(t.pin(2).unwrap().key, "first");
        assert_eq!(t.pin(2).unwrap().presented.as_deref(), Some("second"));

        t.observe(2, "first");
        assert_eq!(t.key(2), Some("first"), "back to the pinned key");
    }

    #[test]
    fn accepting_takes_exactly_the_presented_key_and_resets_verified() {
        let mut t = Trust::default();
        t.observe(2, "first");
        assert!(!t.accept(2, "first"), "nothing to accept");
        t.set_verified(2, "other", true);
        assert!(!t.pin(2).unwrap().verified, "verified another key");
        t.set_verified(2, "first", true);
        assert!(t.pin(2).unwrap().verified);

        t.observe(2, "second");
        t.observe(2, "third");
        assert!(!t.accept(2, "second"), "not what is presented now");
        assert!(t.is_blocked(2));
        assert!(t.accept(2, "third"));
        assert_eq!(t.key(2), Some("third"));
        assert!(!t.pin(2).unwrap().verified);
    }

    #[test]
    fn pins_and_blocks_survive_a_restart() {
        let store = store();
        let mut t = Trust::load(&store);
        t.observe(2, "a");
        t.set_verified(2, "a", true);
        t.observe(3, "b");
        t.observe(3, "c");

        let mut t = Trust::load(&store);
        assert_eq!(t.key(2), Some("a"));
        assert!(t.pin(2).unwrap().verified);
        assert!(t.is_blocked(3));
        assert!(t.accept(3, "c"));
        assert_eq!(Trust::load(&store).key(3), Some("c"));
    }
}
