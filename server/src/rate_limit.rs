//! Sliding-window rate limits for the unauthenticated auth endpoints.
//!
//! In-memory and process-local: each server instance keeps its own buckets,
//! so the effective limits are *per replica*. Two budgets apply:
//!
//! - **Per source address** ([`AuthLimits::allow_address`]): register and
//!   login together, `AUTH_RATE_PER_MIN` a minute. IPv6 sources share one
//!   budget per /64, the smallest block an ISP hands to one customer.
//! - **Per username** ([`AuthLimits::allow_login`]): sign-in attempts for one
//!   username, whatever address they come from. An address that signed in to
//!   that Account before is exempt, so exhausting the budget from elsewhere
//!   cannot keep the Account's holder out; everyone else waits at most a
//!   minute.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Sliding window length: the "per minute" in `AUTH_RATE_PER_MIN`.
const WINDOW: Duration = Duration::from_secs(60);

/// Sign-in attempts per username per [`WINDOW`], from addresses that have not
/// signed in to that Account before.
const LOGINS_PER_USERNAME: usize = 10;

/// How long an address keeps its exemption after a successful sign-in.
const KNOWN_ADDRESS_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Upper bound on tracked buckets per limiter. A flood of distinct keys can't
/// grow the map without limit: at capacity, expired buckets are dropped, and
/// if none are the least recently hit one makes room (a linear scan under the
/// lock; cold, since it takes 65k sources inside one window).
const MAX_BUCKETS: usize = 65_536;

/// At most `limit` hits per key within `window`.
pub struct RateLimiter<K> {
    limit: usize,
    window: Duration,
    max_buckets: usize,
    inner: Mutex<HashMap<K, VecDeque<Instant>>>,
}

impl<K: Eq + Hash + Clone> RateLimiter<K> {
    pub fn new(limit: usize, window: Duration) -> Self {
        Self {
            limit,
            window,
            max_buckets: MAX_BUCKETS,
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Record a hit from `key`; return whether it's under the limit.
    /// `true` = allowed (the hit was recorded), `false` = rate limited (the
    /// hit was rejected and not recorded).
    pub fn check(&self, key: &K) -> bool {
        self.check_at(key, Instant::now())
    }

    fn check_at(&self, key: &K, now: Instant) -> bool {
        let mut map = self.inner.lock().expect("rate limiter mutex poisoned");
        let live = |hit: &Instant| now.duration_since(*hit) < self.window;

        if let Some(bucket) = map.get_mut(key) {
            bucket.retain(live);
            if bucket.len() >= self.limit {
                return false;
            }
            bucket.push_back(now);
            return true;
        }
        if self.limit == 0 {
            return false;
        }

        if map.len() >= self.max_buckets {
            map.retain(|_, bucket| bucket.back().is_some_and(live));
        }
        if map.len() >= self.max_buckets {
            let oldest = map
                .iter()
                .min_by_key(|(_, bucket)| bucket.back())
                .map(|(k, _)| k.clone());
            if let Some(oldest) = oldest {
                map.remove(&oldest);
            }
        }
        map.insert(key.clone(), VecDeque::from([now]));
        true
    }

    /// Whether `key` has a hit inside the window. Records nothing.
    fn seen(&self, key: &K) -> bool {
        let now = Instant::now();
        let map = self.inner.lock().expect("rate limiter mutex poisoned");
        map.get(key)
            .and_then(|bucket| bucket.back())
            .is_some_and(|hit| now.duration_since(*hit) < self.window)
    }
}

/// The budgets guarding `POST /auth/register` and `POST /auth/login`, plus
/// the proxy depth needed to tell who is asking.
pub struct AuthLimits {
    /// Trusted reverse proxies in front of this server (see
    /// `auth::client_ip`).
    pub trusted_proxy_hops: usize,
    by_address: RateLimiter<IpAddr>,
    by_username: RateLimiter<String>,
    /// (username, address) pairs that signed in successfully.
    known: RateLimiter<(String, IpAddr)>,
}

impl AuthLimits {
    pub fn new(per_address: usize, trusted_proxy_hops: usize) -> Self {
        Self {
            trusted_proxy_hops,
            by_address: RateLimiter::new(per_address, WINDOW),
            by_username: RateLimiter::new(LOGINS_PER_USERNAME, WINDOW),
            known: RateLimiter::new(1, KNOWN_ADDRESS_TTL),
        }
    }

    /// `AUTH_RATE_PER_MIN` (default 5) and `TRUSTED_PROXY_HOPS` (default 0:
    /// `X-Forwarded-For` is ignored).
    pub fn from_env() -> Self {
        let var = |key: &str| {
            std::env::var(key)
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
        };
        Self::new(
            var("AUTH_RATE_PER_MIN").unwrap_or(5),
            var("TRUSTED_PROXY_HOPS").unwrap_or(0),
        )
    }

    pub fn allow_address(&self, ip: IpAddr) -> bool {
        self.by_address.check(&bucket(ip))
    }

    pub fn allow_login(&self, username: &str, ip: Option<IpAddr>) -> bool {
        let known = ip.is_some_and(|ip| self.known.seen(&(username.to_owned(), bucket(ip))));
        known || self.by_username.check(&username.to_owned())
    }

    /// Remember that `ip` signed in to `username`.
    pub fn login_succeeded(&self, username: &str, ip: Option<IpAddr>) {
        if let Some(ip) = ip {
            self.known.check(&(username.to_owned(), bucket(ip)));
        }
    }
}

/// The address a budget is keyed on: IPv4 as is, IPv6 cut to its /64.
fn bucket(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let prefix = u128::from(v6) & !u128::from(u64::MAX);
            IpAddr::V6(Ipv6Addr::from(prefix))
        }
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    #[test]
    fn window_slides_and_rejected_hits_are_free() {
        let rl = RateLimiter::new(2, WINDOW);
        let t0 = Instant::now();
        assert!(rl.check_at(&"k", t0));
        assert!(rl.check_at(&"k", t0 + Duration::from_secs(30)));
        assert!(!rl.check_at(&"k", t0 + Duration::from_secs(59)));
        assert!(rl.check_at(&"k", t0 + Duration::from_secs(60)));
        assert!(!rl.check_at(&"k", t0 + Duration::from_secs(61)));
        assert!(rl.check_at(&"other", t0 + Duration::from_secs(61)));
    }

    #[test]
    fn bucket_count_is_bounded() {
        let mut rl = RateLimiter::new(1, WINDOW);
        rl.max_buckets = 3;
        let t0 = Instant::now();
        for (i, key) in [1, 2, 3, 4].iter().enumerate() {
            assert!(rl.check_at(key, t0 + Duration::from_secs(i as u64)));
        }
        let len = || rl.inner.lock().expect("lock").len();
        assert_eq!(len(), 3);
        // Key 1 was the least recently hit, so it made room; 4 is tracked.
        assert!(!rl.check_at(&4, t0 + Duration::from_secs(5)));
        // Once everything has expired one sweep clears the lot.
        assert!(rl.check_at(&5, t0 + Duration::from_secs(120)));
        assert_eq!(len(), 1);
    }

    #[test]
    fn ipv6_shares_a_budget_per_64() {
        let limits = AuthLimits::new(1, 0);
        assert!(limits.allow_address(ip("2001:db8:1:2::1")));
        assert!(!limits.allow_address(ip("2001:db8:1:2:ffff::9")));
        assert!(limits.allow_address(ip("2001:db8:1:3::1")));
        // An IPv4-mapped address is the IPv4 client it names.
        assert!(limits.allow_address(ip("::ffff:192.0.2.1")));
        assert!(!limits.allow_address(ip("192.0.2.1")));
        assert!(limits.allow_address(ip("192.0.2.2")));
    }

    #[test]
    fn username_budget_spans_addresses_but_spares_known_ones() {
        let limits = AuthLimits::new(5, 0);
        let home = Some(ip("198.51.100.7"));
        assert!(limits.allow_login("alice", home));
        limits.login_succeeded("alice", home);
        let mut allowed = 0;
        for n in 0..50 {
            allowed +=
                usize::from(limits.allow_login("alice", Some(ip(&format!("203.0.113.{n}")))));
        }
        assert_eq!(allowed, LOGINS_PER_USERNAME - 1);
        assert!(limits.allow_login("alice", home), "known address exempt");
        assert!(limits.allow_login("bob", Some(ip("203.0.113.1"))));
    }
}
