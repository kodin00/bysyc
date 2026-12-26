//! Sliding-window rate limits for the unauthenticated auth endpoints.
//!
//! In-memory and process-local: each server instance keeps its own buckets,
//! so the effective limits are *per replica*. Two budgets apply:
//!
//! - **Per source address** ([`AuthLimits::allow_address`]): register and
//!   login together, `AUTH_RATE_PER_MIN` a minute. IPv6 sources share one
//!   budget per /64, the smallest block an ISP hands to one customer.
//! - **Per username** ([`AuthLimits::allow_login`]): sign-in attempts for one
//!   username, whatever address they come from. Once it is spent, an address
//!   that made no attempt within the window may still make one, out of a small
//!   reserve, so a few busy addresses cannot keep the Account's holder out of
//!   a new place.
//!
//! An address that signed in to the Account before ([`is_known`]) is exempt
//! from the second budget. Those are kept in Redis, so they hold across
//! restarts and replicas.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use redis::aio::ConnectionManager;
use sha2::{Digest, Sha256};

/// Sliding window length: the "per minute" in `AUTH_RATE_PER_MIN`.
const WINDOW: Duration = Duration::from_secs(60);

/// Sign-in attempts per username per [`WINDOW`], from addresses that have not
/// signed in to that Account before.
const LOGINS_PER_USERNAME: usize = 10;

/// Attempts per username per [`WINDOW`] beyond [`LOGINS_PER_USERNAME`], one
/// each for addresses with no attempt inside the window.
const RESERVED_LOGINS: usize = 5;

/// How long an address stays known after its last sign-in to the Account.
const KNOWN_ADDRESS_TTL_SECS: u64 = 90 * 24 * 60 * 60;

/// Known addresses kept per Account, the most recently used ones.
const MAX_KNOWN_ADDRESSES: isize = 20;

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
    reserve: RateLimiter<String>,
    /// Admitted attempts per (username, address), to tell who is new.
    attempts: RateLimiter<(String, IpAddr)>,
}

impl AuthLimits {
    pub fn new(per_address: usize, trusted_proxy_hops: usize) -> Self {
        Self {
            trusted_proxy_hops,
            by_address: RateLimiter::new(per_address, WINDOW),
            by_username: RateLimiter::new(LOGINS_PER_USERNAME, WINDOW),
            reserve: RateLimiter::new(RESERVED_LOGINS, WINDOW),
            // Never the limit: a username admits no more than this in total.
            attempts: RateLimiter::new(LOGINS_PER_USERNAME + RESERVED_LOGINS, WINDOW),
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

    /// Whether an address that is not known for `username` may try to sign in.
    pub fn allow_login(&self, username: &str, ip: Option<IpAddr>) -> bool {
        let username = username.to_owned();
        let source = ip.map(|ip| (username.clone(), bucket(ip)));
        let is_new = source.as_ref().is_some_and(|s| !self.attempts.seen(s));
        let allowed =
            self.by_username.check(&username) || (is_new && self.reserve.check(&username));
        if allowed && let Some(source) = source {
            self.attempts.check(&source);
        }
        allowed
    }
}

/// Redis key and member for one address of one Account: a sorted set scored
/// by the time of the last sign-in. The address is hashed together with the
/// username, so equal addresses are not visible as such across Accounts; an
/// IPv4 address can still be found by trying them all.
fn known_entry(username: &str, ip: IpAddr) -> (String, String) {
    let digest = Sha256::digest(format!("{username}|{}", bucket(ip)));
    (format!("known:{username}"), hex::encode(digest))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs()
}

/// Whether `ip` signed in to `username` within [`KNOWN_ADDRESS_TTL_SECS`].
pub async fn is_known(
    redis: &ConnectionManager,
    username: &str,
    ip: Option<IpAddr>,
) -> redis::RedisResult<bool> {
    let Some(ip) = ip else { return Ok(false) };
    let (key, member) = known_entry(username, ip);
    let last: Option<f64> = redis::cmd("ZSCORE")
        .arg(key)
        .arg(member)
        .query_async(&mut redis.clone())
        .await?;
    Ok(last.is_some_and(|at| at as u64 + KNOWN_ADDRESS_TTL_SECS > unix_now()))
}

/// Remember that `ip` just signed in to `username`.
pub async fn remember(
    redis: &ConnectionManager,
    username: &str,
    ip: Option<IpAddr>,
) -> redis::RedisResult<()> {
    let Some(ip) = ip else { return Ok(()) };
    let (key, member) = known_entry(username, ip);
    redis::pipe()
        .atomic()
        .cmd("ZADD")
        .arg(&key)
        .arg(unix_now())
        .arg(member)
        .ignore()
        .cmd("ZREMRANGEBYRANK")
        .arg(&key)
        .arg(0)
        .arg(-MAX_KNOWN_ADDRESSES - 1)
        .ignore()
        .cmd("EXPIRE")
        .arg(&key)
        .arg(KNOWN_ADDRESS_TTL_SECS)
        .ignore()
        .query_async(&mut redis.clone())
        .await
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
    fn a_spent_username_budget_still_admits_new_addresses() {
        let limits = AuthLimits::new(5, 0);
        let at = |n: u8| Some(ip(&format!("203.0.113.{n}")));
        // Two addresses keep trying: together they get the shared budget.
        let admitted = (0..100)
            .filter(|n| limits.allow_login("alice", at(n % 2)))
            .count();
        assert_eq!(admitted, LOGINS_PER_USERNAME);
        // Each address that is new gets one attempt, not a second.
        for n in 10..10 + RESERVED_LOGINS as u8 {
            assert!(limits.allow_login("alice", at(n)));
            assert!(!limits.allow_login("alice", at(n)));
        }
        // The reserve is finite, and per username.
        assert!(!limits.allow_login("alice", at(99)));
        assert!(limits.allow_login("bob", at(1)));
    }
}
