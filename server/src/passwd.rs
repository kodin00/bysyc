//! Password hashing (Argon2id). Owned by S1 — auth (S2) and
//! `bootstrap_admin` code against these signatures.
//!
//! Both functions use `Argon2::default()`: Argon2id, version 0x13, and the
//! crate's default params (m = 19 MiB, t = 2, p = 1 — the OWASP-recommended
//! baseline for Argon2id). `verify_password` honors the params embedded in
//! the stored PHC string, so hashes minted with other settings still verify.
//!
//! Handlers go through the async [`hash`] and [`verify`]: they run on the
//! blocking pool, at most [`MAX_CONCURRENT`] at a time.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use tokio::sync::Semaphore;

use crate::error::ApiError;

/// Argon2 runs allowed at once: each takes ~19 MiB and a full core.
const MAX_CONCURRENT: usize = 4;
/// How long a request queues for one of those slots before it is told to
/// come back later.
const MAX_WAIT: Duration = Duration::from_secs(5);

static SLOTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(MAX_CONCURRENT)));

/// A hash no password is known for. Verifying against it when the Account
/// does not exist makes that case cost the same as a wrong password.
static DUMMY_PHC: LazyLock<String> =
    LazyLock::new(|| hash_password(&hex::encode(rand::random::<[u8; 32]>())));

/// Compute [`DUMMY_PHC`] now, so the first unknown-account login doesn't pay
/// for it.
pub fn warm_up() {
    LazyLock::force(&DUMMY_PHC);
}

/// Run `work` on the blocking pool under the concurrency cap. The slot moves
/// into the closure: a caller that disconnects doesn't free it early.
async fn run<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T, ApiError> {
    let slot = tokio::time::timeout(MAX_WAIT, Arc::clone(&SLOTS).acquire_owned())
        .await
        .map_err(|_| ApiError::rate_limited("too many sign-ins in progress, try again shortly"))?
        .expect("semaphore is never closed");
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        work()
    })
    .await
    .map_err(|_| ApiError::internal("password worker panicked"))
}

/// [`hash_password`] off the async runtime.
pub async fn hash(password: String) -> Result<String, ApiError> {
    run(move || hash_password(&password)).await
}

/// [`verify_password`] off the async runtime. `phc` is `None` when the
/// Account does not exist: the same work is done, and the answer is `false`.
pub async fn verify(password: String, phc: Option<String>) -> Result<bool, ApiError> {
    run(move || {
        let matches = verify_password(&password, phc.as_deref().unwrap_or(&DUMMY_PHC));
        matches && phc.is_some()
    })
    .await
}

/// Hash a password with Argon2id and a fresh random salt (PHC string format).
///
/// The 16-byte salt is drawn from the OS CSPRNG by the `password-hash`
/// layer (argon2's default `getrandom` feature); no external RNG wiring is
/// needed. The returned string looks like
/// `$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`.
pub fn hash_password(password: &str) -> String {
    // Infallible for any realistic password: the defaults accept arbitrary
    // lengths up to Argon2's 4 KiB limit and hashing cannot fail otherwise.
    Argon2::default()
        .hash_password(password.as_bytes())
        .expect("argon2: hash failed (password too long or OS RNG failure)")
        .to_string()
}

/// Verify a password against a stored PHC string. False on any parse failure
/// or mismatch; never panics.
pub fn verify_password(password: &str, phc: &str) -> bool {
    // `PasswordVerifier<str>` parses the PHC string first: a malformed,
    // truncated, or foreign-algorithm string is an `Err`, flattened here to
    // `false`. The final digest comparison is constant-time.
    Argon2::default()
        .verify_password(password.as_bytes(), phc)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_verifies_roundtrip() {
        let phc = hash_password("correct horse battery staple");
        assert!(phc.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery staple", &phc));
    }

    #[test]
    fn wrong_password_fails() {
        let phc = hash_password("hunter42");
        assert!(!verify_password("hunter43", &phc));
    }

    #[test]
    fn garbage_hash_string_is_false_not_panic() {
        assert!(!verify_password("pw", ""));
        assert!(!verify_password("pw", "not-a-phc-string"));
        assert!(!verify_password(
            "pw",
            "$argon2id$v=19$m=19456,t=2,p=1$ truncated"
        ));
    }

    #[tokio::test]
    async fn unknown_account_costs_a_full_verify() {
        // Same algorithm and parameters as a real hash, so the same work.
        let params = |phc: &str| phc.rsplitn(3, '$').last().map(str::to_owned);
        assert_eq!(params(&DUMMY_PHC), params(&hash_password("x")));
        assert!(!verify("whatever".into(), None).await.expect("verify"));
        let phc = hash_password("hunter42");
        assert!(verify("hunter42".into(), Some(phc)).await.expect("verify"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_work_is_capped() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        static RUNNING: AtomicUsize = AtomicUsize::new(0);
        static PEAK: AtomicUsize = AtomicUsize::new(0);
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..MAX_CONCURRENT * 4 {
            set.spawn(run(|| {
                PEAK.fetch_max(RUNNING.fetch_add(1, SeqCst) + 1, SeqCst);
                std::thread::sleep(Duration::from_millis(20));
                RUNNING.fetch_sub(1, SeqCst);
            }));
        }
        for done in set.join_all().await {
            done.expect("worker");
        }
        assert!(PEAK.load(SeqCst) <= MAX_CONCURRENT);
    }

    #[test]
    fn salts_are_fresh() {
        assert_ne!(hash_password("same"), hash_password("same"));
    }
}
