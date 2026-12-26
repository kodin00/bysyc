//! Environment-driven configuration. Owned by the orchestrator.

#[derive(Clone, Debug)]
pub struct Config {
    pub database_url: String,
    pub redis_url: String,
    /// S3 gateway as the server reaches it, e.g. `http://seaweedfs:8333`.
    pub s3_endpoint: String,
    /// S3 gateway as clients reach it, from `S3_PUBLIC_ENDPOINT` (default:
    /// `s3_endpoint`). Only presigned URLs use it: SigV4 signs the host, so
    /// this must be exactly the origin clients connect to.
    pub s3_public_endpoint: String,
    pub s3_access_key: String,
    pub s3_secret_key: String,
    pub s3_bucket: String,
    /// Public TURN address clients dial, e.g. "turn.example.com:3478".
    pub turn_addr: String,
    /// Key shared with coturn (`--static-auth-secret`) for minting per-account
    /// TURN credentials. Never leaves the Instance.
    pub turn_secret: String,
    /// Ciphertext-size cap per attachment, from `ATTACHMENT_MAX_MB` (default 50).
    pub attachment_max_bytes: u64,
    /// Postgres pool ceiling, from `DB_MAX_CONNECTIONS` (default 16).
    pub db_max_connections: u32,
}

impl Config {
    pub fn from_env() -> Self {
        let s3_endpoint = env("S3_ENDPOINT", "http://localhost:8333");
        Self {
            // Production-critical: a missing/empty value means a broken
            // deployment, so crash at boot with a pointer to .env.example
            // rather than failing on first request with a cryptic error.
            database_url: require_env("DATABASE_URL"),
            redis_url: require_env("REDIS_URL"),
            s3_access_key: require_env("S3_ACCESS_KEY"),
            s3_secret_key: require_env("S3_SECRET_KEY"),
            turn_secret: require_turn_secret(),
            // Tunables: safe local defaults, overridden in production .env.
            s3_public_endpoint: env("S3_PUBLIC_ENDPOINT", &s3_endpoint),
            s3_endpoint,
            s3_bucket: env("S3_BUCKET", "bysyc"),
            turn_addr: env("TURN_ADDR", "localhost:3478"),
            attachment_max_bytes: env("ATTACHMENT_MAX_MB", "50").parse::<u64>().unwrap_or(50)
                * 1024
                * 1024,
            db_max_connections: env("DB_MAX_CONNECTIONS", "16").parse::<u32>().unwrap_or(16),
        }
    }
}

/// Shortest accepted `TURN_SECRET`. Every client sees credentials derived from
/// it, so it has to withstand offline guessing.
const MIN_TURN_SECRET_LEN: usize = 32;

/// Read an optional env var. Empty counts as unset: compose passes
/// `${VAR:-}` through as an empty string.
fn env(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_string())
}

/// Read a required env var, panicking at boot (not first use) when it is
/// unset, empty or still a placeholder. The message points operators at
/// `deploy/init-env.sh` so a misconfigured instance fails loudly and obviously.
fn require_env(key: &str) -> String {
    match std::env::var(key) {
        Ok(v) if is_placeholder(&v) => {
            panic!("{key} still holds a placeholder; generate a value with deploy/init-env.sh")
        }
        Ok(v) if !v.is_empty() => v,
        _ => panic!("{key} must be set (see .env.example; deploy/init-env.sh generates secrets)"),
    }
}

fn require_turn_secret() -> String {
    let secret = require_env("TURN_SECRET");
    assert!(
        secret.len() >= MIN_TURN_SECRET_LEN,
        "TURN_SECRET must be at least {MIN_TURN_SECRET_LEN} characters \
         (deploy/init-env.sh generates one)"
    );
    secret
}

/// Template values from `.env.example` and the docs, on their own or as the
/// password inside a connection URL.
fn is_placeholder(value: &str) -> bool {
    value == "change-me" || value.contains(":change-me@") || value.starts_with("REPLACE_WITH_")
}

#[cfg(test)]
mod tests {
    use super::is_placeholder;

    #[test]
    fn placeholders_are_recognised_bare_and_inside_urls() {
        for v in [
            "change-me",
            "REPLACE_WITH_S3_SECRET_KEY",
            "postgres://bysyc:change-me@postgres/bysyc",
            "redis://:change-me@redis/1",
        ] {
            assert!(is_placeholder(v), "{v}");
        }
        for v in ["", "bysyc", "postgres://bysyc:s3cret@change-me/bysyc"] {
            assert!(!is_placeholder(v), "{v}");
        }
    }
}
