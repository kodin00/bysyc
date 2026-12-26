//! SeaweedFS S3 client + presigned upload/download URLs — owned by S5.
//!
//! The Instance talks to SeaweedFS's S3 gateway (aws-sdk-s3 1.x) with static
//! credentials and path-style addressing (`http://host:8333/<bucket>/<key>`).
//! Bytes are client-side ciphertext; the Instance only ever mints signed
//! URLs and (once, at boot) creates the bucket.
//!
//! Presigning is purely local: SigV4 signing with the static credentials
//! happens offline — no request to SeaweedFS is made until the *client*
//! exercises the signed URL. SigV4 signs the host, so presigning uses its own
//! client built against `S3_PUBLIC_ENDPOINT`, the origin clients connect to;
//! everything the Instance sends itself goes to `S3_ENDPOINT`. A signed PUT
//! also fixes the Content-Length, so the gateway rejects a body of any other
//! size. Content-Type is unconstrained: the bytes are ciphertext.

use std::time::Duration;

use aws_sdk_s3::config::{BehaviorVersion, Credentials, Region};
use aws_sdk_s3::presigning::PresigningConfig;
use aws_sdk_s3::{Client, Config as S3Config};
use axum::body::Bytes;

use crate::config::Config;
use crate::db::AppState;
use crate::error::{ApiError, ApiResult};

/// Signature region. SeaweedFS ignores it apart from SigV4 verification,
/// which needs *some* region; `us-east-1` is the S3 default everywhere.
const S3_REGION: &str = "us-east-1";

/// Bucket-creation success is cached here: the check runs once per process
/// (failures are NOT cached — a temporarily-down SeaweedFS only delays the
/// first attachment, it never poisons the process).
static BUCKET_READY: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

/// Build a path-style S3 client against `endpoint` (the internal or the public
/// address of the same SeaweedFS gateway).
/// `BehaviorVersion::latest()` is set explicitly because we build the SDK
/// config by hand (no aws-config defaults) — the SDK panics without it.
///
/// Called once per endpoint at boot; the clients then live in
/// [`AppState`] so every request reuses their connection pool. Never construct one per call — that dials fresh TCP per
/// request.
pub fn client(config: &Config, endpoint: &str) -> Client {
    let s3 = S3Config::builder()
        .behavior_version(BehaviorVersion::latest())
        .endpoint_url(endpoint)
        .credentials_provider(Credentials::new(
            &config.s3_access_key,
            &config.s3_secret_key,
            None,
            None,
            "bysyc-static",
        ))
        .region(Region::new(S3_REGION))
        .force_path_style(true)
        .build();
    Client::from_conf(s3)
}

/// Ensure the attachment bucket exists, at most once per process.
///
/// "Bucket already exists" (ours or a namesake's) counts as success: the
/// goal is only that `PUT/GET <bucket>/att/<hex>` can succeed.
pub async fn ensure_bucket(state: &AppState) -> ApiResult<()> {
    BUCKET_READY
        .get_or_try_init(|| async {
            let bucket = &state.config.s3_bucket;
            match state.s3.create_bucket().bucket(bucket).send().await {
                Ok(_) => {
                    tracing::info!(bucket, "created S3 bucket");
                    Ok(())
                }
                Err(e) => {
                    // Rely only on the SDK's typed matchers — the previous
                    // `contains("already exist")` string fallback could mask a
                    // genuinely broken bucket as "already ours" and move on.
                    let already = e
                        .as_service_error()
                        .map(|svc| {
                            svc.is_bucket_already_owned_by_you() || svc.is_bucket_already_exists()
                        })
                        .unwrap_or(false);
                    if already {
                        Ok(())
                    } else {
                        tracing::error!(bucket, "bucket creation failed: {e}");
                        Err(ApiError::internal("object storage unavailable"))
                    }
                }
            }
        })
        .await
        .map(|_| ())
}

/// Presign an object `PUT` of exactly `size` bytes (offline; the URL
/// authorizes the client's raw body upload — Content-Type is deliberately not
/// part of the signature).
pub async fn presign_put(
    state: &AppState,
    key: &str,
    size: i64,
    expires: Duration,
) -> ApiResult<String> {
    sign_put(
        &state.s3_presign,
        &state.config.s3_bucket,
        key,
        size,
        expires,
    )
    .await
}

/// Presign an object `GET` (offline).
pub async fn presign_get(state: &AppState, key: &str, expires: Duration) -> ApiResult<String> {
    let presigned = state
        .s3_presign
        .get_object()
        .bucket(&state.config.s3_bucket)
        .key(key)
        .presigned(expiry(expires)?)
        .await
        .map_err(signing_failure(key))?;
    Ok(presigned.uri().to_string())
}

/// PUT bytes to `key` in the attachment bucket, via the Instance itself.
///
/// Used only by the image path, where the server has deliberately seen the
/// bytes (WebP-validated plaintext) — everything else uploads through
/// presigned URLs and never transits the Instance. Failing this fails the
/// caller's request: no row should point at an object that isn't there.
pub async fn put_object(state: &AppState, key: &str, body: Bytes) -> ApiResult<()> {
    ensure_bucket(state).await?;
    state
        .s3
        .put_object()
        .bucket(&state.config.s3_bucket)
        .key(key)
        .body(aws_sdk_s3::primitives::ByteStream::from(body))
        .send()
        .await
        .map_err(|e| {
            tracing::error!(key, "object upload failed: {e}");
            ApiError::internal("could not store object")
        })?;
    Ok(())
}

/// DELETE the object at `key`. Best-effort by contract: the S3 error (if
/// any) is logged here at `error` level; callers tolerate the failure
/// (message deletion must not fail because a stray object survived) and warn
/// about the orphaned-object consequence themselves. The message they see is
/// generic; the detail stays server-side. An orphaned object behind an
/// unguessable 128-bit key leaks nothing.
pub async fn delete_object(state: &AppState, key: &str) -> ApiResult<()> {
    state
        .s3
        .delete_object()
        .bucket(&state.config.s3_bucket)
        .key(key)
        .send()
        .await
        .map_err(|e| {
            tracing::error!(key, "object delete failed: {e}");
            ApiError::internal("could not delete object")
        })?;
    Ok(())
}

async fn sign_put(
    client: &Client,
    bucket: &str,
    key: &str,
    size: i64,
    expires: Duration,
) -> ApiResult<String> {
    let presigned = client
        .put_object()
        .bucket(bucket)
        .key(key)
        .content_length(size)
        .presigned(expiry(expires)?)
        .await
        .map_err(signing_failure(key))?;
    Ok(presigned.uri().to_string())
}

fn expiry(expires: Duration) -> ApiResult<PresigningConfig> {
    PresigningConfig::expires_in(expires)
        .map_err(|e| ApiError::internal(format!("invalid presign expiry: {e}")))
}

fn signing_failure<E: std::fmt::Display>(key: &str) -> impl FnOnce(E) -> ApiError + use<'_, E> {
    move |e| {
        tracing::error!(key, "presigning failed: {e}");
        ApiError::internal("could not sign object url")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        Config {
            database_url: String::new(),
            redis_url: String::new(),
            s3_endpoint: "http://seaweedfs:8333".into(),
            s3_public_endpoint: "https://chat.example.com".into(),
            s3_access_key: "key".into(),
            s3_secret_key: "secret".into(),
            s3_bucket: "bysyc".into(),
            turn_addr: String::new(),
            turn_secret: String::new(),
            attachment_max_bytes: 0,
            db_max_connections: 0,
        }
    }

    #[tokio::test]
    async fn presigned_put_targets_the_public_endpoint_and_fixes_the_size() {
        let config = config();
        let client = client(&config, &config.s3_public_endpoint);
        let ttl = Duration::from_secs(60);
        let url = sign_put(&client, "bysyc", "att/k", 1234, ttl)
            .await
            .map_err(|e| e.message)
            .unwrap();
        assert!(
            url.starts_with("https://chat.example.com/bysyc/att/k?"),
            "{url}"
        );
        // The gateway checks every signed header, so the size is enforced
        // exactly when content-length is among them.
        assert!(
            url.contains("X-Amz-SignedHeaders=content-length%3Bhost"),
            "{url}"
        );
    }

    #[test]
    fn presign_expiry_construction() {
        // The only fallible, non-I/O step: PresigningConfig rejects > 7 days.
        assert!(PresigningConfig::expires_in(Duration::from_secs(15 * 60)).is_ok());
        assert!(PresigningConfig::expires_in(Duration::from_secs(10 * 60)).is_ok());
        assert!(PresigningConfig::expires_in(Duration::from_secs(8 * 24 * 3600)).is_err());
    }
}
