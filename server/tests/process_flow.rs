//! The server binary from start to stop: an orderly shutdown leaves nothing
//! behind, and a new process clears up after one that was killed. Against
//! testcontainers.

mod common;

use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use bysyc_common::protocol::{WsClientBody, WsServerBody};
use common::{Account, Gateway, Guild, Harness, account, guild, server_env, setup};

struct Server {
    process: Child,
    address: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Server {
    async fn start() -> Self {
        let free = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = free.local_addr().expect("address").to_string();
        drop(free);
        let process = Command::new(env!("CARGO_BIN_EXE_bysyc-server"))
            .envs(server_env())
            .env("BIND_ADDR", &address)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn");
        let server = Self { process, address };
        let deadline = Instant::now() + Duration::from_secs(20);
        while reqwest::get(format!("http://{}/readyz", server.address))
            .await
            .is_err()
        {
            assert!(Instant::now() < deadline, "server did not start");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        server
    }

    async fn in_call(&self, who: &Account, g: &Guild) -> Gateway {
        let mut ws = Gateway::open_at(&format!("ws://{}/ws", self.address), &who.token).await;
        let join = WsClientBody::VoiceJoin {
            channel_id: g.voice,
        };
        ws.send(1, join).await;
        ws.wait_for(|body| match body {
            WsServerBody::VoiceState { participants, .. } => {
                participants.iter().any(|p| p.id == who.id).then_some(())
            }
            _ => None,
        })
        .await;
        ws
    }

    async fn exited(&mut self, within: Duration) -> ExitStatus {
        let deadline = Instant::now() + within;
        loop {
            if let Some(status) = self.process.try_wait().expect("wait") {
                return status;
            }
            assert!(Instant::now() < deadline, "server did not stop");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

async fn participants(h: &Harness, g: &Guild) -> Vec<i64> {
    sqlx::query_scalar("SELECT account_id FROM voice_participants WHERE channel_id = $1")
        .bind(g.voice)
        .fetch_all(&h.state.pg)
        .await
        .expect("participants")
}

async fn online(h: &Harness, who: &Account) -> bool {
    redis::cmd("EXISTS")
        .arg(format!("presence:{}", who.id))
        .query_async(&mut h.state.redis.clone())
        .await
        .expect("exists")
}

#[tokio::test]
async fn sigterm_closes_connections_and_cleans_up() {
    let h = setup().await;
    let a = account(&h.state, "ta").await;
    let silent = account(&h.state, "ts").await;
    let g = guild(&h.state, &[a.id, silent.id]).await;
    let mut server = Server::start().await;
    let mut ws = server.in_call(&a, &g).await;
    // Never reads again, so it never answers the close.
    let _silent = server.in_call(&silent, &g).await;
    assert_eq!(participants(&h, &g).await.len(), 2);

    let pid = server.process.id().to_string();
    let sent = Command::new("kill").args(["-TERM", &pid]).status();
    assert!(sent.expect("kill").success());
    assert_eq!(ws.closed().await, Some(1012));
    assert!(server.exited(Duration::from_secs(9)).await.success());
    assert_eq!(participants(&h, &g).await, Vec::<i64>::new());
    assert!(!online(&h, &a).await && !online(&h, &silent).await);
}

#[tokio::test]
async fn a_new_process_clears_up_after_a_killed_one() {
    let h = setup().await;
    let a = account(&h.state, "ka").await;
    let g = guild(&h.state, &[a.id]).await;
    let mut server = Server::start().await;
    let _ws = server.in_call(&a, &g).await;
    server.process.kill().expect("kill");
    server.exited(Duration::from_secs(5)).await;
    assert_eq!(participants(&h, &g).await, [a.id]);
    // Stands in for the 90 seconds presence takes to expire.
    let _: () = redis::cmd("DEL")
        .arg(format!("presence:{}", a.id))
        .query_async(&mut h.state.redis.clone())
        .await
        .expect("expire presence");

    let _server = Server::start().await;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !participants(&h, &g).await.is_empty() {
        assert!(Instant::now() < deadline, "seat still taken");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
