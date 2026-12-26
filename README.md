# bysyc

Self-hosted, end-to-end encrypted chat + voice calls for a small group of
friends — a tiny private Discord. The server only stores and relays
ciphertext; keys never leave the clients. Pure Rust: egui desktop client,
axum server.

## Quickstart

Needs [mise](https://mise.jdx.io) and Docker.

Everything in Docker:

```
mise install
deploy/init-env.sh        # writes .env with random secrets
docker compose up -d --build --wait
curl localhost:8080/healthz   # → ok
mise run dev-client
```

As generated, `.env` only serves clients on the same machine. For anything
else, follow [docs/deployment.md](docs/deployment.md): it covers TLS, the
public addresses for attachments and calls, backups, and upgrades.

Or dev on the host — backing services in Docker only (don't also
`docker compose up`: both claim port 8080):

```
deploy/init-env.sh        # once
mise run infra-up         # postgres, redis, seaweedfs, coturn
mise run dev-server
mise run dev-client       # another terminal
```

## Adding people

Registration is invite-gated; every code works exactly once. First boot
against a fresh database prints a first-registration token to the server
logs (`docker compose logs server`) — the first person to register with it
becomes the Instance admin. The admin mints further single-use invite codes
from the client's Settings → Invites panel; the operator can also mint one:

```
docker compose exec server bysyc-server make-invite
```

(host-side dev: `. deploy/dev-env.sh; cargo run -q -p bysyc-server -- make-invite`)

Friends register from the client's login screen (Register tab, paste the
code). For friends on other machines, deploy it properly
([docs/deployment.md](docs/deployment.md)). To try it on a LAN with the
host-side dev server, set `BIND_ADDR=0.0.0.0:8080`,
`TURN_ADDR=<your-ip>:3478` and `COTURN_EXTERNAL_IP=<your-ip>` in `.env`, and
point the client at `http://<your-ip>:8080`. Attachments still need the
reverse proxy: the S3 gateway only listens on loopback.

## Commands

```
mise run check          # cargo check --workspace
mise run dev-server     # server on the host (sources .env)
mise run dev-client     # desktop client
mise run infra-up       # start postgres/redis/seaweedfs/coturn
mise run infra-down     # stop them
mise run test-e2e       # live two-account e2e test (needs dev-server)
mise run test-smoke     # build and exercise the whole compose stack
mise run release        # optimized workspace build
```

## How it works

Three crates: `common` (wire protocol), `server` (axum REST + one WebSocket
gateway; Postgres state, Redis pub/sub fan-out, SeaweedFS-S3 blobs), and
`client` (the egui app). Clients establish Olm (vodozemac) sessions to
transport Megolm group-session keys through directed mailboxes; channel
messages are Megolm ciphertext the server validates only for shape and size.
Voice is mesh WebRTC with a TURN relay for hard NATs.

Deeper reading: `CONTEXT.md` (domain glossary), `docs/adr/` (Olm/Megolm
layering, mesh WebRTC + TURN, pure-Rust egui client).

## v1 limits

- One device per account — a second login supersedes the first.
- Calls are audio-only, max 6 speakers per channel; video/SFU is v2.
- No read receipts, message editing, or reactions.
- Attachment metadata isn't kept across client restarts.
