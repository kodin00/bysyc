# Architecture (one host)

bysyc is single-tenant: one `docker compose` stack on one VPS serves
one Instance (see `CONTEXT.md` for the domain term). This page ties
together the [README "How it works"](../README.md#how-it-works)
section, the one-host topology and port table in
[deployment.md](deployment.md), and the ADRs. Refer to those for
detail; this page is the one-host data flow.

## Data flow

```
                         Internet
                            │
                            ▼
                 Caddy :443 (TLS, ACME :80)
                            │  reverse_proxy (HTTP + WS upgrade;
                            │  presigned attachment URLs go to SeaweedFS-S3)
                            ▼
            bysyc-server :8080  (axum, plain HTTP, no TLS)
                 │         │         │
                 │         │         └─► SeaweedFS-S3 :8333  (loopback)
                 │         │               presigned PUT/GET for ciphertext blobs;
                 │         │               SigV4 on every request; the bucket is private
                 │         └─► Redis :6379  (internal network)
                 │               pub/sub fan-out: acct:{id}, chan:{id}, ctl:{id}
                 │               + sessions (by token hash) + presence keys (SET EX 90s)
                 └─► Postgres :5432  (internal network)
                      accounts, friends, friend_requests, guilds, guild_members,
                      channels, dm_channels, messages, attachments,
                      one_time_keys, mailbox, voice_participants

   coturn :3478 tcp+udp  +  :49160-49200/udp   ◄── WebRTC peers (mesh voice)
                          DTLS-SRTP end-to-end; coturn relays packets without keys
```

Caddy terminates TLS and proxies both REST and the WebSocket upgrade
to `bysyc-server` on `127.0.0.1:8080`. The server has no built-in TLS
(see [deployment.md](deployment.md#architecture-one-host)); Caddy is
mandatory on a public VPS. Attachment bytes don't pass through the
server: clients use presigned URLs, which Caddy forwards to the S3
gateway. Postgres and Redis publish no ports, so only Caddy
`:443`/`:80` and coturn `:3478`/`:49160-49200` face the internet. The
port table and `ufw` rules live in
[deployment.md](deployment.md#ports-to-open); this page does not repeat
them.

## Request paths

- **REST**: client -> Caddy -> `bysyc-server` (axum). Auth is a
  session token in `Authorization: Bearer <token>`; the full route
  surface is in [api.md](api.md). Bodies are JSON, built from the
  shared types in `common/src/protocol.rs` (the single contract
  between client and server). Sessions are one-per-account: a new
  login ends the account's prior session via the `sessacct:{id}`
  pointer, so the old device gets 401 and its socket is closed (see
  [ADR-0007](adr/0007-one-device-session.md)).
- **Realtime**: client -> Caddy -> `GET /ws?protocol=3` (session token
  as bearer header or query parameter) -> axum WebSocket upgrade. The
  gateway carries binary MessagePack frames (`encode_ws_server_msg` /
  `decode_ws_client_msg` in `common/src/protocol.rs`). The first frame
  on any connection is `Ready`. The connection is subscribed to its
  topics before the snapshot is taken, so nothing falls between the two.

## Pub/sub fan-out

State mutations publish to Redis; the gateway subscribes and
forwards. Three topic families:

- `acct:{id}` (directed events): presence, friend requests, mailbox
  append, relayed call signals.
- `chan:{id}` (channel events): messages, typing, voice state, for
  every channel the account can read.
- `ctl:{id}` (instructions to the gateway, never forwarded): session
  ended, newer connection opened, channel access granted or revoked. They
  act on live connections in whichever server process holds them.

A small pool of shared subscriber workers (`WS_EVENT_WORKERS`, default
4, spawned once in `main`) owns every Redis subscription in the
process. Each connection is homed round-robin to one worker, so it
observes all of its topics on one ordered stream (a Megolm session
share on `acct:{id}` arrives before the message it unlocks on
`chan:{id}`). The worker transcodes each JSON pub/sub payload to a
binary MessagePack frame once; every connection homed there reuses
the same frame bytes. No connection skips events silently: one that lags
too far, or whose worker lost its Redis connection, is closed; the client
reconnects to a fresh `Ready` and backfills via
`GET /channels/{id}/messages`. Detail: `server/src/ws.rs`,
`server/src/events.rs`.

When an account gains a channel, the event that says so is published
first and the grant right behind it. On the grant, the connection
subscribes to the channel, reads what was stored there in the meantime
from Postgres, and holds the channel's live events until everything
published up to that read has come through. Then it forwards both, each
message once and after the session key that opens it. The request that
granted the channel does not wait for any of this. If a step fails, the
connection is closed as one that missed events.

## Background work

Every server process runs these jobs, at start and then periodically;
several processes can run them side by side (`server/src/background.rs`):

- every 30 seconds, participants whose gateway connection is no longer
  their account's live one are taken out of their Calls, which is how a
  Call recovers from a server process that died;
- every hour, attachments no message has claimed within 24 hours are
  removed, object and row.

A request that changes something runs to its end even if its caller
disconnects, so what is stored is also announced.

On SIGTERM or SIGINT the server stops accepting connections, finishes the
requests in progress, closes every gateway connection with code `1012`
and clears its presence and Calls. It takes at most 8 seconds.

## Voice (mesh WebRTC + TURN)

A Call lives in a voice channel: presence in the channel is presence
in the Call (see `CONTEXT.md`). Media flows directly
peer-to-peer (full-mesh, DTLS-SRTP), so no server component ever sees
it. coturn relays already-encrypted packets for peers behind hard
NATs without decryption. Capped at 6 participants and audio-only for
v1; the topology only breaks down with video. Signaling is relayed
through the gateway as `WsClientBody::CallSignal` /
`WsServerBody::CallSignal`, encrypted end to end between the peers: the
Instance relays sealed signals and hangups only. See
[ADR-0002](adr/0002-calls-mesh-webrtc-with-turn-relay.md), and
[ADR-0010](adr/0010-turn-credentials-and-relay-isolation.md) for TURN
credentials.

## Crypto layering

Messages are ciphertext the Instance validates only for shape and
size; plaintext exists only on devices. Every sender has one Megolm
session per channel or DM and hands its key to each reader pairwise over
Olm (vodozemac), through directed mailboxes, so this also works while the
reader is offline (the WhatsApp sender-key model). The key goes out ahead
of the message; what cannot be delivered stays on a persistent list and is
retried, and the message shows as waiting for its key meanwhile. A session
is replaced before the next message once somebody who holds it is gone.
The Instance never holds keys. Members joining a channel can only
decrypt from their join point onward.

Keys and call signals go only to the Pinned Identity of an Account, never
to a key the Instance newly presents. See
[ADR-0009](adr/0009-identity-pinning-and-sealed-call-signals.md) and, also
for what the Instance can see,
[ADR-0001](adr/0001-e2ee-vodozemac-olm-megolm.md); domain terms
(Instance, Account, Identity Key, Pinned Identity, Friend, Message,
Guild, Channel, DM, Call) in [CONTEXT.md](../CONTEXT.md).

## Client

The client is one pure-Rust egui/eframe desktop app: GPU-rendered,
immediate-mode, repaints only on interaction. Local state is SQLite
(rusqlite, bundled), one store per Account
([ADR-0011](adr/0011-local-data-per-account.md)); the session token and
pickle passphrases live in a 0600 `secrets.json` in the 0700 data dir,
not the OS keychain ([ADR-0003](adr/0003-pure-rust-egui-client.md),
[ADR-0006](adr/0006-session-secrets-in-0600-file.md)).

The app opens on its cached world and connects in the background. After
every connect it pages each visible channel backwards from the newest
Message until it meets what it already holds, at most five pages of 100
per channel. A longer absence leaves a gap that is recorded in the store
and closed by scrolling up. It also publishes its Identity Key and keeps
the Instance stocked with 50 one-time prekeys.

Voice uses
str0m (sans-I/O WebRTC) over a tokio-owned UDP loop, with cpal for
capture and Opus for the codec. See `README.md` for v1 limits (one
device per account, audio-only calls, no read receipts).

## Cross-references

- [README.md](../README.md): quickstart, "How it works", v1 limits.
- [docs/deployment.md](deployment.md): VPS deploy, port table,
  hardening, Caddy and coturn config.
- [docs/api.md](api.md): REST and WS route surface.
- [docs/adr/](adr/): 0001 Olm/Megolm, 0002 mesh WebRTC + TURN,
  0003 pure-Rust egui client, 0005 client secrets in a 0600 file,
  0007 one-device session (per-account `sessacct` pointer),
  0009 identity pinning and sealed call signals, 0010 TURN credentials,
  0011 local data per Account.
