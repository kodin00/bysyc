# bysyc API

The REST surface and the WebSocket gateway of `bysyc-server`. Every
value that crosses the network is defined exactly once in
`common/src/protocol.rs`; this document cites those types rather than
restate their fields, except where a route's request body is a bare
JSON shape the protocol file describes in prose. Route registration
lives in `server/src/routes.rs`, with each module owning its own
`router()`.

## Auth model

- **REST**: a session token in the `Authorization` header as
  `Bearer <token>`. The `Authed` extractor (`server/src/session.rs`)
  validates it against Redis (session keys are `GETEX`-read with a
  sliding TTL) and resolves to the account id; an invalid or missing
  token yields `ErrorCode::Unauthorized` (401). Every route below is
  authed unless noted. Redis stores only the SHA-256 of a token.
- **WebSocket**: the gateway opens with
  `GET /ws?protocol=<PROTOCOL_VERSION>` where `PROTOCOL_VERSION` is `3`
  (`common::PROTOCOL_VERSION`), and the session token either in
  `Authorization: Bearer <token>` (preferred: URLs end up in access
  logs) or as `&token=<token>`. `protocol` must match (else 400 +
  `ErrorCode::ProtocolVersion`) and the token must validate (else
  401), both checked *before* the upgrade so failures land in the REST
  error envelope. The server never logs the token. The gateway carries
  `WsClientMsg` / `WsServerMsg` as **binary MessagePack frames** only.
  The REST session survives a socket disconnect; the reverse does not
  hold: a session that ends takes its socket along.
- **Registration is invite-gated**: every Registration Invite works
  exactly once. The first account to register against a fresh
  database becomes the Instance's single admin; while no account
  exists, each boot prints the same first-registration token to the
  logs. It is the only code that is ever logged. The admin mints
  further single-use Registration Invites via `POST /auth/invites`.
- **Guild Invites** are minted by the Guild Owner via
  `POST /guilds/{guild_id}/invites`; they are use-limited and may
  expire. Channel create/delete and guild-invite issuance are
  Owner-only.
- **Auth rate limits**: `POST /auth/register` and `POST /auth/login`
  share a budget of `AUTH_RATE_PER_MIN` requests a minute per client
  address (default `5`; an IPv6 /64 counts as one address). Sign-ins
  are further limited per username, see below. Both answer `429`
  (`ErrorCode::RateLimited`). `TRUSTED_PROXY_HOPS` is the number of
  reverse proxies in front of the server (default `0`; `1` behind
  Caddy): the client address is that many entries from the right of
  `X-Forwarded-For`, and the direct peer when it is `0` or the header
  is shorter. Budgets are per server process.
- **Sign-ins per username**: 10 a minute, wherever they come from. Once
  those are spent, 5 more are admitted from addresses with no attempt at
  this username in the last minute, one each. What this means for the
  account's holder while others keep trying the username:
  - From a *known address* they always get in. An address becomes known
    by registering or signing in successfully, and stays so for 90 days
    after the last sign-in; the 20 most recent are kept per account.
    They are stored in Redis, hashed, and hold across restarts and server
    processes, for as long as the Redis data does.
  - From a new address they get in as long as the others use few
    addresses. With the default settings, seven are enough to use up
    both budgets every minute, and then a sign-in from a new address may
    be refused until they stop.

  The per-address budget applies in every case, and signed-in devices are
  not affected by any of this.

## Error envelope

Every failing REST response is a JSON `ApiError` (`common/src/protocol.rs`):

```json
{ "code": "unauthorized", "message": "session token expired" }
```

`code` is an `ErrorCode` variant and fixes the HTTP status:

| `ErrorCode` | HTTP | Typical cause |
|---|---|---|
| `unauthorized` | 401 | missing/expired/invalid session token |
| `forbidden` | 403 | authenticated but not allowed (not a member, not the Owner) |
| `not_found` | 404 | no such id, or not visible to the caller |
| `username_taken` | 400 | registration with an existing username |
| `invalid_invite` | 400 | registration or guild-join code unknown/expired/exhausted |
| `rate_limited` | 429 | too many auth attempts, the recipient's mailbox is full, or too many uploads are waiting to be sent |
| `voice_channel_full` | 409 | voice channel already at the 6-participant cap |
| `protocol_version` | 400 | `protocol` parameter is not `3` |
| `invalid_request` | 400 | malformed body, bad enum, `Dm` where only text/voice allowed |
| `internal` | 500 | unexpected server fault |

## Auth (`server/src/auth.rs`)

| Method & path | Body | Success | Notes |
|---|---|---|---|
| `POST /auth/register` | `RegisterRequest { username, password, invite_code, identity_key }` | `TokenResponse { token, account: AccountInfo }` | username must be 3-32 chars of `[a-z0-9_.]`, password 8-1024 characters, `identity_key` 32 bytes in base64; `UsernameTaken` / `InvalidInvite` on failure; first registrant becomes admin; password hashed with Argon2id off the async runtime |
| `POST /auth/login` | `LoginRequest { username, password }` | `TokenResponse` | unknown user and wrong password are indistinguishable (`Unauthorized`, after the same work); no minimum password length, so older accounts keep working |
| `POST /auth/logout` | none | `204` | ends the session and closes its gateway connection with code `4001` |
| `GET /auth/me` | none | `AccountInfo` | `Unauthorized` if the account no longer exists |
| `POST /auth/invites` | none | `{ "code": "<invite>" }` | admin-only; non-admins get `Forbidden` |

## Friends (`server/src/friends.rs`)

| Method & path | Body | Success | Notes |
|---|---|---|---|
| `GET /friends` | none | `FriendList { friends, incoming, outgoing }` | each list entry is an `AccountBrief` of the *other* side; presence stamped from `EXISTS presence:{id}` |
| `POST /friends/requests` | `{ "account_id": <i64> }` | `FriendList` | auto-accepts a reverse request (both become friends, both pushed `FriendRequestAccepted`); idempotent on an already-outgoing request; `InvalidRequest` if self / already friends |
| `POST /friends/requests/{account_id}/accept` | none | `FriendList` | `{account_id}` is the *other* account; `InvalidRequest` if no pending request from them |
| `POST /friends/requests/{account_id}/decline` | none | `FriendList` | declines the incoming request *and* cancels the caller's outgoing request to that account |
| `DELETE /friends/{account_id}` | none | `204` | removes the friendship; both sides pushed `FriendRemoved`; `NotFound` if not friends. Their DM becomes read-only: see [Messages](#messages-serversrcmessagesrs) |
| `GET /accounts/by-username/{username}` | none | `AccountBrief` | resolves "add by username" to an account id; unknown username yields `NotFound` |

## Keys (`server/src/keys.rs`)

Olm prekey bootstrap. Keys are 32 bytes in base64, padded or not. One-time
keys belong to the identity key they were uploaded under.

| Method & path | Body | Success | Notes |
|---|---|---|---|
| `PUT /keys/identity` | `{ "identity_key": "<b64>" }` | `204` | stores the long-term identity key on the caller's account; a key that differs from the current one also deletes the account's one-time keys; `Unauthorized` once a newer sign-in has replaced the session, so the key stored is always the newest device's |
| `POST /keys/otk` | `UploadOtkRequest { one_time_keys: Vec<String> }` | `204` | each entry is `"key_id:b64pubkey"` (the id is 1-64 bytes without `:`); at most 50 per call and 200 pooled (`InvalidRequest` beyond that); last key_id wins on duplicate |
| `GET /keys/otk` | none | `OtkCountResponse { count }` | how many of the caller's own one-time keys are unclaimed |
| `GET /keys/{account_id}` | none | `ClaimedKeys { identity_key, one_time_key }` | for Friends and guild co-members of the account, `Forbidden` otherwise (unknown accounts included); atomically claims (deletes) one one-time key so it is handed out at most once; `InvalidRequest` if the account has no identity key; `one_time_key` is `null` (not an error) when the pool is empty or the caller has already claimed 5 of this account's keys within the hour |

## Guilds, channels, DMs (`server/src/guilds.rs`)

Every `GuildInfo` lists the guild's channels and its `members` with
presence. Guild and channel names are 1-100 characters without control
characters. Owner-only routes answer `Forbidden` to everyone else, and to
an Owner who has left the guild.

Whoever gains a channel (by creating or joining a guild, a channel being
created, or a DM being opened) receives its events on their open gateway
connection without doing anything. Every message sent there after the
request returned arrives, following the event that announces the channel.

| Method & path | Body | Success | Notes |
|---|---|---|---|
| `POST /guilds` | `CreateGuildRequest { name }` | `GuildInfo` | caller becomes Owner and is auto-inserted as a Member; two default channels created (text `general`, voice `general`) |
| `GET /guilds` | none | `Vec<GuildInfo>` | guilds the caller is a Member of |
| `POST /guilds/join` | `JoinGuildRequest { code }` | `GuildInfo` | consumes one use; `InvalidInvite` if unknown/expired/exhausted; idempotent re-join returns the guild without consuming a use; existing Members pushed `MemberJoined`, the joiner pushed `GuildJoined` and then a `VoiceState` for each of its voice channels |
| `POST /guilds/{guild_id}/channels` | `CreateChannelRequest { name, kind }` | `ChannelInfo` | Owner-only; `kind` must be `Text` or `Voice` (`Dm` is rejected with `InvalidRequest`); members pushed `ChannelCreated` |
| `POST /guilds/{guild_id}/invites` | `CreateGuildInviteRequest { max_uses: Option<i64>, ttl_secs: Option<i64> }` | `GuildInviteDto` | Owner-only; both limits optional (`None` = unconstrained), `max_uses` at least 1, `ttl_secs` from 1 to ten years; expiry computed DB-side from `now()` |
| `GET /guilds/{guild_id}/invites` | none | `Vec<GuildInviteDto>` | Owner-only; the invites that can still be redeemed, soonest to expire first |
| `DELETE /guilds/{guild_id}/invites/{code}` | none | `204` | Owner-only; revokes the invite, Members who joined with it stay; `NotFound` if the guild has no such invite |
| `POST /guilds/{guild_id}/leave` | none | `204` | the Owner may leave; the Guild persists ownerless in v1 (no transfer/dissolution); `NotFound` if not a member; remaining members pushed `MemberLeft`. Access ends at once: the leaver is taken out of the guild's Calls (`VoiceState` published) and their gateway connection stops receiving its channels |
| `DELETE /channels/{channel_id}` | none | `204` | Owner-only; deletes the channel (messages cascade via FK, attachments' message links become NULL); DM channels are not deletable here (`NotFound`); members pushed `ChannelDeleted`. Attachment objects are removed in the background afterwards |
| `POST /dms` | `OpenDmRequest { account_id }` | `DmChannel` | requires an accepted friendship (else `Forbidden`); idempotent (returns the existing channel for the pair); the peer's username becomes the synthesized channel name; when it is new, both sides are pushed `DmOpened`, each with the other as `peer` |
| `GET /dms` | none | `Vec<DmChannel>` | the caller's open DM channels with the peer brief on each side |

## Messages (`server/src/messages.rs`)

`content` is base64 ciphertext, opaque to the server: only its encoded
shape and size are validated (ADR-0001). The Instance stores it
verbatim and fans it out.

In a DM, sending needs a current friendship. So do typing, call signals
and attachment downloads. Without it the DM is read-only: both sides keep
the history and may delete their own messages. Becoming Friends again
reopens the same DM.

| Method & path | Body | Success | Notes |
|---|---|---|---|
| `POST /channels/{id}/messages` | `SendMessageRequest { kind, content, reply_to, attachment_id }` | `MessageDto` | caller must be a guild member, or a DM participant who is still Friends with the other side (else `Forbidden`); `content` is base64 ciphertext, at most 64 KiB decoded; `reply_to` must reference a message in this channel; the *sender* gets the DTO as the HTTP response (it is NOT echoed over the gateway); other `chan:{id}` subscribers receive it via pub/sub |
| `GET /channels/{id}/messages` | query `before=<id>&limit=<1..100>` | `MessagePage { messages, has_more }` | one page of history, oldest-first; control messages included (clients filter); omit `before` for the newest page; `limit` defaults to 50 and clamps to 1..100; `has_more` signals an older page |
| `DELETE /channels/{id}/messages/{message_id}` | none | `204` | sender-only (anyone else's message yields `Forbidden`); drops the row plus any attachment row/object (object removal is best-effort, in the background); pushes `MessageDeleted` to all `chan:{id}` subscribers, the deleter included (the `204` carries no body) |

## Attachments (`server/src/attachments.rs`)

Two flows share the `attachments` table. The request body limit is
raised to `ATTACHMENT_MAX_MB` (default 50) on this router only; every
other endpoint keeps axum's 2 MB default.

| Method & path | Body | Success | Notes |
|---|---|---|---|
| `POST /attachments` | `CreateAttachmentRequest { name, size, nonce }` | `CreateAttachmentResponse { attachment: AttachmentMeta, upload_url }` | reserves a row (`name` is opaque to the Instance; clients send `attachment` and keep the real name inside the message) and returns a 15-min presigned `PUT` URL; the client encrypts on-device and PUTs exactly `size` bytes of raw ciphertext to `upload_url` (no auth header; the SigV4 query signature is the authorization); `encrypted: true` |
| `POST /attachments/image` | raw WebP bytes | `ImageUploadResponse { attachment: AttachmentMeta }` | for clients from before protocol v3 only (newer ones encrypt images like any other file): the Instance receives the raw bytes, validates them as WebP (RIFF/WEBP magic, not Content-Type), and stores them itself under a server-assigned `img_...webp` name; `encrypted: false`, empty nonce; no `upload_url` (bytes are already in object storage) |
| `GET /attachments/{id}/download-url` | none | `DownloadUrlResponse { url, expires_at_ms }` | 10-min presigned `GET`, for whoever may currently send in the channel the attachment was sent to; before it is sent, only for its uploader; `Forbidden` otherwise |

To attach a file to a message, reserve it via `POST /attachments`,
upload the ciphertext, then pass the returned `attachment.id` as
`SendMessageRequest.attachment_id`; `messages.rs` claims the row on
send.

An attachment that no message has claimed 24 hours after it was reserved
is removed, row and object; sending it then fails like any unknown id. An
account can have 50 such attachments at a time, and at most 10 times
`ATTACHMENT_MAX_MB` in total; `RateLimited` beyond that, on both routes,
until some are sent or removed.

## Mailbox (`server/src/mailbox.rs`)

Directed 1:1 ciphertext control items, typically Olm messages
carrying Megolm session keys (ADR-0001's sender-key bootstrap). Queued
for an account that may be offline: delivered as `MailboxAppend` while
online and re-drained on reconnect; deleted only when the client
acknowledges via `WsClientBody::AckMailbox`.

`Ready` carries the oldest 100 items. If more are waiting, the next 100
follow as `MailboxAppend` after each `AckMailbox` or `Heartbeat`, oldest
first; new items queue up behind them. A client that acknowledges what it
processed therefore needs no special handling.

| Method & path | Body | Success | Notes |
|---|---|---|---|
| `POST /mailbox` | `{ "to": <i64>, "content": "<b64 ciphertext>" }` | `204` | for Friends and guild co-members of the recipient, `Forbidden` otherwise (unknown accounts included); `content` is base64, at most 16 KiB encoded; `RateLimited` while 500 of the caller's items, or 5000 in total, wait for the recipient |

## Voice (`server/src/voice.rs`)

| Method & path | Body | Success | Notes |
|---|---|---|---|
| `GET /turn` | none | `TurnInfo { urls, username, credential }` | TURN credentials minted for the caller, valid for 12 hours; `username` is `<unix expiry>:<account id>`, `credential` its HMAC under `TURN_SECRET` (coturn's `--use-auth-secret` scheme). Fetch a fresh set for every Call |

Voice join/leave and WebRTC signaling relay happen over the gateway
(see below), not REST.

## WebSocket gateway (`server/src/ws.rs`)

`GET /ws?protocol=3` upgrades to a bidirectional connection (see
[Auth model](#auth-model) for the token). Pre-upgrade failures return
the REST error envelope above. Post-upgrade, every frame in either
direction is binary MessagePack: `WsServerMsg` from the server,
`WsClientMsg` from the client.

The first frame is `WsServerBody::Ready` (the full snapshot: account,
friends, incoming/outgoing requests, guilds, DM channels, and
undelivered mailbox items). The server subscribes to the account's events
before it takes the snapshot, so whatever happens in between follows
`Ready`; an event may repeat what the snapshot already shows.
Connection lifecycle: subscribe, set presence, fan out
`Presence{online:true}` to friends and guild co-members, send `Ready`,
then run until either side closes. On disconnect: clear the presence key,
leave any voice channel, fan out `Presence{online:false}`. The REST
session survives disconnect.

`Ready` says nothing about Calls. Right after it comes a `VoiceState` for
every *occupied* voice channel the account can see, so a client clears its
view of Calls on `Ready` and treats channels it hears nothing about as
empty. The last `VoiceState` received for a channel is always the current
one.

An account has one live connection. A newer one takes over presence, and
the older one closes and leaves its Calls.

The server pings every 30 seconds. A connection from which nothing (not
even a pong) arrives for 75 seconds is closed. Close codes:

| Code | Meaning | Client |
|---|---|---|
| `4001` (`CLOSE_SESSION_ENDED`) | the session ended: logout, or a sign-in elsewhere | return to sign-in, do not reconnect |
| `1000` | replaced by a newer connection of this account | |
| `1001` | nothing heard for 75 seconds | reconnect |
| `1011` | the server could not set the connection up | reconnect with backoff |
| `1012` | the server is stopping or restarting | reconnect with backoff |
| `1013` | this connection missed events | reconnect, and backfill history over REST |

Limits: a frame over 128 KiB is answered with `InvalidRequest`, one over
512 KiB ends the connection. After a burst of 100 frames, a client's
frames are read at 20 per second; none are dropped.

The client sends `WsClientMsg { id, body }` where `body` is a
`WsClientBody` variant (`common/src/protocol.rs`):

| `WsClientBody` | Server effect |
|---|---|
| `Heartbeat` | refresh presence TTL and re-sync the subscription set; not needed after gaining a channel |
| `Typing { channel_id }` | fanned out to `chan:{channel_id}` as `WsServerBody::Typing`; `Forbidden` unless the caller may send in the channel |
| `AckMailbox { ids }` | deletes the acknowledged mailbox rows (idempotent) and delivers the next page of a longer backlog; at most 1024 ids per message |
| `VoiceJoin { channel_id }` | joins the call; 6-participant cap (`VoiceChannelFull`); publishes a fresh `VoiceState` to the channel, and one to the caller, who may therefore receive it twice |
| `VoiceLeave` | leaves the current call (the wire carries no channel id; the server looks it up); remaining participants get a fresh `VoiceState` |
| `CallSignal { call_id, to, kind }` | relays `CallSignalKind::Sealed` (base64 ciphertext, same limits as a message) or `Hangup` to `to`; every other kind is `InvalidRequest`; `Forbidden` unless both peers are in the call (voice channel participants who are Members of its guild, or the DM pair, still Friends, for a Private Call) |

The server sends `WsServerMsg { id: Option<i64>, body }` where `body`
is a `WsServerBody` variant. Besides the direct replies above, the
server pushes: `Message`, `MessageDeleted`, `MailboxAppend`,
`Presence`, `Typing`, `FriendRequested`, `FriendRequestAccepted`,
`FriendRemoved`, `GuildJoined`, `DmOpened`, `ChannelCreated`,
`ChannelDeleted`, `MemberLeft`, `MemberJoined`, `VoiceState`, `CallSignal`, and `Error`
(`{ reply_to, code, message }`, attributing a failed client message
by echoing its `id`). An event may arrive more than once, a `Message` of
a newly gained channel in particular; clients go by the ids. The pub/sub
topic families are `acct:{id}`
(directed), `chan:{id}` (channel-scoped) and `ctl:{id}` (instructions to
the gateway itself, never forwarded to clients); a small pool of shared
subscriber workers owns every Redis subscription in the process (see
[architecture.md](architecture.md#pubsub-fan-out)).

## Health

| Method & path | Body | Success |
|---|---|---|
| `GET /healthz` | none | `200` `ok` (plain text, no auth): the process is up; touches no dependency |
| `GET /readyz` | none | `200` `ready` (plain text, no auth) if Postgres and Redis answer within 2 seconds, else `503` `not ready` |
