# Deploying bysyc on a VPS

Self-host one bysyc Instance on a single Linux VPS using the bundled
`docker-compose.yml`. This covers a public deployment with TLS and a working
TURN relay for voice calls across hard NATs.

## Architecture (one host)

```
Internet ──► Caddy :443 (TLS) ──► bysyc-server :8080 (HTTP + WS gateway)
                  │        └────► SeaweedFS S3 :8333 (presigned attachment URLs only)
                  └─ ACME :80

coturn :3478 + :49160-49200/udp  ◄── WebRTC peers (mesh voice)
```

bysyc-server is axum over **plain HTTP** — it has no built-in TLS. On a public
VPS you must put a reverse proxy (Caddy recommended) in front of it to
terminate TLS. WebSocket upgrade passes through transparently.

Clients upload and download attachments directly from the S3 gateway with
presigned URLs, so the proxy also forwards those, and nothing else, to
SeaweedFS.

Each service only shares a network with the ones it talks to:

| Network | Members | |
|---------|---------|---|
| `db` | server, postgres | internal: no route out, no published ports |
| `cache` | server, redis | internal |
| `edge` | server, seaweedfs | published on `127.0.0.1` for the proxy |
| `turn` | coturn | published on all interfaces |

The containers run with a read-only root filesystem, all capabilities dropped
and `no-new-privileges`; state lives in the `pgdata` and `seaweed` volumes.

## Ports to open

Open these on the VPS firewall / cloud security group:

| Port | Proto | Service | Why |
|------|-------|---------|-----|
| **443** | tcp | Caddy | API, WebSocket gateway (`wss://`), attachments |
| **80** | tcp | Caddy | Let's Encrypt ACME challenge + HTTP→HTTPS redirect |
| **3478** | tcp+udp | coturn | TURN allocation / control |
| **49160–49200** | udp | coturn | TURN relay range — carries relayed voice media |

8080 (bysyc-server) and 8333 (SeaweedFS S3) are bound to `127.0.0.1` for Caddy.
Postgres and Redis publish nothing.

`ufw` example:

```
ufw allow 443/tcp
ufw allow 80/tcp
ufw allow 3478/tcp
ufw allow 3478/udp
ufw allow 49160:49200/udp
ufw enable
```

> Docker publishes ports with its own firewall rules, ahead of `ufw`. What keeps
> 8080 and 8333 private is their `127.0.0.1` binding in `docker-compose.yml`,
> not `ufw`; don't remove it.

> TURN relay ports are **ephemeral allocation** ports, not fixed per user. The
> range `49160–49200` (41 ports) suits a small group; to scale it, set
> `TURN_MIN_PORT`/`TURN_MAX_PORT` in `.env` and open the same range in the
> firewall.

## Prerequisites

- A Linux VPS (2 vCPU / 2 GB RAM is plenty for a small friend group).
- Docker with a current `docker compose` plugin.
- A DNS A/AAAA record pointing at the VPS public IP, e.g. `bysyc.example.com`.
- (Optional but recommended) `ufw` or the cloud provider's security group.

## 1. Configure

```bash
git clone <your-repo> bysyc && cd bysyc
deploy/init-env.sh
```

This writes `.env` (mode 0600) with a random value for every secret. Then set
the public addresses in it:

```dotenv
# Address clients dial the TURN relay on:
TURN_ADDR=bysyc.example.com:3478
# The VPS public IP, which coturn advertises for relayed traffic:
COTURN_EXTERNAL_IP=<VPS PUBLIC IP>
# Origin clients reach attachments on, exactly as they connect to it:
S3_PUBLIC_ENDPOINT=https://bysyc.example.com
# One reverse proxy (Caddy) in front of the server:
TRUSTED_PROXY_HOPS=1
```

`COTURN_EXTERNAL_IP` is the public IP alone, also when the VPS sits behind 1:1
NAT: the container pairs it with its own private address.

The server refuses to start, and compose refuses to run, while a secret is
missing or still a placeholder.

### Client addresses and `TRUSTED_PROXY_HOPS`

The login rate limit is keyed on the client's address, which behind a proxy only
the `X-Forwarded-For` header carries. `TRUSTED_PROXY_HOPS` is the number of
proxies in front of the server that append to that header; the client is the
Nth entry from the right.

| Setup | Value |
|-------|-------|
| No proxy (local use) | `0`: ignore the header, use the direct peer |
| Caddy only | `1` |
| A CDN or load balancer, then Caddy | `2`, and list the CDN's ranges in Caddy's [`trusted_proxies`](https://caddyserver.com/docs/caddyfile/options#trusted-proxies), or Caddy discards its entry |

Too high lets clients choose the address they are limited by. At `0` behind a
proxy, everyone shares the proxy's address and one limit.

## 2. Reverse proxy (Caddy)

Install Caddy (Debian/Ubuntu):

```bash
sudo apt install -y debian-keyring debian-archive-keyring apt-transport-https
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | sudo tee /etc/apt/sources.list.d/caddy-stable.list
sudo apt update && sudo apt install caddy
```

Then use the bundled [`deploy/Caddyfile`](../deploy/Caddyfile) with your domain
in place of `bysyc.example.com`:

```bash
sed 's/bysyc.example.com/<your domain>/' deploy/Caddyfile | sudo tee /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

DNS must already resolve, or the ACME order fails. Caddy provisions the
certificate and proxies:

- signed `GET`/`HEAD`/`PUT` requests under `/bysyc/att/` (the bucket) to the S3
  gateway on `127.0.0.1:8333`;
- everything else to the server on `127.0.0.1:8080`.

With another proxy, reproduce both, and pass the `Host` header to the S3 gateway
unchanged. The URLs are signed for the host in `S3_PUBLIC_ENDPOINT`; a rewritten
`Host` fails every transfer with `SignatureDoesNotMatch`. For attachments on a
domain of their own, move the `@attachments` block to that site and point
`S3_PUBLIC_ENDPOINT` at it.

The bucket is private. Every request needs a signature; upload URLs last 15
minutes and accept only the declared number of bytes, download URLs last 10
minutes.

## 3. Bring it up

```bash
docker compose up -d --build --wait
docker compose ps                           # all services healthy
curl -s https://bysyc.example.com/readyz    # → ok
```

First boot against a fresh database prints a first-registration token to the
server logs — the first person to register with it becomes the Instance
admin:

```bash
docker compose logs server | grep -i "first-registration"
```

The admin can then mint further single-use invite codes from the client's
Settings → Invites panel. The operator can also mint one:

```bash
docker compose exec server bysyc-server make-invite
```

## 4. Connect clients

Friends register from the client's login screen (Register tab, paste an
invite code). Point the client at the public URL:

```
https://bysyc.example.com
```

The client derives its WebSocket URL from this — `wss://` under TLS. Voice
calls dial the TURN relay at the `TURN_ADDR` you set (`bysyc.example.com:3478`).

## Verifying each piece

| Check | Expected |
|-------|----------|
| `curl https://<host>/healthz` | `ok`: the server is running |
| `curl https://<host>/readyz` | `ok`: it also reaches Postgres and Redis; `503` otherwise |
| `docker compose logs server` | `bysyc-server listening on 0.0.0.0:8080` + invite code on first boot |
| `docker compose logs coturn` | no `Cannot bind` errors; allocations appear when a call starts |
| Client login over `https://` | connects; gateway upgrades to `wss://` |
| Send a file in a DM | uploads, and downloads on the other side |
| `curl -s -o /dev/null -w '%{http_code}' https://<host>/bysyc/att/x` | `404`: unsigned requests never reach the gateway |
| Start a voice call | participants connect; relayed peers show in coturn logs |

`deploy/smoke/smoke.py` checks the same things automatically against a
throwaway copy of the stack, on its own ports and volumes. It needs Python 3.9+
and can run next to a live Instance.

## Backup and restore

A backup is three things: the database, the attachment volume and `.env`. It
holds ciphertext and metadata (who messaged whom, when), plaintext images, and
in `.env` every secret of the Instance, so store it encrypted.

Stop the server first, so the database and the attachments match:

```bash
mkdir -p -m 700 backup
docker compose stop server
docker compose exec -T postgres pg_dump -U bysyc -Fc bysyc > backup/postgres.dump
docker compose stop seaweedfs
docker compose run --rm --no-deps -T --entrypoint tar seaweedfs \
    -C /data -czf - . > backup/seaweedfs.tar.gz
cp -p .env backup/env
docker compose up -d --wait
```

Redis is left out on purpose: it holds sessions, and losing them only means
signing in again.

Restore on a host where the volumes don't exist yet:

```bash
cp -p backup/env .env
docker compose run --rm --no-deps -T --entrypoint tar seaweedfs \
    -C /data -xzf - < backup/seaweedfs.tar.gz
docker compose up -d --wait postgres
docker compose exec -T postgres pg_restore -U bysyc -d bysyc --exit-on-error < backup/postgres.dump
docker compose up -d --build --wait
```

Start the server last. It creates its schema in an empty database, and the
restore would then collide with it.

## Upgrading

Take a backup, then:

```bash
git pull
deploy/init-env.sh          # adds secrets that are new, keeps the rest
docker compose up -d --build --wait
```

### To protocol v3

**Upgrade the server and every client together.** Protocol v3 clients and
servers don't work with older ones.

The compose stack changed with it:

1. **`deploy/init-env.sh` adds `REDIS_PASSWORD` and `TURN_SECRET`.**
   `TURN_SECRET` replaces `TURN_PASSWORD`, which was handed to every client.
   It is a new variable so the old value isn't carried over: don't reuse it.
2. **Set the new public addresses** in `.env`: `S3_PUBLIC_ENDPOINT` and
   `TRUSTED_PROXY_HOPS`, as in [Configure](#1-configure). If you had
   `TRUSTED_PROXY_HOPS` set already, check it against the
   [table](#client-addresses-and-trusted_proxy_hops): it now counts the proxies,
   so it is `1` for Caddy alone.
3. **Set `COTURN_EXTERNAL_IP` to the public IP alone** if it had the
   `PUBLIC/PRIVATE` form.
4. **Install the new [Caddyfile](#2-reverse-proxy-caddy).** Without it,
   attachments don't work for remote clients.
5. **Delete what is no longer read:** `TURN_USER`, `TURN_PASSWORD`,
   `DATABASE_URL`, `REDIS_URL` and `S3_ENDPOINT` from `.env`, and the file
   `deploy/seaweedfs/s3.json`, which is now generated from `.env` inside the
   container.
6. If `POSTGRES_PASSWORD` was never changed from `change-me`, the script stops
   and the server won't start; [rotate it](#rotating-secrets).

Postgres data and attachments carry over. Sessions don't: Redis now holds only
hashes of session tokens, so everyone signs in again once. New Accounts need a
password of at least 8 characters; existing shorter ones keep working. Postgres and Redis no
longer publish host ports; for a one-off look use `docker compose exec postgres
psql -U bysyc`. SeaweedFS no longer preallocates 1 GB per volume file. Files it
allocated earlier keep their size; to reclaim it, back up and restore into a
new volume.

## Stopping and restarting

`docker compose stop`, `restart` and an upgrade end the server in order: it
closes the clients' connections and takes everybody out of their Calls, within 8
seconds. That fits the 10 seconds Docker waits before it kills a container; keep
`stop_grace_period` above 8 seconds if you set it. Clients reconnect on their
own.

After a crash or a `kill -9`, participants of a Call who don't come back
disappear from it about two minutes later.

The addresses each account signed in from are kept in Redis with the sessions.
Losing the Redis data, e.g. with `docker compose down`, signs everybody out and
forgets those addresses as well.

## Rotating secrets

Blank the ones to replace in `.env` (`REDIS_PASSWORD=`), then:

```bash
deploy/init-env.sh
docker compose up -d --wait
```

`POSTGRES_PASSWORD` is also stored in the database, so the role has to follow
before the server restarts:

```bash
deploy/init-env.sh
docker compose up -d --wait postgres
printf "ALTER ROLE bysyc PASSWORD '%s'" "$(sed -n 's/^POSTGRES_PASSWORD=//p' .env)" \
    | docker compose exec -T postgres psql -U bysyc
docker compose up -d --wait
```

Users notice little: a new `TURN_SECRET` drops calls that are using the relay,
new `S3_*` keys void the presigned URLs already handed out, and sessions stay
valid.

## Hardening

Because bysyc is end-to-end encrypted, your risk as the server owner is **not**
"leaked message history" — the server holds only ciphertext and no keys. The
real risks are **abuse** (TURN bandwidth, attachment storage, WS sockets),
**availability** (DoS), and **admin-account takeover**. Spend hardening budget
on the edge first.

### Already in place

- **Argon2id** password hashing (OWASP baseline, constant-time verify,
  run off the async runtime via `spawn_blocking`).
- **Invite-gated registration** — codes are single-use; no open signups.
- **Attachment size cap** — `ATTACHMENT_MAX_MB` (default 50) enforced on the
  declared size, which the presigned upload URL then fixes.
- **In-app login rate limit** — `/auth/login` and `/auth/register` are
  per-IP rate-limited (default 5 req/min/IP via `AUTH_RATE_PER_MIN`; exceeding
  returns `429`). Raise it only if legitimate users get throttled. Sign-ins are
  also limited per username, whatever address they come from; addresses an
  account signed in from before are exempt. [api.md](api.md#auth-model) has the
  exact guarantees.
- **Limits on unsent uploads**: an account can have 50 attachments, and 10 times
  `ATTACHMENT_MAX_MB`, waiting to be sent. What isn't sent within 24 hours is
  deleted.
- **Hashed session tokens**: a copy of the Redis data cannot be used to sign in.
- **Per-account TURN credentials**, valid for 12 hours and limited to 8
  concurrent allocations each. The relay refuses private, loopback, link-local
  and CGNAT peers, so it cannot be used to reach the host's networks
  ([ADR-0010](adr/0010-turn-credentials-and-relay-isolation.md)).
- **Segmented, locked-down containers**, as described
  [above](#architecture-one-host).

### Still recommended at the edge

- **Cap WS connections per IP** at the proxy. The in-app limiter guards
  login/register; a malicious client can still open many gateway sockets. Use
  `nft`/`ufw` conntrack limits on 443, or a Caddy plugin.
- **Reverse-proxy rate limit** on the WS upgrade path if you observe abuse.

### Operational

- `.env` holds every secret. Keep it at mode 0600, and back it up somewhere
  safe. For encryption at rest use `sops`/`age`, so a disk-image leak doesn't
  hand them over. [Rotate](#rotating-secrets) all of them on compromise.
- Anyone with access to the Docker socket can read them too: treat membership of
  the `docker` group as root.
- Keep the TURN UDP relay range tight; scale it with relayed-peer count, and
  the firewall rule with it.
- Patch the host (`unattended-upgrades`). Image versions are pinned in
  `docker-compose.yml` and `server/Dockerfile`; pull updates and rebuild on a
  schedule.
- Monitor coturn allocation logs for spikes (relay abuse), and watch
  `DB_MAX_CONNECTIONS` (default 16) saturation under load.
- One device per account — a second login supersedes the first (v1 limit).
