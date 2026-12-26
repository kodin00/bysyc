# TURN credentials minted per account, relay confined to public peers

The Instance mints TURN credentials on request instead of sharing one static
user: `GET /turn` returns the username `<unix expiry>:<account id>` and
base64(HMAC-SHA1(`TURN_SECRET`, username)), the scheme coturn verifies with
`use-auth-secret`. Only the server and coturn know the secret. coturn sits on a
network of its own and refuses to relay to any non-public address.

## Considered Options

- **Static long-term user**: simplest, but every client learns a password that
  never expires, and revoking it cuts off everyone.
- **TURN users in coturn's database**: revocable per account, but coturn would
  need a database of its own or a route to ours, which the isolation is there to
  prevent.
- **Short-lived credentials refreshed during a Call**: would allow a lifetime
  of minutes, but needs the client to swap credentials on a live allocation,
  which coturn rejects (a session keeps the username it started with).

## Consequences

- Credentials last 12 hours, longer than any Call. The client fetches a set per
  Call and needs no refresh logic. An allocation that is already up survives the
  expiry of its credential; a new one does not.
- A credential cannot be revoked before it expires, short of rotating
  `TURN_SECRET`. The per-account quota bounds what one can be used for.
- The secret can be guessed offline from any issued credential, so the server
  requires at least 32 characters and `deploy/init-env.sh` generates 64.
- Two clients that both need TURN talk relay to relay, through coturn's own
  address. That address is private inside the container, so it has to be exempt
  from the deny list: `external-ip` in its `PUBLIC/PRIVATE` form does that,
  and maps the public address back so the packets never leave the container.
- A peer on a private address is unreachable through the relay. Clients on the
  same LAN connect directly.
