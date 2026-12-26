# One session per account (single-device model)

An Account holds at most one live session token at a time. `session::create`
records the account's current token under the per-account Redis pointer
`sessacct:{account_id}` and deletes the session of the token it replaced
(`DEL sess:{prior}`). A second login on the
same account therefore invalidates the first: the old token returns 401 on
`/auth/me` (and any other authenticated route) while the new token still
works. `validate` is unchanged; logout (`session::delete`) and the
`sessinfo:{account_id}` AccountInfo cache path are unchanged.

## Considered Options

- **Multiple sessions per account (the prior behavior)**: every login
  mints a fresh token and leaves older ones live. Convenient for
  multi-device use, but invalidation must move somewhere else (explicit
  logout, a revocation list, TTL expiry) and the lack of a single "current
  session" makes security event responses awkward.
- **A revocation list under `sessrev:{token}`**: let old tokens live but
  reject any present on the list. Same wire effect (old device 401s) but
  keeps an unbounded deny-list in Redis and adds a `SISMEMBER` to the
  `validate` hot path — strictly more state and work for the same outcome.

## Consequences

- One device per Account in v1: logging in elsewhere logs you out here.
  Aligned with ADR-0001's "one device per Account" recovery story (key
  export is the reinstall/recovery path).
- The `sessacct:{account_id}` pointer has no TTL. `validate` slides the
  session's 30-day TTL but not the pointer's, so an expiring pointer would
  vanish under a session still in use and the next login would leave both
  live. The cost is one small key per account.
- Concurrency: `create` writes the new session and swaps the pointer
  (`SET .. GET`) in one `MULTI`, then deletes the token the swap returned.
  Simultaneous logins serialize on the swap, each deletes its predecessor,
  and exactly one token survives. Both tokens are briefly live between the
  swap and the delete.
- Sessions minted before this shipped have no pointer, so the first login
  after the upgrade does not invalidate them; they end by logout or TTL.
- The gateway validates the token only at the WebSocket upgrade. A
  superseded device's already-open socket keeps running until it drops; its
  REST calls and any reconnect get 401.
