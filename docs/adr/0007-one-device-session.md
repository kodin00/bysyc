# One session per account (single-device model)

An Account holds at most one live session at a time. Redis knows a session
by its id, the SHA-256 of the token; the token itself is never stored.
`session::create` records the account's current session id under the
per-account Redis pointer `sessacct:{account_id}` and deletes the session it
replaced (`DEL sess:{prior}`). A second login on the same account therefore
invalidates the first: the old token returns 401 on every authenticated route
while the new token works.

The same holds for the gateway. Ending a session, by logout or replacement,
publishes a notice on `ctl:{account_id}`, and the connection opened with it is
closed with code 4001 (`CLOSE_SESSION_ENDED`), in whichever server process it
lives. Within one session, too, only the newest connection counts: it takes
over the account's presence, and the older one closes.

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
  export is the reinstall/recovery path). The old device learns the reason
  from the close code and returns to sign-in instead of reconnecting.
- The `sessacct:{account_id}` pointer has no TTL. `validate` slides the
  session's 30-day TTL but not the pointer's, so an expiring pointer would
  vanish under a session still in use and the next login would leave both
  live. The cost is one small key per account.
- Concurrency: `create` writes the new session and swaps the pointer
  (`SET .. GET`) in one `MULTI`, then deletes the session the swap returned.
  Simultaneous logins serialize on the swap, each deletes its predecessor,
  and exactly one session survives. Both are briefly live between the
  swap and the delete.
- Sessions from before Redis held hashes are not recognised: everyone signs
  in once more after that upgrade. The leftover keys expire within 30 days.
- Pub/sub delivery is at most once, so the notice alone is no guarantee. A
  connection also checks its session right after subscribing, which covers a
  session that ended while it was opening, and again every 30 seconds.
- An old connection may finish closing long after its successor opened.
  Presence and voice participations therefore carry the id of the connection
  they belong to, and a connection only refreshes or removes its own.
