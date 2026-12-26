# Local data belongs to one Account on one Instance

The client keeps one SQLite store per (Instance URL, Account id) pair, in
`data_dir/accounts/<instance>-<id>/bysyc.db`, with the attachment cache
next to it. Signing in opens the store of the Account the Instance names
in its answer; it never clears another one, and a failed sign-in touches
nothing. `data_dir/secrets.json` ([ADR-0006](0006-session-secrets-in-0600-file.md))
is shared: it holds one pickle passphrase per Account and the token of
the one saved session.

## Considered Options

- **One store, cleared when another Account signs in** (the prior
  behavior): simple, but switching Accounts destroys an identity that
  cannot be recovered ([ADR-0001](0001-e2ee-vodozemac-olm-megolm.md)), and
  usernames do not tell two Instances apart.
- **One store with an Account column in every table**: keeps one file, but
  every query must filter by Account, and one missed filter mixes the keys
  or history of two Accounts.
- **Moving the existing store into the new layout**: uniform paths, but a
  database, its WAL and its passphrase cannot move in one atomic step.

## Consequences

- A store from before this layout stays at `data_dir/bysyc.db` and is used
  in place by the Account that owns it. Ownership is proven once (same
  Instance URL, and the passphrase opens the keys) and then recorded inside
  the store in a single write, so an interrupted upgrade loses nothing.
- The Instance URL is part of the key, scheme and port included. Reaching
  the same Instance under another URL (say, after adding TLS) starts a new
  store with a new identity; the old one stays on disk.
- An Instance that is reset under the same URL can hand out the same
  Account id again. The client then continues with the keys and Messages it
  has.
- Signing out forgets the token only. Removing an Account's data for good
  means deleting its directory.
- The app opens on the cached world before the Instance answers. Only the
  Instance ends a session: HTTP 401 with its own error body, or WebSocket
  close code 4001. Everything else is retried.
