# Identity Keys are pinned, call signals are sealed

The Instance hands out Identity Keys, so on its word alone it could hand
out its own and read everything. The client therefore pins the first
Identity Key it sees for an Account (trust on first use) in the local
store, and goes by the pin for everything: Megolm session keys and call
signals are encrypted only to it, and session shares, Messages and calls
are accepted only from it.

When the Instance presents another key for a pinned Account, that Account
is blocked: nothing is encrypted to the new key and no call is placed or
taken until the user accepts it. The usual cause is a reinstall. The
warning shows both fingerprints; the identity window shows ours and
everyone else's for comparison out of band, with a "verified" mark that
does not survive a change of key. Accepting drops the Olm sessions with
the old identity, replaces the Megolm sessions it held, shares the new
ones and opens what arrived in the meantime.

A WebRTC call is as private as the DTLS fingerprints in its offer and
answer. Offers, answers, ICE candidates and hangups travel as
`CallSignalKind::Sealed`: an Olm message to the pinned identity containing
the signal, the call id, sender, recipient and time of sending. The
receiver rejects a signal whose call or accounts differ from the ones it
was relayed under, and one more than five minutes off its own clock; the
Olm ratchet opens each only once. str0m refuses a DTLS peer whose
certificate does not match the fingerprint in the offer or answer.

## Considered Options

- **Ask the user to confirm every first key**: closes the gap on first
  contact, but people click through a question they get for every friend,
  and then also through the one that matters.
- **Warn about a changed key but keep sending**: nothing breaks on a
  reinstall, but the first Message after an exchange of keys is already
  readable by whoever exchanged them.
- **A signing key per Account over identity and one-time keys**: also
  authenticates one-time keys, but the signing key would need pinning in
  the same way, and it changes the wire format and the server's tables.
  Without it an Instance can hand out one-time keys of its own making. It
  still cannot read anything, since the pinned identity takes part in the
  key agreement, but the first Messages of an Olm session lose forward
  secrecy against someone who later obtains the peer's Identity Key.
- **Signaling over a Megolm session**: no Olm session needed, but a Voice
  Channel has none, and one shared by the Guild would show every Member
  the signals between any two.

## Consequences

- First contact is trusted. An Instance that is hostile from the start is
  only found out by comparing fingerprints.
- In a Guild, a blocked Member is left out while the others carry on.
  Messages sent meanwhile stay unreadable to them, also after acceptance.
  A DM or Private Call with a blocked Account does not go out at all.
- Who is a Member of a Guild, and who sits in a Voice Channel, is still
  what the Instance says. It can add an Account of its own, which then
  shows up in the member list and receives keys from that point on.
- The Instance publishes our key to others. The client compares what it
  says about us with the key it holds and warns on a difference, but an
  Instance can tell others something else; again only fingerprints tell.
- A hangup the server sends itself, because a party left without one, is
  not sealed. It ends the ringing of a call but not a call in progress.
- Clocks more than five minutes apart prevent calls.
- Clients from before protocol v3 cannot call or be called.
- The one-time keys of a peer can run out, and the Instance limits how
  many we may claim. An Olm session is reused for as long as it exists,
  claims without a result are spaced out, and a session key that could not
  be delivered stays on a list, across restarts, until the mailbox takes it.
