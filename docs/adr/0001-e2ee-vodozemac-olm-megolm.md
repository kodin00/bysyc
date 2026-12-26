# E2EE via vodozemac: Megolm for Messages, Olm for its keys

We need strong end-to-end encryption: the Instance stores only ciphertext for message content and file bytes, while metadata remains server-visible (see below). We chose vodozemac (Matrix's crypto, standalone-usable, pure Rust): per-sender Megolm sessions for Text Channels and DMs alike, with session keys distributed pairwise over Olm (the WhatsApp sender-key model). Olm's prekey bootstrap lets that start while the peer is offline; the shares wait in the peer's mailbox. Olm also seals call signals. Which Identity Key belongs to whom is the subject of [ADR-0009](0009-identity-pinning-and-sealed-call-signals.md).

A sender replaces its session after 100 Messages or 7 days, and before the next Message once somebody who holds it left the Channel or changed identity.

## What the Instance can see

- Accounts, usernames, public Identity Keys, who is Friends with whom, Guilds and Channels with their names, Members, and who is online when.
- For every Message: sender, Channel, time, ciphertext size, what it replies to, and whether it carries an attachment. For every attachment: size, uploader and nonce. Its name and key are inside the Message; the Instance stores the name "attachment".
- Who called whom, who sits in which Voice Channel and when; with TURN also the addresses and amount of relayed traffic.
- Images sent by clients from before protocol v3 were uploaded unencrypted, and older attachments carry their real file name. Those stay readable to the Instance until deleted. `POST /attachments/image` remains for such clients; this one no longer uses it.

## Considered Options

- **OpenMLS (RFC 9420)**: the forward-looking standard (Discord's DAVE builds on it), but the app must implement delivery-service and identity-validation semantics itself — meaningfully more work and sharper edges. A later migration would be a rewrite-level change but is not blocked by this choice.
- **TLS + server-side encryption**: rejected outright — the server would see all content, which contradicts the product promise.

## Consequences

- No server-side thumbnails, previews, virus scanning, or content search — all such processing is client-side, post-decrypt.
- Members joining a Channel can only decrypt from their join point onward; we do not hand out earlier Megolm session keys. The current session is shared as of its next Message.
- The Instance decides when Messages are deleted: a deletion it announces removes the Message locally. A deletion sent as an encrypted control Message counts only from the author of the target.
- Nothing encrypted leaves before the key state behind it is synced to disk, so a crash or power cut never makes a sender use one position of a session twice. If the local store cannot be written, sending fails. A session key from the mailbox is acknowledged only once it is synced too.
- A Message whose key has not arrived is kept as ciphertext and opens when it does. A repeated Message (same position in the session, other id) is refused.
- One device per Account in v1; key export is the reinstall/recovery story.
