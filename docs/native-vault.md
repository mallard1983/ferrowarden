# The native vault backend

This page is for operators and for anyone reviewing how Ferrowarden reads a Vaultwarden vault: the protocol, the cryptography, the item formats it accepts, the one place it writes, and how all of that is verified. Ferrowarden speaks the Bitwarden client protocol to Vaultwarden and does the cryptography in Rust. This is the default vault backend (`vault.backend = "native"`); the other is the [KV backend](kv-backend.md). The Bitwarden CLI's `bw serve`, which 0.1.0 used and 0.2.0 deprecated, was removed in 0.3.0: see [Upgrading from bw-serve](#upgrading-from-bw-serve).

- No extra containers: no Bitwarden CLI and no Node.js.
- Secrets are decrypted in Ferrowarden, one value at a time, on request. Nothing decrypted crosses the network between Ferrowarden and Vaultwarden; a value leaves Ferrowarden only inside the request to a host the credential is bound to.
- The vault is held in memory as ciphertext. Only metadata is decrypted: names, URIs, field names, and the values of the [reserved fields](#reserved-custom-fields) (none of them a credential).
- It can also **write**, in one place only: the [managed collection](#the-write-path-and-the-managed-collection). It creates a login there when an agent asks for a credential, and it [edits](#editing-an-item-the-rotation) one that is there to rotate its password, each time after a human approves ([managed-credentials.md](managed-credentials.md)). Everything else it does is read-only.

The code that reads the vault sits behind an internal `Vault` interface, and everything else (placeholders, host binding, policy, scrubbing, events, the admin UI) uses only that. The native backend and the [KV backend](kv-backend.md) are its two implementations.

## Settings

```toml
[vault]
url     = "https://vaultwarden"    # FERROWARDEN_VAULT__URL (this is the default)
ca_file = "/ca-public/ca.crt"      # FERROWARDEN_VAULT__CA_FILE (the only trusted CA when set, PEM; optional)
```

and the Vaultwarden **personal API key** (web vault: Settings, Security, Keys, View API key), as secrets:

```sh
FERROWARDEN_VAULT_CLIENT_ID_FILE=/run/secrets/bw_client_id          # user.<uuid>
FERROWARDEN_VAULT_CLIENT_SECRET_FILE=/run/secrets/bw_client_secret
```

(`FERROWARDEN_VAULT_CLIENT_ID` and `FERROWARDEN_VAULT_CLIENT_SECRET` also work; a direct variable wins over its `_FILE`.) The secret files keep the names `bw_client_id` and `bw_client_secret` from earlier releases, so an existing `secrets/` directory works unchanged. The values never come from `ferrowarden.toml`. If either is missing, startup fails with a message that names both variables and `vault.url`.

- `unlock_mode` and `unlock_file` choose how the vault is unlocked: **file mode** logs in, syncs and unlocks at startup and again when the vault locks; **manual mode** waits for `POST /v1/unlock` to supply the master password (the admin UI does not unlock the vault: signing in there starts a UI session and nothing more). [Operations](operations.md#unlock-modes) compares them.
- `vault.backend` accepts `native` (the default) and `kv`. `vault.backend = "bw-serve"` (or `FERROWARDEN_VAULT__BACKEND=bw-serve`) is a **startup error**, never a silent fallback. A leftover `bw_serve_url` (or `FERROWARDEN_BW_SERVE_URL`) is ignored, with a warning at startup.
- `vault.url` and `vault.ca_file` are *the* setting for how Ferrowarden reaches Vaultwarden. They replace `ui.vaultwarden_url` and `ui.vaultwarden_ca_file`, which still work as deprecated aliases (a warning is logged; if both are set and differ, `vault.*` wins, including a `vault.url` set explicitly to the default `https://vaultwarden`). `vault.url` must be `https://` (plain `http://` only for loopback hosts, for tests). Certificate verification is never switched off.
- `vault.allow_hidden_passwords` (`FERROWARDEN_VAULT__ALLOW_HIDDEN_PASSWORDS`, default `false`): see [Hidden passwords](#hidden-passwords-collections-that-hide-them).
- `vault.allow_cards` (`FERROWARDEN_VAULT__ALLOW_CARDS`, default `false`, read at startup only): see [Card items](#card-items).
- `vault.managed.collection` (`FERROWARDEN_VAULT__MANAGED__COLLECTION`, default unset): the one collection Ferrowarden may create items in, by id or by name. Unset, Ferrowarden never writes. See [The write path](#the-write-path-and-the-managed-collection).
- The startup event, `GET /v1/admin/status`, the `ferrowarden_build_info` metric and the admin UI's status page report the backend as `vault_backend`. The value is `native` for this backend, and `kv` for the [KV backend](kv-backend.md) (OpenBao and HashiCorp Vault), which is chosen with `vault.backend = "kv"`.
- In file unlock mode one process holds both the API key and the master password. Manual unlock is the hardened option: see [security.md](security.md#native-backend-one-process-holds-both-secrets).

## Upgrading from bw-serve

0.3.0 removes the `bw-serve` backend, its Compose override and the `bw_serve_url` setting. If you moved to the native backend with 0.2.0 (the default there), there is nothing to do.

If you were still on `bw-serve` in 0.2.0 (you used `docker-compose.bw-serve.yml`, or set `vault.backend = "bw-serve"`):

1. **Move to native on 0.2.0 first.** Follow the 0.2.0 upgrade steps ([release-notes/v0.2.0.md](release-notes/v0.2.0.md#upgrading)): stop using the override file, `chown 999:999` the API key files (`secrets/bw_client_id`, `secrets/bw_client_secret`), and set `vault.url` if Vaultwarden is not at `https://vaultwarden` (that is, you run outside the bundled Compose file). Check that the vault loads and your agents work.
2. **Then upgrade to 0.3.0.** Remove `vault.backend = "bw-serve"` from `ferrowarden.toml` and `FERROWARDEN_VAULT__BACKEND` from the environment (or set it to `native`), and delete `bw_serve_url` / `FERROWARDEN_BW_SERVE_URL`.
3. **Remove the `bw-data` volume** once nothing uses it: `docker volume rm <project>_bw-data` (list the volumes with `docker volume ls`). It held only the Bitwarden CLI's local login state, which nothing reads any more. Take the same care as with any volume: do not remove `vaultwarden-data`, which is your vault. Neither backend stores anything else between runs, so there is nothing to migrate.

Starting 0.3.0 with `vault.backend = "bw-serve"` set fails with an error that points here; it does not fall back to native.

## How it works

1. **Login.** `POST /identity/connect/token` with `grant_type=client_credentials`, `scope=api`, a fixed per-key `device_identifier` (UUID v5 of a constant and `ferrowarden-vault:<client_id>`, so Vaultwarden keeps one device row), and `Bitwarden-Client-Name` / `Bitwarden-Client-Version` headers. The version, `2024.12.0`, is the **protocol version Ferrowarden implements**, not a claim to be that client: Vaultwarden includes SSH-key items in the sync only from that version on, which keeps the item list the same as the CLI's. API-key login returns no refresh token, so Ferrowarden logs in again shortly before `expires_in` and when a request gets a 401.
2. **Sync.** `GET /api/sync?excludeDomains=true` returns the account's keys and every item as ciphertext. Ferrowarden keeps the items exactly as received.
3. **Unlock.** The master password goes through the account's KDF (PBKDF2 or Argon2id, with the same bounds as the admin UI: a hostile server cannot make Ferrowarden burn minutes of CPU or gigabytes of memory), on a blocking thread. HKDF-Expand stretches the master key into an `enc` and a `mac` key, which decrypt the **user key** (`profile.key`). The user key decrypts the **RSA private key**, which unwraps each **organisation key**. The master password and master key are wiped as soon as the user key exists; they are not kept.
4. **Metadata.** For each login or secure note, Ferrowarden decrypts only what the credential map needs: the name, the URIs (and their match types), custom field names and kinds, and the values of the [reserved fields](#reserved-custom-fields): `ferrowarden_uris`, `ferrowarden_approval`, `ferrowarden_approval_max_minutes`, `ferrowarden_rotate_days`, `ferrowarden_rotate_date` and the rotation record `ferrowarden_rotation` (whose texts are ciphertexts of passwords, not passwords). Which secrets exist (password, username, TOTP, notes) is read from the presence of the ciphertext, not from decrypting it.
5. **Values on demand.** When a request needs a secret, Ferrowarden decrypts that one value into a `Zeroizing<String>`, substitutes it, and drops (wipes) it. TOTP codes are computed from the stored secret at that moment. There is no "fetch the whole item and wipe the rest" step.
6. **Refresh.** On every refresh tick: log in again if the token is about to expire, ask `GET /api/accounts/revision-date`, and fetch the full vault only when the revision changed (plus a periodic safety sync every ten ticks, never more often than every five minutes). If Vaultwarden is unreachable, Ferrowarden keeps serving the copy in memory and emits the usual `vault_sync` failure event.
7. **Lock.** A changed user key (`profile.key`) or `securityStamp` means the password was changed or the keys rotated: the keys in memory no longer match the account, so the vault locks (cause `vault_key_changed` or `security_stamp_changed`), dropping every key and the credential map; in file mode Ferrowarden then unlocks again from the password file.

## Reserved custom fields

Ten custom field names are Ferrowarden's own. None is offered as a field: a placeholder cannot name them, and they are not in the credential listing. `ferrowarden_uris` and `ferrowarden_created_by` are matched by their exact lower-case name (a field spelled `Ferrowarden_URIs` is an ordinary field and binds nothing: no override); the other eight are matched trimmed and in any letter case. The code is the list: `is_reserved_field_name` in `src/vault/model.rs` and the field loop in `src/vault/native/cipher.rs`.

| Field | Value | Effect |
|---|---|---|
| `ferrowarden_uris` | URIs, comma- or newline-separated | The item's host bindings; overrides a login's URIs and gives secure notes a binding |
| `ferrowarden_approval` | `required` | A person has to approve use of the item ([approvals.md](approvals.md)). **Any other value, empty included, also means required**: a typo can only make the item stricter. Items whose value is not `required` are counted in the `vault_sync` event (`warnings.approval_field_invalid`) |
| `ferrowarden_created_by` | the name of an agent key | Written by Ferrowarden on an item it created ([managed-credentials.md](managed-credentials.md)): which key asked for it. A plain text field. Ferrowarden never reads it as a setting; it is reserved so that nobody names a field of their own that way |
| `ferrowarden_approval_max_minutes` | a whole number of minutes | The longest grant for the item, `0` to `approval.max_grant_minutes`; unreadable, out of range or given twice means `0`. See [approvals.md](approvals.md) |
| `ferrowarden_windows` | entries separated by `;` or a new line | When the item may be used, such as `Mon-Fri 02:00-05:00; Sat,Sun 00:00-06:00`, at most 16, in `approval.time_zone`. Outside them a request is refused `409` `outside_window` before anybody is asked. Unreadable or given twice means the item cannot be used. See [approvals.md](approvals.md#time-conditions) |
| `ferrowarden_redact` | a JSON object, `{"json_fields":["apiKey"],"patterns":["ghp_[A-Za-z0-9]{36}"]}` | Extra rules for **secrets Ferrowarden never knew**, such as an API key a service hands out, removed from the output of every request that uses the item: `json_fields` (member names: in a JSON body the value of every member of that name, at any depth and every duplicate, becomes `"[REDACTED]"`) and `patterns` (regular expressions: every match becomes `[REDACTED]`). They apply to a forward's response (body and headers, also when the item only captured the session the request sends) and to the stdout and stderr of every SSH run that uses the item (the target's key, the git key, the credentials of stdin and `env`), after exact-value scrubbing and the common patterns. At most 16 rules in all, each 1 to 256 characters; a pattern may not match the empty text. JSON, because a pattern may hold a semicolon, a comma or a new line. A field that is not that object, has no rule, has a bad rule, or is given twice means the item cannot be used (`403` `credential_redact_invalid`). See [api-reference.md](api-reference.md#post-v1forward) |
| `ferrowarden_rotate_days`, `ferrowarden_rotate_date` | a number of days, or a date | Rotation reminders ([managed-credentials.md](managed-credentials.md#rotation-reminders)) |
| `ferrowarden_rotation` | a JSON record, hidden | Written with `ferrowarden_next` by a rotation start (see [A person's change is never replaced](#editing-an-item-the-rotation)) |
| `ferrowarden_next` | the pending new password of a rotation | Written by Ferrowarden when a rotation starts, and removed when it is committed or aborted: a **hidden** field. It is reached only as `{{vault:NAME:next}}`, with the host binding, scope, approval rules and scrubbing of the item's password. Matched by name trimmed and in any letter case. More than one is a `vault_conflict`. See [editing an item](#editing-an-item-the-rotation) |

## The write path and the managed collection

Ferrowarden writes in two situations, both for an agent key and both after a human approved that one operation ([managed-credentials.md](managed-credentials.md)): it **creates a credential** (this section), and it **rotates** the password of one that is in the managed collection ([editing an item](#editing-an-item-the-rotation)). The code is small and kept apart (`src/vault/native/write.rs` and `rotate.rs`, with the encryption in `enc.rs`); nothing else in the backend writes, moves or deletes.

**Where.** `vault.managed.collection` names one organisation collection. On every unlock and sync Ferrowarden reads the account's `collections` from `/api/sync` (id, organisation, name, and the account's own `readOnly` and `hidePasswords` flags; each item's `collectionIds` are read too, to count the items in it) and decides whether the collection is **usable**: it exists, `readOnly` is `false`, `hidePasswords` is `false` (a flag the server did not send counts against it) and the organisation key is available. Names are decrypted with the organisation key; a name that matches more than one collection is an error (use the id). The request for a write takes its target from this evaluated state and from nothing the agent sent, so it cannot name another collection. When the collection is not usable, nothing is written: no fallback to another collection or to the personal vault.

**What is written.** A Login (type 1) with its **own 64-byte item key**, from the operating system's random generator. Every encrypted field uses the item key (name, username, password, each URI and its checksum, each custom field's name and value). The item key is wrapped (EncString type 2) under the **organisation key** of the collection's organisation. The URI checksum is `base64(SHA-256(uri))`, encrypted like the URI, as web vaults write it. The item has `notes: null`, `favorite: false`, `reprompt: 0`, no TOTP, `ferrowarden_created_by`, and `ferrowarden_approval` when asked. It is sent as `POST /api/ciphers/create` with `{ cipher, collectionIds: [<the managed collection>] }` and the session's bearer token. A rejected token (`401`) is retried once with a fresh login; a timeout or a server error is not retried, because it may have been applied.

**Encryption.** EncString type 2 is the only format Ferrowarden writes: a fresh random 16-byte IV for every value, AES-256-CBC with PKCS#7 padding, and HMAC-SHA256 over `iv || ciphertext` with the MAC key, written `2.<base64 iv>|<base64 ct>|<base64 mac>`. Keys are 64 bytes, wiped when dropped. Plaintext buffers are wiped too. The generated password is a `Zeroizing<String>` that moves into the encryption and is dropped there.

**How it is verified.**

- **Known answers.** The type 2 encryption reproduces, byte for byte, the vectors `testdata/vectors.json` holds for fixed keys and IVs (empty, ASCII, an exact multiple of the block size, one over, multi-byte UTF-8 and a long value), which were generated with Node's `crypto` module. Encrypting and decrypting round-trips for the same shapes.
- **The shape.** A unit test builds an item and decrypts every field back with the item key, the item key with the organisation key, and checks the URI checksums and that nothing readable is in the body. The mock-server tests check the request: the path, the one collection in `collectionIds`, the bearer token, the single retry.
- **Cross-reading.** The integration suite creates an item through Ferrowarden against a real Vaultwarden, then an **independent reader** (`docker/bw-read-item.js`: Node's `crypto` and `docker/bw-lib.js`, no Rust) logs in as the account, finds the item in `/api/sync`, decrypts it, and prints the username, the URIs, whether the checksums verify and the field names. The test gives it the value the target service received on stdin, and the reader says only whether the stored password is the same (a constant-time comparison); the password is never printed or hashed. This runs against both Vaultwarden versions in CI.
- **Provenance.** Written from the item format and the primitives, as the reading side is. No Bitwarden SDK crate is a dependency (`cargo tree` shows none). That no SDK or client code was copied is the maintainer's statement, which the repository cannot show: `docker/bw-seed.js`, a Node writer of the same format for the test stack, was read to understand the wire format, and the Rust was written independently.

**Trust.** The write path asks for one thing it did not need before: the Ferrowarden account has **edit rights on the managed collection** (an organisation owner or admin, or a member with "Can edit" on it). See [security.md](security.md#22-generated-credentials-and-the-managed-collection).

## Editing an item: the rotation

Rotating a password ([managed-credentials.md](managed-credentials.md#rotating-a-credential)) is the one time Ferrowarden **edits an item that already exists**, and it is the riskiest thing the write path does: the item may hold things Ferrowarden knows nothing about (notes a person wrote, a TOTP secret, passkeys, fields of a future version of Vaultwarden), and a careless write would silently erase them. So the edit is built as a **round-trip** that changes as little as possible. The code is `src/vault/native/rotate.rs` (the pure JSON edits, with their tests) and `NativeVault::rotate` (the calls).

**The sequence** for each of start, commit and abort:

1. Ferrowarden checks, from its own state, that the item is in the managed collection of the managed organisation. Nothing else is ever read or written.
2. It reads the item as the server holds it **now**: `GET /api/ciphers/{id}` (one item, bounded to 1 MiB, never logged).
3. It checks the item it just read (not only its cached copy): the organisation is the managed one, the managed collection is among its `collectionIds`, it is a login with a password.
4. It makes the new item as a `serde_json::Value` (below), and sends it with `PUT /api/ciphers/{id}`, naming the revision it read in `lastKnownRevisionDate`. A `401` is retried once with a fresh login; nothing else is retried, because a request that timed out may have been applied.

**The round-trip.** The item is read as JSON and **only the members named below are changed**; every other member, unknown ones included, is sent back as it came. Which members of the answer are sent back (checked against Vaultwarden 1.36.0 and 1.37.5, and recorded in `rotate.rs`):

| Member | In the `PUT` |
|---|---|
| `object`, `id`, `creationDate`, `revisionDate`, `deletedDate`, `archivedDate`, `attachments`, `collectionIds`, `edit`, `viewPassword`, `permissions`, `organizationUseTotp`, `data` | **dropped**: the server's own bookkeeping. `id` is in the URL, `revisionDate` becomes `lastKnownRevisionDate`, an edit does not change collections or attachments, and `data` is a legacy copy of the type's members |
| `encryptedFor` | **added**: the account's own id, as a create sends it. Vaultwarden 1.37 refuses a `PUT` without it (`missing field`), and a read does not return it |
| `type`, `name`, `notes`, `key`, `organizationId`, `folderId`, `favorite`, `reprompt`, `secureNote`, `card`, `identity`, `sshKey`, `login` (URIs and checksums, TOTP, passkeys, unknown members), `fields`, `passwordHistory` and anything else | **sent back as it was** (the same ciphertext), except what an operation changes |

The operations change exactly this, and a unit test compares the item before and after, member by member:

- **Start** appends two **hidden** (type 1) custom fields, encrypted with the item's key: `ferrowarden_next` (the new password) and `ferrowarden_rotation` (the rotation record, below). A stray record of an earlier rotation is dropped. Nothing else changes.
- **Commit**, in one `PUT`: `login.password` becomes the pending field's ciphertext **as it is** (it is the same key, so nothing is decrypted and encrypted again for it; before it is used it is checked to decrypt under the item's key, and the commit fails closed if it does not); the old `login.password` ciphertext goes to the **front** of `passwordHistory` as `{ "password": <old ciphertext>, "lastUsedDate": <now> }` (newest first; at most five entries are kept, the oldest is dropped, the way the Bitwarden clients keep it); `login.passwordRevisionDate` is set to now; both reserved fields are removed. It first checks the base (below).
- **Abort** removes both reserved fields and moves its ciphertext **as it is** to the front of `passwordHistory` (`{ "password": <pending ciphertext>, "lastUsedDate": <now> }`, newest first, at most five), so that nothing is ever lost from the vault: if the service had in fact already switched to the pending password, a person can recover it from the item's history. Nothing else changes.
- **A finish names its rotation.** A commit and an abort carry the rotation id (16 random bytes from the operating system's generator, base64url without padding, made at the start and stored in the rotation record; it is not derived from anything). The edit is made only if the record on the item just read has that id.

**The item's key** is its own key (`key`, unwrapped with the organisation key) if it has one, otherwise the organisation key. Fields Ferrowarden does not change keep their ciphertext; only the new values are encrypted.

**Never overwriting a person.** `lastKnownRevisionDate` is the item's `revisionDate` as it was read, so Vaultwarden refuses a write that finds the item changed since (a `400` whose message says the client copy is out of date; Ferrowarden recognises that message, reads it only for that phrase and never logs it, and treats a `409` the same way). That is `409 vault_conflict` to the agent. A person's edit of the notes, URIs or other fields **during** a rotation is not a conflict: every write is built from a fresh read, so those members are kept as the person left them.

**A person's change is never replaced, durably.** A start also writes a second reserved hidden field, `ferrowarden_rotation`, encrypted under the item's key like every field value. Its value is a small JSON object with exactly three members: `id` (the random rotation id), `from` (the **ciphertext text** of `login.password` at that moment, stored as it is) and `next` (the ciphertext text of the pending field, as it was written). Nothing is hashed: an encrypted copy of an encrypted value, as the item's password history already holds. A commit reads the record strictly and compares plain strings: its `id` must be the one named and the pending field must still be `next` (`409 rotation_mismatch` otherwise: another rotation, or a person replaced the pending value), and `login.password` must still be `from` (`409 vault_conflict`, "the password was changed after the rotation started", otherwise). Nothing is written in those cases and a person has to look. An abort checks only the `id` against the record, so it works whatever a person changed in the password or the pending value, and the pending value goes to the password history. It still needs an item it can edit: a login with master password re-prompt off, not archived or trashed, with a pending field and one readable record. Otherwise it is refused (`409` or `422`) and a person has to look at the item. A missing, repeated or unreadable record while `ferrowarden_next` exists, or a pending field without a record, is `409 vault_conflict` too; a record without a pending field is removed by the next start. The record lives on the item, so it survives a restart of Ferrowarden; nothing is kept in memory. A pending field or a record that is duplicated, empty or does not decrypt is never "fixed" by guessing: the answer asks for a person.

**What a failed write says.** Only a refused login (`401` or `403`, after the one retry with a fresh login) or a write that was never sent is `502 vault_write_failed`, "nothing was created or changed". **Every other answer that is not a clean success leaves the outcome unknown**: a timeout, a lost connection, a 5xx, a redirect, and any other 4xx (Vaultwarden can save a cipher and then fail on the folder update with a `400`): `502 vault_write_unknown`, "the write may have been applied" (and the cache is refreshed so the listing shows what is there). The recognised answers (the stale-copy and the missing-cipher messages) are conflicts, as above. A success status whose body cannot be read (cut off, not the expected JSON) **was applied** and is a success; the body is not read for anything.

**An item that is gone.** Vaultwarden answers a read or a write of a cipher that does not exist (deleted, or never there) with a `400` whose message is `Cipher doesn't exist` (checked on 1.36.0 and 1.37.5, for a hard-deleted item and for an id that never existed), not a `404`. Ferrowarden recognises that bounded body, read only for the phrase and never logged, and answers `409 vault_conflict` ("the item no longer exists"). Other `400`s stay refusals.

### Vaultwarden's one-second tolerance

Vaultwarden's `lastKnownRevisionDate` check has a tolerance: it refuses a write only when `(updated_at - lastKnownRevisionDate).num_seconds() > 1`, in whole seconds, so an edit made up to (not quite) two seconds after the revision Ferrowarden read would be accepted and silently overwritten. Ferrowarden closes this: after its fresh read (revision R), it writes only when the server read the item at least 3 s after R, because any edit made after that read has an `updated_at` more than two seconds after R and the server then refuses Ferrowarden's write (a `409 vault_conflict`). The earliest the server can have read the item is the `Date` header of its answer (one-second resolution) **less the whole round trip** of the request: the `Date` says when the server answered, not when it read. If that is at least 3 s past R, the write is made at once. Otherwise (the item changed in the last few seconds, or the header is missing or invalid) Ferrowarden waits 3 s and reads the item again: the same revision means the server read it at least 3 s after R and it writes; a changed revision starts over with every check on the new copy. After three reads of an item that keeps changing, the rotation ends with `vault_conflict` and nothing is written. A rotation of an item that was last edited moments ago therefore takes about three seconds longer. It also reads the item immediately before each write, writes only to the pending value the rotation id names, and a commit refuses when the password is not the one the rotation started from (the record above). Between the last read and the write Ferrowarden does no network call of its own: the login is done before the read and its token is used for both, and what runs between them is an in-memory lock that a sync holds only while it swaps its result in, the encryption of the new value (a start) and the building of the body. A login happens after the write only when the server refused the token, and then nothing was applied.

**An archived or trashed item** is refused (`409 vault_conflict`) on the fresh read: a `PUT` leaves out `archivedDate` and `deletedDate`, which the server takes as an instruction to restore the item.

**The reserved field.** `ferrowarden_next` and `ferrowarden_rotation` are matched by name, trimmed and in any letter case. Neither is ever offered as a `field:` placeholder or shown in the listing's fields; the pending value is read only through `{{vault:NAME:next}}`. An item that has more than one `ferrowarden_next` is a `vault_conflict`.

**How it is verified.** The edits are unit-tested on JSON fixtures with and without an item key: the exact set of members that differ before and after, unknown members and a person's notes kept, the history order and its cap of five (for a commit and for an abort), the record (written at a start with a random id, checked at a commit, only its id checked by an abort; a changed password, a replaced pending value, a missing, repeated, unknown-member or unreadable record), the password date, a pending value under the wrong key, empty or blank failing closed, a duplicated field, a finish naming another rotation. `NativeVault` is tested against a mock Vaultwarden that answers a stale `PUT` the way the real one does. In CI, against Vaultwarden 1.37.5 and 1.36.0, the integration suite rotates an item through Ferrowarden and the **independent reader** (`docker/bw-read-item.js`) decrypts the result with Node: the stored password is the new one, the old one is the newest entry of the history, the pending field is gone and the other members are as they were. In its editor mode the same script saves a change to the item's notes as a person would, between the start and the commit, to show that the commit is refused and the change is intact; the same for a replaced password and a replaced pending value.

**Trust.** The same as for creating: the account's edit rights on the managed collection. Rotating adds no permission, but it does make Ferrowarden able to *change* an item that was not created by it, which is why the item must be in the managed collection, why a person must have approved the start, and why a change by a person always wins.

## Fail closed, per item

An item is **left out** of the credential map, with a counted reason, if anything needed to read it cannot be read safely. It is never read with a weaker method.

| Reason code | Cause |
|---|---|
| `unsupported_encstring_type` | An EncString of a type outside the allow-list (below) |
| `malformed_encstring` | Bad layout, bad or non-canonical base64, wrong IV/MAC/ciphertext length |
| `mac_failure` | The MAC does not verify: altered data or the wrong key |
| `bad_key_length` | A per-item key that is not exactly 64 bytes |
| `missing_org_key` | The item belongs to an organisation whose key could not be unwrapped |
| `item_key_undecryptable` | The item's own key could not be unwrapped |
| `invalid_utf8` | Decrypted text that is not UTF-8 |
| `hidden_password` | The item's collection hides passwords from this account and `vault.allow_hidden_passwords` is off ([below](#hidden-passwords-collections-that-hide-them)) |
| `cards_disabled` | The item is a card and `vault.allow_cards` is off (the default). Nothing of it was read but its type ([below](#card-items)) |
| `card_unbound` | The item is a card with no `ferrowarden_uris` field: it has no URIs of its own, so nothing says where it may be sent |
| `decrypt_failure`, `missing_name`, `malformed_item` | Padding failure, no name, an unreadable structure |

One `vault_sync` event per sync carries the counts by reason and up to 20 item **ids** (random UUIDs: never names or values). A user key whose MAC fails is not an item problem: it is an unlock failure (`vault_unlock` with reason `unlock_failed`), because it means the wrong password or an altered key.

## Hidden passwords: collections that hide them

An organisation collection can be shared with a member as **"Hide passwords"**: the member can use the item but is not meant to see its password. Vaultwarden then marks the item `viewPassword: false` in that member's sync. Ferrowarden holds the account's keys and would hand the password to an agent, which the collection's owner chose to keep from this account. So the default is to refuse:

- An item with `viewPassword: false` is **left out** (reason `hidden_password` in the `vault_sync` event, with the count and the item ids, never a name or a value; also counted in `ferrowarden_vault_excluded_items`). It is not listed by `/v1/credentials`, the MCP server or the policy preview, and a placeholder naming it fails like an unknown item. Only an explicit `false` counts: an item without the field (an older server) is not affected.
- **`vault.allow_hidden_passwords = true`** (`FERROWARDEN_VAULT__ALLOW_HIDDEN_PASSWORDS`, default `false`) is the opt-in for operators who want the account's agents to use such items anyway. Ferrowarden logs a warning at startup, and the `startup` event records `vault_allow_hidden_passwords`. The opt-in is covered end to end, not only by unit tests: the test stack runs a third instance with it on (`ferrowarden-hidden`), and the integration suite checks on both Vaultwarden versions that the seeded item is listed with its placeholders, that its values substitute through `/v1/forward`, that the `startup` event and the container log carry the opt-in, and that `ferrowarden_vault_excluded_items` and the `vault_sync` event no longer count the item (the default instance still does).

## Card items

Cards are off by default. With `vault.allow_cards` off, a card item is counted under `cards_disabled` and left out: its name and values are never decrypted. With it on (startup only: changing it means a restart) a card is read like any other item, one value at a time, and offered **only if it is bound** with a `ferrowarden_uris` field (a card has no URIs of its own; an unbound card is counted under `card_unbound`, and a `login` member that a server might send for a card is not read). A card in a collection that hides passwords follows `vault.allow_hidden_passwords` like any item.

| Placeholder | Value |
|---|---|
| `{{vault:NAME:number}}` | card number |
| `{{vault:NAME:code}}` | security code |
| `{{vault:NAME:exp_month}}`, `{{vault:NAME:exp_year}}` | expiry |
| `{{vault:NAME:cardholder}}` | cardholder name |
| `{{vault:NAME:brand}}` | brand |
| `{{vault:NAME:notes}}`, `{{vault:NAME:field:X}}` | notes and custom fields, as on any item |

`{{vault:NAME}}` (the password selector) is not valid for a card, and neither are `:username`, `:totp` and `:next`. The listing shows a card with `type: "card"`, its placeholders, its bindings and `approval: "every_use"`, and never a value, not even the last four digits. Every use needs a person's approval of that exact request: [approvals.md](approvals.md#cards-every-use).

## Supported formats

| EncString type | Algorithm | Accepted |
|---|---|---|
| 2 | AES-256-CBC with PKCS#7, HMAC-SHA256 MAC (checked, in constant time, **before** decrypting) | yes: every value and key encrypted with a symmetric key |
| 3 | RSA-OAEP, SHA-256 | yes, for RSA-encrypted keys only |
| 4 | RSA-OAEP, SHA-1 | yes, for RSA-encrypted keys only (what clients write for organisation keys) |
| 0 | AES-256-CBC, no MAC | **never**: unauthenticated |
| 1, 5, 6 | removed or deprecated | refused |
| 7 and newer | COSE (XChaCha20-Poly1305, "V2" accounts) | refused (not implemented) |

The type number decides the algorithm; nothing is guessed from the shape of the data. Keys must be exactly 64 bytes (32 for AES, 32 for HMAC): a 32-byte legacy key is refused. The RSA key must be PKCS#8, 2048 to 4096 bits.

| Item type | Offered | Notes |
|---|---|---|
| Login (1) | yes | username, password, TOTP, notes, custom fields |
| Secure note (2) | yes | notes, custom fields, bindings through `ferrowarden_uris` |
| Card (3) | only with `vault.allow_cards` and a `ferrowarden_uris` binding | number, code, expiry, cardholder, brand, notes, custom fields; [every use needs approval](approvals.md#cards-every-use) |
| SSH key (5) | yes, **for the SSH client only** | the private key (OpenSSH format), the public key and the fingerprint are ciphertext in `sshKey`. See [SSH key items](#ssh-key-items). Never a `{{vault:...}}` placeholder |
| Identity (4) | no | parsed enough to know they exist |
| In the trash (`deletedDate`) | no | |
| Archived (`archivedDate`) | no | |
| Organisation items, with or without a per-item key | yes | except items whose collection hides passwords from the account (`viewPassword = false`): left out unless `vault.allow_hidden_passwords` is on, see below |

**Format drift.** A client format Ferrowarden does not know is not guessed at: the affected items are excluded and counted in the `vault_sync` event, so a newer client writing a new format shows up as a number to investigate rather than as a silent failure or a weaker decryption. Every other item keeps working.

TOTP: RFC 6238 with SHA-1, SHA-256 or SHA-512; `otpauth://` URIs (`algorithm`, `digits` 1 to 10, `period` above 0), bare base32 secrets (case-insensitive; spaces and `=` ignored) and `steam://`. A specification that cannot produce a code behaves like a missing TOTP (the placeholder fails with "not found").

## How formats are verified

The native backend implements the protocol itself, so nothing else vouches for what it reads. Four checks stand in for an independent reference implementation:

- **Known-answer vectors.** `src/vault/native/testdata/vectors.json` holds vectors for the key hierarchy and EncStrings, generated independently with Node's `crypto` module (`tests/native-vectors/gen.js`), and the unit tests check the Rust code against them. TOTP is checked against the RFC 6238 test vectors.
- **A vault written by a real web vault.** `src/vault/native/testdata/webvault/` is a capture from the web vault bundled with Vaultwarden, covering formats our own seeder does not write (see [below](#a-vault-written-by-the-web-vault)). **Recapture it on each Vaultwarden minor release**: create a throwaway account in the web vault that release bundles, add one of each item type, and save the prelogin, token and sync responses (the capture steps are in the [README](../src/vault/native/testdata/README.md)). If the new release writes something Ferrowarden does not read, the unit test that unlocks the capture fails by item name.
- **Fail-closed exclusion counts.** An item Ferrowarden cannot read safely is left out and counted per reason ([above](#fail-closed-per-item)), never read with a weaker method, so a format that drifts shows up as a number in the `vault_sync` event and in `ferrowarden_vault_excluded_items`, not as a wrong value.
- **Two Vaultwarden versions in CI.** The whole integration suite runs against the current release and the previous minor ([below](#tested-vaultwarden-versions)), with a PBKDF2 and an Argon2id account.

The integration suite also checks the seeded fixture vault end to end. The fixtures (`tests/seed/credentials.json`, written by `docker/bw-seed.js` with Node's `crypto`) cover per-item keys, an organisation with a collection, organisation items with and without per-item keys, card/identity/SSH items, a custom-field mix of every kind, URI match types, TOTP in all three shapes (SHA-256 with 8 digits and a 60 second period, Steam, a bare secret with spaces), and edge cases: a whitespace-only password, an empty-string username, an item without URIs, Unicode and very long values, and an archived item. Two tests compare Ferrowarden with what the fixture files define, with no second implementation involved:

1. `GET /v1/credentials?detail=true` matches the seed data: names, kinds, placeholders, bindings and unavailable reasons.
2. **Every** placeholder the listing offers, forwarded to the mock API, delivers exactly the seeded value (a TOTP placeholder, the code for the seeded secret), and a set of deliberately bad placeholders fails the way it should. Values are compared in memory and never printed; a mismatch is reported by placeholder label only.

The fixture vault also has the **hidden-password** case: `docker/bw-seed-hidden.js` registers a second account that owns a second organisation, and shares one item (`tests/seed/hidden.json`) with the test account as an ordinary member whose collection has "Hide passwords" (owners and admins always see passwords, so the test account cannot be the owner). The suite asserts that the item is left out, counted in the metric and the sync event, and that its password is never released.

## Tested Vaultwarden versions

The native backend implements the protocol itself, so the Vaultwarden release matters. CI runs the whole stack (the integration suite, the MCP suite and the secret gate) against **two** releases ([cicd.md](cicd.md#vaultwarden-versions-in-ci)):

| Vaultwarden | Test account KDF |
|---|---|
| 1.37.5 (current) | PBKDF2-SHA256, 600 000 iterations |
| 1.36.0 (previous minor) | Argon2id, 64 MiB, 3 iterations, parallelism 4 |

The statement of support is: the current and the previous minor release. A newer Vaultwarden that changes the formats is first run against the stack, and the web-vault capture is recaptured.

## SSH key items

A Bitwarden SSH key item (type 5) holds an OpenSSH private key for the SSH client of v0.5.0 (docs/design/ssh-v0.5.0.md). `POST /v1/ssh/exec` reads the key for a run, after the approval gate.

- **Where the key is.** The sync carries `sshKey.privateKey`, `sshKey.publicKey` and `sshKey.keyFingerprint` as EncStrings. Like a card's values, the private key is decrypted only when something reads it (`src/vault/ssh_key.rs`), into a wiped string, parsed with the `ssh-key` crate and dropped when the SSH client is done with it. The sync decrypts nothing of it. Ferrowarden reads the keys of the formats Ferrowarden's SSH client can use (Ed25519, ECDSA, RSA, `ssh-mldsa87-p384` and `ssh-mldsa44-ed25519`) when they are in OpenSSH format, which is what Bitwarden clients store. The web vault's own key (Ed25519, in `testdata/webvault`) is read in a test.
- **What is refused, with an error that names the item.** A key with a passphrase (Ferrowarden holds no passphrases: store the key without one), text that is not an OpenSSH private key, and a stored public key that is not the private key's (the comment is ignored). `keyFingerprint` is not read.
- **Read and write keys.** The item's custom fields `ferrowarden_approval` and `ferrowarden_approval_max_minutes` mean what they mean on any item ([approvals.md](approvals.md), [read-write-credentials.md](read-write-credentials.md)): an item with `ferrowarden_approval` is a write key, one without is a read key. The SSH client plans on that classification from the credential map, before it reads the key; the read then takes the classification from the item as it is fetched with the key, and refuses (the caller lists and plans again) if it differs from the plan, so a map older than a sync cannot hide a new approval requirement. Approval itself still applies to each use of the key. Master password re-prompt makes the item unavailable.
- **Never a value an agent or an HTTP request can reach.** The agent's detailed listing shows the item with `type: "ssh_key"` and `unavailable`, with no placeholder, field or host. A request that names it in a placeholder, in any selector (the password, notes or a custom field), is refused with `403` before any value is read, and the native backend refuses to read its notes or custom fields at all. It is never rotated and never offered to a session. The key is not in any event or log line, and it is not scrubbed from responses because it never reaches a request.

## A vault written by the web vault

The fixtures above are written by our own seeder, so a format that only real clients write would not show up in them. `src/vault/native/testdata/webvault/` closes that gap: a throwaway account created **by hand in the web vault bundled with Vaultwarden 1.37.5**, with Argon2id (32 MiB, 6 iterations, parallelism 4), a login with TOTP and a custom field of every kind (text, hidden, checkbox, linked), an otpauth TOTP, a login bound elsewhere, a secure note bound through `ferrowarden_uris`, a card, an identity, an SSH key, an organisation with a collection holding a login and a note, a trashed item and an archived item. The token and `/api/sync` responses are kept verbatim (ciphertext only), and the expected values were read from the same account when it was captured (with the Bitwarden CLI 2026.11.0, run once by hand: no CLI is part of Ferrowarden or its CI). A unit test unlocks the capture with the native backend and checks every name, binding and value against that reference, and that cards, identities, SSH keys, trashed and archived items are not offered.

What the capture showed:

- Only EncString types 2 (items) and 4 (the organisation key). No type 7 (COSE) and no V2 key material. A second test fails by name if a future capture brings either.
- **Every** item has a per-item key, including organisation items.
- An emptied notes field is stored as `""`; Ferrowarden treats an empty value as absent (nothing to substitute).

`testdata/webvault-hidden/` is the same organisation seen by a second account that is an ordinary member of the collection with **"Hide passwords"**. Vaultwarden marks the items `viewPassword: false` but **still sends the password's ciphertext**: hiding is enforced by clients only, which is why the native backend refuses these items itself by default. Tests check that both items are left out by default (no value of any kind is released) and are usable, with the owner's values, when `vault.allow_hidden_passwords` is on.

Changing the KDF from the bundled web vault (Settings, Security, Keys) left two test accounts unable to sign in with their password afterwards; avoid doing that on a Vaultwarden 1.37.5 account you depend on until the cause is known.

## Provenance and licence

Ferrowarden is licensed under FSL-1.1-ALv2. The native backend is **implemented from the observed wire format** (what Vaultwarden sends and accepts) **and the published descriptions of the algorithms** (AES-CBC, HMAC, HKDF RFC 5869, RSA-OAEP, TOTP RFC 6238). It uses **no Bitwarden SDK crate** (check `Cargo.toml` or `cargo tree`) and, by the maintainer's statement, no code ported from one: those are GPL-3.0 or under the Bitwarden SDK License, which is not compatible with Ferrowarden's licence. The known-answer test vectors were generated for this project with Node's `crypto` module (`tests/native-vectors/gen.js`), not taken from the SDK's tests. The cryptography uses RustCrypto crates, which declare MIT OR Apache-2.0 (check with `cargo metadata`):

| Crate | Use |
|---|---|
| `aes` 0.9, `cbc` 0.2 | AES-256-CBC |
| `hmac` 0.13, `sha2` 0.11, `sha1` 0.11 | MAC, HKDF, OAEP, TOTP |
| `hkdf` 0.13 | HKDF-Expand |
| `pbkdf2` 0.13, `argon2` 0.6 | The master key (PBKDF2-HMAC-SHA-256 or Argon2id, as the account's KDF says) |
| `rsa` 0.10 | RSA-OAEP (0.10 or later: earlier releases carry RUSTSEC-2023-0071, the Marvin timing side channel, according to the RustSec database; `cargo audit` checks the locked version) |
| `libc` 0.2 (Linux) | `PR_SET_DUMPABLE`, `RLIMIT_CORE` |

All are pure Rust (except the two `libc` calls) and build for the static musl image. See [security.md](security.md) for the security trade-offs of this backend.
