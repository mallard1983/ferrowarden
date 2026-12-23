# Cryptography

Every cryptographic operation Ferrowarden performs or relies on, in one place: what it protects, the algorithm and its parameters, the crate that does it (its version is in [Versions](#versions), the one place on this page that gives versions, checked against `Cargo.lock` by a test), where the key comes from and lives, and the source file. Nothing here is a design claim beyond what the code does; where a property depends on a library, the library is named.

Ferrowarden uses primitives from established crates (the RustCrypto family, `aws-lc-rs`, `rustls`). It implements no cipher, hash function, signature or key exchange itself. It does put them together itself in these places, each from a published description:

- the Bitwarden client formats (the `EncString` text form and the key hierarchy); no Bitwarden SDK code is used;
- the age file format for the [audit archive](#the-audit-journal-and-its-archive), with its post-quantum hybrid recipient (HPKE, and the X-Wing way of combining ML-KEM-768 and X25519), because the Rust `age` crate has no such recipient;
- AWS Signature Version 4, for the requests to the archive's store;
- TOTP codes (RFC 6238).

And these formats are its own: the audit journal's hash chain, the tickets for the root helpers on SSH targets, the tagged hashes and the fingerprints. No independent audit of any of this code has been published ([security.md](security.md)).

## Contents

- [At a glance](#at-a-glance)
- [Vaultwarden vault decryption](#vaultwarden-vault-decryption)
- [Writing items (managed credentials)](#writing-items-managed-credentials)
- [The KV backend](#the-kv-backend)
- [Agent keys and the admin key](#agent-keys-and-the-admin-key)
- [The admin UI: sessions, sign-in and local accounts](#the-admin-ui-sessions-sign-in-and-local-accounts)
- [One-time codes: approvers and TOTP fields](#one-time-codes-approvers-and-totp-fields)
- [Other tokens, ids and fingerprints](#other-tokens-ids-and-fingerprints)
- [The audit journal and its archive](#the-audit-journal-and-its-archive)
- [Hashes: SHA-384 and the algorithm tag](#hashes-sha-384-and-the-algorithm-tag)
- [TLS](#tls)
- [The internal CA](#the-internal-ca)
- [CNSA status and the mitigation plan](#cnsa-status-and-the-mitigation-plan)
- [Release integrity](#release-integrity)
- [Randomness](#randomness)
- [Constant-time comparisons](#constant-time-comparisons)
- [Wiping memory](#wiping-memory)
- [What is not encrypted](#what-is-not-encrypted)
- [Versions](#versions)

## At a glance

**Role** is what the operation does: key establishment, signature, certificate, symmetric (encryption), MAC, hash, KDF (a key or hash derived from a password or another key) or random. **CNSA status** is checked against the NSA's Commercial National Security Algorithm Suite ([what the statuses mean](#cnsa-status-and-the-mitigation-plan)): **CNSA 2.0**, **CNSA 1.0**, **not approved**, or **not applicable** (no algorithm the suites cover). **Path forward** is what would change it, or "none needed".

| Operation | Protects | Algorithm and parameters | Key source and where it lives | File | Role | CNSA status | Path forward |
|---|---|---|---|---|---|---|---|
| Master key derivation | The vault: turns the master password into a key | PBKDF2-HMAC-SHA-256 (5 000 to 2 000 000 iterations) or Argon2id v1.3 (16 to 1024 MiB, 2 to 10 passes, 1 to 16 lanes), 32-byte output; parameters from the server, bounded before use | The master password, read from the password file (file mode) or `POST /v1/unlock` (manual mode); the salt is the account email | `src/ui/crypto.rs` | KDF | Not approved (SHA-256; Argon2id is in neither suite) | Bitwarden's format: [mitigation plan](#bitwardens-vault-format). The KV backend has no master key |
| Key stretching | The master key becomes a 64-byte key | HKDF-Expand (SHA-256), the master key as the PRK, info `enc` and `mac`, 32 bytes each | The master key; in memory for the duration of the unlock | `src/vault/native/keys.rs` | KDF | Not approved (SHA-256) | [Bitwarden's vault format](#bitwardens-vault-format) |
| Symmetric decryption (`EncString` type 2) | The user key, organisation keys, per-item keys and every field of every item | AES-256-CBC with PKCS#7 padding, and HMAC-SHA-256 over `iv \|\| ciphertext`, verified first and in constant time | The 64-byte key (32 AES + 32 HMAC) in a wiped buffer: the user key from the stretched master key, an organisation key from RSA, an item key from its wrapping key | `src/vault/native/enc.rs` | Symmetric, MAC | Not approved: AES-256 is in both suites, HMAC-SHA-256 is in neither | [Bitwarden's vault format](#bitwardens-vault-format) |
| RSA unwrap (`EncString` type 3 and 4) | Organisation keys | RSA-OAEP with SHA-256 (type 3) or SHA-1 (type 4); the private key is 2048 to 4096 bits, PKCS#8 | The account's RSA private key, itself an `EncString` under the user key; in memory while unlocked | `src/vault/native/enc.rs`, `keys.rs` | Key establishment | Not approved (RSA is CNSA 1.0 only at 3072 bits or more, and in no case CNSA 2.0) | [Bitwarden's vault format](#bitwardens-vault-format): the one item here a quantum computer would break |
| Login hash (admin UI sign-in only) | Proves the master password to Vaultwarden without sending it | Base64 of PBKDF2-HMAC-SHA-256(master key, password, 1 iteration) | Derived per sign-in and wiped | `src/ui/crypto.rs` | KDF | Not approved (SHA-256) | Vaultwarden's sign-in protocol: [Bitwarden's vault format](#bitwardens-vault-format) |
| Encrypting an item (managed credentials) | New and changed vault items | `EncString` type 2 with a fresh random IV; a per-item key of 64 random bytes, itself wrapped under the organisation key | The OS random generator | `src/vault/native/enc.rs`, `write.rs` | Symmetric, MAC | Not approved (as type 2 above) | [Bitwarden's vault format](#bitwardens-vault-format) |
| Generated passwords | A password an agent asked for | Uniform choice from the character set, rejecting bytes that would bias it | The OS random generator | `src/generate.rs` | Random | Not applicable (no algorithm the suites cover) | None needed |
| KV backend | The connection to OpenBao or HashiCorp Vault | TLS (the `vault` [crypto profile](#tls)) and the store's own tokens. No cryptography of Ferrowarden's on values | AppRole or token files | `src/vault/kv/` | Key establishment, signature | Key exchange set by the `vault` profile: CNSA 2.0 under `cnsa2`, CNSA 1.0 under `cnsa1`, not approved under `compatible`. Authentication is the store's certificate: CNSA 2.0 only with ML-DSA-87 | [The KV store's TLS](#the-kv-stores-tls) |
| Agent key token | Authenticating an agent | 48 characters from 62 (about 285.8 bits), stored as a SHA-384 hash tagged `sha384:` (SHA-256 for a key made by 0.3.x or earlier) | `rand::rng()` | `src/api/key_service.rs`, `src/keys.rs` | Random, hash | CNSA 2.0 (SHA-384); a key made by 0.3.x or earlier keeps its SHA-256 hash: not approved | Replace the keys made before 0.4.0; startup logs how many there are |
| Admin key | Authenticating the operator's API calls | At least 32 characters, compared as SHA-384 digests in constant time | Environment or secret file, in memory | `src/state.rs`, `src/config/mod.rs` | Hash | CNSA 2.0 (SHA-384) | None needed |
| Admin UI sessions and CSRF tokens | The operator's browser session | 32 random bytes each, base64url; only the SHA-384 digest of a session id is kept | The OS random generator | `src/ui/session.rs` | Random, hash | CNSA 2.0 (SHA-384) | None needed |
| Local UI accounts | An account of the admin UI that is not a vault account | Argon2id v1.3, m = 64 MiB, t = 3, p = 1, 16-byte random salt, 32-byte output; plus a TOTP second factor | The account's password; the TOTP secret in `ui_accounts.json` | `src/ui/local_accounts.rs` | KDF, MAC | Not applicable for the password hash (password hashing is outside both suites); its TOTP is not approved | [TOTP](#totp) |
| Approvers' codes | A person's approval by code | TOTP (RFC 6238): HMAC-SHA-1, 6 digits, 30-second step, the step before, the current one and the one after accepted, each code once; 160-bit secret | The OS random generator; the secret in `approvers.json` | `src/approvers.rs`, `src/vault/totp.rs` | MAC | Not approved (HMAC-SHA-1) | [TOTP](#totp) |
| Notification link forms | The form behind an approval link | HMAC-SHA-384 over a fixed label, the approval id and an expiry (15 minutes) | A 48-byte key made at start; in memory | `src/ui/link_pages.rs` | MAC | CNSA 2.0 (HMAC-SHA-384) | None needed |
| Metrics token | The metrics listener | SHA-384 digest of the token; digests compared in constant time | Environment or secret file | `src/metrics/server.rs`, `src/config/mod.rs` | Hash | CNSA 2.0 (SHA-384) | None needed |
| KV secret ids in events | Names of excluded KV secrets | First 8 bytes of HMAC-SHA-384(name, NUL, the metadata's `created_time`) under a 32-byte instance key (of the name alone when the metadata was not read) | `kv_id_key` beside the key file | `src/vault/kv/map.rs` | MAC | CNSA 2.0 (HMAC-SHA-384) | None needed |
| Vault item TOTP | A TOTP code an agent may ask for | HMAC-SHA-1, -256 or -512; 1 to 10 digits; any period; or Steam's variant | The item's TOTP field, decrypted for the request | `src/vault/totp.rs` | MAC | Not approved, except HMAC-SHA-512: CNSA 2.0. The item's issuer chooses | [TOTP](#totp) |
| TLS | All connections | rustls with `aws-lc-rs`; a crypto profile per connection class (`compatible`, `cnsa1`, `cnsa2`); post-quantum hybrid key exchange (X25519MLKEM768) preferred by default; the listeners speak TLS 1.3 only | Certificates and trust as the [TLS section](#tls) lists | `src/tls.rs` | Key establishment, symmetric, signature | Key exchange and encryption, set per connection class: CNSA 2.0 under `cnsa2`, CNSA 1.0 under `cnsa1`, not approved under `compatible`, the default (X25519MLKEM768 is ML-KEM-768, and CNSA 2.0 asks for ML-KEM-1024). Authentication is the peer's certificate, which no profile restricts: CNSA 2.0 only with ML-DSA-87, CNSA 1.0 with ECDSA P-384 or RSA of 3072 bits or more, not approved otherwise | Set `cnsa2` for each class whose peers support it, and use ML-DSA-87 certificates where the clients accept them (the internal CA can make them; the listeners' certificate is the operator's) |
| Internal CA | The Vaultwarden connection | ECDSA P-384 with SHA-384 (default) or ML-DSA-87, set by `PKI_ALGORITHM`; CA 10 years, leaf up to 825 days | Generated by `ferrowarden internal-certs` | `src/pki/mod.rs` | Certificate, signature | CNSA 1.0 (ECDSA P-384, the default) or CNSA 2.0 (ML-DSA-87) | ML-DSA-87 becomes the default under the conditions in [Why ML-DSA-87 is not the default](#why-ml-dsa-87-is-not-the-default) |
| Approval and policy fingerprints | Binding an approval to one request or policy | SHA-384 over a canonical JSON text | Nothing secret | `src/card_use.rs`, `create.rs`, `rotate.rs`, `policy.rs` | Hash | CNSA 2.0 (SHA-384) | None needed |
| SSH connections | Commands and files on the operator's hosts (`POST /v1/ssh/exec`, `POST /v1/ssh/write-file`) | russh: key exchange, host key and cipher lists set by the `ssh` [crypto profile](#the-ssh-client) (`compatible` prefers the `mlkem768x25519-sha256` hybrid; `cnsa1` is RFC 9212 on P-384; `cnsa2` is `mlkem1024nistp384-sha384` with `ssh-mldsa87-p384` host keys); AEAD ciphers only; host keys pinned, never trusted on first use | The target's SSH key item, fetched from the vault for the run; the pinned host keys in the target | `src/ssh/` | Key establishment, symmetric, signature | CNSA 1.0 under `cnsa1`; under `cnsa2`, CNSA 2.0 algorithms in a hybrid with P-384, not the draft pure profile; not approved under `compatible` | [The SSH client](#the-ssh-client) |
| Host tickets | What lets `ferrowarden-install` write one file, `ferrowarden-compose` change one project, and `ferrowarden-read` run one read, on a host | ML-DSA-87 signature over a versioned ticket that names the target and binds the content, or the protected list, by its SHA-384; each ticket expires within minutes. The three kinds differ in magic and signing context, so none can stand in for another | The install key (`ssh.install_key_file`, by default `install_key.pk8` beside the key file); a host holds only its public half, `install.pub` | `src/ssh/ticket.rs`, `src/ssh/compose_ticket.rs`, `src/ssh/read_ticket.rs`, `src/ssh/install_key.rs` | Signature, hash | CNSA 2.0 (ML-DSA-87, SHA-384) | None needed |
| Audit journal chain | The journal's records against a change, a gap or a cut that isn't at the end | SHA-384 of each line, stored in the next one (`prev`). No key: somebody who can write the files can make a new chain | Nothing secret | `src/journal.rs`, checked by `src/archive/review.rs` | Hash | CNSA 2.0 (SHA-384) | None needed |
| Audit archive encryption | The journal segments in the archive's store | age v1 to one or more `mlkem768x25519` recipients: ML-KEM-768 and X25519 combined with SHA3-256 (X-Wing), HPKE with HKDF-SHA-256 and ChaCha20-Poly1305; the payload in 64 KiB chunks under ChaCha20-Poly1305, the header under HMAC-SHA-256 | A new 16-byte file key for each segment, from `aws-lc-rs`'s random generator. The recipients' public keys are in `audit.s3.recipients_file`; the identity is never on the Ferrowarden host | `src/archive/age.rs` | Key establishment, symmetric, MAC, KDF | Not approved (ML-KEM-768, X25519, ChaCha20-Poly1305, SHA-256) | [The audit archive](#the-audit-archive) |
| Audit archive requests | The requests to the archive's store | AWS Signature Version 4: HMAC-SHA-256 over the request and the body's SHA-256, which the store checks too; over TLS | The store's secret access key, from the environment or a secret file, in memory | `src/archive/s3.rs` | MAC, hash | Not approved (SHA-256) | [The audit archive](#the-audit-archive) |
| Release integrity | A release you download | Signed tag (SSH), SHA-256 sums, build provenance, an SBOM | The maintainer's signing key | [verifying-releases.md](verifying-releases.md) | Signature, hash | Not approved (an Ed25519 tag signature, SHA-256 sums, a Sigstore ECDSA signature) | [Release signing](#release-signing) |

## Vaultwarden vault decryption

With the native backend ([native-vault.md](native-vault.md)) Ferrowarden logs in with the account's API key (an OAuth `client_credentials` request, `scope=api`), reads the account's KDF settings (from the login answer) and encrypted key material from Vaultwarden, and derives the vault keys itself. The chain, in the order the code does it:

1. **Master key.** The account email is trimmed and lower-cased and used as the salt. With **PBKDF2**: PBKDF2-HMAC-SHA-256 over the password and that salt, with the account's iteration count, 32 bytes out (crates `pbkdf2`, `hmac`, `sha2`). With **Argon2id**: the salt is the SHA-256 of the lower-cased email (Argon2 wants at least 8 bytes), version 0x13, the account's memory (MiB, converted to KiB), iterations and lanes, 32 bytes out (`argon2`). The server chooses these numbers, so each is bounded before any work is done: PBKDF2 5 000 to 2 000 000 iterations; Argon2id 16 to 1024 MiB, 2 to 10 iterations, 1 to 16 lanes. A value outside refuses the unlock (`src/ui/crypto.rs`). Every intermediate is in a `Zeroizing` buffer.
2. **Stretching.** HKDF-Expand with SHA-256 and the master key as the pseudo-random key (`hkdf`), once with the info `enc` and once with `mac`, 32 bytes each: a 64-byte key (`src/vault/native/keys.rs`).
3. **The user key.** The account's encrypted user key (an `EncString`) is decrypted with the stretched key. A wrong password fails the MAC and is reported as a wrong password or a failed integrity check.
4. **Item fields.** Each field of each item is an `EncString` under the user key, or under the organisation key for an organisation item, or under the item's own key when the item has one (that key is an `EncString` under the user or organisation key).
5. **Organisation keys.** The account's RSA private key (PKCS#8 DER, 2048 to 4096 bits) is an `EncString` under the user key. Each organisation key is an RSA-OAEP ciphertext under the matching public key, decrypted with `rsa` (hash SHA-256 for type 3, SHA-1 for type 4; `sha2`, `sha1`). Only the account's own organisation-key ciphertexts are decrypted ([security.md](security.md#18-the-native-vault-backend) covers why that matters for the RSA advisory).

**The `EncString` rules** (`src/vault/native/enc.rs`):

- Only type 2 (symmetric), 3 and 4 (RSA) are accepted, by an allow-list, before the payload is read. Type 0 (AES-CBC with no MAC), 1, 5, 6, 7 and every other number are refused. There is no symmetric decrypt path without a MAC. (Types 3 and 4 are RSA-OAEP, which has no MAC: OAEP's own padding check is what rejects a tampered ciphertext, and only organisation keys are decrypted that way.)
- Type 2 is `2.<iv>|<ciphertext>|<mac>` in standard padded base64 (trailing bits must be zero). The IV is 16 bytes, the MAC 32, the ciphertext a non-empty multiple of 16.
- The MAC is HMAC-SHA-256 (`hmac`) over the IV and the ciphertext, checked with `verify_slice` (constant time) **before** the cipher sees the ciphertext. Then AES-256-CBC (`aes`, `cbc`) with PKCS#7 padding, in a wiped buffer.
- A symmetric key must be exactly 64 bytes; an RSA key must be 2048 to 4096 bits. An `EncString` is at most 256 KiB.
- An item that cannot be read under these rules is left out and counted, never read with something weaker.

**Where the keys live:** in memory only, in `Zeroizing` buffers, while the vault is unlocked: the user key, the organisation keys and the RSA key. They are never written to disk and never sent anywhere. The vault is held as ciphertext and a value is decrypted for one request ([data-inventory.md](data-inventory.md#held-only-in-memory)). V2 accounts (COSE `EncString`, type 7) are not supported and their items are refused.

**The admin UI sign-in** (not the unlock) uses the same derivation to compute the **login hash**, `base64(PBKDF2-HMAC-SHA-256(master key, password, 1))`, which is what a Bitwarden client sends to prove the password. Vaultwarden verifies it; the master key itself is never used to decrypt in that path, and the response (tokens, encrypted keys) is dropped unread ([security.md](security.md#16-the-admin-web-ui)).

## Writing items (managed credentials)

When an agent is allowed to create or rotate a credential ([managed-credentials.md](managed-credentials.md)), Ferrowarden writes items in the format clients write (`src/vault/native/write.rs`, `enc.rs`):

- The password is generated by Ferrowarden from the OS random generator, by rejection sampling over the chosen character set, so no character is likelier than another (`src/generate.rs`).
- A new item gets its own 64 random bytes as an item key. Every field of the item is `EncString` type 2 under it, each with a new random 16-byte IV, and the item key is itself an `EncString` type 2 under the organisation key.
- Each URI's checksum is the base64 of its SHA-256, encrypted like the URI.
- The write path is checked against vectors from Node's `crypto` and a second, independent reader in CI ([native-vault.md](native-vault.md#the-write-path-and-the-managed-collection)).

## The KV backend

With `vault.backend = "kv"` ([kv-backend.md](kv-backend.md)) Ferrowarden has **no cryptography of its own on the secrets**. The store holds them; Ferrowarden reads a value over TLS when a request uses it and holds it in a wiped buffer. What it does:

- **TLS** to the store: `https://` only, `reqwest` with rustls and `aws-lc-rs`, under the `vault` profile; if `vault.kv.ca_file` is set it is the only trust anchor, otherwise the built-in public roots apply. No proxy, no redirect.
- **A token** from an AppRole login or a file, renewed at two thirds of its lease; the role id, secret id and token are read from files into wiped buffers and are never logged. The sign-in of an admin UI user through the store revokes the token it received at once.
- **Instance key**: 32 random bytes in `kv_id_key`, used to make the `kv_` ids in `vault_sync` events: HMAC-SHA-384 of the secret's name and the time the secret was made (the name alone for what is left out before its metadata is read), first 8 bytes in hex. It is so that a reader of the event log cannot confirm a guessed name by hashing it.

The store's own encryption at rest is the store's.

## Agent keys and the admin key

**Agent key tokens.** A token is 48 characters, each picked uniformly from the 62 letters and digits with the `rand` crate's thread-local generator (`rand::rng()`: ChaCha12 from `chacha20`, seeded from the operating system and reseeded from it periodically), which is a cryptographic generator: about 285.8 bits (`src/api/key_service.rs`). The token is shown once in the create response, in a wiped buffer, and not stored. What is stored is its SHA-384 hash in lower-case hex with the algorithm in front, `sha384:<hex>` (`sha2`, `src/keys.rs`, `src/digest.rs`), in `agent_keys.json` and in memory. A key made by release 0.3.x or earlier was stored as a bare SHA-256 hex: it is read as `sha256:<hex>`, still authenticates (a presented token is hashed both ways), and is written tagged the next time the file is saved. Its hash cannot become SHA-384 without the token, so it stays SHA-256 until the key is replaced; startup logs how many such keys there are. A presented token is hashed and the hash is looked up in a map: nothing compares the token byte by byte, so there is no comparison to time, and the attacker cannot choose which hash prefix is compared. A plain hash is used rather than a password hash because the token is not a password: guessing one takes about 2^285 tries whatever the hash costs. See [security.md](security.md#11-agent-key-persistence-sha-384-hashing-no-plaintext-on-disk).

**The admin key** is set by the operator, at least 32 characters (checked at start, `src/config/mod.rs`), and is held in memory. It is compared with the presented value by hashing both with SHA-384 and comparing the digests with `subtle`'s `ct_eq` (`src/state.rs`), so the time does not depend on where the two differ, and a length difference does not end the comparison early. Hashing takes time in steps of SHA-384's 128-byte block, so the time can say at most which 128-byte band the key's length falls in. The key is never written by Ferrowarden.

## The admin UI: sessions, sign-in and local accounts

- **Session ids and CSRF tokens**: 32 bytes from the OS generator (`getrandom`), base64url without padding. The server keeps only the SHA-384 digest of a session id and compares digests with `ct_eq` (`subtle`). Cookies are `__Host-`, `HttpOnly`, `Secure`, `SameSite=Strict` (`src/ui/session.rs`).
- **The sign-in** derives the login hash as above and lets Vaultwarden (or the KV store) verify it. Ferrowarden never stores the password or the hash.
- **Local accounts** (`ui.local_accounts`, off by default, [admin-ui.md](admin-ui.md#local-accounts)): the password is hashed with **Argon2id**, version 0x13, memory 64 MiB, 3 iterations, 1 lane, a fresh 16-byte random salt, a 32-byte hash, stored as a PHC string; each hash read from the file is checked to have exactly these parameters, so a file cannot make a sign-in allocate more. A name that does not exist is checked against a hash of a random throwaway password so the work is the same. The second factor is a TOTP secret of 160 bits and a code works once, as for approvers (`src/ui/local_accounts.rs`). The TOTP secret is stored **not encrypted** (below).
- **Lockouts and the pending second step** are in memory ([data-inventory.md](data-inventory.md#held-only-in-memory)).

## One-time codes: approvers and TOTP fields

**Approvers** (`src/approvers.rs`, `src/vault/totp.rs`):

- **Secret**: 20 random bytes (160 bits) from the OS generator, base32 (RFC 4648) in `approvers.json`.
- **Code**: HMAC-SHA-1 (`hmac`, `sha1`), RFC 4226 truncation, 6 digits, a 30-second step (RFC 6238). The `otpauth://` link says `algorithm=SHA1&digits=6&period=30`.
- **Window**: the step of the current time and the ones either side. All three are computed and compared in constant time, none skipped.
- **Replay**: the step of the last accepted code is stored for each approver, in the file, before the code is accepted; a code at or before that step is refused, also across a restart. If the file cannot be written, the code is not accepted.
- **Unknown names** are checked against a dummy secret, so the time does not say whether the approver exists.
- **Lockout**: wrong codes have the same limits as the sign-ins (5 per client address, 10 in all, in 15 minutes), but are counted apart from them: approvals use their own counter (`AppState.approver_lockouts`), the sign-ins another (`UiState.lockouts`), so wrong codes do not lock anyone out of signing in, nor wrong passwords out of approving. On top of that, ten wrong codes within 30 days lock the approver whose name was given, until it is reset or enrolled again.

**TOTP fields of vault items** (`{{vault:name:totp}}`): any of the secret forms Bitwarden stores, with HMAC-SHA-1, -256 or -512, 1 to 10 digits and any period, or Steam's 5-character variant. Computed from the decrypted field for one request. A TOTP code is not scrubbed from responses: it is short-lived and too short to match by value ([security.md](security.md#13-credential-host-binding)).

## Other tokens, ids and fingerprints

| What | How it is made | Used for |
|---|---|---|
| Approval id | 18 random bytes from the OS generator, base64url (144 bits) | Names an approval. Not a capability: opening it needs a session or the link token; approving through the link page also needs an approver's code |
| Approval link token | 32 random bytes from the OS generator, base64url (256 bits, 43 characters); only its SHA-384 digest is kept, in memory, compared with `subtle` in constant time | The secret in the link of a notification: the page behind the link needs it as well as the id. In the notification only (and in the page's own redirect from the short link): never in a response to an agent or the admin API, a listing, an event or a log |
| Notification link form token | `<expiry>.<hex of HMAC-SHA-384(key, label \|\| id \|\| 0 \|\| expiry)>`; the key is 48 random bytes made at start; valid 15 minutes; checked with `verify_slice` | Makes the form behind a link good for one approval only; a restart ends every open form |
| Rotation id | 16 random bytes, base64url | Names a rotation, kept in the vault item |
| Request, create, rotate and card fingerprints | SHA-384 over a canonical JSON of the request or operation | Bind an approval to exactly one operation. Contain no value |
| Policy fingerprint (`policy_version`) | SHA-384 over a canonical JSON of a key's policy, written `sha384:<hex>`; a bare SHA-256 hex from 0.3.x is still accepted as a `base` | Lets a save fail if the policy changed since it was read. A client may hold it across an upgrade, so it names its algorithm |
| Device identifier | UUIDv5 (SHA-1 inside the `uuid` crate) of a fixed label and the API key's client id | An identifier Vaultwarden keeps one device row for; not a security control |
| Agent key id, request id, temporary file names | UUID v4 and v7 | Identifiers. Not secrets |

## The audit journal and its archive

**The journal's chain** (`src/journal.rs`). Every line of the [audit journal](events.md#the-audit-journal) holds, as `prev`, the SHA-384 of the line before it, across segments. A changed, removed or inserted record breaks the chain, and `ferrowarden audit verify` checks all of it (a start checks the newest part). The chain has no key and no signature: it shows damage and careless edits, not the work of somebody who can write the files and makes a new chain, or who cuts records off the end. The copy in the archive is what stands against those.

**The archive's encryption** (`src/archive/age.rs`). Each complete segment is encrypted as an [age v1](https://c2sp.org/age) file before it is uploaded. Stock `age` 1.3 or later decrypts it.

1. A random 16-byte file key is made for the segment.
2. For each recipient the file key is wrapped with HPKE (RFC 9180, base mode). Its key exchange is ML-KEM-768 and X25519 together, their shared secrets hashed into one with SHA3-256 (X-Wing), so it holds as long as one of the two does. HKDF-SHA-256 makes the key and ChaCha20-Poly1305 encrypts.
3. The header carries an HMAC-SHA-256 under a key derived from the file key.
4. The segment is encrypted in chunks of 64 KiB with ChaCha20-Poly1305, under a key derived from the file key and a random 16-byte nonce. A chunk's nonce holds its number and whether it is the last, so chunks can't be moved, dropped or cut off.

ML-KEM-768, X25519, SHA3-256, ChaCha20-Poly1305 and the random numbers are `aws-lc-rs`'s; HKDF and HMAC are the RustCrypto crates. Ferrowarden holds only public keys, so it can't read what it uploaded. The code is tested against the age project's own test files. `ferrowarden audit`, on the reviewer's machine, decrypts with the same module.

Encryption to a public key doesn't show who made the file: anybody with the recipient can make one. What shows that is the store, which accepts objects only with the writer's credentials and keeps them under Object Lock ([audit-archive.md](audit-archive.md)).

**The requests to the store** (`src/archive/s3.rs`) are signed with AWS Signature Version 4: an HMAC-SHA-256 under a key derived, by four more HMACs, from the secret access key, the date, the region and the service. It covers the method, the path, the query, the signed headers and the SHA-256 of the body. The secret key itself is never sent. The body's SHA-256 also goes in `x-amz-checksum-sha256`, so the store refuses a body that was damaged on the way. The connection is TLS under the `archive` [crypto profile](#crypto-profiles).

**The object's name** holds the SHA-384 of the unencrypted segment. It ties the object to its content; the reviewer checks it.

## Hashes: SHA-384 and the algorithm tag

Every hash Ferrowarden makes for itself is SHA-384 (CNSA 2.0 lists SHA-384 and SHA-512): the agent token, admin key, metrics token, session and link token digests, the request and policy fingerprints, the audit journal's chain and the internal CA's `ca-next.published` record, all through one module (`src/digest.rs`), and the two MACs, the notification form token and the `kv_` ids, as HMAC-SHA-384. Up to release 0.3.x these were SHA-256. SHA-256 is not weak against a quantum computer for these uses (Grover's algorithm at most halves the bits of a preimage search, and every input here is far too large to search either way); the change is so that a reviewer working to CNSA finds one hash, and so the next change is cheap.

A hash that is **stored**, or that a client may hold across an upgrade, names its algorithm, `<algorithm>:<lowercase hex>`: the agent key file's `token_hash`, `ca-next.published` and a key's `policy_version`. A reader accepts only the algorithms it knows, at their exact length, in lowercase, so a damaged or hand-edited value fails rather than being guessed at. A value written before the tag existed (a bare hex SHA-256: a 0.3.x key file, a `ca-next.published` from before the tag, a `policy_version` that 0.3.x gave out) is read as SHA-256 and compared under it. A hash kept only in memory carries no tag: the session, link token and metrics token digests, and the create, rotate and card fingerprints, which bind an approval that ends at a restart. Nothing of them outlives the process to be read by another release.

SHA-256 is still used where a format Ferrowarden does not own fixes it: Bitwarden's `EncString` MAC, key stretching, RSA-OAEP, the login hash and URI checksums, TOTP fields whose issuer chose it, and the age format and request signature of the [audit archive](#the-audit-journal-and-its-archive). Each use says so in the code. They are not changed: the plan for them is in [CNSA status and the mitigation plan](#cnsa-status-and-the-mitigation-plan). The release checksums (`SHA256SUMS`, [Release integrity](#release-integrity)) are also still SHA-256.

## TLS

Everything uses **rustls** with the **`aws-lc-rs`** provider (over `aws-lc-sys`, the C library AWS-LC): no OpenSSL and no `ring` in the dependency tree. Every TLS client and server is built in one file, `src/tls.rs`, and a test (`src/docs_tests/tls.rs`) fails if any other production file builds a `reqwest` client, a rustls client or server configuration, a crypto provider, or a listener configuration from PEM files. The backend was chosen because it has the ML-KEM key exchange that `ring` does not.

Certificate verification is never switched off, except for the container health check, which trusts exactly one certificate (the connection table below).

### Crypto profiles

A profile fixes the protocol versions, the key-exchange groups and the cipher suites of a connection. A peer that does not meet the profile fails the handshake; nothing falls back to a weaker setting.

| Profile | Versions | Key exchange | Cipher suites |
|---|---|---|---|
| `compatible` (default) | TLS 1.3 and 1.2 | X25519MLKEM768 (hybrid, preferred), X25519, P-256, P-384, ML-KEM-1024 | The backend's defaults: AES-GCM and ChaCha20-Poly1305, authenticated suites only |
| `cnsa1` | TLS 1.3 and 1.2 | P-384 only | `TLS13_AES_256_GCM_SHA384` and the two TLS 1.2 ECDHE AES-256-GCM-SHA384 suites (ECDSA and RSA) |
| `cnsa2` | TLS 1.3 only | ML-KEM-1024 only | `TLS13_AES_256_GCM_SHA384` |

- **The listeners** (API, admin UI, metrics) are **TLS 1.3 only whatever the profile**.
- The profile governs the handshake, **not certificate trust**. A certificate chain is verified with every signature algorithm the backend supports, so the public CAs keep working under `cnsa1` and `cnsa2`. Which algorithm a certificate uses is the CA's choice ([the internal CA](#the-internal-ca) below).
- rustls has no hybrid of P-384 and ML-KEM-1024, so `cnsa2` uses plain ML-KEM-1024, with no classical key exchange beside it.
- The profile is set per connection class in the `[crypto]` section; [tls.md](tls.md#crypto-profiles) lists the keys. `ferrowarden-mcp` takes `FERROWARDEN_TLS_PROFILE`. At start Ferrowarden logs one `TLS crypto profiles` line with the profile of each class.
- What each connection actually negotiated is recorded: `ferrowarden_tls_key_exchanges_total` counts every key exchange by class, version and key-exchange group, a forward's event carries the `tls` fields of its own handshake, and under `compatible` the log warns once per class and group when a peer took a classical exchange ([tls.md](tls.md#what-each-connection-negotiated)). So the profile tables say what is allowed, and the metric says what happened. TLS 1.2 session resumption is off in the clients, so that every connection makes a key exchange to count.

| Connection | Role | Certificate and trust | `[crypto]` class |
|---|---|---|---|
| **The listeners** (API, admin UI, metrics) | Server (`axum-server`) | The operator's certificate and key (`tls_cert_file`, `tls_key_file`, PEM), loaded at start; one certificate for all three listeners; no client certificates; ALPN `h2` and `http/1.1`. Not rotated by Ferrowarden: restart after replacing | `listeners` |
| **Vaultwarden** (native backend) and the **admin UI's sign-in to Vaultwarden** | Client (`reqwest`) | The public roots (`webpki-roots`) when `vault.ca_file` is not set; **only** the certificates of `vault.ca_file` when it is. `vault.url` must be `https://` (loopback excepted). No proxy, no redirects | `vault` |
| **The KV store** | Client | `https://` only; `vault.kv.ca_file` is the only trust anchor when set, the public roots otherwise | `vault` |
| **Forward targets** (what agents call) | Client | The public roots **plus** `forward_ca_file` when set. No proxy, no redirects; each address is checked by the target policy before connecting | `forward` |
| **Notifiers** (Gotify, ntfy, a webhook) | Client | The public roots plus `notify.ca_file`. `http://` is refused unless `notify.allow_http` | `notify` |
| **Syslog over TLS** | Client (`tokio-rustls`) | The public roots plus `events.syslog_ca_file`; the host name is verified | `syslog` |
| **The audit archive's store** (S3-compatible, [audit-archive.md](audit-archive.md)) | Client (`reqwest`) | The public roots plus `audit.s3.ca_file`; https only, no proxy, no redirects; the host name is verified | `archive` |
| **The container health check** | Client | Trusts exactly the certificate in `tls_cert_file` (it compares the certificate bytes and checks the server can sign with its key); it does not check the name: it compares the certificate itself | `listeners` |
| **`ferrowarden-mcp`** | Client | The public roots plus `FERROWARDEN_CA_FILE`; no proxy, no redirects | `FERROWARDEN_TLS_PROFILE` (not `[crypto]`) |

Hostname and path validation are `rustls-webpki`'s. The public roots are compiled into the binary; no operating-system trust store is read.

## The internal CA

`ferrowarden internal-certs` (`src/pki/mod.rs`, certificates made with `rcgen` and `aws-lc-rs`) makes the CA and the certificate served for Vaultwarden on the internal network (by the `traefik` terminator in front of it, [tls.md](tls.md#the-terminator-in-front-of-vaultwarden)):

- **Algorithm**: `PKI_ALGORITHM` is `ecdsa-p384` (the default: ECDSA P-384 with SHA-384, the CNSA 1.0 suite) or `ml-dsa-87` (ML-DSA-87, FIPS 204, the CNSA 2.0 signature). Unset or empty means the default; any other value is an error and nothing is written. P-256 is not offered. The CA and the leaf use the configured algorithm.
- **CA**: a CA certificate with path length 0 (it may sign leaves only), key usages `keyCertSign` and `cRLSign`, valid for 10 years (3650 days), a random 16-byte serial, subject `ferrowarden-internal-ca-<year>`, and a critical name constraints extension (RFC 5280 4.2.1.10): permitted dNSName subtrees for the configured DNS names and the domains of `PKI_PERMITTED_DOMAINS`, a permitted iPAddress subtree for each configured address (/32 or /128), and excluded `0.0.0.0/0` and `::/0` for a family with no configured address, so a copy of `ca.key` cannot make a certificate that devices trusting `ca.crt` accept for another name. A CA from an earlier release has none until it is replaced. A configured name the current CA does not permit is left out of the leaf (never issued under it) and brings a next CA that permits it, switched to like an algorithm change ([tls.md](tls.md#name-constraints-what-trusting-cacrt-means)). The key is PKCS#8 PEM in `ca.key` in the `internal-pki` volume, **not encrypted**, mode 0600.
- **Leaf**: `CA:FALSE`, `digitalSignature`, `serverAuth`, the requested names as subject alternative names, up to 825 days and never past the CA's end, issued again when it is missing, not valid, would not verify 30 days ahead, is signed by another CA, does not match its key, uses another algorithm than the configured one or the names changed. After issuing, the certificate is verified against the CA with `rustls-webpki` (which enforces the CA's name constraints) before it is written.
- **Rotation**: when the CA has a year or less left, a next CA is made and published beside the current one; at 90 days or less it takes over, and the old certificate is kept as `ca-previous.crt` while it can still verify something (the old key is deleted). An expired CA is replaced in one run. Details and the schedule are in [tls.md](tls.md#the-internal-ca-how-it-is-made).
- **Changing the algorithm**: a current CA whose key algorithm is not the configured one is replaced through the same two phases, without waiting for its expiry. Every install made before 0.4.0 has a P-256 CA, so they all take this path once. A next CA with the configured algorithm is made and published beside the current one, and it takes over on the first run 30 days or more after it was first published (recorded in `ca-next.published`), or 14 days before the current CA expires, if that comes first. Every switch, an expiry renewal included, waits until the next CA has been published for 30 days, except when the current CA has expired (it is never kept to wait out the overlap). Going back from ML-DSA-87 to ECDSA P-384 switches at once instead: the clients that need it cannot verify the ML-DSA-87 CA. The leaf is issued again at once with the configured algorithm, signed by the current CA, and again at the switch. A CA of another algorithm that an operator supplied (RSA, for example) is replaced the same way. A next CA with the wrong algorithm has signed nothing and is removed; a new one is made in that run only when one is due. Every replaced CA that has not expired stays in `ca-previous.crt` and the published bundle. The steps, the log lines and what to import are in [tls.md](tls.md#changing-the-algorithm).
- **Trust**: Ferrowarden mounts only the public bundle (`ca.crt` of `internal-ca-public`), never `ca.key`.
- **Tests**: unit tests assert the algorithm of the CA and the leaf, the P-256 to P-384 rollover (the old leaf verifies during the overlap and the new one after the switch), and that an ML-DSA-87 CA and leaf are made, loaded again from disk and used in a full rustls handshake; that a CA's name constraints are what the configuration asks for, and that rustls-webpki accepts certificates for the permitted names and refuses ones made with the CA key for any other name or IP address.

### Why ML-DSA-87 is not the default

ML-DSA-87 is implemented, tested, and works with the shipped Compose stack: the deploy check deploys it on every run (its `ml-dsa` stage). It is not the default because **browsers and the Bitwarden apps cannot use an ML-DSA certificate**, and by default the web vault is served with the same internal certificate as Ferrowarden's vault connection. With `PKI_ALGORITHM=ml-dsa-87` the web vault therefore needs a certificate of its own ([tls.md](tls.md#the-web-vaults-certificate)): one more thing to set up, which a default must not ask for.

- **Vaultwarden cannot serve it, so it does not.** Tested in December 2026: Vaultwarden 1.37.5 refuses to start with an ML-DSA-87 key. Rocket, its web framework, reports `bad TLS private key: key parsed but is unusable`. Rocket (0.5.4, and 0.6.0-rc.1) does TLS with rustls on `ring`, and `ring` has no ML-DSA. Nor has it ML-KEM: Vaultwarden 1.37.5 refuses `X25519MLKEM768` and `MLKEM1024` and agrees to X25519 and P-384. Upstream, as of December 2026, nothing tracks either: Vaultwarden issue dani-garcia/vaultwarden#8029 (open) asks for ML-DSA in its login tokens, not in TLS.
- **A terminator serves it instead.** The shipped stack puts Traefik (`traefik:v3.8.1`, Go 1.27) in front of Vaultwarden, which reaches Vaultwarden only through it ([tls.md](tls.md#the-terminator-in-front-of-vaultwarden)). Go reads only the seed-only PKCS#8 form of an ML-DSA key, which is the form `internal-certs` writes: `rcgen` makes the key with `aws-lc-rs` and stores it with its `to_pkcs8v1`. Tested in December 2026, and by the deploy check on every run: Traefik serves the `internal-certs` ML-DSA-87 certificate (`Peer signature type: mldsa87` with OpenSSL 3.5.9, verified against the published CA) and negotiates `X25519MLKEM768`, `SecP384r1MLKEM1024` and `MLKEM1024`. Ferrowarden's clients (rustls on `aws-lc-rs`) verify ML-DSA-87 chains; the unit tests also run a full rustls handshake with an ML-DSA-87 certificate. The KV backend's servers (OpenBao and HashiCorp Vault, both Go) serve it directly.
- **The key exchange is post-quantum under `compatible`.** Ferrowarden offers `X25519MLKEM768` first and Traefik prefers it, so a recording of the vault connection does not fall to a later quantum computer. Under `cnsa1` the exchange is P-384.
- **`cnsa2` on the `vault` class works.** It offers pure ML-KEM-1024 only. Go 1.27 supports it but does not enable it by default, and Traefik could not be configured to offer it before 3.8.1, which accepts the name `MLKEM1024` in `curvePreferences` ([traefik/traefik#14453](https://github.com/traefik/traefik/pull/14453), issue [#14450](https://github.com/traefik/traefik/issues/14450), proposed from this project). The stack pins 3.8.1 and lists `MLKEM1024` in `docker/traefik/dynamic.yml` ([#116](https://github.com/mallard1983/ferrowarden/issues/116)). The deploy check runs Ferrowarden with `cnsa2` on the `vault` class against the ML-DSA-87 certificate: the unlock and a forward pass. With the 0.4.0 Compose file (`traefik:v3.8.0`) `cnsa2` on `vault` cannot connect.
- **What would change the default.** ML-DSA-87 becomes the default when browsers and the Bitwarden apps accept ML-DSA certificates, or when the stack gives the web vault its own certificate by default, for example a public one that Traefik gets from Let's Encrypt with the DNS-01 challenge.

The listener's own certificate is **not** made by Ferrowarden: it is the operator's ([tls.md](tls.md)).

## CNSA status and the mitigation plan

The reference is the NSA's advisory [Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) (PP-26-4956, December 2026). Its first step asks for this inventory, and its sixth for a plan for what cannot be fixed yet. The algorithm suites are those of [CNSS Policy 15](https://www.cnss.gov/CNSS/issuances/Policies.cfm) (Committee on National Security Systems, March 2025 release; the link is the committee's list of policies); the [NSA's CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) lists them.

- **CNSA 2.0**: ML-KEM-1024 (key establishment), ML-DSA-87 (signatures), LMS and XMSS (firmware and software signing), AES-256, and SHA-384 or SHA-512.
- **CNSA 1.0**: ECDH and ECDSA on P-384, RSA and Diffie-Hellman of 3072 bits or more, AES-256 and SHA-384. A quantum computer large enough would break its public-key algorithms.
- **Not approved**: an algorithm in neither suite, or a parameter below theirs (SHA-1, SHA-256, RSA-2048, Ed25519, X25519, ML-KEM-768).
- **Not applicable**: no algorithm either suite covers (a uniform choice from the random generator, password hashing).

What a quantum computer threatens is public-key cryptography: RSA, ECDH, ECDSA, Ed25519 and X25519. A key exchange recorded today can be broken later; a signature can only be forged once such a computer exists. AES-256, SHA-384 and HMAC keep their strength.

Every row Ferrowarden can change is CNSA 2.0 or can be set to it, with three exceptions. TLS defaults to `compatible`, so that peers without ML-KEM-1024 keep working. The internal CA defaults to ECDSA P-384, for the reasons [above](#why-ml-dsa-87-is-not-the-default). And agent keys made before 0.4.0 keep their SHA-256 hash until they are replaced. The items below are those it cannot change yet. Each names the owner, the algorithm, what limits the exposure meanwhile, the path forward, and what would trigger the change.

### Bitwarden's vault format

- **Owner:** Bitwarden (the format) and Vaultwarden (the server). Ferrowarden reads and writes it from published descriptions and cannot change it alone: a vault it wrote in another format would be unreadable to the Bitwarden apps.
- **Algorithm:** PBKDF2-HMAC-SHA-256 or Argon2id for the master key, HKDF-SHA-256, AES-256-CBC with HMAC-SHA-256, RSA-OAEP (2048 bits in practice) to wrap organisation keys, and the PBKDF2 login hash.
- **Exposure and what limits it:** only the RSA wrap of organisation keys would fall to a quantum computer; AES-256 and the HMAC would not. To use it, an attacker needs the encrypted vault data: a copy of Vaultwarden's database or volume, or a recording of a sync. Vaultwarden sits on the internal network and serves only through the `traefik` terminator. Ferrowarden's connection to it negotiates X25519MLKEM768 under the default `compatible` profile, so a recording of that connection does not hold the data in a form a quantum computer can open later. The KV backend avoids this format entirely.
- **Path forward:** support the new key wrap once Bitwarden publishes one and Vaultwarden serves it. Until then, operators who need CNSA throughout use the KV backend.
- **Trigger for change:** a Bitwarden release with a post-quantum wrap of organisation keys, supported by Vaultwarden.

### TOTP

- **Owner:** RFC 6238 and the authenticator apps; for a vault item's TOTP, the service that issued the secret.
- **Algorithm:** HMAC-SHA-1, 6 digits, 30-second step, for approvers' codes and the second factor of local UI accounts. A vault item's TOTP uses what its issuer set (SHA-1, -256 or -512).
- **Exposure and what limits it:** a quantum computer does not make HMAC-SHA-1 practical to forge; SHA-1's weakness is in collisions, which an HMAC does not depend on. Where Ferrowarden checks a code, a code is good for at most 90 seconds (the step before, the current one and the one after) and is accepted once: `ApproverStore::verify` (`src/approvers.rs`) and `LocalAccounts::verify_code` (`src/ui/local_accounts.rs`) keep the last step used and refuse it and any earlier one. A vault item's TOTP is different: Ferrowarden only computes the code (`vault::totp::code`, `src/vault/totp.rs`) for an agent to present to the service that issued the secret, and that service decides how long a code is good for and whether it may be used twice. The 160-bit secrets are in owner-only files and are never logged, put in an event or exported as a metric. An approval also needs the approver's link or the admin key.
- **Path forward:** make HMAC-SHA-512, which CNSA 2.0 allows, the algorithm of approvers' codes and local accounts. Vault item TOTP stays as each issuer sets it.
- **Trigger for change:** the common authenticator apps honouring `algorithm=SHA512` in an `otpauth://` link. Many ignore it today and compute SHA-1 codes, which would lock the approver out.

### Release signing

- **Owner:** GitHub (SSH signing keys on tags), Sigstore (the provenance and SBOM attestations), and the maintainer.
- **Algorithm:** the release tag is signed with an SSH **Ed25519** key, which the advisory flags. The archives come with `SHA256SUMS`. The attestations are signed through Sigstore with ECDSA.
- **Exposure and what limits it:** a signature can only be forged once a quantum computer exists, so recording today's signatures gains an attacker nothing. Checking a tag needs only the public key on the maintainer's GitHub profile, and [verifying-releases.md](verifying-releases.md) shows its fingerprint. Finding a collision in SHA-256 stays out of reach for a quantum computer as well.
- **Path forward:** sign tags with ML-DSA or LMS when git and GitHub accept such keys, and publish SHA-384 or SHA-512 sums beside `SHA256SUMS`.
- **Trigger for change:** GitHub accepting ML-DSA or LMS signing keys, or Sigstore issuing ML-DSA certificates.

### The audit archive

- **Owner:** the age project (the file format and its recipients) and AWS (the request signature, which every S3-compatible store expects).
- **Algorithm:** the age recipient `mlkem768x25519` with HKDF-SHA-256, HMAC-SHA-256 and ChaCha20-Poly1305, and AWS Signature Version 4 with HMAC-SHA-256.
- **Exposure and what limits it:** the encryption is a post-quantum hybrid, so an object copied today isn't readable with a quantum computer later unless ML-KEM-768 fails too. Classical age recipients are refused. A segment holds names, addresses and times, never a credential value. A request signature is valid for minutes and only inside TLS.
- **Path forward:** use an age recipient with ML-KEM-1024 when the age format has one. The `archive` crypto profile can already make the connection itself CNSA 2.0 when the store supports it.
- **Trigger for change:** an ML-KEM-1024 recipient type in the age specification, or a new AWS signature version that S3-compatible stores accept.

### The KV store's TLS

- **Owner:** OpenBao or HashiCorp Vault, both written in Go, and the operator who configures the store.
- **Algorithm:** what the store's TLS library offers. Ferrowarden offers what its `vault` profile allows and refuses anything less. Under `compatible` that is X25519MLKEM768 first; `cnsa2` offers ML-KEM-1024 only. Go supports ML-KEM-1024 but does not enable it by default, so a store that has not enabled it fails a `cnsa2` handshake rather than falling back.
- **Exposure and what limits it:** the store is on the internal network, and Ferrowarden sends no secret before the handshake completes at the profile it was set to. Whatever is negotiated, the store's certificate is checked against `vault.kv.ca_file` or the public roots. The profile does not restrict the certificate's algorithm: for CNSA 2.0 authentication too, the store needs an ML-DSA-87 certificate, which both stores can serve (an `internal-certs` CA with `PKI_ALGORITHM=ml-dsa-87` can issue it).
- **Path forward:** set `cnsa2` on the `vault` class once the store offers ML-KEM-1024. What each connection actually uses is reported: `ferrowarden_tls_key_exchanges_total` counts the key exchanges of the `vault` class by group ([tls.md](tls.md#what-each-connection-negotiated)). A forward's `tls` event fields are of its connection to the target, not to the store.
- **Trigger for change:** a store release, or a store setting, that offers ML-KEM-1024.

### The SSH client

- **Owner:** Ferrowarden (#20, built in v0.5.0), and the SSH servers it connects to. The client is built and `POST /v1/ssh/exec` uses it (#17), once the rules (#19), the hard gate (#97) and `ferrowarden-exec` (#98) allow the command.
- **Algorithm:** chosen in the design note ([ssh-v0.5.0.md](design/ssh-v0.5.0.md#cryptography-algorithms-and-the-crypto-profile)), for the client russh; Ferrowarden builds russh with only the features those lists need. An `ssh` class in `[crypto]` sets the profile. `compatible` prefers the `mlkem768x25519-sha256` hybrid, then `sntrup761x25519-sha512` (and its `@openssh.com` name for OpenSSH 9.6 to 9.8; under `compatible` an OpenSSH before 9.6 is refused, since it has no strict key exchange), then classical X25519 and ECDH; `cnsa1` is RFC 9212 (ECDH and ECDSA on P-384, AES-256-GCM); `cnsa2` is `mlkem1024nistp384-sha384` with `ssh-mldsa87-p384` host keys. No finite-field Diffie-Hellman, DSA, SHA-1 exchange or MAC, or non-AEAD cipher is built in; `ssh-rsa` signatures are built in with RSA support but never offered or used.
- **Exposure and what limits it:** `POST /v1/ssh/exec` connects to the operator's targets and runs commands (#17): an attacker on the path sees an SSH session, and a key exchange broken later would expose what the session carried (stdin and environment values, output). Host keys are pinned and never trusted on first use, and the client offers only the pinned keys' algorithms. `cnsa2` uses CNSA 2.0 algorithms in a hybrid with P-384, not the pure `mlkem1024-sha384` and ML-DSA-87 of the draft CNSA 2.0 profile for SSH, which neither russh nor OpenSSH implements. Stock OpenSSH has neither hybrid, so `cnsa2` reaches only servers that do. The key exchange and the signatures come from RustCrypto crates (`ml-kem`, `p384`, `ml-dsa` through `ssh-key`, the dalek crates), not aws-lc-rs, which supplies only the ciphers: the client shares the profile setting with TLS, not the backend.
- **Path forward:** route the key exchange through aws-lc-rs if russh supports it; offer the pure methods when a library and the servers have them and the draft profile is settled.
- **Trigger for change:** russh or OpenSSH implementing `mlkem1024-sha384` and pure ML-DSA-87 host keys, or the CNSA 2.0 SSH profile becoming an RFC.

## Release integrity

A release is built from a **signed tag** (an SSH signature by a key the repository owner has on GitHub), and ships with `SHA256SUMS`, a build **provenance attestation** and an **SBOM** (CycloneDX) attested on each archive. How to check each, and what they do and do not prove, is in [verifying-releases.md](verifying-releases.md). The release workflow also runs `cargo audit` ([security.md](security.md#dependency-security)).

## Randomness

Everything secret comes from the **operating system's** generator through the `getrandom` crate: the TOTP secrets, session and CSRF tokens, approval and rotation ids, the notification-link key, the KV instance key, item keys, IVs, the salts of local-account hashes (through `argon2`'s `password-hash`, which uses `getrandom` too), generated passwords and the certificate serial numbers. `aws-lc-rs` uses its own generator, seeded from the system's, for the CA and leaf keys, the install key and the archive's file keys, key exchanges and nonces. The exceptions are the **agent key token** and the **ids of host tickets** (`src/api/ssh_write_file.rs`, `src/ssh/compose.rs`, `src/ssh/root_read.rs`: 16 bytes each, for install, compose and read tickets), which use `rand::rng()`: a ChaCha12 generator that `rand` seeds from the operating system and reseeds from it periodically. If the operating system cannot supply random bytes, the operation fails; nothing falls back to a weaker source.

## Constant-time comparisons

| Comparison | How | File |
|---|---|---|
| Admin key | `ct_eq` on SHA-384 digests of both values | `src/state.rs` |
| Agent token | Not compared: hashed (SHA-384, and SHA-256 for keys made by 0.3.x or earlier) and looked up by hash | `src/state.rs`, `src/keys.rs` |
| `EncString` MAC | `hmac`'s `verify_slice` | `src/vault/native/enc.rs` |
| Approver and local-account codes | `subtle`'s `ct_eq` on every candidate step | `src/approvers.rs` |
| Admin UI session ids and CSRF tokens | `ct_eq` on SHA-384 digests; a length difference is not hidden (the length is not secret) | `src/ui/session.rs` |
| Metrics token | `ct_eq` on the two SHA-384 digests | `src/metrics/server.rs` |
| Notification link form token | `verify_slice` | `src/ui/link_pages.rs` |
| Approval link token (SHA-384 digests) | `subtle` `ct_eq` | `src/approvals.rs` |
| The Ferrowarden keys in a forwarded request's headers | A scan that XORs every window of the value against each form of the key, without stopping at a match | `src/proxy/forward.rs` |

## Wiping memory

Keys, values, tokens, the master password and their copies are in `Zeroizing` buffers (the `zeroize` crate), overwritten when dropped. What is wiped and what cannot be (the HTTP stack's own buffers, the parser's scratch space, swap) is in [security.md](security.md#2-memory-zeroing-on-drop) and is not repeated here.

## What is not encrypted

Ferrowarden encrypts nothing on its own disk. (The audit archive's objects are encrypted, in the store they're uploaded to.) Each of these is stored as it is, and protected by the file mode and the volume only (full detail in [data-inventory.md](data-inventory.md)):

- **The approvers' TOTP secrets** (`approvers.json`), in base32. The server computes codes with them, so it must be able to read them. Whoever can read the volume can make codes.
- **Local accounts' TOTP secrets** (`ui_accounts.json`). The password hashes in the same file are Argon2id, which is a hash, not encryption.
- **The agent key file** (`agent_keys.json`): SHA-384 hashes of the tokens (SHA-256 for keys made by 0.3.x or earlier), and each key's policy in clear text.
- **The CA private key, the next CA key and the Vaultwarden certificate key** (`internal-pki`), as PEM files.
- **The install key** (`install_key.pk8`), which signs the tickets for the root helpers on SSH targets, as PKCS#8.
- **The audit journal** (`audit/`): the records of the segments that aren't in the archive yet, and without an archive all of them.
- **The SSH targets and the paths written on them** (`ssh_targets.json`, `ssh_written.json`). No key is in either.
- **The `kv_id_key`**, 32 raw bytes.
- **The event file**, if enabled, and the rotation state file.
- **The secret files** an operator provides (the admin key, the master password in file mode, the API key, tokens, the TLS private key). Ferrowarden reads them and does not protect them at rest: that is the deployment's job (Docker secrets, file modes, an encrypted disk).
- **Anything in memory**, as plain text for as long as it is held (a credential value for the length of a request; the keys for as long as the vault is unlocked). A memory dump or a core dump of the process contains them. Ferrowarden disables core dumps on Linux and does not lock memory ([security.md](security.md#18-the-native-vault-backend)).
- **Data in transit on a deployment that disables TLS** (`tls_enabled = false`, `ui.insecure_http`, an `http://` notifier or credential target the operator allowed).

## Versions

Taken from `Cargo.lock` of this revision. A release's SBOM ([verifying-releases.md](verifying-releases.md#3-the-sbom-lists-what-the-release-is-built-from)) lists the versions it was built with; check that one, not this table, for a release.

| Crate | Version | Used for |
|---|---|---|
| `aes` | 0.9.4 | AES-256 |
| `cbc` | 0.2.1 | CBC mode, PKCS#7 |
| `hmac` | 0.13.0 | HMAC (MACs, TOTP, link tokens, KV ids) |
| `sha2` | 0.11.3 | SHA-384 (Ferrowarden's own hashes); SHA-256 and SHA-512 where a format fixes them |
| `sha1` | 0.11.0 | SHA-1 (RSA-OAEP type 4, TOTP) |
| `hkdf` | 0.13.0 | HKDF-Expand |
| `pbkdf2` | 0.13.0 | PBKDF2 |
| `argon2` | 0.6.0 | Argon2id (vault KDF, local accounts) |
| `password-hash` | 0.6.1 | PHC strings and salts for Argon2 |
| `rsa` | 0.10.0 | RSA-OAEP |
| `subtle` | 2.6.1 | Constant-time equality |
| `zeroize` | 1.9.2 | Wiping |
| `getrandom` | 0.4.4 | Operating-system randomness |
| `rand` | 0.10.5 | The agent token generator; host ticket ids |
| `chacha20` | 0.10.2 | ChaCha12, the generator behind `rand::rng()` |
| `rustls` | 0.23.49 | TLS |
| `rustls-webpki` | 0.103.17 | Certificate verification |
| `tokio-rustls` | 0.26.6 | TLS for syslog and the health check |
| `webpki-roots` | 1.0.12 | Public root certificates |
| `aws-lc-rs` | 1.20.0 | Crypto provider for rustls (TLS, ML-KEM key exchange), key generation and signing for the CA |
| `aws-lc-sys` | 0.48.0 | AWS-LC, the C library under `aws-lc-rs` |
| `rcgen` | 0.14.12 | Making certificates |
| `reqwest` | 0.12.28 | HTTP client (rustls, `aws-lc-rs`) |
| `axum-server` | 0.9.2 | TLS listeners |
| `russh` | 0.66.2 | SSH client (#17): protocol, AEAD ciphers through `aws-lc-rs` |
| `ssh-key` | 0.7.1 | SSH key formats and signatures, ML-DSA included |
| `ml-kem` | 0.3.5 | ML-KEM in SSH key exchange |
| `ml-dsa` | 0.1.2 | ML-DSA host and user keys in SSH |
| `sntrup-kem` | 0.1.0-rc.0 | NTRU Prime in SSH key exchange |
| `p384` | 0.14.0 | ECDH and ECDSA on P-384 in SSH |
| `p256` | 0.14.0 | ECDH and ECDSA on P-256 in SSH |
| `curve25519-dalek` | 5.1.0 | X25519 in SSH key exchange |
| `ed25519-dalek` | 3.0.0 | Ed25519 SSH keys |
