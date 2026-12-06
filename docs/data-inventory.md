# Data inventory

This page is for operators and reviewers who need to know what Ferrowarden keeps. It lists everything: every file and directory it writes or reads while it runs, what is held only in memory, and what leaves the process. It says what is secret, what is encrypted and what is not, and what an attacker gets from a copy of each.

It is kept true by a test. Every place in the source that writes to the filesystem carries a `// data-inventory: <id>` comment, and `cargo test` fails when such a comment names an id that has no row on this page, when a row names an id that no comment uses, or when a write has no comment. [How the page is kept true](#how-this-page-is-kept-true) says what the test can and cannot see. For the cryptography behind the "encrypted" columns see [cryptography.md](cryptography.md); for the properties these files support see [security.md](security.md).

## Contents

- [What a copy of the data volume gives an attacker](#what-a-copy-of-the-data-volume-gives-an-attacker)
- [Files Ferrowarden writes](#files-ferrowarden-writes)
- [Lifecycle: when each file is made, changed and removed, and what loss or a copy means](#lifecycle-when-each-file-is-made-changed-and-removed-and-what-loss-or-a-copy-means)
- [Write helpers](#write-helpers)
- [Files Ferrowarden reads](#files-ferrowarden-reads)
- [Written by something else](#written-by-something-else)
- [Held only in memory](#held-only-in-memory)
- [What leaves the process](#what-leaves-the-process)
- [How this page is kept true](#how-this-page-is-kept-true)

## What a copy of the data volume gives an attacker

The data volume (`/data` in the Compose files) holds the files below that are in the first group. Nothing in it is encrypted. What a copy gives, file by file:

| They have a copy of | They get | They do not get |
|---|---|---|
| `agent_keys.json` | The name, id, creation time and **policy** of every agent key (which credentials, methods, approvals, creates and rotations it may use), and the hash of each token, which names its algorithm: `sha384:<hex>`, or `sha256:<hex>` for a key made by release 0.3.x or earlier (a bare SHA-256 hex in a file 0.3.x wrote is read as that, and written tagged at the next save) | A token. The hash cannot be presented as a token: Ferrowarden hashes what it is given before it looks it up, so the hash of a hash matches nothing. Recovering a token from its hash means searching about 2^285 values |
| `approvers.json` | **The TOTP secret of every approver**, and so every future one-time code: they can approve through the admin API if they also hold the admin key, or through the page behind a notification link if they can reach the UI port and know a pending approval's id | The admin key, and a sign-in to the admin UI (which needs the vault master password or a local account) |
| `ui_accounts.json` (only with local accounts) | **The TOTP secret and an Argon2id hash of the password of every local account.** The secrets make the second factor worthless; the hashes can be attacked offline (m = 64 MiB, t = 3, p = 1 slows each guess, but a weak password falls) | The vault, unless a local account's password is the same as the master password |
| `kv_id_key` (only the KV backend) | The key behind the `kv_` ids in `vault_sync` events: with it, someone who also has the event log can confirm a guessed secret name | Any secret or any name |
| `reminders_state.json` | The date of the last rotation check | |
| The event file, if enabled | The security events: key names and ids, source addresses, the credential names and URLs agents sent, approvers' names | Any credential value, token or the master password (never written to an event) |

**An attacker who can write to the volume**, not only read it, can add an entry to `agent_keys.json` with the hash of a token they chose and so hold an agent key after the next start (the file is read at start), and can replace `approvers.json` with a secret they know (it is read on every use). None of these files is signed or checked for tampering, apart from the validation done when each is read (the shape, the policy patterns, names, the hash parameters of local accounts). Keep the volume writable by Ferrowarden alone.

**What a copy of the data volume does not give:** the vault (it is in Vaultwarden's own volume, `vaultwarden-data`, or in OpenBao or HashiCorp Vault, and Ferrowarden holds it only in memory), the master password, the Vaultwarden API key, the admin key and the TLS private key. Those are in the secret files and certificate files listed under [Files Ferrowarden reads](#files-ferrowarden-reads), or in memory.

**The `internal-pki` volume is different.** It holds the CA private key and the private key of the Vaultwarden certificate, in clear text. A copy of the CA key lets its holder issue a certificate for `vaultwarden` that Ferrowarden accepts for the vault connection, and so stand in for Vaultwarden: they would receive the API key's secret and, from an admin UI sign-in, the login hash derived from the master password. They still would not have the vault's contents decrypted, because the keys are derived from the master password, which Ferrowarden does not send. Ferrowarden never mounts this volume ([tls.md](tls.md#the-internal-ca-how-it-is-made)).

## Files Ferrowarden writes

Every file and directory the Ferrowarden binary writes, creates, renames, removes or changes the mode of. "Written by" is the process: the server (`ferrowarden`), or one of its commands (`ferrowarden approver`, `ferrowarden ui-account`, `ferrowarden internal-certs`). Modes are those set on Unix (Linux, in the container); on Windows no mode is set.

"Encrypted" means encrypted by Ferrowarden, and no file here is. The volume may be encrypted by the host (full-disk encryption, an encrypted Docker volume driver), which Ferrowarden does not know about.

| Inventory id | Path (default) and the setting that moves it | Written by | What is in it | Secret? | Encrypted? | Mode and owner |
|---|---|---|---|---|---|---|
| `agent-keys-file` | `keys_file` (`FERROWARDEN_KEYS_FILE`); no default, so without it keys are in memory only. The Compose files set `/data/agent_keys.json` | The server, when an agent key is created, revoked or its policy is changed (admin API or admin UI); `ferrowarden keys untag-sha256`, run by hand to go back to 0.3.x ([operations.md](operations.md#keys-made-before-040-and-going-back-to-03x-the-key-file)) | A JSON array: for each key `id`, `name`, `token_hash` (`sha384:` and the hex SHA-384 of the token; `sha256:` and the SHA-256 for a key made before 0.4.0), `created_at` and the policy lists (`credentials`, `methods`, `approval`, `create`, `rotate`) | The hashes are not usable as tokens (see above). The policies are not secret, but they say what each key may do | No | 0600; the user the server runs as (UID 999 in the image) |
| `approvers-file` | `approvers_file` (`FERROWARDEN_APPROVERS_FILE`); by default `approvers.json` in the directory of `keys_file`; with neither, in memory only | The server (admin UI enrolment and removal, and **every one-time code**: an accepted one records its step, a refused one adds its time to the approver's `failed_at`) and `ferrowarden approver add`, `remove` and `unlock`; the admin UI's reset of a lock clears the record | A JSON array: for each approver `name`, `secret` (the TOTP secret, base32, 160 random bits), `created_at`, `last_step` (the step of the last accepted code), `failed_at` (the times, in seconds since the epoch, of the approver's wrong codes in the last 30 days, at most 10, written only when there are any) and `locked` (written only when true: ten wrong codes in 30 days; it stays until the lock is reset or the approver is enrolled again). A file written by a pre-release build of 0.3.0 may hold `failed_codes` (a count without times, never in a release): it is read, turned into that many wrong codes from the moment of the first check (a count of ten or more is a lock), and not written again | **Yes**: the TOTP secrets | No: the server computes codes with them, so it must be able to read them | 0600; the process user. On Unix a file readable by group or others is refused at start and on every use |
| `agent-keys-lock` | The key file's path with `.lock` added (`agent_keys.json.lock`); the directory is made if it is missing | The server, at start when `keys_file` is set, and `ferrowarden keys untag-sha256` | Nothing: an empty file that an exclusive advisory lock (`flock`) is taken on. The server holds it from before it reads the key file until it exits, so a second Ferrowarden on the same key file stops at start, and `keys untag-sha256` refuses to run while Ferrowarden does | No | n/a | 0600; the process user |
| `approvers-lock` | The approver file's path with `.lock` added (`approvers.json.lock`); the directory is made if it is missing | The server and `ferrowarden approver`, whenever the approver store is used (at start, then for every enrolment, listing, removal and code check) | Nothing: an empty file that an advisory lock (`flock`) is taken on, so two processes cannot lose each other's change | No | n/a | 0600; the process user |
| `ui-accounts-file` | `ui.local_accounts_file` (`FERROWARDEN_UI__LOCAL_ACCOUNTS_FILE`); by default `ui_accounts.json` beside the approver file. Only used with `ui.local_accounts` | `ferrowarden ui-account add` and `remove`, and the server, when an account's code is accepted (it records the step) | A JSON array: for each account `name`, `password_hash` (an Argon2id PHC string), `secret` (TOTP, base32), `created_at`, `last_step` | **Yes**: the hashes and the TOTP secrets | No | 0600; the process user. Group or other access refuses the file |
| `ui-accounts-lock` | The local accounts file's path with `.lock` added | Using the local accounts store (at start with `ui.local_accounts`, then for every sign-in and command) | Nothing: the lock file | No | n/a | 0600; the process user |
| `reminders-state-file` | `reminders_state.json` in the directory of `keys_file`; no setting. Without `keys_file` nothing is written | The server, after each completed rotation-reminder check (once a day, and at a catch-up start) | `{"last_check":"YYYY-MM-DD"}`: the date of the last completed check | No | No | 0600; the process user |
| `kv-id-key-file` | `kv_id_key` in the directory of `keys_file`. Only with `vault.backend = "kv"` and a `keys_file` | The server, once, the first time it starts with the KV backend | 32 random bytes (raw, not text): the HMAC key behind the `kv_` ids of excluded secrets | **Yes**, mildly: see above | No | 0600; the process user |
| `events-file` | `events.file` (`FERROWARDEN_EVENTS__FILE`); empty (off) by default. The directory is created if it is missing | The server's event sink, for every event | JSON lines, one security event each ([events.md](events.md)) | No value or token is ever in an event. Names, addresses and the URLs agents sent are | No | 0640 (less the umask) when the server creates it; the process user. Rotated files keep the mode they had |
| `events-file-rotation` | `events.file` with `.1` to `.N` added (`events.file_keep`, default 10) | The same sink, when the file would pass `events.file_max_bytes` (default 50 MiB) | The older events | As above | No | As above |
| `pki-dir` | `PKI_DIR` (default `/pki`; the `internal-pki` volume) | `ferrowarden internal-certs`, the one-shot | The directory of the CA and the Vaultwarden certificate, created if it is missing | No | n/a | Whatever the volume has; the Compose file runs the one-shot as root |
| `pki-ca` | `PKI_DIR/ca.crt` and `ca.key` | `ferrowarden internal-certs` | The internal CA: its certificate (ECDSA P-384 or ML-DSA-87, 10 years) and its **private key** (PKCS#8 PEM) | **`ca.key` is a secret** | No: the key is a PEM file in clear text | `ca.key` 0600, `ca.crt` 0644; root with the Compose file |
| `pki-ca-next` | `PKI_DIR/ca-next.crt` and `ca-next.key`, and `ca-next.published` (when the next CA was first published, and its SHA-384, `sha384:<hex>`; `unknown` when a run found it in the published bundle without a record) | `ferrowarden internal-certs` | The next CA, while the current one has a year or less left or while a change of algorithm waits to take effect | **`ca-next.key` is a secret** | No | As `pki-ca` |
| `pki-ca-previous` | `PKI_DIR/ca-previous.crt` | `ferrowarden internal-certs` | The certificates of the CAs that were replaced (no keys), each kept while it can still verify a certificate | No | n/a | 0644 |
| `pki-server-cert` | `PKI_DIR/vaultwarden.crt`, `vaultwarden.key` and `vaultwarden.sans` | `ferrowarden internal-certs` | The certificate served for Vaultwarden by `traefik` (ECDSA P-384 or ML-DSA-87, up to 825 days), its **private key**, and the list of names the certificate was issued for | **`vaultwarden.key` is a secret** | No | The key 0600; the others 0644; root |
| `pki-modes` | The modes of the files above, set again on every run | `ferrowarden internal-certs` | n/a (changes modes only) | n/a | n/a | Certificates 0644, keys 0600 |
| `pki-lock` | `PKI_DIR/internal-certs.lock` | `ferrowarden internal-certs`, held for the whole run so two runs on the same volume never interleave | Nothing: the lock file | No | n/a | 0600; the user the one-shot runs as |
| `pki-ca-public` | `CA_PUBLIC_DIR/ca.crt` (default `/ca-public`; the `internal-ca-public` volume) | `ferrowarden internal-certs` | A PEM bundle of certificates and nothing else: the current CA, then the next and the previous one when they exist. Ferrowarden mounts this and trusts it as `vault.ca_file` | No | n/a | 0644; the directory 0755; root |
| `pki-server-tls` | `SERVER_TLS_DIR/vaultwarden.pem`, only when `SERVER_TLS_DIR` is set (the Compose files set `/server-tls`, the `vaultwarden-tls` volume) | `ferrowarden internal-certs` | The server certificate followed by its **private key**, in one file written in one rename (never a certificate beside the wrong key), and nothing else of `PKI_DIR`: `traefik` mounts this volume, not `internal-pki`, so the process that serves the certificate cannot read a CA key | **It holds `vaultwarden.key`, a secret** | No | 0600, the directory 0700; root |

The temporary files of a write and the helpers' own writes are in [Write helpers](#write-helpers) and below. `ferrowarden healthcheck` and `ferrowarden-mcp` (the agent-side bridge) write no files; `ferrowarden-mcp` logs to stderr. (Every `ferrowarden approver` and `ui-account` command, `list` included, opens the store and so creates its lock file.)

## Lifecycle: when each file is made, changed and removed, and what loss or a copy means

| Inventory id | Created | Changed | Removed | If it is lost | If it is copied |
|---|---|---|---|---|---|
| `agent-keys-file` | The first time a key is created (the directory too, if missing) | On every key creation, revocation and policy change, and by `keys untag-sha256`: the whole file is written to a new temporary file and renamed over it | Never by Ferrowarden. A revoked key's entry is dropped from the file when it is next written | Every agent key stops working (the token hash is not found). Agents need new keys from the admin API. Nothing else is lost | The policies are exposed; no token is |
| `approvers-file` | At the first enrolment | At each enrolment, removal, reset of a lock, accepted code and refused code for an enrolled approver | Never by Ferrowarden | Approvers are gone: no approval by code is possible until they are enrolled again (the admin UI's approval, which needs a sign-in, still is). A lost file with an approver's authenticator entry still in a phone means that entry no longer works | **Their secrets are exposed**: anyone can make their codes. Remove the approvers and enrol again |
| `agent-keys-lock` | At start (when `keys_file` is set) or by `keys untag-sha256` | Never: it is empty | Never | Created again | Nothing in it |
| `approvers-lock` | At start (when a path is set) or at the first command | Never: it is empty | Never | Created again | Nothing in it |
| `ui-accounts-file` | At the first `ui-account add` | At each add, removal and accepted code | Never by Ferrowarden | The accounts are gone. The sign-in with the vault (or the store) is not affected | The hashes and TOTP secrets are exposed: remove the accounts and add them again with new passwords |
| `ui-accounts-lock` | At start with `ui.local_accounts`, or at the first command | Never | Never | Created again | Nothing in it |
| `reminders-state-file` | After the first completed check | After each completed check | Never | The next start behaves like a first start: if today's check time has passed, it checks and sends the digest again | The date only |
| `kv-id-key-file` | At the first start with the KV backend and a `keys_file`. Never replaced when it exists: a file that is not 32 bytes stops the start | Never | Never | A new key is made and every `kv_` id in `vault_sync` events changes; nothing else | A reader of the event log can test guesses of excluded secrets' names against the ids |
| `events-file` | At start, when the sink is enabled (and again after a rotation) | Appended to, line by line | Never: a rotation renames it | Events written so far are gone; a new file starts | Everything in it, as above |
| `events-file-rotation` | When the file reaches `file_max_bytes`: `events.jsonl` becomes `.1`, `.1` becomes `.2` and so on | Renamed up by one on each rotation | The oldest (`.N`) is removed by the next rotation | Older events are gone | As above |
| `pki-dir` | At the first run of `internal-certs` | Never | Never | Created again, with a new CA | n/a |
| `pki-ca` | At the first run, if neither file exists. One of the two without the other is an error and nothing is changed | At the CA switch (see below): the next CA's key and certificate take their place | Never | A new CA is made if **both** are gone, and the server certificate is issued again under it. Traefik, which serves it, loads the certificate at start, so restart it, and restart Ferrowarden (it reads the published bundle only at start). Everything else that trusted the old CA (a browser, another service) must be given the new `ca.crt` | **The key lets its holder impersonate Vaultwarden to Ferrowarden** (and to anyone else who trusts the CA). [Replace the whole internal PKI](#if-a-key-of-the-internal-pki-is-copied) |
| `pki-ca-next` | When the current CA has a year or less left, has expired, or has another algorithm than `PKI_ALGORITHM`; `ca-next.published` by the run that first publishes it, marked pending just before the bundle is written and confirmed just after | Rewritten when a pending record's next CA turned out not to be in the published bundle (that run died before publishing) | At the switch, once the next CA is current: the key first, then the certificate, then `ca-next.published`; also when the next CA has another algorithm than `PKI_ALGORITHM` (expired or not): the certificate first, then the key, then `ca-next.published`. A key left without a certificate by an interrupted run is removed | **The pair:** the next run makes a new next CA only when one is due (the current CA ends within a year, or has another algorithm than `PKI_ALGORITHM`), and the 30 days of an algorithm change start again from its publication. **`ca-next.published` alone:** the next run keeps the pair. A next CA in the published bundle is recorded as `unknown`: a CA replaced only because it is ending switches at the latest switch, 14 days before it expires, not 30 days after that run; one replaced for its algorithm or names counts its 30 days from that run, which can only delay the switch. One that is not in the bundle is published again and recorded with that run's time | The key is a CA key, already trusted through the published bundle: [replace the whole internal PKI](#if-a-key-of-the-internal-pki-is-copied) |
| `pki-ca-previous` | At the switch: the old CA's certificate, added to those already there | Never | Each one when it has expired, at the next run | Certificates the old CA signed stop verifying for clients that had only that file: they are re-issued under the new CA at the switch anyway | Nothing secret |
| `pki-server-cert` | At the first run, or when the certificate is missing, not valid now, would not verify 30 days from now, is not signed by the current CA, does not match its key, or the requested names changed | At each of those re-issues. `vaultwarden.sans` is removed first and written last, so a run that stops in the middle is redone | Never | Issued again at the next run, with a new key | **The key lets its holder pose as Vaultwarden** to anyone who trusts the CA, until that certificate expires (up to 825 days). Issuing a new certificate does **not** end this: nothing revokes the old one, and Ferrowarden accepts any certificate the CA signed. [Replace the whole internal PKI](#if-a-key-of-the-internal-pki-is-copied) |
| `pki-modes` | n/a | On every run | n/a | n/a | n/a |
| `pki-lock` | At the first run | Never | Never | Created again | Nothing in it |
| `pki-ca-public` | At every run | Rewritten on every run (the same content when nothing changed) | Never | Written again at the next run | Nothing secret |
| `pki-server-tls` | At every run, when `SERVER_TLS_DIR` is set | Rewritten on every run from `PKI_DIR`, so it follows a certificate issued again | Never (a copy left behind when the variable is unset stays, and is stale) | Written again at the next run | As `pki-server-cert`: a copy of its key. Replacing the internal PKI replaces the copy at the next run |

**Temporary files.** A write goes to a temporary file in the same directory and is renamed over the target. The temporary file of `keys.rs` (agent keys, approvers, local accounts, reminders, the KV id key) is named `.<name>.<32 hex digits>.tmp`, is created exclusively and with mode 0600, is synced before the rename and is removed if the write fails. The `internal-certs` temporary file is `.<name>.tmp` in the same directory, removed before the write starts if a killed run left one, created exclusively with its final mode, and the directory is synced after the rename. A power cut can leave one temporary file behind. Ferrowarden does not read it.

### If a key of the internal PKI is copied

A copy of `ca.key`, `ca-next.key` or `vaultwarden.key` is ended only by no longer trusting the CA that signed it. Ferrowarden trusts every certificate the published CA bundle can verify; it checks no revocation and pins no certificate. Issuing a new Vaultwarden certificate under the same CA is not enough. Make a new CA, and with it a new server certificate, by removing every file of the internal PKI (the previous CA's certificate too, or the old CA stays in the published bundle) and running the one-shot again. Use your Compose project name for the volume:

```sh
docker compose stop traefik vaultwarden ferrowarden
docker run --rm -v ferrowarden_internal-pki:/pki alpine \
  rm -f /pki/ca.crt /pki/ca.key /pki/ca-next.crt /pki/ca-next.key /pki/ca-next.published /pki/ca-previous.crt \
        /pki/vaultwarden.crt /pki/vaultwarden.key /pki/vaultwarden.sans
docker compose run --rm internal-certs
docker compose up -d
```

`internal-certs` then finds no CA, makes one, issues the Vaultwarden certificate under it and publishes a bundle with only the new CA. Vaultwarden and Ferrowarden read their files at start, so they start with the new ones. Anywhere you imported `ca.crt` (a browser, an operating system, the Bitwarden CLI), remove the old CA and import the new bundle ([tls.md](tls.md#importing-a-bundle-of-two-cas)).

**The CA switch** (`pki-ca`, `pki-ca-next`, `pki-ca-previous`, `pki-server-cert`) has an order that lets any run finish what an earlier one began: the old certificate becomes `ca-previous.crt`, the next key becomes `ca.key` (the commit point), the next certificate becomes `ca.crt`, then `ca-next.key` and `ca-next.crt` are removed, and the Vaultwarden certificate is issued again. [tls.md](tls.md#the-internal-ca-how-it-is-made) has the schedule.

## Write helpers

The standard-library calls inside Ferrowarden's own write functions. They write to whatever path their caller names, which is why each caller above carries its own id; the helpers carry these.

| Inventory id | Where | What it does |
|---|---|---|
| `helper-keys-write-atomic` | `write_atomic` and `write_private` in `src/keys.rs`, used by the agent key file, the approver file, the local accounts file, the reminders state file and the KV id key | Creates the directory of the target if it is missing, creates the temporary file (exclusively, mode 0600), writes and syncs it, renames it over the target, removes it on failure |
| `helper-pki-write-atomic` | `write_atomic` in `src/pki/mod.rs`, used by every file of `internal-certs` | The same for the certificate files: removes a leftover temporary file, creates it exclusively with mode 0600 for a key and 0644 for a certificate, sets that mode exactly (the process umask can only have removed bits), writes, syncs, renames, syncs the directory, removes the file on failure |
| `helper-pki-remove` | `remove_if_exists` in `src/pki/mod.rs` | Removes a file; a missing file is not an error |
| `helper-pki-ca-pair` | `write_ca_pair` in `src/pki/mod.rs` | Writes a CA key then its certificate; if either write fails, removes both new files again, so no half pair is left |
| `helper-pki-set-modes` | `set_modes` in `src/pki/mod.rs` | Sets the mode of each file that exists: 0600 for keys, 0644 for certificates |

## Files Ferrowarden reads

These are read at run time and never written by Ferrowarden (it does not change, move or remove them). Most are made by the operator.

| Path and the setting that names it | Read by | What is in it | Secret? | When it is read |
|---|---|---|---|---|
| `ferrowarden.toml` in the working directory (`/app` in the image); optional | The server, `healthcheck` | Settings. The admin key, the notifier tokens, the metrics token and the vault API key cannot be set here | No secret by design | At start (and `healthcheck`) |
| `FERROWARDEN_ADMIN_KEY_FILE` | The server | The admin key | **Yes** | At start, once. The server keeps it in memory |
| `unlock_file` (`FERROWARDEN_UNLOCK_FILE`), with `unlock_mode = file` and the native backend | The server | The vault master password | **Yes** | At each unlock: at start, and again whenever the vault locks and Ferrowarden unlocks it again |
| `FERROWARDEN_VAULT_CLIENT_ID_FILE`, `FERROWARDEN_VAULT_CLIENT_SECRET_FILE` | The server (native backend) | The Vaultwarden API key | **Yes** (the secret) | At start, once |
| `vault.kv.role_id_file`, `vault.kv.secret_id_file` (AppRole) or `vault.kv.token_file` (token) | The server (KV backend) | The store's login or token | **Yes** | At every login to the store, so a new secret ID takes effect without a restart |
| `FERROWARDEN_METRICS_TOKEN_FILE`, `FERROWARDEN_NOTIFY_GOTIFY_TOKEN_FILE`, `FERROWARDEN_NOTIFY_NTFY_TOKEN_FILE`, `FERROWARDEN_NOTIFY_WEBHOOK_TOKEN_FILE` | The server | The metrics bearer token; the notifier tokens | **Yes** | At start, once (the metrics token only when metrics are on) |
| `tls_cert_file`, `tls_key_file` | The server; `healthcheck` reads the certificate | The listener's certificate and **private key** | **The key is a secret** | At start. Replacing them needs a restart |
| `vault.ca_file` (`FERROWARDEN_VAULT__CA_FILE`), `vault.kv.ca_file`, `forward_ca_file`, `notify.ca_file`, `events.syslog_ca_file` | The server | CA certificates (PEM) to trust for the vault, the KV store, forwarded requests, notifiers and a TLS syslog collector | No | At start only: the clients are built once, so a replaced bundle is read at the next start |
| `FERROWARDEN_AGENT_KEY_FILE`, `FERROWARDEN_CA_FILE` | `ferrowarden-mcp`, on the agent's side | The agent key; a CA for Ferrowarden's certificate | **The agent key is a secret** | At start of the bridge |
| `/etc/hostname` | The server, if a syslog sink is configured | The host name sent in syslog messages | No | At start |
| `/proc/self` (its owner) | The server, only to say which user it runs as in a "cannot read" error | The user id | No | When a secret file cannot be read |

Secret files named by `*_FILE` variables are read by Ferrowarden itself, into wiped memory, and are never put into the process environment ([security.md](security.md#3-admin-key-never-comes-from-a-config-file)). They are the operator's files: Ferrowarden does not create them, check their mode or change it. (It does check the mode of the files it writes itself and reads again: the approver file and the local accounts file are refused when group or others can read them on Unix. The agent key file is not checked.)

## Written by something else

Ferrowarden itself writes nothing else. These are written by the software around it, and are listed because they hold related data. This section is checked by hand: the test cannot see writes made by a dependency or another program.

| What | Written by | Holds |
|---|---|---|
| Docker's container logs (`json-file`, 50 MB by 10 files in the Compose file) | Docker | Everything the server writes to stdout and stderr: application logs, and the security events when the stdout sink is on (the default). No secret value; the same contents as the event file |
| `vaultwarden-data` | Vaultwarden | The vault, encrypted by the clients' keys (end to end). Ferrowarden never writes to it |
| Dependency writes | `tracing-subscriber` (stdout), `reqwest`, `hyper`, `rustls`, `tokio`, `axum-server` | **No files.** They hold connections and buffers in memory. `rustls` reads no operating-system trust store (the public roots are compiled in); `reqwest` keeps no cookie jar or cache on disk. Checked in the source of the pinned versions, not by a test |
| Core dumps and swap | The operating system | Anything in memory, if it is allowed. Ferrowarden disables core dumps and `ptrace` on Linux ([security.md](security.md#18-the-native-vault-backend)); swap is the operator's to turn off |

## Held only in memory

Nothing here is written to disk by Ferrowarden. Everything is lost when the process stops, and most is cleared earlier by the events named.

| What | Held for | Wiped? | Cleared by |
|---|---|---|---|
| The **master password** (file mode) | Only while the keys are derived at unlock | Yes (`Zeroizing`) | The end of the derivation. The password file stays on disk |
| The master password (manual mode, `POST /v1/unlock`) | The same: the request body is wiped after it is parsed, the password after the derivation | Yes | The end of the derivation |
| The vault keys: user key, organisation keys, the RSA key (native backend) | While the vault is unlocked | Yes | Locking the vault (Ferrowarden saw the account's user key or security stamp change, or the backend locked for another reason), or the end of the process |
| The **encrypted vault**: items as ciphertext (native backend) | While unlocked | No: it is ciphertext | A lock; replaced at every sync |
| The credential map: item ids and names, URIs, field names, which values exist, the `ferrowarden_*` field values | While unlocked, refreshed every `refresh_interval_secs` (300 by default) | No: ordinary strings, not overwritten when freed. They are not secret values | A lock |
| A credential **value** | For one request: decrypted, substituted, scrubbed from the response, then dropped | Yes (`Zeroizing`), except the copies the HTTP stack makes ([security.md](security.md#2-memory-zeroing-on-drop)) | The end of the request |
| The Vaultwarden access token (native backend) and the KV token | Until the vault locks; renewed or replaced by a new login | Yes, with the same limits | A lock |
| The Vaultwarden API key (client id and secret), the admin key, the notifier tokens, the KV role id and secret id | The life of the process | Yes | The end of the process |
| The metrics token | Only its SHA-384 digest is kept | n/a | The end of the process |
| Agent key hashes | The life of the process (and in `agent-keys-file`) | n/a | A revocation removes one |
| A new agent key's **token** | Until the create response is written, plus the HTTP stack's copy until it is sent | Yes, with the same limits | The end of that response. It is shown once and kept nowhere |
| **Captured sessions** (login tokens) | At most `sessions.max_ttl_secs` (24 hours by default; 30 minutes by default if the agent asks for no time), shortened by the token's own expiry | Yes | Expiry, a revocation or policy change of the key, a lock, a change of a credential the session was captured with, `DELETE /v1/sessions/{name}`, a restart ([sessions.md](sessions.md#what-ends-a-session)) |
| Approvals and grants | A pending approval for `approval.pending_ttl_secs` (10 minutes by default); a grant for the minutes the approver chose, at most `approval.max_grant_minutes` (8 hours by default) | n/a (no value) | A revocation or policy change of the key, a lock, a restart ([approvals.md](approvals.md#what-ends-a-grant-or-an-approval)) |
| Admin UI sessions, CSRF tokens, pending two-step sign-ins, lockout counters | A session: 15 minutes idle, 8 hours at most (defaults); a pending sign-in: 3 minutes, one per account, 16 at most; lockouts: 15 minutes | Session ids are held as SHA-384 digests only. A pending two-step sign-in holds the login hash in a wiped buffer | Sign-out, expiry, a restart |
| The key behind the notification link forms | The life of the process | Yes | A restart ends every open form |
| The SHA-384 digest of each pending approval's **link token** (the token itself is in the notification, and in the memory of the code that writes it for the length of that call) | While the approval is pending | The token: yes (`Zeroizing`). The digest: n/a | A decision, expiry, a revocation or policy change of the key, a lock, a restart |
| The event ring buffer behind `GET /v1/admin/audit` | The last `events.buffer_size` events (1000 by default) | n/a | A restart |
| Rate-limit tables, DNS answers for the deny list, metric values | The life of the process | n/a | A restart |

## What leaves the process

| Channel | What goes out | What does not |
|---|---|---|
| **A forwarded request** (to the target the agent named) | The method, URL, headers and body the agent sent, with each `{{vault:...}}` and `{{session:...}}` placeholder replaced by its value, to the one origin the credential is bound to. Only the headers the agent sent, minus the hop-by-hop ones and `x-fw-*`, plus `Content-Type: application/json` when a JSON body has no content type, and what the HTTP library adds (`Host`, `Content-Length` and `Accept: */*`, unless the agent set its own `Accept`) | The agent key and the admin key (refused in any header); other credentials; anything the policy refuses |
| **The vault** (Vaultwarden, over HTTPS to `vault.url`) | The API-key login (`client_id`, `client_secret`, device fields), then sync requests with the access token; for managed credentials, the encrypted new or changed item | The master password and keys derived from it. The admin UI sign-in sends the **login hash** of the password (PBKDF2 over the master key), never the password |
| **The KV store** (OpenBao or HashiCorp Vault) | The AppRole login or the token, capability lookups, reads of metadata and data, and with `vault.kv.managed_prefix` writes under that prefix | The values of secrets that are not asked for |
| **Events** (stdout, the event file, syslog, the `GET /v1/admin/audit` buffer) | One JSON object per action: time, action, outcome, reason code, source address, request id, agent key id and name, method, status, duration, the URL as the agent sent it (placeholders unreplaced, up to 2048 characters), credential names, session names, approvers' names, counts ([events.md](events.md)) | Credential values, tokens, token hashes, the admin key, the master password, the API prefix, anything Vaultwarden said. A value an agent typed into its own URL is in the URL the event records |
| **Notifications** (Gotify, ntfy, a webhook) | An allow-listed set: category, action, outcome, reason, key name and short id, credential names (three spelled out), the target host, source address, request id, counts. The approval prompt also carries the method, port and path ([notifications.md](notifications.md#what-a-notification-contains)) | Values, tokens, queries, headers, bodies, free-text event details |
| **Metrics** (`GET /metrics`) | Counters and gauges labelled from fixed vocabularies, key names and, only if enabled, up to 500 credential names ([metrics.md](metrics.md)) | URLs, hosts, addresses, header names, values |
| **Logs** (stdout, JSON) | Start-up and error messages, with error kinds | At `info` and `warn`: credential values, tokens, the admin key and the API prefix, which are never logged. At `debug` and `trace` the libraries' own output is switched on and nothing tests it ([logging.md](logging.md)) |
| **Responses to the agent** | The target's response, scrubbed; credential names and metadata; its own key's sessions as `[CAPTURED:name]` | Values; another key's anything |
| **Responses to the admin** | Key lists (no token, no hash), status, the audit buffer, approvals; a newly created key's token once | A token again; a hash |

## How this page is kept true

The test is `every_filesystem_write_is_tagged_and_every_tag_is_in_the_page` in [`src/docs_tests/inventory.rs`](../src/docs_tests/inventory.rs), part of `cargo test`.

- **In the code**, a write is a call to `fs::write`, `fs::rename`, `fs::copy`, `fs::create_dir`, `fs::create_dir_all`, `fs::remove_file`, `fs::remove_dir`, `fs::remove_dir_all`, `fs::set_permissions`, `File::create`, `OpenOptions::new` (which also covers every file opened for writing), `.set_permissions(`, `.set_len(`, `.persist(`, a temporary-file crate, or one of Ferrowarden's own write functions (`write_atomic`, `write_private`, `write_ca_pair`, `publish_ca`, `remove_if_exists`, `set_modes`). Each such call has a `// data-inventory: <id>` comment on one of the three lines above it. One comment may name several ids, separated by commas. A comment with no write below it is an error too (a stale tag).
- **On this page**, an id is a word in backticks in the "Inventory id" column of a table. Each id in the code must be there, and each id there must be in the code.
- **What the test skips**: comments, the inside of strings, and test code (items marked `#[cfg(test)]` or `#[test]`, and the files of a `#[cfg(test)] mod x;`).
- **What it cannot see**: writes made by a dependency, by a macro or through a renamed import; stdout and stderr (the page covers them); what the id means. Importing a writing function by its bare name (`use std::fs::write;`) is refused so that the call can be seen. Whether a row describes its file correctly is a review, which the [release checklist](cicd.md#release-checklist) asks for.
- **Reads are not checked.** The "Files Ferrowarden reads" table is kept by hand. When you add a setting that names a file, add a row.

To add a write: put the `// data-inventory: <id>` comment above it, add a row for the id to the tables above (what is written, secret, encrypted, mode, lifecycle, loss and copy), and run `cargo test --bin ferrowarden docs_tests`.
