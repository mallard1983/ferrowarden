# The KV backend: OpenBao and HashiCorp Vault

Ferrowarden can read its credentials from the **KV version 2 secrets engine** of [OpenBao](https://openbao.org) or HashiCorp Vault, instead of from Vaultwarden. Agents, keys, policies, host binding, placeholders, approvals, sessions, scrubbing, events, metrics and notifications work as they do with Vaultwarden: only where a credential is stored changes.

> **Status: read-only, part 1 of [#75](https://github.com/mallard1983/ferrowarden/issues/75).** This release reads secrets, binds them to hosts, asks for approval and tracks rotation reminders. It does **not** create or rotate credentials (part 3), and the admin UI **signs in through the store** (part 2: [admin-ui.md](admin-ui.md#signing-in-through-the-kv-store)). **The default stays Vaultwarden:** nothing changes unless you set `vault.backend = "kv"`.

- [What it is, and what it is not](#what-it-is-and-what-it-is-not)
- [Configuration](#configuration)
- [The token's policy](#the-tokens-policy)
- [How a secret becomes a credential](#how-a-secret-becomes-a-credential)
- [Authentication and renewal](#authentication-and-renewal)
- [Startup checks](#startup-checks)
- [Sync and reading values](#sync-and-reading-values)
- [Events and status](#events-and-status)
- [The admin UI](#the-admin-ui)
- [Security properties and limits](#security-properties-and-limits)
- [How it is tested](#how-it-is-tested)
- [Provenance and licence](#provenance-and-licence)

## What it is, and what it is not

- **In:** KV version 2 on OpenBao and on HashiCorp Vault, over the HTTP API. Reading, host binding, approvals and rotation reminders.
- **Out for now:** other secrets engines (dynamic database credentials, PKI, Transit), KV version 1, and **card items** (KV has no card type, and card handling is tied to Vaultwarden). Creating and rotating through KV (`vault.kv.managed_prefix`) is part 3.
- **No new dependency.** Ferrowarden uses its existing HTTP client. No OpenBao or Vault client library is used, and no code is copied from one.

A KV secret is **bound to hosts by a setting in its `custom_metadata`** (`ferrowarden_uris`). A secret without it is never offered to an agent.

## OpenBao and HashiCorp Vault

Both servers speak the same API for everything Ferrowarden uses. Only one thing is told apart: the `startup` event and the admin status say `openbao`, `vault` or `unknown` (`kv_flavour`). HashiCorp Vault has been under the BSL since 2023. Ferrowarden only talks to it over HTTP, with no linked code and no SDK, so its licence does not affect Ferrowarden's. OpenBao (MPL-2.0) is the target the project tests and documents first.

The version number cannot say which server it is: both projects are at 2.x. The flavour comes from what each answers without a token:

- `GET sys/health`: HashiCorp Vault sends `enterprise` and `echo_duration_ms`; OpenBao sends neither. Either means `vault`. (`performance_standby` is not a signal: OpenBao 2.5 sends it too.)
- `GET sys/seal-status`: OpenBao sends a `commit_date`, HashiCorp Vault a `build_date`. Without a Vault member in the health answer, a `commit_date` and no `build_date` means `openbao`.
- Anything else is `unknown`, which changes nothing else.

Checked against OpenBao 2.7.2 and HashiCorp Vault 2.2.1.

## Configuration

```toml
[vault]
backend = "kv"                      # "native" (Vaultwarden, the default) or "kv"

[vault.kv]
address   = "https://openbao.internal:8200"
ca_file   = "/ca/openbao-ca.crt"    # the only trust anchor for this connection
mount     = "secret"                # the KV version 2 mount
prefix    = "agents/"               # only secrets under this path are visible
namespace = ""                      # optional, sent as X-Vault-Namespace
auth      = "approle"               # "approle" (recommended) or "token"
role_id_file   = "/run/secrets/kv_role_id"
secret_id_file = "/run/secrets/kv_secret_id"
# token_file   = "/run/secrets/kv_token"     # auth = "token"
# managed_prefix = "agents/managed/"         # parsed and checked; no effect before part 3
# allow_extra_privilege = false
```

| Config key | Environment variable | Default |
|---|---|---|
| `vault.backend` | `FERROWARDEN_VAULT__BACKEND` | `native`. `kv` reads OpenBao or HashiCorp Vault |
| `vault.kv.address` | `FERROWARDEN_VAULT__KV__ADDRESS` | *(required)* `https://` only. Plain `http://` is refused, loopback included |
| `vault.kv.ca_file` | `FERROWARDEN_VAULT__KV__CA_FILE` | *(empty: the public roots)*. When set, **only** this CA is trusted for the store |
| `vault.kv.mount` | `FERROWARDEN_VAULT__KV__MOUNT` | `secret` |
| `vault.kv.prefix` | `FERROWARDEN_VAULT__KV__PREFIX` | *(empty: the whole mount)*. A trailing `/` is added |
| `vault.kv.namespace` | `FERROWARDEN_VAULT__KV__NAMESPACE` | *(empty)* |
| `vault.kv.auth` | `FERROWARDEN_VAULT__KV__AUTH` | `approle` or `token` |
| `vault.kv.role_id_file`, `vault.kv.secret_id_file` | `FERROWARDEN_VAULT__KV__ROLE_ID_FILE`, `FERROWARDEN_VAULT__KV__SECRET_ID_FILE` | *(required with `approle`)* files holding the role ID and the secret ID |
| `vault.kv.token_file` | `FERROWARDEN_VAULT__KV__TOKEN_FILE` | *(required with `token`)* |
| `vault.kv.managed_prefix` | `FERROWARDEN_VAULT__KV__MANAGED_PREFIX` | *(unset)*. Part 3: where creating and rotating will be allowed. It must be under `prefix`. Set now, it is checked and ignored (a warning at startup), and create and rotate requests are refused as when no managed collection is set |
| `vault.kv.allow_extra_privilege` | `FERROWARDEN_VAULT__KV__ALLOW_EXTRA_PRIVILEGE` | `false`. `true` starts even when the token can do more than read and list under the prefix (a warning) |

**Secrets are files.** The role ID, the secret ID and the token are read from the files named here, as with every other Ferrowarden secret (a Docker secret, a `chmod 400` bind mount): never from the configuration or the environment. Ferrowarden reads them itself, holds them in memory that is wiped when dropped, and never logs them. The role ID and secret ID files are read **again at each login**, so a secret ID replaced on disk is used the next time Ferrowarden signs in.

**Checked at startup** (a failure is a startup error that says what to fix):

- `vault.kv.address` is an `https://` URL without a user name, a password, a query or a fragment.
- The mount and the prefix are paths of letters, digits, `_`, `.` and `-`, with no `..`, no empty part and no `%`: what you wrote is what is asked of the server. The prefix gets its trailing `/`.
- The files the chosen method needs are set. Those of the other method are ignored, with a warning.
- **`unlock_mode = manual` is an error** with the KV backend: there is no master password to POST. `unlock_mode` is not required with KV and is `file` unless you say otherwise; `unlock_file` is ignored.
- **`vault.allow_cards` and `vault.allow_hidden_passwords` are errors** with the KV backend, not ignored settings. Both are Vaultwarden's: KV has no cards and no collections. A setting that is accepted and does nothing would still be reported as if it worked (the startup event and the status say `cards_enabled`), and someone who moved from Vaultwarden would believe cards are available. Remove them.
- `vault.url`, `vault.ca_file`, the Vaultwarden API key and `vault.managed.collection` are ignored with the KV backend (a warning when they are set). The address that agents may never be forwarded to is `vault.kv.address`.

## The token's policy

The token Ferrowarden holds should be able to **read and list under the prefix, and nothing more**. A minimal policy for `mount = "secret"` and `prefix = "agents/"` (change the paths to yours):

```hcl
# Ferrowarden, read-only (this release).
path "secret/metadata/agents/*" {
  capabilities = ["read", "list"]
}
path "secret/data/agents/*" {
  capabilities = ["read"]
}

# What Ferrowarden asks about itself. They are in the default policy; they are
# listed here so that a token created without it (token_no_default_policy) works.
path "sys/internal/ui/mounts/secret" {
  capabilities = ["read"]
}
path "sys/capabilities-self" {
  capabilities = ["update"]
}
path "auth/token/lookup-self" {
  capabilities = ["read"]
}
path "auth/token/renew-self" {
  capabilities = ["update"]
}
```

The same policy, with a role that signs in with AppRole (OpenBao's `bao` has the same commands as Vault's `vault`):

```sh
bao policy write ferrowarden-read ferrowarden-read.hcl
bao auth enable approle
bao write auth/approle/role/ferrowarden \
  token_policies=ferrowarden-read token_no_default_policy=true \
  token_ttl=1h token_max_ttl=24h token_type=service
# The role ID and the secret ID are credentials: make the files private
# before anything is written to them (a subshell keeps umask 077 to itself).
(
  umask 077
  bao read  -field=role_id      auth/approle/role/ferrowarden/role-id      > kv_role_id
  bao write -f -field=secret_id auth/approle/role/ferrowarden/secret-id    > kv_secret_id
)
```

Files that already exist (from an earlier run, or made with the default umask) may be readable by others: `chmod 600 kv_role_id kv_secret_id` them, and check who can read the directory they are in.

Keep the secret ID reusable (no `secret_id_num_uses`): Ferrowarden signs in again when the token reaches its maximum lifetime. The token must be a **service** token (a batch token cannot be renewed).

**Part 3 (not available yet; do not use it today).** Creating and rotating will need `create` and `update` on `data/<managed_prefix>*` only, and Ferrowarden will refuse to write outside `managed_prefix`, whatever an agent key's policy says:

```hcl
# Part 3 of #75: read plus create and rotate.
path "secret/data/agents/managed/*" {
  capabilities = ["create", "read", "update"]
}
path "secret/metadata/agents/managed/*" {
  capabilities = ["create", "read", "update", "list"]
}
```

### A token that can do more is refused

At startup Ferrowarden asks the server what the token may do (`sys/capabilities-self`). Anything beyond `read` and `list` on the prefix (`create`, `update`, `patch`, `delete`, `sudo`, `root`) **stops the start**, naming the capability and the path:

```text
the token can do more than read and list under vault.kv.prefix: `delete` on `secret/data/agents/*`.
Ferrowarden only reads here, so a token that can write is more than it needs ...
```

Narrow the policy, or set `vault.kv.allow_extra_privilege = true` to start anyway. A root token is over-privileged by this rule. Capabilities that are missing stop the start too (`no read capability on ...`). **This is a tripwire for a mistake, not least-privilege enforcement and not an audit of the policy.** It asks the server about four paths only (the prefix itself and `prefix*`, under `metadata` and under `data`), so a capability granted on another path (another prefix, `sys/...`, one exact secret) is not seen. Keep the policy narrow yourself.

## How a secret becomes a credential

**The credential name is the secret's path below the prefix.** `secret/agents/apps/db-admin` with `prefix = "agents/"` is `apps/db-admin`. Placeholders take such a name quoted: `{{vault:'apps/db-admin'}}`.

**Values come from the secret's data.** Reserved key names give the built-in values:

| Placeholder | Data key |
|---|---|
| `{{vault:NAME}}`, `{{vault:NAME:password}}` | `password`, or the **only key** if the secret has exactly one |
| `{{vault:NAME:username}}` | `username` |
| `{{vault:NAME:totp}}` | `totp`: an `otpauth://` URI or a base32 secret. The code is generated, the secret never leaves |
| `{{vault:NAME:notes}}` | `notes` |
| `{{vault:NAME:field:KEY}}` | any other key |

Details of the table:

- "The only key" counts the keys that are not Ferrowarden's own, and does not apply when that one key is `username`, `totp` or `notes` (a secret with only a user name has no password). With a `password` key that holds nothing, the other keys are not used instead.
- A value counts only when it is **text with something in it**: a number, a boolean, a list, an object, `null`, an empty string and a string of white space are not offered, as a built-in value or as a field. Store values as strings.
- `ferrowarden_next` and `ferrowarden_rotation` (part 3's pending password and record) and the other `ferrowarden_*` names are **never offered as fields**, in any letter case.

**Ferrowarden's settings for a secret live in its `custom_metadata`.** That is plain, non-secret text, readable with access to the metadata alone:

| `custom_metadata` key | Meaning |
|---|---|
| `ferrowarden_uris` | **Host binding**, as a space-separated list of URIs. **Required:** a secret without it (or with an empty one) is not offered and is counted as `no_binding`. The name is matched exactly |
| `ferrowarden_approval_max_minutes` | The longest **grant** for the credential, in minutes: a whole number from `0` to `approval.max_grant_minutes` ([approvals.md](approvals.md#write-credentials-sessions-and-the-cap-on-a-grant)). `0` means every use needs its own approval (no grant). An unreadable or out-of-range value, or the key given twice, counts as `0` and is reported as `approval_max_minutes_invalid`. It does not make a secret need approval on its own: it limits a grant only when something else requires approval, either `ferrowarden_approval` or a key's `approval` pattern that matches the secret (a key's policy is checked at the request, so the cap applies then). A secret that sets the cap but has no `ferrowarden_approval` is reported at sync as `approval_max_minutes_without_approval`: that is a warning that the item itself asks for no approval, not a statement that the cap is ignored, and a key's `approval` pattern still makes the cap bind. The name matches in any letter case |
| `ferrowarden_approval` | `required`: a human has to approve a request that uses the credential. What an approval allows is the same as for a Vaultwarden item: a **grant** to the agent key for that origin, for the minutes the approver chose ([grants](approvals.md#grants)). Any other value, an empty one included, also means required (so a typo can only make a credential stricter) and is reported as `approval_field_invalid`. The name matches in any letter case |
| `ferrowarden_rotate_days`, `ferrowarden_rotate_date` | [Rotation reminders](managed-credentials.md#rotation-reminders). "Last change" is the `created_time` of the **current version**. An invalid value is reported (`rotation_field_invalid`) and the secret is not tracked by that key |

Example, with OpenBao's `bao` (Vault's `vault` is the same). Put the value in from standard input, not the command line:

```sh
bao kv put -mount=secret agents/apps/db-admin - <<'JSON'
{"username": "svc-admin", "password": "<the password>", "api_key": "<another secret>"}
JSON
bao kv metadata patch -mount=secret \
  -custom-metadata=ferrowarden_uris="https://db.example.com https://admin.example.com" \
  -custom-metadata=ferrowarden_approval=required \
  -custom-metadata=ferrowarden_rotate_days=90 \
  apps/db-admin
```

Then an agent writes `{{vault:'apps/db-admin'}}` for the password, `{{vault:'apps/db-admin':username}}` for the user name and `{{vault:'apps/db-admin':field:api_key}}` for the other key.

**Which values exist is learned from the data's key names.** KV cannot list a secret's keys without reading the secret, and the listing, the placeholder checks and the agent's `detail` view need to know which values a credential has (`has_username`, `has_password`, `has_totp`, `has_notes` and the fields). So the sync reads the data of each **bound** secret **only to learn its key names and whether each holds text**, and drops the values at once: they go through the parser, are never stored, and appear in no log, event or error. An unchanged secret (the same version) is not read again at the next sync. The alternative is a `ferrowarden_keys` metadata key listing the data keys. It needs no read of any value, but it is one more thing every operator has to write and keep in step with the data, and it can lie. The design said "sync reads no secret values"; this is the one deviation, and it is the reason `read` on the data path is needed at sync as well as per request. A secret without `ferrowarden_uris` is never read.

### Secrets that are left out

A sync leaves out, and counts by reason in the `vault_sync` event (`excluded`, `excluded_reasons`, `excluded_ids`), a secret that:

| Reason | Why |
|---|---|
| `deleted` | its current version is deleted (its deletion time has passed) or destroyed |
| `no_binding` | has no `ferrowarden_uris`, or none that is a URI |
| `malformed_metadata` | its metadata is not the documented shape, or its `custom_metadata` is beyond KV's own limits (64 keys, 128-byte keys, 512-byte values) |
| `malformed_data` | its data is not a map of keys (too many keys, a repeated key) |
| `unreadable` | the token may list it but not read its metadata or data (a policy narrower than the prefix) |
| `invalid_path` | its name has an empty part, a `.` or `..` part, a control character, or is too long |
| `limit_reached` | the prefix has more than 5,000 secrets, or 5,000 folders: the rest are left out |
| `too_deep` | a folder is more than 16 levels below the prefix: what is under it is left out |

A secret with a metadata entry and no version yet is not counted: nothing was ever written.

**The ids in `excluded_ids` are not paths, and not guessable.** A path is a name, and names never go into events. An unkeyed hash of a path would not help: paths are short and predictable (`apps/proxmox`, `hr/payroll`), so anyone who reads the event log could hash guesses and confirm that a secret exists. The id of a secret is `kv_` and the first 16 hex digits of the **HMAC-SHA256 of its name (its path below the prefix) under an instance key**: the same every sync, and not computable without the key.

- **The instance key** is 32 random bytes from the operating system, wiped when dropped. With `keys_file` set, it is kept in a file `kv_id_key` **beside the agent key file**, created once (owner-only, written atomically) and read again at every start, so ids stay the same across restarts. A `kv_id_key` that cannot be read, or is not 32 bytes, **stops the start** and names the file; Ferrowarden never replaces it, because every id would change. Delete it yourself to start new ids. Without `keys_file` the key lives for the process only: the ids change at each restart (one `info` line says so). Keep the file out of backups that leave your hands: with it, someone can confirm guessed names.
- **To find the secret behind an id**, ask Ferrowarden: `GET /v1/admin/vault/excluded` (admin key) answers with what the last sync left out as `[{ "id", "reason", "name" }]`, at most 20 (as many as `excluded_ids` has). With the KV backend `name` is always there. The read leaves a `status_read` event with the count, never a name. See [api-reference.md](api-reference.md#get-v1adminvaultexcluded).

## Authentication and renewal

There is no master password. The backend is **unlocked while Ferrowarden holds a token the server accepts.**

- **AppRole** (recommended): `POST auth/approle/login` with the role ID and the secret ID from their files, read at each login and wiped at once.
- **Token:** the token from its file, looked up (`auth/token/lookup-self`) for its lease. A static token cannot be replaced.

**Renewal.** `auth/token/renew-self` runs on a timer at **two thirds of the token's lease**. Then:

- A renewal the server **refuses**, or one that comes back with a lease shorter than 90% of the longest seen (the token's **maximum lifetime** is near), makes an AppRole backend **log in again** at once, before the token ends.
- A static token cannot log in again: when it can no longer be renewed it is used until it ends, and then the backend locks.
- A renewal that fails because the server is unreachable is tried again in ten seconds, and before the token ends.
- A token with no lease (it never expires) is never renewed. A lookup that says `ttl: 0` but gives an `expire_time` is a token that ends then (renewed and watched as any other); one with nothing left of it is refused.
- The timer sleeps until the earliest deadline (a renewal, a retry or the token's end), never past one that is still ahead, and is woken at once when a session is installed or cleared (a sign-in, a lock).
- **A new token passes the same checks as the first.** An AppRole login that replaces a token runs the startup checks on it (the mount, the capabilities, the extra-privilege refusal) before it is used. A token that fails them is not installed and the backend locks; a check that could not be made because the server was busy is tried again and the backend stays as it was. A login that finishes after `lock()`, or after a newer sign-in, installs nothing.

**A refused read.** A `403` from the server on a data or metadata read makes Ferrowarden ask whether the token is still good (`lookup-self`). If it is, the policy refuses that secret: the request fails, the vault stays unlocked (a look-up is not repeated for 30 seconds, so a policy that refuses many secrets does not cost one each). If it is not, the token expired or was revoked: an AppRole backend logs in **once** and repeats the read; otherwise the backend is **locked**.

**Locked.** The `vault_lock` event's `cause` is `token_expired` (the token reached its end, or an AppRole login that followed was rejected) or `token_revoked` (the server stopped accepting it before its end). Then:

- the credential map, captured sessions and approval grants are cleared, as for any lock;
- `lock()` revokes nothing at the server and drops the token from memory;
- the existing re-unlock path means **"log in again"**: with AppRole, the next request or the next refresh signs in with the files; with a token, it reads the token file again (so a token replaced on disk recovers it, and the same token that was revoked does not);
- `POST /v1/unlock` does not exist for this backend (`unlock_mode` is `file`), and a password is refused if one is offered to the backend: KV does not unlock with a password.

The `vault_unlock` event's `mode` is `approle` or `token`, at startup and after a lock.

## Startup checks

Signing in, at startup and at every login after a lock, runs these in order, and a failure stops the start with a message that names what to fix:

1. **The token can read its own lease:** `GET auth/token/lookup-self`.
2. **The mount is KV version 2:** `GET sys/internal/ui/mounts/<mount>` must say type `kv` (or the older name `generic`) with `options.version = "2"`, and the mount's own path. A version 1 mount, another engine, or a mount the token cannot see is a startup error.
3. **The capabilities:** `POST sys/capabilities-self` for `<mount>/metadata/<prefix>`, `<mount>/metadata/<prefix>*`, `<mount>/data/<prefix>` and `<mount>/data/<prefix>*`. `list` on `metadata/<prefix>`, `read` and `list` on `metadata/<prefix>*` and `read` on `data/<prefix>*` are required; anything beyond `read` and `list` on the four paths [refuses the start](#a-token-that-can-do-more-is-refused).

**Why `sys/internal/ui/mounts/<mount>` and not `sys/mounts`.** Reading `sys/mounts` or `sys/mounts/<mount>/tune` needs a capability that the default policy does not grant and that a read-only token should not have. `sys/internal/ui/mounts/<mount>` is what the web UI uses: it answers any token that has access to something under the mount, and says the mount's `type`, `options` and `path`. It was checked against OpenBao 2.7.2 and HashiCorp Vault 2.2.1 with a token that has only the policy above (and no default policy). The flavour is detected before the token is used ([above](#openbao-and-hashicorp-vault)).

## Sync and reading values

- **Sync** (the refresher's tick, every `refresh_interval_secs`): `GET <mount>/metadata/<prefix>?list=true` for the prefix, **recursively**, then `GET <mount>/metadata/<path>` for each secret, and the data's key names when a secret's version changed. The depth is limited to 16 folders, the count to 5,000 secrets and 5,000 folders. A limit that is hit is reported (a log warning and the `limit_reached` and `too_deep` reasons), never silent. A sync that fails (the server is down, a listing that is not the documented shape) keeps the previous copy and is reported as `sync_failed`. **The first sync has to work:** signing in is not an unlock until the first listing succeeded. If it fails, the token is dropped, the `vault_unlock` event says `failure`, and the next attempt (the refresher, or the next request) signs in again.
- **A value is read only when a request uses it:** `GET <mount>/data/<path>`, once per forwarded request that names it, returned in a wiped string and dropped after substitution. Ferrowarden holds no value between requests. A change in the store applies on the next request, not the next sync; one deleted since the sync is "not found". **The binding is checked against the store at that moment:** the data answer carries the version's `custom_metadata` (a read of the metadata follows when it does not), and if `ferrowarden_uris`, `ferrowarden_approval` or `ferrowarden_approval_max_minutes` differs from what the request was checked against, the request is refused with `409 credential_changed` before the value leaves, nothing is sent, and the cache is refreshed. Narrowing a binding takes effect on the next request.
- **The cost** is a round trip per credential per request, which is acceptable for agent traffic.
- `vault_sync` is emitted when the credential count changes, when what is left out changes, or on failure.

## Events and status

| Where | What |
|---|---|
| `startup` | `vault_backend` = `kv`, `kv_mount`, `kv_auth` (`approle` or `token`), `kv_namespace_set` (bool) and `kv_flavour` (`openbao`, `vault` or `unknown`). `unlock_mode` is the sign-in method (`approle` or `token`). **Never** the address, a token, a path, the prefix or a file name |
| `vault_unlock` | `mode` = `approle` or `token` |
| `vault_lock` | `cause` = `token_expired` or `token_revoked` (also `vault_locked` and `forward_vault_locked` as for any backend) |
| `vault_sync` | as for Vaultwarden, with the reasons above and ids that are keyed hashes (no path, and none a dictionary could confirm) |
| `GET /v1/admin/status` | `vault_backend` = `kv`, and `kv`: `mount`, `auth`, `flavour` and `token_ttl_secs` (seconds the token has left; `null` when locked or when it never expires). **Never** the token or the address |
| `ferrowarden_build_info` | `vault_backend="kv"` |

## The admin UI

The admin UI signs in **through the store**: a userpass account of OpenBao or HashiCorp Vault, with login MFA (one TOTP method), and a policy that lets the account `update` the sentinel path `<mount>/data/<prefix>.ferrowarden-admin` (the secret does not have to exist). Ferrowarden calls the store's login, MFA and capabilities endpoints, then **revokes the token it was given** and keeps only a session, so no token of a person is held. The setup, the policy, `ui.kv_login_mount` and `ui.kv_require_mfa` are in [admin-ui.md](admin-ui.md#signing-in-through-the-kv-store). A deployment can also enrol its approvers on the host (`docker compose exec ferrowarden-kv /app/ferrowarden approver add NAME`) and approve with their one-time codes, through the admin API or the page behind the notification link ([read-write-credentials.md](read-write-credentials.md)), which needs no sign-in. Local Ferrowarden accounts are an opt-in fallback for either backend (`ui.local_accounts = true`); read [their setup and security warning](admin-ui.md#local-accounts) first.

## Security properties and limits

- The token, the role ID and the secret ID stay in memory only, are wiped when dropped and are never logged, evented, put in an error or shown in the UI or the API. The process is hardened as for the native backend (no core dumps on Linux).
- **TLS is required.** `https://` only, the CA from a file, and when `ca_file` is set it is the **only** trust anchor for the store. No proxy is used for the store, **redirects are not followed** (a standby node's `307` would send the token to a host you did not name; point `address` at the active node or at a load balancer that forwards requests), and every body has a size limit and every request a timeout.
- **Fail closed:** a secret without `ferrowarden_uris` is never offered; an unexpected response shape is an error, not a guess; a token that can do more than read refuses the start.
- **Agents never reach the store:** `vault.kv.address` is on the outbound deny list as Vaultwarden's address is, whatever `allow_private_targets` says.
- Values are read per request and not cached, so revoking a secret takes effect on the next request.
- **Limits:** the HTTP stack keeps its own copy of the request bytes of a login (the secret ID), and a value with JSON escapes may be copied once into the parser's buffer, neither of which can be wiped from here. A value is returned to the caller in a wiped string and substituted into the request, which the HTTP stack copies as for any backend. Only text values are offered. A secret is limited by what the server limits (512 KiB per value by default). A sealed or standby server is "unavailable": the cache is kept and the next refresh tries again.

## How it is tested

Two layers, like the native backend.

**Unit tests** (`cargo test --bins`, `src/vault/kv/`) run the backend against a mock KV server, in process: the parsing, the mapping table, the renewal timer's arithmetic, the checks and every failure path.

**The live suite** runs the **integration suite against real servers**, to the same standard as Vaultwarden: the two required CI jobs **`Integration tests (OpenBao)`** and **`Integration tests (HashiCorp Vault)`** ([cicd.md](cicd.md#the-kv-stack-in-ci)). Each brings up a stack of its own with no Vaultwarden in it:

- **`kv-server`**: OpenBao `2.7.2` or HashiCorp Vault `2.2.1` (one compose service, the image comes from `KV_SERVER_IMAGE`; the two binaries, `bao` and `vault`, are told apart by one entrypoint script). **Server mode, not dev mode**: storage on a volume (the integrated `raft` storage on one node, because OpenBao 2.7 no longer has the `file` backend and raft keeps its data in files just the same), **TLS with a certificate from the internal CA** (the same one Vaultwarden serves in the native stack), and a **real init and unseal** (one key share).
- **`kv-seed-prep` and `kv-setup`**, two one-shots. `kv-seed-prep` (Node, no network) turns the seed files and the first `hcl` block of this file into plain files. `kv-setup` is a shell script (`docker/kv-setup.sh`) in a container of the server's own image: it does everything below with the server's own CLI (`bao` or `vault`), reads the root token into its environment from the file it wrote (never an argument), passes the unseal key, the role ID and the secret ID to the CLI as files, and prints only fixed text and counts. Together they enable KV version 2 at `secret/`, AppRole and `userpass` (the admin UI signs in with it), write **the policy of this page, as written here** (the first `hcl` block of this file is read by the setup, so a policy in the documentation that does not work fails the suite), create the `ferrowarden` role as documented (`token_ttl=1h`, `token_max_ttl=24h`, a service token), and seed the **same credentials as the native stack** (`tests/seed/credentials.json`) as secrets under `agents/`: values as data keys, `ferrowarden_uris`, `ferrowarden_approval`, `ferrowarden_approval_max_minutes` and the reminder fields as `custom_metadata`. Cards, identities, SSH keys, re-prompt items and archived items are Vaultwarden's and are left out. They also seed the KV-only cases of `tests/seed/kv.json`: a secret without a binding, a soft-deleted one, one with a reminder value that cannot be read, and one with a folder in its name. They also set up the admin UI's sign-in: the policy `ferrowarden-ui-admin` (`update` on the sentinel path and nothing else), a TOTP login-MFA method with its enforcement, and three userpass accounts with random passwords (`fw-ui-admin` with the policy and MFA, `fw-ui-nomfa` with the policy and no MFA, `fw-ui-reader` with MFA and no policy), whose passwords and TOTP links go to `secrets-test/test_kv_ui_users` (mode 600, never printed). They can be run again on a configured server and change only what differs. The root token, the unseal key, the role ID and the secret ID go to `secrets-test/` (mode 600, never printed); they are test values.
- **`ferrowarden-kv`**, a Ferrowarden with `vault.backend = "kv"`, AppRole sign-in and the internal CA, on ports 3006 (API), 3007 (admin UI) and 9098 (metrics), with the same admin key, rate limits, approval timing and notifier as the instance the native stack tests.

**What runs against it.** `FERROWARDEN_TEST_BACKEND=kv` points the suite at that instance. Most of the suite is about Ferrowarden, not about where a credential is stored, and runs unchanged: policies, host binding, placeholders, approvals and grants, sessions, scrubbing, rate limits, events, metrics, reminders and the admin API. The two seed-derived checks (the listing and every offered placeholder) derive what they expect from the same seed files with the KV mapping of [this page](#how-a-secret-becomes-a-credential), written again in the test and not shared with the setup script. The tests that are about Vaultwarden skip under `kv`, each with a one-line reason: its encryption formats and the independent reader, cards, hidden passwords, the managed collection (create and rotate), and the admin UI's master-password sign-in. The admin UI's sign-in through the store is tested here (`test_kv_ui_*`): a sign-in with a password and a TOTP code, a wrong password, a wrong code (and the pending sign-in ending after three), an account without the policy (`not_authorized`), an account without MFA (`second_factor_missing`), the CSRF and origin checks, the sudo flow and an approval decided by the signed-in account. A TOTP code is used once, so the suite waits for the next 30-second step when it has none left, and the lockouts count five failures per address and ten in all: a second run within 15 minutes needs `docker compose -f docker-compose.test.yml restart ferrowarden-kv`. The MCP suite runs against the KV instance too.

**What only a real server can show** (`test_kv_*`): the token is renewed at two thirds of its lease and replaced at its maximum lifetime (a role with a 15 second lease, and requests served all along); a binding narrowed in the store is refused at once with `409 credential_changed`; a deleted secret is not offered after the next sync; a secret without a binding never is; a reminder value that cannot be read reaches the sync warning; a token that can do more than read (the root token) stops the start, with the message, and is not in it; `GET /v1/admin/vault/excluded` names what was left out with keyed ids while the `vault_sync` event has the ids and no name; and the `startup` event's `kv_flavour` is the server that is running. The tests change the server with its API and the root token, as an operator would, and put back what they changed.

**The secret gate** (`scripts/check-no-secrets.sh` with `FERROWARDEN_TEST_BACKEND=kv`) scans the log, the event file and the metrics of `ferrowarden-kv` for the root token, the unseal key, the role ID and the secret ID, the agent, admin, notifier and metrics tokens, and every seeded value. The token the AppRole login returned is in Ferrowarden's memory only and the tests never learn it, so it cannot be searched for.

To run it yourself, see [cicd.md](cicd.md#running-the-kv-stack-locally): `FERROWARDEN_TEST_KV=openbao scripts/dev-setup.sh` (or `vault`), then `FERROWARDEN_TEST_BACKEND=kv cargo test --test integration --test mcp -- --test-threads=1`.

## Provenance and licence

The backend is written from the published HTTP API documentation of [HashiCorp Vault](https://developer.hashicorp.com/vault/api-docs) (the AppRole and token auth methods, `sys/capabilities-self`, `sys/health`, `sys/seal-status`, `sys/internal/ui/mounts` and the KV version 2 secrets engine) and of [OpenBao](https://openbao.org/api-docs/), and checked against running servers. It uses **no OpenBao or Vault SDK and no code taken from one**, and no new crate: the HTTP client (`reqwest` with rustls), `serde` and `tokio` were already Ferrowarden's. Ferrowarden is licensed under FSL-1.1-ALv2; nothing of OpenBao (MPL-2.0) or HashiCorp Vault (BUSL-1.1) is linked or copied into it.
