# The KV backend: OpenBao and HashiCorp Vault

This is the reference for operators and reviewers of the KV backend. Ferrowarden can read its credentials from the **KV version 2 secrets engine** of [OpenBao](https://openbao.org) or HashiCorp Vault, instead of from Vaultwarden. Agents, keys, policies, host binding, placeholders, approvals, sessions, scrubbing, events, metrics and notifications work as they do with Vaultwarden: only where a credential is stored changes.

> **Deploying it:** [deploy-kv.md](deploy-kv.md) is the step-by-step guide (the store's policy and role, the Compose example in [`examples/kv/`](../examples/kv/), the first request, operations and troubleshooting). This page is the reference.
>
> **Status: [#75](https://github.com/mallard1983/ferrowarden/issues/75).** The backend reads secrets, binds them to hosts, asks for approval and tracks rotation reminders. The admin UI **signs in through the store** ([admin-ui.md](admin-ui.md#signing-in-through-the-kv-store)). **Only if you set `vault.kv.managed_prefix`**, agents can also **create** credentials and **rotate** them in two phases under that one folder ([below](#creating-and-rotating-credentials)). Without a managed prefix the backend is read-only and the token needs no write capability. **The default stays Vaultwarden:** nothing changes unless you set `vault.backend = "kv"`.

- [What it is, and what it is not](#what-it-is-and-what-it-is-not)
- [Configuration](#configuration)
- [The token's policy](#the-tokens-policy)
- [How a secret becomes a credential](#how-a-secret-becomes-a-credential)
- [Creating and rotating credentials](#creating-and-rotating-credentials)
- [Authentication and renewal](#authentication-and-renewal)
- [Startup checks](#startup-checks)
- [Sync and reading values](#sync-and-reading-values)
- [Events and status](#events-and-status)
- [The admin UI](#the-admin-ui)
- [Security properties and limits](#security-properties-and-limits)
- [How it is tested](#how-it-is-tested)
- [Provenance and licence](#provenance-and-licence)

## What it is, and what it is not

- **In:** KV version 2 on OpenBao and on HashiCorp Vault, over the HTTP API. Reading, host binding, approvals, rotation reminders, and, under `vault.kv.managed_prefix`, creating credentials and rotating them in two phases.
- **Out for now:** other secrets engines (dynamic database credentials, PKI, Transit), KV version 1, and **card items** (KV has no card type, and card handling is tied to Vaultwarden).
- **No new dependency.** Ferrowarden uses its existing HTTP client. No OpenBao or Vault client library is used, and no code is copied from one.

A KV secret is **bound to hosts by a setting in its `custom_metadata`** (`ferrowarden_uris`). A secret without it is never offered to an agent.

## OpenBao and HashiCorp Vault

Both servers speak the same API for everything Ferrowarden uses. Only one thing is told apart: the `startup` event and the admin status say `openbao`, `vault` or `unknown` (`kv_flavour`). HashiCorp Vault has been under the Business Source License (BUSL-1.1) since 2023. Ferrowarden only talks to it over HTTP, with no linked code and no SDK, so its licence does not affect Ferrowarden's. OpenBao (MPL-2.0) is the target the project tests and documents first.

The version number cannot say which server it is: both projects are at 2.x. The flavour comes from what each answers without a token:

- `GET sys/health`: HashiCorp Vault sends `enterprise` and `echo_duration_ms`; OpenBao sends neither. Either means `vault`. (`performance_standby` is not a signal: OpenBao 2.5 sends it too.)
- `GET sys/seal-status`: OpenBao sends a `commit_date`, HashiCorp Vault a `build_date`. Without a Vault member in the health answer, a `commit_date` and no `build_date` means `openbao`.
- Anything else is `unknown`, which changes nothing else.

Checked against OpenBao 2.7.3 and HashiCorp Vault 2.2.1.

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
# managed_prefix = "agents/managed/"         # create and rotate credentials here (and only here)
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
| `vault.kv.managed_prefix` | `FERROWARDEN_VAULT__KV__MANAGED_PREFIX` | *(unset: creating and rotating are off)*. The folder, below `prefix`, where agents may create credentials and rotate them (`agents/managed/`). It must be under `prefix` and not the prefix itself; a trailing `/` is added. Set, the token needs the write capabilities of [the policy](#the-tokens-policy) there and **nowhere else** |
| `vault.kv.allow_extra_privilege` | `FERROWARDEN_VAULT__KV__ALLOW_EXTRA_PRIVILEGE` | `false`. `true` starts even when the token can do more than it needs: more than read and list under the prefix, and, under `managed_prefix`, more than the write capabilities of the policy (a warning) |

**Secrets are files.** The role ID, the secret ID and the token are read from the files named here, as with every other Ferrowarden secret (a Docker secret, a `chmod 400` bind mount): never from the configuration or the environment. Ferrowarden reads them itself, holds them in memory that is wiped when dropped, and never logs them. The role ID and secret ID files are read **again at each login**, so a secret ID replaced on disk is used the next time Ferrowarden signs in.

**Checked at startup** (a failure is a startup error that says what to fix):

- `vault.kv.address` is an `https://` URL without a user name, a password, a query or a fragment.
- The mount and the prefix are paths of letters, digits, `_`, `.` and `-`, with no `..`, no empty part and no `%`: what you wrote is what is asked of the server. The prefix gets its trailing `/`.
- The files the chosen method needs are set. Those of the other method are ignored, with a warning.
- **`unlock_mode = manual` is an error** with the KV backend: there is no master password to POST. `unlock_mode` is not required with KV and is `file` unless you say otherwise; `unlock_file` is ignored.
- **`vault.allow_cards` and `vault.allow_hidden_passwords` are errors** with the KV backend, not ignored settings. Both are Vaultwarden's: KV has no cards and no collections. A setting that is accepted and does nothing would still be reported as if it worked (the startup event and the status say `cards_enabled`), and someone who moved from Vaultwarden would believe cards are available. Remove them.
- `vault.url`, `vault.ca_file`, the Vaultwarden API key and `vault.managed.collection` are ignored with the KV backend (a warning when they are set). The address that agents may never be forwarded to is `vault.kv.address`.

## The token's policy

The token Ferrowarden holds should be able to **read and list under the prefix, and nothing more** (and, if you set `managed_prefix`, to create and rotate there: [below](#creating-and-rotating-credentials)). A minimal policy for `mount = "secret"` and `prefix = "agents/"` (change the paths to yours):

```hcl
# Ferrowarden, read-only.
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
path "auth/token/revoke-self" {
  capabilities = ["update"]
}
```

The same policy, with a role that signs in with AppRole (OpenBao's `bao` has the same commands as Vault's `vault`). The policy files are in [`examples/kv/policies/`](../examples/kv/policies/) (a test keeps them identical to the blocks on this page), and [deploy-kv.md](deploy-kv.md) has the whole setup:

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

Keep the secret ID reusable (no `secret_id_num_uses`): Ferrowarden signs in again when the token reaches its maximum lifetime. The token must be a **service** token (a batch token cannot be renewed, according to the OpenBao and Vault documentation; the role above is made with `token_type=service`).

**Creating and rotating** (`vault.kv.managed_prefix`, [below](#creating-and-rotating-credentials)) needs more, and only under the managed prefix. **Add** this to the policy above (it is the same policy with a write section; the paths are for `managed_prefix = "agents/managed/"`):

```hcl
# Ferrowarden, read plus create and rotate under the managed prefix.
path "secret/data/agents/managed/*" {
  capabilities = ["create", "update", "read"]
}
path "secret/metadata/agents/managed/*" {
  capabilities = ["read", "list", "patch"]
}
```

What each is for: `create` on the data is a new secret and `update` a new version of one (a rotation); `read` is the rotation's read before it writes and what a sync does anyway. On the metadata, `read` and `list` are what a sync does, and `patch` is how the host binding of a new secret is written: a merge patch (`PATCH <mount>/metadata/<path>`, `application/merge-patch+json`, which both OpenBao and HashiCorp Vault document for KV version 2 metadata) that sets Ferrowarden's keys and keeps any other custom metadata. **`delete` is not needed and is not allowed**, and neither is `patch` on the data: Ferrowarden writes whole versions of the data with check-and-set, never a partial update, and never deletes or destroys anything. Nothing here is on the paths outside `managed_prefix`, and Ferrowarden refuses to write outside it whatever an agent key's policy says.

### A token that can do more is refused

At startup Ferrowarden asks the server what the token may do (`sys/capabilities-self`). Anything beyond `read` and `list` on the prefix (`create`, `update`, `patch`, `delete`, `sudo`, `root`) **stops the start**, naming the capability and the path. With a `managed_prefix` the two write paths under it may have exactly the capabilities of the policy above, and no more (`create`, `update`, `delete` and `sudo` on the metadata, `patch` and `delete` on the data, and `root` are refused there too: the data write of a create makes the metadata entry, and the only metadata write is the `patch`); a **missing** write capability also stops the start, naming it:

```text
the token can do more than read and list under vault.kv.prefix: `delete` on `secret/data/agents/*`.
Ferrowarden only reads here, so a token that can write is more than it needs ...
```

Narrow the policy, or set `vault.kv.allow_extra_privilege = true` to start anyway. A root token is over-privileged by this rule. Capabilities that are missing stop the start too (`no read capability on ...`). **This is a tripwire for a mistake, not least-privilege enforcement and not an audit of the policy.** It asks the server about four paths only without a managed prefix (the prefix itself and `prefix*`, under `metadata` and under `data`) and six with one (`data/<managed_prefix>*` and `metadata/<managed_prefix>*` too), so a capability granted on another path (another prefix, `sys/...`, one exact secret) is not seen. Keep the policy narrow yourself.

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
- `ferrowarden_next` and `ferrowarden_rotation` (a rotation's pending password and its record), `ferrowarden_approval`, `ferrowarden_approval_max_minutes`, `ferrowarden_windows`, `ferrowarden_redact`, `ferrowarden_rotate_days` and `ferrowarden_rotate_date` (matched trimmed and in any letter case) and `ferrowarden_uris` and `ferrowarden_created_by` (matched by exact name) are **never offered as fields**, and they do not count when "the only key" is looked for: a secret with the one key `token` still resolves `{{vault:NAME}}` to it while a rotation is pending. Any other key that starts with `ferrowarden_` is an ordinary key: it is offered as a field and counts when "the only key" is looked for.

**Ferrowarden's settings for a secret live in its `custom_metadata`.** That is plain, non-secret text, readable with access to the metadata alone:

| `custom_metadata` key | Meaning |
|---|---|
| `ferrowarden_uris` | **Host binding**, as a space-separated list of URIs. **Required:** a secret without it (or with an empty one: no entry after splitting at white space) is not offered and is counted as `no_binding`. Only the first 64 entries are kept, the rest silently dropped. An entry that is not a valid URI is kept and matches no target, so a secret whose only entry is junk is offered but unusable. The name is matched exactly |
| `ferrowarden_approval_max_minutes` | The longest **grant** for the credential, in minutes: a whole number from `0` to `approval.max_grant_minutes` ([approvals.md](approvals.md#write-credentials-sessions-and-the-cap-on-a-grant)). `0` means every use needs its own approval (no grant). An unreadable or out-of-range value, or the key given twice, counts as `0` and is reported as `approval_max_minutes_invalid`. It does not make a secret need approval on its own: it limits a grant only when something else requires approval, either `ferrowarden_approval` or a key's `approval` pattern that matches the secret (a key's policy is checked at the request, so the cap applies then). A secret that sets the cap but has no `ferrowarden_approval` is reported at sync as `approval_max_minutes_without_approval`: that is a warning that the item itself asks for no approval, not a statement that the cap is ignored, and a key's `approval` pattern still makes the cap bind. The name matches in any letter case |
| `ferrowarden_windows` | When the credential may be used: entries such as `Mon-Fri 02:00-05:00` or `22:00-02:00`, separated by a semicolon or a new line, at most 16, in `approval.time_zone` ([approvals.md](approvals.md#time-conditions)). Outside them a request is refused `409` `outside_window` before anybody is asked. Unreadable, or given twice: the credential cannot be used (`403` `credential_windows_invalid`), and the sync reports `warnings.windows_invalid`. Matched trimmed and in any letter case |
| `ferrowarden_redact` | Extra output rules for secrets Ferrowarden never knew: a JSON object, `{"json_fields":["apiKey"],"patterns":["ghp_[A-Za-z0-9]{36}"]}` (at most 16 rules, each 1 to 256 characters). In a JSON body the value of every member named in `json_fields` becomes `"[REDACTED]"`, and every match of a pattern becomes `[REDACTED]`, in the response of every forward that uses the secret and in the output of every SSH run that uses it ([api-reference.md](api-reference.md#post-v1forward)). Unreadable (not that object, no rule, a bad rule), or given twice: the secret cannot be used (`403` `credential_redact_invalid`). It is part of what the live read is compared with, so a rule changed after the last sync refuses the request (`409` `credential_changed`) until the next sync. Matched trimmed and in any letter case |
| `ferrowarden_approval` | `required`: a human has to approve a request that uses the credential. What an approval allows is the same as for a Vaultwarden item: a **grant** to the agent key for that origin, for the minutes the approver chose ([grants](approvals.md#grants)). Any other value, an empty one included, also means required (so a typo can only make a credential stricter) and is reported as `approval_field_invalid`. The name matches in any letter case |
| `ferrowarden_kind` | `ssh_key`: the secret holds an SSH private key for the SSH client ([below](#ssh-keys)). The only value; any other makes the secret `malformed_metadata`. Matched trimmed and in any letter case. Without it a secret is an ordinary credential, whatever its data holds |
| `ferrowarden_created_by` | The name of the agent key that created the secret (only written by a create, [below](#creating-and-rotating-credentials)). Informational |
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
  agents/apps/db-admin
```

Then an agent writes `{{vault:'apps/db-admin'}}` for the password, `{{vault:'apps/db-admin':username}}` for the user name and `{{vault:'apps/db-admin':field:api_key}}` for the other key.

**Which values exist is learned from the data's key names.** KV cannot list a secret's keys without reading the secret, and the listing, the placeholder checks and the agent's `detail` view need to know which values a credential has (`has_username`, `has_password`, `has_totp`, `has_notes` and the fields). So the sync reads the data of each **bound** secret **only to learn its key names and whether each holds text**, and drops the values at once: they go through the parser, are never stored, and appear in no log, event or error. An unchanged secret (the same version) is not read again at the next sync. The alternative is a `ferrowarden_keys` metadata key listing the data keys. It needs no read of any value, but it is one more thing every operator has to write and keep in step with the data, and it can lie. The original design had the sync read no secret values; this is the one deviation from it, and it is why `read` on the data path is needed at sync as well as per request. A secret without `ferrowarden_uris` is never read.

### SSH keys

A KV secret is an SSH key when its `custom_metadata` has `ferrowarden_kind = ssh_key`. Its data holds the private key in OpenSSH format in the key `private_key`, and may hold its public key in `public_key`. `POST /v1/ssh/exec` reads it (`src/vault/ssh_key.rs`) for each run of a target whose `key` names it, and for a profile's `git_key`.

```sh
P=agents/ssh/docker1_ro
bao kv metadata get -mount=secret "$P"     # must answer "No value found"
bao kv metadata put -mount=secret -custom-metadata=ferrowarden_kind=ssh_key "$P"
bao kv put -mount=secret -cas=0 "$P" private_key=@docker1_ro.key public_key=@docker1_ro.pub
bao kv metadata get -mount=secret "$P"     # custom_metadata: ferrowarden_kind only
```

**Write an SSH key to a new path, never over an existing credential, and mark it before the key is in it.** The order is what keeps the key from being offered as a credential:

- **The marker comes first.** From the moment the path has data, this Ferrowarden sees an SSH key and nothing else there, whatever `custom_metadata` gains later: a `ferrowarden_uris` that someone adds is not used. Written the other way round (data, then marker), a path that has, or is given, a `ferrowarden_uris` before the marker lands is an ordinary bound credential whose value is the private-key text, and stays one if the marker step fails.
- **The data write is create-only** (`-cas=0`): the server refuses it if the path already has data, whoever wrote it, even if they wrote it after the first check. If it is refused, stop and pick another path; do not drop `-cas=0`. A refusal means someone else wrote the path, and by then `metadata put` has replaced its `custom_metadata` with the marker, so their secret is now an SSH key and not offered as a credential: the steps changed something that is not yours. That is why the next point is not optional.
- **The keys get a folder no one else writes.** Keep SSH keys under their own prefix (`agents/ssh/` here) and give write access to it (`create`, `update` on `<mount>/data/agents/ssh/*` and `<mount>/metadata/agents/ssh/*`) only to the person or tool that provisions keys. Not Ferrowarden's own token: keep the prefix outside `vault.kv.managed_prefix`, the one folder where agents create credentials. With no other writer there, no one can make a path in it between the steps, and the checks above only confirm what the policy already ensures.
- **The last check** confirms that `custom_metadata` holds the marker and nothing else. With a `ferrowarden_uris` there, an older Ferrowarden would offer the key (below): remove it.

KV also keeps a path's earlier versions, so a credential replaced by a key in place would keep both. To replace a credential with a key, make the key at a new path, point the target's `key` at it, then delete the old credential.

- **Older Ferrowarden versions do not know the marker.** A Ferrowarden from before this one ignores `ferrowarden_kind`: if such a process can read the secret and the secret has `ferrowarden_uris`, that process serves the private-key text through ordinary `{{vault:...}}` substitution (still under its credential policy, host binding and approval). A secret with no `ferrowarden_uris` is not offered by it at all. Before marking a secret as an SSH key, remove `ferrowarden_uris` from it (or the older process's access to it), and keep it that way through a rollback.
- **No host binding.** The key is never sent to a host, so `ferrowarden_uris` is not needed (and, if given, is not used). The sync does not read the secret's data at all: the key is read when the SSH client uses it.
- **Never a value an agent or an HTTP request can reach.** The credential is listed with `type: "ssh_key"` and `unavailable`, and a placeholder that names it, in any selector, is refused with `403` before anything is read. The backend does not read its other keys as values or fields, and it is not rotated. Its other data keys are ignored.
- **Read and write keys.** `ferrowarden_approval` and `ferrowarden_approval_max_minutes` in `custom_metadata` mean what they mean for any secret: a secret with `ferrowarden_approval` is a write key.
- **The same checks as for any read.** The key is read with the binding and approval as the sync saw them: a secret whose `custom_metadata` changed since (the marker included) is refused. The kind is checked against what the read asked for, at the end of the read: an ordinary read of a secret that has become an SSH key since the listing is refused, and so is an SSH read of one that has stopped being a key, so private-key text cannot reach the ordinary field reader by a race with a sync. The SSH client also gets the approval setting from the metadata of that same read; if it differs from what the caller planned with (approval added, or the grant cap changed since it listed), the read is refused and the caller must list and plan again. A passphrase-protected key, text that is not an OpenSSH private key and a `public_key` that is not the private key's are refused with an error that names the secret.

### Secrets that are left out

A sync leaves out, and counts by reason in the `vault_sync` event (`excluded`, `excluded_reasons`, `excluded_ids`), a secret that:

| Reason | Why |
|---|---|
| `deleted` | its current version is deleted (its deletion time has passed) or destroyed |
| `no_binding` | has no `ferrowarden_uris`, or an empty one (an SSH key needs none) (no entry after splitting at white space). Entries that are not URIs do not make it `no_binding`: such a secret is offered and matches no target |
| `malformed_metadata` | its metadata is not the documented shape (one without its top-level `created_time` included), its `custom_metadata` is beyond KV's own limits (64 keys, 128-byte keys, 512-byte values), or its `ferrowarden_kind` is not `ssh_key` |
| `malformed_data` | its data is not a map of keys (too many keys, a repeated key) |
| `unreadable` | the token may list it but not read its metadata or data (a policy narrower than the prefix) |
| `invalid_path` | its name has an empty part, a `.` or `..` part, a control character, or is too long |
| `limit_reached` | the prefix has more than 5,000 secrets, or 5,000 folders: the rest are left out |
| `too_deep` | a folder is more than 16 levels below the prefix: what is under it is left out |

A secret with a metadata entry and no version yet is not counted: nothing was ever written.

**The ids in `excluded_ids` are not paths, and not guessable.** A path is a name, and names never go into the `vault_sync` event. (They do appear in the events about a request or a write that names the credential, such as `forward` and `credential_create`.) An unkeyed hash of a path would not help: paths are short and predictable (`apps/proxmox`, `hr/payroll`), so anyone who reads the event log could hash guesses and confirm that a secret exists. The id of a secret is `kv_` and the first 16 hex digits of the **HMAC-SHA-384 of its name (its path below the prefix) and the time the secret was made, under an instance key**. The time is the top-level `created_time` of the secret's metadata: it stays the same across versions and changes when the metadata is deleted and the secret written again. So the id is the same every sync while the secret lives, a new version keeps it, and **a secret made again at the same path is a new item with a new id**: a grant, a session or a one-shot approval of the old one does not cover it ([approvals.md](approvals.md#which-credentials-need-approval)). A name left out before its metadata could be read (a folder, an invalid name, a secret over the limits, metadata it may not read or that is malformed) has the id of the name alone. Neither is computable without the key.

- **The instance key** is 32 random bytes from the operating system, wiped when dropped. With `keys_file` set, it is kept in a file `kv_id_key` **beside the agent key file**, created once (owner-only, written atomically) and read again at every start, so ids stay the same across restarts. (They changed in 0.4.0, when the ids moved from HMAC-SHA-256 to HMAC-SHA-384, and once more in 0.6.0, when they came to include the time the secret was made.) A `kv_id_key` that cannot be read, or is not 32 bytes, **stops the start** and names the file; Ferrowarden never replaces it, because every id would change. Delete it yourself to start new ids. Without `keys_file` the key lives for the process only: the ids change at each restart (one `info` line says so). Keep the file out of backups that leave your hands: with it, someone can confirm guessed names.
- **To find the secret behind an id**, ask Ferrowarden: `GET /v1/admin/vault/excluded` (admin key) answers with what the last sync left out as `[{ "id", "reason", "name" }]`, at most 20 (as many as `excluded_ids` has). With the KV backend `name` is always there. The read leaves a `status_read` event with the count, never a name. See [api-reference.md](api-reference.md#get-v1adminvaultexcluded).

## Creating and rotating credentials

Set `vault.kv.managed_prefix` (for example `agents/managed/`, below `prefix`) and an agent key with a `create` or `rotate` policy can do what it can with the Vaultwarden backend: `POST /v1/credentials`, and the rotate start, commit and abort routes. **The routes, the key's policy checks, the human's approval, the errors and the events are the same** ([managed-credentials.md](managed-credentials.md)); this section is what differs. Ferrowarden writes **only under `managed_prefix`**, whatever a key's policy says; everything else under `prefix` stays read-only. Without the setting, creating and rotating answer as if no managed collection were set.

**The managed prefix is the backend's one "managed collection".** The status (`GET /v1/admin/status`, `managed_collection`) and the approvals name it by the prefix (`agents/managed/`), with how many credentials are under it; a credential is *managed* when its path is under it.

### The name of a created credential

A credential created as `github-bot` is the secret `<mount>/<prefix><managed folder>/github-bot`, and **its credential name is its path below `prefix`**, like any other secret's: `managed/github-bot` for `prefix = "agents/"` and `managed_prefix = "agents/managed/"`. That is the name in the answer of the create (`name` and `placeholder`), in its event and in the listing, and it is what a placeholder takes, quoted because of the `/`: `{{vault:'managed/github-bot'}}`. A key's `create` patterns are matched against the name that was **asked for** (`github-bot`), and its `credentials` and `rotate` patterns against the credential name (`managed/github-bot`): a key that creates `agent_*` and rotates what it created needs `rotate = ["managed/agent_*"]`.

A name may have `/` in it (`team/db`, which makes a folder). It must be usable as a path: no empty part, no `.` or `..`, no control character, at most 255 bytes a part and 1,024 in all (counting the managed folder). One that is not is a `400` before any approval. So is a URI with white space, and URIs that together are longer than 512 bytes: KV stores the binding in one custom-metadata value, which the server limits to 512 bytes.

### A create

1. The agent's request is checked, and a human approves it, exactly as for Vaultwarden. The name must be free: a path that exists in the store is refused with `409 credential_exists`, including one that is **not offered** (a secret with no binding) and a **deleted** one: deleting the data (or a version) keeps the metadata, and the name stays taken until the metadata is deleted permanently (`DELETE <mount>/metadata/<path>`, `bao kv metadata delete`), which also destroys every version.
2. **The data is written first**, with `options.cas = 0` (the server writes only if the secret does not exist): `password`, and `username` if one was given. Nothing else is data. If the path exists, the server refuses, nothing was written and nothing of the existing secret is touched.
3. **Then the metadata**, as a merge patch so that any other custom-metadata key stays: `ferrowarden_uris` (the URIs, separated by a space), `ferrowarden_approval = required` if the request asked for it, and `ferrowarden_created_by`. The metadata goes second on purpose: until it lands the secret has no binding, and a sync leaves it out (`no_binding`), so **a half-made secret is never offered**. (The other order would write custom metadata onto a secret that already exists before its existence has been checked.)

#### A create that fails half-way

If the second write fails, or its answer is lost, Ferrowarden **leaves the data where it is** (a delete could take versions that someone else wrote since) and answers `502 credential_create_unfinished`, naming the credential. The same answer is given when the outcome of the first write is not known (a timeout, a server error). The secret may then exist **without a binding** (not offered, not in the listing), or, if the lost answer was in fact a success, **with** its binding. A first write the server refused (a policy, a bad request) is `vault_write_failed`: nothing was written.

A person finishes it by hand, after **looking at what is there** (`bao kv metadata get` and `bao kv get` on the path):

- **To keep it:** set every key the create would have set, **`ferrowarden_approval = required` first if the request asked for approval** (the approval event and the request say so), then `ferrowarden_uris` and `ferrowarden_created_by`. Setting only the binding would offer a secret that was meant to need approval on every use.
- **To drop it:** delete its metadata permanently (`DELETE <mount>/metadata/<path>`, `bao kv metadata delete`), which also destroys every version. Deleting only the data keeps the name taken.

Until one or the other is done, a create of the name is `409 credential_exists`.

### A rotation

Rotation has the two phases of [managed-credentials.md](managed-credentials.md#rotating-a-credential), with the pending value kept in the **data** of the secret:

| Phase | What is written (always a whole new version, based on the current one) |
|---|---|
| **Start** (approved) | the current data plus `ferrowarden_next` (the new password) and `ferrowarden_rotation`, a record of a random **rotation id** and the **version number the start wrote**. Refused (`rotation_in_progress`) when either key is there already |
| **Commit** | the pending value becomes the password; both reserved keys are removed; every other key, including one a person edited meanwhile, is kept |
| **Abort** | both reserved keys are removed and nothing else changes. Only the rotation id is checked, as with Vaultwarden: a person can abort whatever they changed in the password or the pending value. It still needs both reserved keys to be there and the record to read; otherwise it is `409 vault_conflict` and a person has to look |

`{{vault:NAME}}` stays the current password during the rotation and `{{vault:NAME:next}}` is the pending value. The pending value and the record are never offered as fields, and the listing (`rotation_pending`, `rotation_id`) is read from the data's key names and the record, which hold an id and a number and no secret.

**A commit looks at what happened since the start.** The record names the version the start wrote, and the commit reads that version again: if its password is not the current one, **a person changed the password** (`409 vault_conflict`, the password was changed after the rotation started); if its pending value is not the current one, **a person replaced the pending value** (`409 rotation_mismatch`). Nothing is written in either case. A record that is missing, does not read, or names a version that was deleted or destroyed is a state a person has to look at (`vault_conflict`); an id that is not the one named is `rotation_mismatch`. An abort with the right id still works when the record and the pending key are there and read, even if the version the start wrote is gone.

**Check-and-set on every write.** Each write names the version it is based on (`options.cas`), so a change made by someone else between the read and the write is refused by the server, and is `409 vault_conflict`: never retried, never overwritten. It is stronger than Vaultwarden's: that server compares revision dates to the second.

**The history is KV's version history, not a password history.** The old password stays in the version before the commit, and a pending value that was aborted (or replaced by a person) stays in the version the start wrote (or the person wrote). KV keeps **the last 10 versions** of a secret by default. That is the OpenBao and Vault default as documented upstream, not something Ferrowarden sets or tests. (`max_versions` is the setting: on the mount, `0` means that default of 10; on a secret, `0` means the mount's setting.) An old password is readable for as long as it is among the kept versions. For a longer history set a larger `max_versions` explicitly, on the mount or on the secrets. Ferrowarden never deletes or destroys a version, and its token cannot.

**Two limits of check-and-set, which compares version numbers only.** (a) A rotation step reads the secret's metadata after its data and refuses a secret made again since the last sync (`409 vault_conflict`, the item no longer exists: it is a new item with a new id). But if a managed secret is permanently deleted (its metadata deleted) and created again between that read and the step's write, the new secret starts again at version 1, and a write based on the old secret's version 1 can land on it. (b) A soft delete of the current version while a rotation write is in flight is not seen by check-and-set: the write makes a new live version. **Do not delete or recreate a managed secret while a rotation is pending; abort the rotation first.** **Do not delete or recreate one while a rotation may be starting either:** a start reads the secret before it writes the pending value, so stop the agents' rotation requests (or let those in flight finish) before you delete and make it again.

**Only a login under the managed prefix is rotated:** the secret must be under it (`credential_not_managed` otherwise, the same answer as for a name that does not exist) and have a password (`password`, or the only key that is not Ferrowarden's own; `credential_not_rotatable` otherwise). Data values that are not text (numbers, lists, objects) are written back as they were read, within what JSON numbers can hold here: an integer beyond 64 bits, or a float with more precision than an `f64`, does not come back exactly.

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
- **A token that is not used any more is revoked.** A new token that the checks refuse, that could not be checked, or that came after `lock()` or a newer sign-in is revoked (`auth/token/revoke-self`), and so is the token a new login replaced. Each revocation runs on its own, after the new token is in place or refused, and waits for nothing; a request that was still out with the old token gets a `403`, finds the new token and goes on with it. A revocation that fails (the server already ended the token, or is down) is only logged at debug level: that token runs out at the end of its lease. It needs `update` on `auth/token/revoke-self`, as the graceful stop does.

**A refused read.** A `403` from the server on a data or metadata read makes Ferrowarden ask whether the token is still good (`lookup-self`). If it is, the policy refuses that secret: the request fails, the vault stays unlocked (a look-up is not repeated for 30 seconds, so a policy that refuses many secrets does not cost one each). If it is not, the token expired or was revoked: an AppRole backend logs in **once** and repeats the read; otherwise the backend is **locked**.

**Locked.** The `vault_lock` event's `cause` is `token_expired` (the token reached its end, or, when Ferrowarden renews it, the AppRole login that followed was rejected) or `token_revoked` (the server stopped accepting it before its end; a rejected AppRole login after a refused read reports this too, unless the token's end had been reached). Then:

- the credential map, captured sessions and approval grants are cleared, as for any lock;
- `lock()` revokes nothing at the server and drops the token from memory;
- a **graceful stop** (`docker stop`, `docker compose up -d` recreating the container, a restart: SIGTERM or Ctrl-C) revokes the token Ferrowarden got by AppRole login (`auth/token/revoke-self`, a few seconds at most), after the listeners have stopped, and logs the outcome (`Stopping: the KV token was revoked`, or why it could not be) without the token. It needs `update` on `auth/token/revoke-self`, which the policies on this page include; a role made with an older copy of the policy still works, and logs `could not be revoked ... Forbidden` at each stop until the path is added. A token that is not revoked (the server was down, or Ferrowarden was killed) simply runs out at the end of its lease. A static `auth = "token"` token is the operator's own: it is never revoked, and is read again at the next start;
- the existing re-unlock path means **"log in again"**: with AppRole, the next request or the next refresh signs in with the files; with a token, it reads the token file again (so a token replaced on disk recovers it, and the same token that was revoked does not);
- `POST /v1/unlock` does not exist for this backend (`unlock_mode` is `file`), and a password is refused if one is offered to the backend: KV does not unlock with a password.

The `vault_unlock` event's `mode` is `approle` or `token`, at startup and after a lock.

## Startup checks

Signing in, at startup and at every login after a lock, runs these in order, and a failure stops the start with a message that names what to fix:

1. **The token can read its own lease:** `GET auth/token/lookup-self`.
2. **The mount is KV version 2:** `GET sys/internal/ui/mounts/<mount>` must say type `kv` (or the older name `generic`) with `options.version = "2"`, and the mount's own path. A version 1 mount, another engine, or a mount the token cannot see is a startup error.
3. **The capabilities:** `POST sys/capabilities-self` for `<mount>/metadata/<prefix>`, `<mount>/metadata/<prefix>*`, `<mount>/data/<prefix>` and `<mount>/data/<prefix>*`. `list` on `metadata/<prefix>`, `read` and `list` on `metadata/<prefix>*` and `read` on `data/<prefix>*` are required; anything beyond `read` and `list` on the four paths [refuses the start](#a-token-that-can-do-more-is-refused). With a `managed_prefix`, also `<mount>/data/<managed_prefix>*` (`create`, `update` and `read` required) and `<mount>/metadata/<managed_prefix>*` (`read`, `list` and `patch` required), and nothing beyond those.

**Why `sys/internal/ui/mounts/<mount>` and not `sys/mounts`.** Reading `sys/mounts` or `sys/mounts/<mount>/tune` needs a capability that the default policy does not grant and that a read-only token should not have. `sys/internal/ui/mounts/<mount>` is what the web UI uses: it answers any token that has access to something under the mount, and says the mount's `type`, `options` and `path`. It was checked against OpenBao 2.7.3 and HashiCorp Vault 2.2.1 with a token that has only the policy above (and no default policy). The flavour is detected before the token is used ([above](#openbao-and-hashicorp-vault)).

## Sync and reading values

- **Sync** (the refresher's tick, every `refresh_interval_secs`): `GET <mount>/metadata/<prefix>?list=true` for the prefix, **recursively**, then `GET <mount>/metadata/<path>` for each secret, and the data's key names when a secret's version changed. The depth is limited to 16 folders, the count to 5,000 secrets and 5,000 folders. A limit that is hit is reported (a log warning and the `limit_reached` and `too_deep` reasons), never silent. A sync that fails (the server is down, a listing that is not the documented shape) keeps the previous copy and is reported as `sync_failed`. **The first sync has to work:** signing in is not an unlock until the first listing succeeded. If it fails, the token is dropped, the `vault_unlock` event says `failure`, and the next attempt (the refresher, or the next request) signs in again.
- **A value is read only when a request uses it:** `GET <mount>/data/<path>`, once per forwarded request that names it, returned in a wiped string and dropped after substitution. Ferrowarden holds no value between requests. A change in the store applies on the next request, not the next sync; one deleted since the sync is "not found". **The binding is checked against the store at that moment:** the data answer carries the secret's current `custom_metadata`, as it was when the values were read (it belongs to the secret, not to a version: changing a binding without new data changes it too; a read of the metadata follows when the answer does not carry it), and if `ferrowarden_uris`, `ferrowarden_approval` or `ferrowarden_approval_max_minutes` differs from what the request was checked against, the request is refused with `409 credential_changed` before the value leaves, nothing is sent, and the cache is refreshed. Narrowing a binding takes effect on the next request. **The secret must also be the one the sync saw:** when the data answer is of another version than the sync saw (or does not say which), the metadata is read after the data, and a secret deleted and made again at the path since the sync (another `created_time`) is refused the same way (`409 credential_changed`, the cache refreshed). After the refresh it is a new item with a new id. A secret made again at the same version number is still told apart: its version was written later, so the version's time differs. The settings checked are those that came with the values in the data answer, even if the secret's `custom_metadata` has changed again since; the metadata read only answers whether it is the same secret. A data answer without its `metadata` does not say which version it is: its settings are taken from the metadata only when that is still at the version the sync saw, and otherwise the request is refused (`409 credential_changed`) until the next sync. Vault and OpenBao send it.
- **The cost** is a round trip per credential per request, which is acceptable for agent traffic.
- `vault_sync` is emitted when the credential count changes, when what is left out changes, or on failure.

## Events and status

| Where | What |
|---|---|
| `startup` | `vault_backend` = `kv`, `kv_mount`, `kv_auth` (`approle` or `token`), `kv_namespace_set` (bool) and `kv_flavour` (`openbao`, `vault` or `unknown`). `unlock_mode` is the sign-in method (`approle` or `token`). `managed_collection_set` is whether `vault.kv.managed_prefix` is set. **Never** the address, a token, a path, the prefix or a file name |
| `credential_create`, `credential_rotate_*` | as for Vaultwarden: the credential name (for a create, the one it was given: its path below the prefix) and `collection_id` (the managed prefix). Never a value |
| `vault_unlock` | `mode` = `approle` or `token` |
| `vault_lock` | `cause` = `token_expired` or `token_revoked` (also `vault_locked` and `forward_vault_locked` as for any backend) |
| `vault_sync` | as for Vaultwarden, with the reasons above and ids that are keyed hashes (no path, and none a dictionary could confirm) |
| `GET /v1/admin/status` | `vault_backend` = `kv`, and `kv`: `mount`, `auth`, `flavour` and `token_ttl_secs` (seconds the token has left; `null` when locked or when it never expires). **Never** the token or the address |
| `ferrowarden_build_info` | `vault_backend="kv"` |

## The admin UI

The admin UI signs in **through the store**: a userpass account of OpenBao or HashiCorp Vault, with login MFA (one TOTP method), and a policy that lets the account `update` the sentinel path `<mount>/data/<prefix>.ferrowarden-admin` (the secret does not have to exist). Ferrowarden calls the store's login, MFA and capabilities endpoints, then **revokes the token it was given** and keeps only a session, so no token of a person is held. The setup, the policy, `ui.kv_login_mount` and `ui.kv_require_mfa` are in [admin-ui.md](admin-ui.md#signing-in-through-the-kv-store). A deployment can also enrol its approvers on the host (`docker compose exec ferrowarden /app/ferrowarden approver add NAME`, with the service name of [`examples/kv/`](../examples/kv/docker-compose.yml)) and approve with their one-time codes, through the admin API or the page behind the notification link ([read-write-credentials.md](read-write-credentials.md)), which needs no sign-in. Local Ferrowarden accounts are an opt-in fallback for either backend (`ui.local_accounts = true`); read [their setup and security warning](admin-ui.md#local-accounts) first.

> **Warning: a policy that lets people edit agent secrets can make them administrators.** A rule such as `path "secret/data/agents/*" { capabilities = ["create", "update"] }` also matches the sentinel path `secret/data/agents/.ferrowarden-admin`: a trailing `*` matches any suffix, a leading dot included, and the sign-in asks only whether the token may `update` that path. Everyone with such a policy can then sign in to the admin UI. Add `path "secret/data/agents/.ferrowarden-admin" { capabilities = ["deny"] }` to the editors' policy (a `deny` capability takes precedence over any other for the same path, as the policy documentation of [OpenBao](https://openbao.org/docs/concepts/policies/) and [HashiCorp Vault](https://developer.hashicorp.com/vault/docs/concepts/policies) both say), or write the editors' paths so that they do not reach it. Never give the deny rule to an administrator. Details and a check: [admin-ui.md](admin-ui.md#who-may-sign-in-the-sentinel-policy).

## Security properties and limits

- The token, the role ID and the secret ID stay in memory only, are wiped when dropped and are never logged, evented, put in an error or shown in the UI or the API. The process is hardened as for the native backend (no core dumps on Linux).
- **TLS is required.** `https://` only, the CA from a file, and when `ca_file` is set it is the **only** trust anchor for the store. No proxy is used for the store, **redirects are not followed** (a standby node's `307` would send the token to a host you did not name; point `address` at the active node or at a load balancer that forwards requests), and every body has a size limit and every request a timeout.
- **Fail closed:** a secret without `ferrowarden_uris` is never offered; an unexpected response shape is an error, not a guess; a token that can do more than it needs refuses the start.
- **Writes are confined and checked:** Ferrowarden writes only under `managed_prefix` (a rotation of a secret outside it is refused before anything is read), only with check-and-set, and a create never writes over a path that exists. The new password is generated in Ferrowarden, built into the request body in a wiped buffer, and appears in no log line, event, metric or error; the HTTP stack is handed that buffer and writes the bytes to its socket from its own copy, as for the AppRole login. The pending value and the old password are in the secret's version history, so a token or a person that can read the secret can read them: the policy of the managed folder is the protection.
- **Agents never reach the store:** `vault.kv.address` is on the outbound deny list as Vaultwarden's address is, whatever `allow_private_targets` says.
- Values are read per request and not cached, so revoking a secret takes effect on the next request.
- **Limits:** the body of a login (the secret ID) is written straight into a wiped buffer and the HTTP stack is handed that buffer, but the bytes it writes to its socket are its own copy, and a value with JSON escapes may be copied once into the parser's buffer, neither of which can be wiped from here. A value is returned to the caller in a wiped string and substituted into the request, which the HTTP stack copies as for any backend. Only text values are offered. A secret is limited by what the server limits (512 KiB per value by default). A sealed or standby server is "unavailable": the cache is kept and the next refresh tries again.

## How it is tested

The backend is tested in two layers, like the native backend.

**Unit tests** (`cargo test --bins`, `src/vault/kv/`) run the backend against a mock KV server, in process: the parsing, the mapping table, the renewal timer's arithmetic, the checks and every failure path.

**The live suite** runs the **integration suite against real servers**, to the same standard as Vaultwarden: the two required CI jobs **`Integration tests (OpenBao)`** and **`Integration tests (HashiCorp Vault)`** ([cicd.md](cicd.md#the-kv-stack-in-ci)). Each brings up a stack of its own with no Vaultwarden in it:

- **`kv-server`**: OpenBao `2.7.3` or HashiCorp Vault `2.2.1` (one compose service, the image comes from `KV_SERVER_IMAGE`; the two binaries, `bao` and `vault`, are told apart by one entrypoint script). **Server mode, not dev mode**: storage on a volume (the integrated `raft` storage on one node, because OpenBao 2.7 no longer has the `file` backend and raft keeps its data in files just the same), **TLS with a certificate from the internal CA** (the same one Vaultwarden serves in the native stack), and a **real init and unseal** (one key share).
- **`kv-seed-prep` and `kv-setup`**, two one-shots. `kv-seed-prep` (Node, no network) turns the seed files and the first `hcl` block of this file into plain files. `kv-setup` is a shell script (`docker/kv-setup.sh`) in a container of the server's own image: it does everything below with the server's own CLI (`bao` or `vault`), reads the root token into its environment from the file it wrote (never an argument), passes the unseal key, the role ID and the secret ID to the CLI as files, and prints only fixed text and counts. Together they enable KV version 2 at `secret/`, AppRole and `userpass` (the admin UI signs in with it), write **the policies of this page, as written here** (the first `hcl` block of this file is read by the setup as `ferrowarden-read`, and with the second one added as `ferrowarden-managed`, the role's policy, so a policy in the documentation that does not work fails the suite), create the `ferrowarden` role as documented (`token_ttl=1h`, `token_max_ttl=24h`, a service token), and seed the **same credentials as the native stack** (`tests/seed/credentials.json`) as secrets under `agents/`: values as data keys, `ferrowarden_uris`, `ferrowarden_approval`, `ferrowarden_approval_max_minutes` and the reminder fields as `custom_metadata`. Cards, identities, SSH keys, re-prompt items and archived items are Vaultwarden's and are left out. They also seed the KV-only cases of `tests/seed/kv.json`: a secret without a binding, a soft-deleted one, one with a reminder value that cannot be read, one with a folder in its name, and the two SSH keys of the SSH end-to-end suite (`ferrowarden_kind = ssh_key`, the second with `ferrowarden_approval`), whose `private_key` and `public_key` `kv-setup` makes from the key files `scripts/dev-setup.*` generated in `secrets-test/`, so that no key is a literal in the repository ([cicd.md](cicd.md#the-ssh-target-and-its-end-to-end-suite)). They also set up the admin UI's sign-in: the policy `ferrowarden-ui-admin` (`update` on the sentinel path and nothing else), a TOTP login-MFA method with its enforcement, and three userpass accounts with random passwords (`fw-ui-admin` with the policy and MFA, `fw-ui-nomfa` with the policy and no MFA, `fw-ui-reader` with MFA and no policy), whose passwords and TOTP links go to `secrets-test/test_kv_ui_users` (mode 600, never printed). They can be run again on a configured server and change only what differs. The root token, the unseal key, the role ID and the secret ID go to `secrets-test/` (mode 600, never printed); they are test values.
- **`ferrowarden-kv`**, a Ferrowarden with `vault.backend = "kv"`, AppRole sign-in and the internal CA, on ports 3006 (API), 3007 (admin UI) and 9098 (metrics), with the same admin key, rate limits, approval timing and notifier as the instance the native stack tests.

**What runs against it.** `FERROWARDEN_TEST_BACKEND=kv` points the suite at that instance. Most of the suite is about Ferrowarden, not about where a credential is stored, and runs unchanged: policies, host binding, placeholders, approvals and grants, sessions, scrubbing, rate limits, events, metrics, reminders and the admin API. The two seed-derived checks (the listing and every offered placeholder) derive what they expect from the same seed files with the KV mapping of [this page](#how-a-secret-becomes-a-credential), written again in the test and not shared with the setup script. The tests that are about Vaultwarden skip under `kv`, each with a one-line reason: its encryption formats and the independent reader, cards, hidden passwords, and the admin UI's master-password sign-in. The create and rotate tests run on both backends, with what is stored read as the root through the store's API instead of by the independent reader (the version history instead of the password history), and `test_kv_*` has the cases with no Vaultwarden counterpart: a create of a path that is taken (offered or not, deleted or not) leaves it untouched, a half-made create is never offered, the store refuses a write that is not based on the current version, and a rotation leaves a person's other keys and metadata alone. The stack's `ferrowarden-kv` has `vault.kv.managed_prefix = "agents/managed/"` and signs in with the policy of this page **with the write section added** (the second `hcl` block of this file is read by the setup too). The admin UI's sign-in through the store is tested here (`test_kv_ui_*`): a sign-in with a password and a TOTP code, a wrong password, a wrong code (and the pending sign-in ending after three), an account without the policy (`not_authorized`), an account without MFA (`second_factor_missing`), the CSRF and origin checks, the sudo flow and an approval decided by the signed-in account. A TOTP code is used once, so the suite waits for the next 30-second step when it has none left, and the lockouts count five failures per address and ten in all: a second run within 15 minutes needs `docker compose -f docker-compose.test.yml restart ferrowarden-kv`. The MCP suite runs against the KV instance too.

**What only a real server can show** (`test_kv_*`): the token is renewed at two thirds of its lease and replaced at its maximum lifetime (a role with a 15 second lease, and requests served all along); a binding narrowed in the store is refused at once with `409 credential_changed`; a deleted secret is not offered after the next sync; a secret without a binding never is; a reminder value that cannot be read reaches the sync warning; a token that can do more than read (the root token) stops the start, with the message, and is not in it; `GET /v1/admin/vault/excluded` names what was left out with keyed ids while the `vault_sync` event has the ids and no name; and the `startup` event's `kv_flavour` is the server that is running. The tests change the server with its API and the root token, as an operator would, and put back what they changed.

**The secret gate** (`scripts/check-no-secrets.sh` with `FERROWARDEN_TEST_BACKEND=kv`) scans the log, the event file and the metrics of `ferrowarden-kv` for the root token, the unseal key, the role ID and the secret ID, the agent, admin, notifier and metrics tokens, and every seeded value. The token the AppRole login returned is in Ferrowarden's memory only and the tests never learn it, so it cannot be searched for.

To run it yourself, see [cicd.md](cicd.md#running-the-kv-stack-locally): `FERROWARDEN_TEST_KV=openbao scripts/dev-setup.sh` (or `vault`), then `FERROWARDEN_TEST_BACKEND=kv cargo test --test integration --test mcp -- --test-threads=1`.

## Provenance and licence

The backend is written from the published HTTP API documentation of [HashiCorp Vault](https://developer.hashicorp.com/vault/api-docs) (the AppRole and token auth methods, `sys/capabilities-self`, `sys/health`, `sys/seal-status`, `sys/internal/ui/mounts` and the KV version 2 secrets engine) and of [OpenBao](https://openbao.org/api-docs/), and checked against running servers. It uses **no OpenBao or Vault SDK crate** (check `Cargo.toml`) and, by the maintainer's statement, no code taken from one, and no new crate: the HTTP client (`reqwest` with rustls), `serde` and `tokio` were already Ferrowarden's. Ferrowarden is licensed under FSL-1.1-ALv2; nothing of OpenBao (MPL-2.0) or HashiCorp Vault (BUSL-1.1) is linked or copied into it. Ferrowarden is not affiliated with or endorsed by OpenBao or HashiCorp.
