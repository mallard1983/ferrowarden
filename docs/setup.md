<img src="../branding/assets/png/banners/ferrowarden-docs-header.png" width="100%" alt="">

# Setup guide

This guide is for an operator setting up Ferrowarden in front of Vaultwarden with Docker Compose. Ferrowarden runs as a sidecar to [Vaultwarden](https://github.com/dani-garcia/vaultwarden) (it is not a fork or replacement, and is not affiliated with or endorsed by Vaultwarden or Bitwarden) and reads your vault itself, over the Bitwarden client protocol (the [native backend](native-vault.md)). By the end you will have:

- Vaultwarden running and configured, with an account and an API key
- Ferrowarden signed in to that account and proxying credential requests
- One agent key ready to use

Using OpenBao or HashiCorp Vault instead of Vaultwarden? This guide is for the Vaultwarden stack. The KV backend has [its own deployment guide](deploy-kv.md) and Compose example.

Upgrading from 0.1.0? The `bw-serve` container is gone from the default stack: read the [upgrade note](release-notes/v0.2.0.md#upgrading) first. Still on `bw-serve` in 0.2.0? Move to the native backend on 0.2.0 first, then upgrade: [Upgrading from bw-serve](native-vault.md#upgrading-from-bw-serve).

Upgrading a later release? Follow [Operations: Upgrading](operations.md#upgrading). It covers the release notes' Upgrading sections and, for SSH targets, the host programs.

---

## Get the code

```sh
git clone https://github.com/mallard1983/ferrowarden.git
cd ferrowarden
```

Run every command in this guide from the repository root.

---

## Prerequisites

- Docker and Docker Compose v2
- `openssl` (for generating the admin key and TLS certificate; ships with Git for Windows)
- A host where the agent will also run, or network access from the agent host to port 3000

### Windows development

To build Ferrowarden from source on Windows you need the MSVC Rust toolchain. The TLS backend (`aws-lc-sys`, pulled in by TLS support) compiles C code, which the GNU toolchain cannot do without MinGW. With the MSVC toolchain and Visual Studio Build Tools installed, the build needs nothing else: the assembly comes prebuilt with the crate when [NASM](https://www.nasm.us/) is not installed.

```powershell
rustup default stable-x86_64-pc-windows-msvc
cargo build
```

For the automated test environment, use the PowerShell script instead of the shell script:

```powershell
.\scripts\dev-setup.ps1
```

Both scripts perform the same steps: use `dev-setup.sh` on Linux and macOS and `dev-setup.ps1` on Windows. The test stack is a Compose project of its own (`ferrowarden-test`) with its own secrets in `secrets-test/`, separate from the production `secrets/` used below; see [the test stack's project and secrets](cicd.md#the-test-stack-its-own-project-and-secrets). The stack includes an SSH target (a real `sshd` with the real `ferrowarden-exec`) for the SSH end-to-end tests; the scripts generate its two keys in `secrets-test/` ([the SSH target](cicd.md#the-ssh-target-and-its-end-to-end-suite)).

---

## Step 0: Set up TLS

Ferrowarden serves TLS by default. The full reference, with reverse-proxy setup, a local CA, and installing the CA on Linux, macOS and Windows, is in **[TLS](tls.md)**.

A self-signed certificate is enough to start (the setup scripts make one for you). Use EC P-256 with a `subjectAltName`: Windows' TLS stack (Schannel, used by `curl.exe` and PowerShell) cannot validate Ed25519 certificates, and most clients ignore a certificate's CN without a SAN. Add the host name agents will use (for example `DNS:ferro.example.lan`) to the SAN list.

**Linux and macOS:**
```sh
mkdir -p certs
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout certs/server.key -out certs/server.crt \
    -days 365 -nodes -subj "/CN=ferrowarden" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
# Ferrowarden runs as UID 999 inside its container, and Docker mounts the key
# with its host owner and mode, so give UID 999 ownership.
sudo chown 999:999 certs/server.key
sudo chmod 400 certs/server.key
```

**Windows (PowerShell):**
```powershell
New-Item -ItemType Directory -Force certs | Out-Null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 `
    -keyout certs\server.key -out certs\server.crt `
    -days 365 -nodes -subj '/CN=ferrowarden' `
    -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' 2>$null
```

`openssl` ships with Git for Windows. The `certs/` directory is gitignored: never commit certificate files. (Docker Desktop on Windows and macOS does not enforce host file ownership, so no `chown` is needed there.)

If the agent and Ferrowarden run on the same host (no network hop), you can turn TLS off with `FERROWARDEN_TLS_ENABLED=false`. Ferrowarden logs a prominent warning when this is set. The [Security model](security.md#10-native-tls-transport-security) says when that is acceptable. Behind a TLS reverse proxy such as Pangolin, see [TLS](tls.md#pangolin).

---

## Step 1: Create secret files

Secret values are mounted as Docker secrets: files on disk that the containers read at startup. Create the `secrets/` directory and fill it. **Do not commit this directory.** Each file holds only the value, with no trailing newline.

**Linux and macOS:**
```sh
mkdir -p secrets

# Filled in after Step 2 (Vaultwarden setup).
touch secrets/bw_client_id secrets/bw_client_secret

# The master password you will use for your Vaultwarden account in Step 2
echo -n "YourMasterPasswordHere" > secrets/bw_master_password

# A strong admin key (48 random alphanumeric characters)
openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 48 > secrets/ferrowarden_admin_key

# Docker mounts these with their host owner and mode. Ferrowarden runs as
# UID 999 inside its container and reads all four files:
sudo chown 999:999 secrets/bw_master_password secrets/ferrowarden_admin_key \
                   secrets/bw_client_id secrets/bw_client_secret
sudo chmod 600 secrets/*
```

Writing `bw_client_id` and `bw_client_secret` in Step 2 needs `sudo` on Linux, because the `chown` above gave them to UID 999..

**Windows (PowerShell):**
```powershell
New-Item -ItemType Directory -Force secrets | Out-Null
# [IO.File] resolves relative paths against the process directory, which a
# `cd` in PowerShell does not change. Sync it first:
[Environment]::CurrentDirectory = (Get-Location).Path

# Filled in after Step 2.
[IO.File]::WriteAllText("secrets\bw_client_id",    "", [Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText("secrets\bw_client_secret","", [Text.UTF8Encoding]::new($false))

# The master password you will use for your Vaultwarden account in Step 2
[IO.File]::WriteAllText("secrets\bw_master_password", "YourMasterPasswordHere", [Text.UTF8Encoding]::new($false))

# A strong admin key (48 random alphanumeric characters)
$chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'.ToCharArray()
$key   = -join (1..48 | ForEach-Object { $chars[[Security.Cryptography.RandomNumberGenerator]::GetInt32($chars.Length)] })
[IO.File]::WriteAllText("secrets\ferrowarden_admin_key", $key, [Text.UTF8Encoding]::new($false))
```

Secret files must have no trailing newline. `[IO.File]::WriteAllText` with `UTF8Encoding($false)` writes none on Windows (PowerShell's `Set-Content` and `Out-File` add a BOM or a trailing newline by default).

---

## Step 2: First-time Vaultwarden setup

Vaultwarden is your password manager: its web vault is where you create and manage the credentials agents use (and any other passwords; Bitwarden apps and browser extensions work with it too). The web vault is published on **https://127.0.0.1:8443** by default. To publish it elsewhere — on all interfaces for a reverse proxy such as Pangolin, or on your LAN — copy [`.env.example`](../.env.example) to `.env` and set `VAULTWARDEN_PUBLISH`, `VAULTWARDEN_DOMAIN` and, for direct LAN access, `VAULTWARDEN_CERT_SANS`. See [TLS](tls.md#the-vaultwarden-web-vault).

New signups are disabled except while you create your first account. Start Vaultwarden with signups enabled:

```sh
VAULTWARDEN_SIGNUPS_ALLOWED=true docker compose up -d vaultwarden
```
```powershell
$env:VAULTWARDEN_SIGNUPS_ALLOWED = 'true'; docker compose up -d vaultwarden; Remove-Item env:VAULTWARDEN_SIGNUPS_ALLOWED
```

This first runs the one-shot `internal-certs` service (`ferrowarden internal-certs`, from the Ferrowarden image: no Node.js, shell or openssl), which creates a private CA and Vaultwarden's certificate in the `internal-pki` volume, or keeps the ones already there. It also starts `traefik`, which serves **HTTPS** for Vaultwarden with that certificate, on the internal network and (by default) for the web vault, with post-quantum key exchange ([tls.md](tls.md#the-terminator-in-front-of-vaultwarden)); Vaultwarden itself is reachable only from it. With `PKI_ALGORITHM=ml-dsa-87` the web vault gets a certificate of your own instead ([tls.md](tls.md#the-web-vaults-certificate)). Ferrowarden, which requires an `https://` vault URL (plain `http://` is accepted only for loopback hosts, for tests), trusts that CA (`vault.ca_file`).

Browse to **https://127.0.0.1:8443** (or your `VAULTWARDEN_DOMAIN`). Browsing directly, the browser warns about the certificate because the internal CA issued it. Accept the warning, or install the published CA bundle as a trusted CA (`docker compose cp ferrowarden:/ca-public/ca.crt .`). Install the published bundle rather than `/pki/ca.crt`: while the CA renews, the bundle also holds the next CA, so the browser keeps trusting Vaultwarden after the switch ([tls.md](tls.md#importing-a-bundle-of-two-cas)). Behind a reverse proxy with its own certificate there is no warning. With `PKI_ALGORITHM=ml-dsa-87` the web vault serves a certificate of your own instead (`VAULTWARDEN_WEB_CERT_DIR`, [tls.md](tls.md#the-web-vaults-certificate)): trust the CA that issued that one, not the published bundle, which then holds the ML-DSA-87 CA that browsers cannot use.

In the web vault:
1. **Create account** with your email and the master password you wrote to `secrets/bw_master_password`.
2. Open **Settings** (your account menu, top right), then **Security**, then the **Keys** tab, and click **View API key**. Enter your master password. This is your **personal API key**: it is how Ferrowarden signs in to Vaultwarden. (It is not an organisation API key.)
3. Write the **client_id** (it looks like `user.` followed by a UUID) and the **client_secret** to the secrets files. Ferrowarden reads them as `FERROWARDEN_VAULT_CLIENT_ID_FILE` and `FERROWARDEN_VAULT_CLIENT_SECRET_FILE`, which the Compose file already points at `secrets/bw_client_id` and `secrets/bw_client_secret`:

   ```sh
   echo -n "user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" > secrets/bw_client_id
   echo -n "YourClientSecretHere" > secrets/bw_client_secret
   ```
   ```powershell
   [IO.File]::WriteAllText("secrets\bw_client_id",     "user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx", [Text.UTF8Encoding]::new($false))
   [IO.File]::WriteAllText("secrets\bw_client_secret", "YourClientSecretHere", [Text.UTF8Encoding]::new($false))
   ```

4. Add at least one credential as a **Login** item (**Add → Login**). You can add more later.

   - The item **name** is what agents use in `{{vault:name}}` placeholders. Names must be unique across login items: a duplicated name is refused as ambiguous.
   - The item **password** is the default value substituted by `{{vault:name}}`. The username, TOTP code, notes and **custom fields** are available too (`{{vault:name:username}}`, `{{vault:name:field:api_key}}`, and so on), so you can store API keys as custom fields rather than as separate items. Secure notes work as well. Item and field names can contain any characters; agents get correctly quoted placeholders from the API.
   - Items with **master password re-prompt** enabled are not available to agents, with or without approval. Use it to mark credentials that agents must never use.
   - The item **Website (URI)** decides where the credential may be sent. Add one URI per service it belongs to, for example `https://api.example.com` or `https://proxmox.lan:8006`. Ferrowarden refuses to send a credential to any other host, and an item with no URIs cannot be used. [Security model, property 13](security.md#13-credential-host-binding) has the matching rules.

   If the service lives on your private network (for example `192.168.1.0/24` or `proxmox.lan`), also add it to `allowed_targets` (`FERROWARDEN_ALLOWED_TARGETS`): private and internal addresses are blocked by default.

New items and URI changes are picked up within `refresh_interval_secs` (default 5 minutes). This is the day-to-day workflow: add or change a credential in the web vault, and agents can use it shortly after, without ever seeing it.

---

## Step 3: Start the full stack

```sh
docker compose up -d
```

Because `VAULTWARDEN_SIGNUPS_ALLOWED` is not set this time, this also restarts Vaultwarden with signups disabled. The web vault stays available for managing your credentials. Now that it is reachable, turn on two-step login for your account (**Settings → Security → Two-step login**).

Check that all services started cleanly:

```sh
docker compose ps
docker compose logs ferrowarden
```

Ferrowarden's log should include these messages (each is one JSON line in the format of [logging.md](logging.md), with the text in `fields.message`):

```text
Ferrowarden <version> starting — the credential boundary for AI agents
File unlock mode: reading password from "/run/secrets/bw_master_password"
Vault unlocked via file mode
Credential host binding enforced: credentials are only sent to hosts in their vault item URIs
Listening on https://0.0.0.0:3000 (TLS)
```

If you see `VaultLocked` or connection errors, see [Troubleshooting](operations.md#troubleshooting).

---

## Step 4: Create an agent key

The admin key (from `secrets/ferrowarden_admin_key`) is for the operator only. Create a separate agent key for each agent.

```sh
# On Linux the file is owned by UID 999 with mode 600 (Step 1), so read it with sudo.
# On macOS and Windows (Docker Desktop) Step 1 did not chown it: drop `sudo`.
ADMIN_KEY="$(sudo cat secrets/ferrowarden_admin_key)"

curl -s -X POST https://localhost:3000/v1/admin/keys \
  -H "X-Admin-Key: $ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name": "homelab-agent", "credentials": ["*"], "methods": ["*"]}' \
  --cacert certs/server.crt    # omit if the certificate is from a trusted CA
```

Response:
```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "name": "homelab-agent",
  "token": "AbCdEf1234567890AbCdEf1234567890AbCdEf1234567890",
  "created_at": "2026-11-20T12:00:00Z",
  "credentials": ["*"],
  "methods": ["*"]
}
```

`credentials` and `methods` are **required**: a key has no access until you say what it may use. `["*"]` allows everything (fine for a first test); `[]` allows nothing. For real agents, scope each key to the credentials it needs, for example `"credentials": ["uptime_kuma_*"], "methods": ["GET"]`. See [Staged rollout with scoped keys](operations.md#staged-rollout-with-scoped-keys).

**The token is shown exactly once.** Copy it and store it in your agent's configuration, for example as an environment variable. It cannot be retrieved again: if it is lost, revoke the key and create a new one.

---

## Step 5: Verify the setup

This walkthrough assumes the Login item from Step 2 is named `httpbin_token`, with any password and the URI `https://httpbin.org`. httpbin is a public service that echoes requests back, which makes the protections visible.

List the available credentials (what the agent sees):

```sh
AGENT_TOKEN="the-token-from-step-4"

curl -s https://localhost:3000/v1/credentials \
  -H "X-Agent-Key: $AGENT_TOKEN" \
  --cacert certs/server.crt
```

Response:
```json
["httpbin_token"]
```

Make a proxied request. `/bearer` returns the token it received:

```sh
curl -s -X POST https://localhost:3000/v1/forward \
  -H "X-Agent-Key: $AGENT_TOKEN" \
  -H "Content-Type: application/json" \
  --cacert certs/server.crt \
  -d '{
    "request": {
      "method": "GET",
      "url": "https://httpbin.org/bearer",
      "headers": { "Authorization": "Bearer {{vault:httpbin_token}}" }
    }
  }'
```

```json
{"status":200,"headers":{...},"body":"{\n  \"authenticated\": true, \n  \"token\": \"[REDACTED]\"\n}\n","body_encoding":"utf8"}
```

httpbin received the real value (`"authenticated": true`), but every copy of it in the response is replaced with `[REDACTED]` before it reaches the agent.

Now try sending the same credential to a host that is not in its URIs:

```sh
curl -s -X POST https://localhost:3000/v1/forward \
  -H "X-Agent-Key: $AGENT_TOKEN" \
  -H "Content-Type: application/json" \
  --cacert certs/server.crt \
  -d '{"request":{"method":"GET","url":"https://postman-echo.com/get","headers":{"X-Key":"{{vault:httpbin_token}}"}}}'
```

```json
{"error":"Credential httpbin_token may not be sent to postman-echo.com: the target does not match any URI on the vault item"}
```

The request is refused with `403` and nothing is sent.

---

## Configuration reference

See [`ferrowarden.toml.example`](../ferrowarden.toml.example) for all available settings with inline documentation.

Environment variables mirror config file keys with the `FERROWARDEN_` prefix. Two underscores stand for the dot of a section: `notify.max_per_hour` is `FERROWARDEN_NOTIFY__MAX_PER_HOUR`.

**Unknown settings.** A key in `ferrowarden.toml` that isn't a setting stops the start, and the error names it: a misspelled key would otherwise leave the default in force. That goes for a key under the wrong `[section]` too. A `FERROWARDEN_` variable that Ferrowarden doesn't read is ignored with a warning that names it (never its value); under `FERROWARDEN_SSH__`, `FERROWARDEN_CRYPTO__` and `FERROWARDEN_AUDIT__S3__` it stops the start. A notifier's token without that notifier's URL, the audit archive's credentials without `audit.s3.endpoint`, or `FERROWARDEN_METRICS_TOKEN` (or `_FILE`) without `metrics.bind` also stop the start: the feature they were set for would be off. An empty variable counts as not set.

| Config key | Environment variable | Default |
|---|---|---|
| `bind_addr` | `FERROWARDEN_BIND_ADDR` | `0.0.0.0:3000`: Ferrowarden normally runs in a container, where a loopback address would be unreachable from the published port. The Compose files publish it on **all of the host's interfaces** by default (`0.0.0.0:3000`, so that agents on other hosts can connect over TLS); set `FERROWARDEN_PUBLISH=127.0.0.1` in `.env` to publish it on the host's loopback only, which is enough when the agent runs on the same host. Running directly on a host, set `127.0.0.1:3000` unless the network is trusted |
| `vault.backend` | `FERROWARDEN_VAULT__BACKEND` | `native` (the default): Ferrowarden reads Vaultwarden itself ([native-vault.md](native-vault.md)). `kv`: it reads the KV version 2 engine of OpenBao or HashiCorp Vault, and creates and rotates credentials under `vault.kv.managed_prefix` when that is set ([kv-backend.md](kv-backend.md)). `bw-serve` was removed in 0.3.0 and is a startup error |
| `vault.url` | `FERROWARDEN_VAULT__URL` | `https://vaultwarden` — how Ferrowarden reaches Vaultwarden (the vault connection and the admin UI sign-in). Ignored with `vault.backend = "kv"` |
| `vault.ca_file` | `FERROWARDEN_VAULT__CA_FILE` | *(empty; the Compose files set `/ca-public/ca.crt`)* — the CA for `vault.url`; when set it is the **only** trust anchor for that connection |
| `vault.allow_hidden_passwords` | `FERROWARDEN_VAULT__ALLOW_HIDDEN_PASSWORDS` | `false` (an error with `kv`) — items whose collection hides passwords from the account ("Hide passwords") are left out; `true` makes them usable by agents (warning at startup). See [native-vault.md](native-vault.md#hidden-passwords-collections-that-hide-them) |
| `vault.allow_cards` | `FERROWARDEN_VAULT__ALLOW_CARDS` | `false` (an error with `kv`) — payment cards are never offered to agents and no card value is read. `true` (an opt-in for people who let agents make purchases, read at startup only, with a warning) offers bound cards; every single use still needs a human's approval of that exact request. See [approvals.md](approvals.md#cards-every-use) |
| `vault.managed.collection` | `FERROWARDEN_VAULT__MANAGED__COLLECTION` | *(unset: agents cannot create credentials)* — the one organisation collection (an id or a name) Ferrowarden may create credentials in; the account needs "Can edit" on it. With file unlock, Ferrowarden does not start if it is set and not usable. See [managed-credentials.md](managed-credentials.md) |
| *(env or file only)* | `FERROWARDEN_VAULT_CLIENT_ID` / `_FILE`, `FERROWARDEN_VAULT_CLIENT_SECRET` / `_FILE` | Vaultwarden personal API key, **required** by the native backend (`secrets/bw_client_id` and `secrets/bw_client_secret` in the Compose file) |
| `vault.kv.address` | `FERROWARDEN_VAULT__KV__ADDRESS` | *(required with `kv`)* — the OpenBao or HashiCorp Vault server, `https://` only (plain `http://` is refused, loopback included) |
| `vault.kv.ca_file` | `FERROWARDEN_VAULT__KV__CA_FILE` | *(empty: the public roots)* — the CA of the server's certificate; when set it is the **only** trust anchor for the store |
| `vault.kv.mount` | `FERROWARDEN_VAULT__KV__MOUNT` | `secret` — the KV version 2 mount (checked at startup) |
| `vault.kv.prefix` | `FERROWARDEN_VAULT__KV__PREFIX` | *(empty: the whole mount)* — only secrets under this path are visible; a trailing `/` is added |
| `vault.kv.namespace` | `FERROWARDEN_VAULT__KV__NAMESPACE` | *(empty)* — sent as `X-Vault-Namespace` |
| `vault.kv.auth` | `FERROWARDEN_VAULT__KV__AUTH` | `approle` (recommended) or `token` |
| `vault.kv.role_id_file`, `vault.kv.secret_id_file` | `FERROWARDEN_VAULT__KV__ROLE_ID_FILE`, `FERROWARDEN_VAULT__KV__SECRET_ID_FILE` | *(required with `approle`)* — files holding the role ID and the secret ID, read at each login |
| `vault.kv.token_file` | `FERROWARDEN_VAULT__KV__TOKEN_FILE` | *(required with `token`)* — the file holding the token |
| `vault.kv.managed_prefix` | `FERROWARDEN_VAULT__KV__MANAGED_PREFIX` | *(unset: creating and rotating are off)* — the folder, below `prefix`, where agents may create credentials and rotate them ([kv-backend.md](kv-backend.md#creating-and-rotating-credentials)). The token needs the write capabilities of its policy there and nowhere else |
| `vault.kv.allow_extra_privilege` | `FERROWARDEN_VAULT__KV__ALLOW_EXTRA_PRIVILEGE` | `false` — start although the token can do more than read and list under the prefix; otherwise that refuses the start. See [kv-backend.md](kv-backend.md#a-token-that-can-do-more-is-refused) |
| `unlock_mode` | `FERROWARDEN_UNLOCK_MODE` | *(required)*. With `vault.backend = "kv"` it is optional (`file`), and `manual` is a startup error: there is no master password |
| `unlock_file` | `FERROWARDEN_UNLOCK_FILE` | *(required in file mode)*. Ignored with `vault.backend = "kv"` |
| *(env or file only)* | `FERROWARDEN_ADMIN_KEY` or `FERROWARDEN_ADMIN_KEY_FILE` | *(one required)*: the file variant names a file holding the key (the Compose files use `/run/secrets/ferrowarden_admin_key`). Ferrowarden reads the file itself and never puts the key in its environment; a plain `FERROWARDEN_ADMIN_KEY` wins if both are set |
| `keys_file` | `FERROWARDEN_KEYS_FILE` | *(optional — enables key persistence)*. The server locks it while it runs (`<keys_file>.lock` beside it, in the directory as resolved, so any spelling of the path takes the same lock), so a second Ferrowarden on the same file stops at start. The file must not be a symlink or have a second name (a hard link): a save replaces it by a rename. Every file the server writes at a configured place must be its own: the key file, the approver store, the local accounts, the SSH targets file and the written-paths file and their `.lock` files, the install key, `reminders_state.json` and `kv_id_key` beside the key file, the audit journal directory, and `events.file` with its rotated copies ([data-inventory.md](data-inventory.md)). Startup refuses a configuration in which two of them are the same file (however the paths are spelled, or through a hard link) or one would be inside the other (`agent_keys.json.lock/approvers.json`), naming both |
| `approvers_file` | `FERROWARDEN_APPROVERS_FILE` | `approvers.json` in the directory of `keys_file` (without either, approvers are kept in memory only). The approvers whose one-time code an approval through the admin API or a notification link needs, with their secrets (mode 0600, not encrypted). Manage them with `ferrowarden approver add NAME \| list \| remove NAME \| unlock NAME` inside the container, or in the admin UI: [read-write-credentials.md](read-write-credentials.md#approvers-and-their-codes) |
| `ssh.targets_file` | `FERROWARDEN_SSH__TARGETS_FILE` | `ssh_targets.json` in the directory of `keys_file`, or `ssh_targets_store.json` when the key file itself is named `ssh_targets.json` (without either, the SSH targets made through the admin API are kept in memory only). Where those targets are stored (mode 0600, no secret in it). Targets can also be defined in the configuration file as `[[ssh.targets]]`; see [SSH targets](api-reference.md#ssh-targets) |
| `ssh.install_key_file` | `FERROWARDEN_SSH__INSTALL_KEY_FILE` | `install_key.pk8` in the directory of `keys_file`; with no `keys_file` directory there is no key. The ML-DSA-87 private key (PKCS#8 DER) that signs the tickets of [`POST /v1/ssh/write-file`](api-reference.md#post-v1sshwrite-file). At the default place it is made at the first start when the file is not there (mode 0600, never replaced once made), and used only once its directory is synced. A configured file must already exist (Ferrowarden makes keys only at the default place): one that is not there stops the start. A default file readable by group or other is refused at start; a configured file may be (a mounted secret is) but not writable by them. Without a key, write-file answers `ssh_write_unavailable` and nothing else is affected. Give its public half to each host: `ferrowarden ssh-targets install-key` or `GET /v1/admin/ssh/install-key` |
| `ssh.written_file` | `FERROWARDEN_SSH__WRITTEN_FILE` | `ssh_written.json` in the directory of `keys_file`. Without either, the list would be kept in memory only, and `POST /v1/ssh/write-file` is unavailable (`503` `ssh_write_unavailable`): a restart would forget the paths. The paths `write-file` has written, for each host (mode 0600, no value in it): a path on it is refused to every SSH command of the host. Not to be deleted: forgetting a path makes it writable by commands again |
| `tls_enabled` | `FERROWARDEN_TLS_ENABLED` | `true` |
| `tls_cert_file` | `FERROWARDEN_TLS_CERT_FILE` | *(required when tls_enabled)* |
| `tls_key_file` | `FERROWARDEN_TLS_KEY_FILE` | *(required when tls_enabled)* |
| `allowed_targets` | `FERROWARDEN_ALLOWED_TARGETS` | *(empty)* — comma-separated CIDRs, IPs or host names of internal targets agents may reach |
| `allow_private_targets` | `FERROWARDEN_ALLOW_PRIVATE_TARGETS` | `false` — allow all private and internal targets (the vault endpoint, the notifiers and Ferrowarden's own listeners stay blocked) |
| `enforce_credential_hosts` | `FERROWARDEN_ENFORCE_CREDENTIAL_HOSTS` | `true` — only send credentials to hosts in their vault item URIs |
| `allow_http_credentials` | `FERROWARDEN_ALLOW_HTTP_CREDENTIALS` | `false` — credentials are only sent over `https`. `true` (read at startup, with a warning) also sends them over plain `http`, in clear text: with `enforce_credential_hosts` on, only to hosts whose vault item URI says `http://` explicitly (a URI without a scheme means `https`); with it off, to any target. Payment cards never go over `http`. See [security.md](security.md#13-credential-host-binding) |
| `crypto.profile`, `crypto.listeners`, `crypto.vault`, `crypto.forward`, `crypto.notify`, `crypto.syslog`, `crypto.archive`, `crypto.ssh` | `FERROWARDEN_CRYPTO__*` | `compatible` — the TLS crypto profile: `compatible`, `cnsa1` or `cnsa2`. `profile` is the default; each other key overrides it for one class of connection. See [tls.md](tls.md#crypto-profiles) |
| `refresh_interval_secs` | `FERROWARDEN_REFRESH_INTERVAL_SECS` | `300` — sync/refresh interval; `0` disables |
| `max_response_bytes` | `FERROWARDEN_MAX_RESPONSE_BYTES` | `10485760` (10 MiB) |
| `forward_timeout_secs` | `FERROWARDEN_FORWARD_TIMEOUT_SECS` | `30` |
| `forward_ca_file` | `FERROWARDEN_FORWARD_CA_FILE` | *(empty: public roots only)* — a PEM file of extra CA certificates that forwarded requests trust, for targets behind a private CA. Read at startup; an unreadable file or one with no certificate stops the start. TLS verification is never switched off |
| `api_prefix` | `FERROWARDEN_API_PREFIX` | *(empty)* — path prefix for all API routes except `/health`, e.g. `/k7f3q9` |
| `agent_rate_limit_per_minute` | `FERROWARDEN_AGENT_RATE_LIMIT_PER_MINUTE` | `120` — sustained agent requests per minute per client IP |
| `agent_rate_limit_burst` | `FERROWARDEN_AGENT_RATE_LIMIT_BURST` | `20` — back-to-back agent requests allowed before the rate applies |
| `admin_rate_limit_per_minute` | `FERROWARDEN_ADMIN_RATE_LIMIT_PER_MINUTE` | `30` — sustained admin requests per minute per client IP |
| `admin_rate_limit_burst` | `FERROWARDEN_ADMIN_RATE_LIMIT_BURST` | `5` — keep low; slows admin key guessing |
| `trusted_proxies` | `FERROWARDEN_TRUSTED_PROXIES` | *(empty)* — CIDRs/IPs of reverse proxies whose `X-Forwarded-For` is trusted for rate limiting |
| `connections.max` | `FERROWARDEN_CONNECTIONS__MAX` | `512` — the most connections each listener (the API, the admin UI, the metrics) has open at once. One more is closed unread ([operations.md](operations.md#connection-limits)) |
| `connections.max_per_address` | `FERROWARDEN_CONNECTIONS__MAX_PER_ADDRESS` | `256` — the most of them from one address; an IPv6 /64 counts as one. Doesn't apply to the addresses in `trusted_proxies` |
| `ui.bind` | `FERROWARDEN_UI__BIND` | *(empty: admin web UI disabled)* — e.g. `0.0.0.0:3001`; see [admin-ui.md](admin-ui.md) |
| `ui.vaultwarden_url`, `ui.vaultwarden_ca_file` | `FERROWARDEN_UI__VAULTWARDEN_URL`, `FERROWARDEN_UI__VAULTWARDEN_CA_FILE` | **deprecated aliases** of `vault.url` and `vault.ca_file` (a warning is logged) |
| `ui.insecure_http` | `FERROWARDEN_UI__INSECURE_HTTP` | `false` — serve the sign-in form over plain HTTP (local testing only) |
| `ui.session_idle_minutes` | `FERROWARDEN_UI__SESSION_IDLE_MINUTES` | `15` |
| `ui.session_max_hours` | `FERROWARDEN_UI__SESSION_MAX_HOURS` | `8` |
| `ui.kv_login_mount`, `ui.kv_require_mfa` | `FERROWARDEN_UI__KV_LOGIN_MOUNT`, `FERROWARDEN_UI__KV_REQUIRE_MFA` | `userpass`, `true` — **KV backend only**: the userpass mount the admin UI signs in through, and whether a sign-in without login MFA is refused ([admin-ui.md](admin-ui.md#signing-in-through-the-kv-store)) |
| `ui.local_accounts`, `ui.local_accounts_file` | `FERROWARDEN_UI__LOCAL_ACCOUNTS`, `FERROWARDEN_UI__LOCAL_ACCOUNTS_FILE` | `false`, `ui_accounts.json` next to the approver store — sign in to the admin UI with a name, a password and an authenticator code kept in Ferrowarden's own file, with either backend. **Less secure than signing in through the vault; not the recommended setup** ([admin-ui.md](admin-ui.md#local-accounts)) |
| `ui.public_url` | `FERROWARDEN_UI__PUBLIC_URL` | *(empty)* — the address the admin UI is reached at, `https://` (or `http://` with `ui.insecure_http`); approval prompts link to `<public_url>/approvals/<id>?k=<token>` (the token is the approval's own), a page that approves with an approver's one-time code and needs no sign-in |
| `sessions.enabled` | `FERROWARDEN_SESSIONS__ENABLED` | `true` — accept `capture` and `{{session:name}}` ([sessions.md](sessions.md)); `false` refuses both with a `400` |
| `sessions.default_ttl_secs` | `FERROWARDEN_SESSIONS__DEFAULT_TTL_SECS` | `1800` — lifetime of a captured session when the request gives none |
| `sessions.max_ttl_secs` | `FERROWARDEN_SESSIONS__MAX_TTL_SECS` | `86400` — the most a request may ask for; at least the default, at most 7 days |
| `sessions.max_per_key` | `FERROWARDEN_SESSIONS__MAX_PER_KEY` | `32` — live sessions one agent key may hold (1 to 256) |
| `approval.wait_secs` | `FERROWARDEN_APPROVAL__WAIT_SECS` | `60` — how long a request that needs approval is held, 1 to 300 ([approvals.md](approvals.md)); a reverse proxy in front of the API needs a read timeout above it |
| `approval.pending_ttl_secs` | `FERROWARDEN_APPROVAL__PENDING_TTL_SECS` | `600` — how long an approval stays open, and how long a denial stands; at least `wait_secs`, at most 3600 |
| `approval.max_grant_minutes` | `FERROWARDEN_APPROVAL__MAX_GRANT_MINUTES` | `480` — the longest grant an approver may give, 1 to 10080 |
| `approval.max_pending_per_key` | `FERROWARDEN_APPROVAL__MAX_PENDING_PER_KEY` | `3` — open approvals one agent key may have, 1 to 50 |
| `approval.max_requests_per_key_per_hour` | `FERROWARDEN_APPROVAL__MAX_REQUESTS_PER_KEY_PER_HOUR` | `20` — new prompts one agent key may cause in a rolling hour, 1 to 1000 |
| `approval.max_waiters_per_key` | `FERROWARDEN_APPROVAL__MAX_WAITERS_PER_KEY` | `8` — requests one agent key may have held at once, 1 to 100 |
| `approval.time_zone` | `FERROWARDEN_APPROVAL__TIME_ZONE` | `UTC` — the IANA time zone (`America/Chicago`, `Europe/London`) in which [run windows](approvals.md#time-conditions) are read and an approver's "not before" is entered and shown; an unknown name stops Ferrowarden at startup |
| `reminders.enabled` | `FERROWARDEN_REMINDERS__ENABLED` | `true` — run the daily [rotation reminder](managed-credentials.md#rotation-reminders) check; `false` leaves the listing and the gauges, with no check, no events and no digest |
| `audit.journal_dir` | `FERROWARDEN_AUDIT__JOURNAL_DIR` | `audit` in the directory of `keys_file` (no journal when neither is set) — where the [audit journal](events.md#the-audit-journal) keeps its segments. A directory that cannot be written stops the start |
| `audit.journal_warn_bytes` | `FERROWARDEN_AUDIT__JOURNAL_WARN_BYTES` | `1073741824` (1 GiB) — the size of all segments together past which the status shows `over_limit` and a warning is logged. Ferrowarden deletes a segment only after the [audit archive](audit-archive.md) has stored it. At least 1 |
| `audit.s3.*` | `FERROWARDEN_AUDIT__S3__*` | Off unless `audit.s3.endpoint` is set — the [audit archive](audit-archive.md): complete journal segments, encrypted with age and uploaded to S3-compatible storage under Object Lock. Keys: `endpoint`, `region`, `bucket`, `prefix`, `path_style`, `ca_file`, `recipients_file`, `upload_interval_secs`, `object_lock`, `retention_days`; the credentials are `FERROWARDEN_AUDIT_S3_ACCESS_KEY_ID` and `FERROWARDEN_AUDIT_S3_SECRET_ACCESS_KEY` (or `_FILE`) |
| `reminders.check_at` | `FERROWARDEN_REMINDERS__CHECK_AT` | `09:00` — the time of day of the check, **UTC**, `HH:MM`; anything else stops Ferrowarden at startup. The date of the last completed check is kept in `reminders_state.json` next to the agent key file |
| `events.*` | `FERROWARDEN_EVENTS__*` | The security event sinks (stdout, file, syslog): see [events.md](events.md) |
| `notify.*` | `FERROWARDEN_NOTIFY__*` | Notifications (Gotify, ntfy, webhook): see [notifications.md](notifications.md) |
| `metrics.*` | `FERROWARDEN_METRICS__*` | The Prometheus metrics listener: see [metrics.md](metrics.md) |
| *(env only)* | `FERROWARDEN_LOG_LEVEL` | `info` — requires restart to change |

---

## Port configuration

Ferrowarden defaults to port **3000**, which often collides with other services in a homelab:

| Service | Default port |
|---|---|
| Grafana | 3000 |
| Gitea / Gogs | 3000 |
| Node.js dev servers | 3000 |
| Home Assistant | 8123 |
| Portainer | 9443 / 9000 |

To change the port, set `FERROWARDEN_BIND_ADDR` in `docker-compose.yml`:

```yaml
# docker-compose.yml — ferrowarden service
environment:
  FERROWARDEN_BIND_ADDR: "0.0.0.0:3443"   # or any free port
ports:
  - "0.0.0.0:3443:3443"
```

Both values must match: the `ports` mapping and the `FERROWARDEN_BIND_ADDR` inside the container.

The agent then connects to `https://<ferrowarden-host>:3443` instead of the default `:3000`.

If you run Ferrowarden directly on the host (not in Docker), set `bind_addr` in `ferrowarden.toml`:

```toml
bind_addr = "0.0.0.0:3443"
```

---

## The Ferrowarden container

The `ferrowarden` image is a statically linked binary on `scratch`: no shell, no `curl`, no package manager. The Compose file runs it with a read-only root filesystem, no capabilities and `no-new-privileges`. Consequences you may notice:

- `docker compose exec ferrowarden sh` does not work. Use logs, `docker compose cp` and a temporary debug container; see [Operations: Debugging a container with no shell](operations.md#debugging-a-container-with-no-shell).
- The health check is `ferrowarden healthcheck`, not `curl`. If you wrote your own health check or monitoring around `curl` inside the container, switch to `["CMD", "/app/ferrowarden", "healthcheck"]`.
- Everything Ferrowarden writes must be on a volume. The agent key file (`/data/agent_keys.json`) and the approver file (`/data/approvers.json`) are on the `ferrowarden-keys` volume; if you enable the event file sink, put it under `/data` too (for example `/data/events/events.jsonl`). The same volume holds the SSH targets and written-paths files, the install key and the audit journal (`/data/audit/`): see [Writable paths](deployment-profiles.md#writable-paths).
- Files you bind-mount (secrets, the TLS key) are still read as UID 999: see Steps 0 and 1.

What the hardening covers, and what it does not: [Deployment profiles](deployment-profiles.md).

---

## Running without Docker

To run Ferrowarden directly on a host (development or bare metal), you need a Vaultwarden account with a personal API key (see Step 2) and the URL it is served at. The URL must be `https://`; for a private CA, set `vault.ca_file` to the CA's PEM file.

```sh
export FERROWARDEN_VAULT__URL=https://your-vaultwarden-host
export FERROWARDEN_VAULT__CA_FILE=/path/to/ca.crt            # only for a private CA
export FERROWARDEN_VAULT_CLIENT_ID_FILE=/path/to/bw_client_id
export FERROWARDEN_VAULT_CLIENT_SECRET_FILE=/path/to/bw_client_secret
export FERROWARDEN_ADMIN_KEY="your-32-char-minimum-admin-key-here"
export FERROWARDEN_UNLOCK_MODE=manual
./ferrowarden
# Then POST /v1/unlock (or use the admin UI) to supply the master password
```
