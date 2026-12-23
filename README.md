<picture>
  <source media="(prefers-color-scheme: light)" srcset="branding/assets/png/banners/ferrowarden-readme-light.png">
  <img src="branding/assets/png/banners/ferrowarden-readme-dark.png" width="100%" alt="">
</picture>

# Ferrowarden

[![Test](https://github.com/mallard1983/ferrowarden/actions/workflows/test.yml/badge.svg)](https://github.com/mallard1983/ferrowarden/actions/workflows/test.yml)
[![License: FSL-1.1-ALv2](https://img.shields.io/badge/license-FSL--1.1--ALv2-blue.svg)](LICENSE)

**The credential boundary for AI agents.** Ferrowarden is a source-available credential proxy that sits alongside your vault (Vaultwarden, OpenBao or HashiCorp Vault). AI agents send requests using `{{vault:name}}` placeholders; Ferrowarden resolves credentials and forwards requests, without returning the secret values to the agent by design.

Ferrowarden resolves the credential by reading the vault itself, makes the outbound call, and scrubs known credential values from the response. The agent uses a scoped agent key instead of direct vault access.

Ferrowarden has two vault backends:

- The **native backend** reads [Vaultwarden](https://github.com/dani-garcia/vaultwarden). It keeps the vault encrypted and decrypts only the field a request needs, with no Bitwarden CLI or Node.js ([native-vault.md](docs/native-vault.md)). This is the default.
- The **KV backend** reads the KV version 2 engine of [OpenBao](https://openbao.org) or HashiCorp Vault, and holds no value between requests ([kv-backend.md](docs/kv-backend.md)).

Either way Ferrowarden is a **sidecar**, not a fork or a replacement: Vaultwarden, OpenBao or HashiCorp Vault keeps storing your credentials. Ferrowarden is an independent project and is not affiliated with or endorsed by the Vaultwarden, Bitwarden, OpenBao or HashiCorp projects.

---

## The problem

An AI agent that manages infrastructure needs credentials: API tokens, passwords, service keys. Handing the agent a value puts it in the conversation context, where it can appear in prompts, model outputs, conversation history, logs or error messages.

## How Ferrowarden approaches it

Ferrowarden gives the agent two things:

1. **A list of credential names** (`GET /v1/credentials`) — the agent learns which credentials it may use, not their values.
2. **A proxy endpoint** (`POST /v1/forward`) — the agent sends the API call it wants to make, using `{{vault:name}}` as a placeholder wherever a credential belongs. Ferrowarden substitutes the real value, makes the call, and returns the response with known credential values and common credential patterns scrubbed out.

The agent key is scoped to Ferrowarden's proxy endpoints. It does not give access to the vault or any other service, and each key carries a default-deny policy limiting which credentials and HTTP methods it may use.

**What is in 0.6.0:** named root reads over SSH. Root on a host writes down one command, the paths it may open and a name; the agent asks for the name, and `ferrowarden-read` runs the command as root in a view of the host that holds only those paths, the program and the system's libraries, each call with a signed (ML-DSA-87), single-use ticket. It covers root-only files and logs and some kernel state (`sockets`, `kernel-log`, `firewall`), and it never shows a vault's data, on a host that runs one too. Also in 0.6.0: the findings of two full reviews of the project, fixed; grants that cover the vault item rather than its name; a stricter configuration, where an unknown setting stops the start; and updated cryptography libraries. Read the [root reads reference](docs/ferrowarden-read.md), the upgrade notes in the [release notes](docs/release-notes/v0.6.0.md#upgrading-from-050) and the [Changelog](CHANGELOG.md) before you upgrade.

**What came in 0.5.0:** agent SSH: commands on your hosts through `POST /v1/ssh/exec` with default-deny rules and human approval for every write, files that hold secrets put on a host through `POST /v1/ssh/write-file`, `ferrowarden-compose`, a durable audit journal with an encrypted copy in S3-compatible storage, time windows and redaction rules ([notes](docs/release-notes/v0.5.0.md)).

**What came in 0.4.0:** crypto profiles for every TLS connection (`compatible`, `cnsa1`, `cnsa2`) with post-quantum hybrid key exchange by default, a Traefik terminator in front of Vaultwarden, SHA-384 for Ferrowarden's own hashes, and a P-384 internal CA limited to the stack's own names. Devices that trust the internal CA had to import `ca.crt` again ([notes](docs/release-notes/v0.4.0.md)).

**What came in 0.3.0:** the items below: human approval with approvers' one-time codes, the KV backend (OpenBao and HashiCorp Vault), agents that create and rotate credentials, rotation reminders and captured sessions. `bw-serve` was removed.

**What came in 0.2.0:** field placeholders (`{{vault:name:username}}`, custom fields, notes, TOTP), strict JSON input, default-deny scoped agent keys with a policy preview, a structured security event stream for SIEMs, and an optional admin web UI.

**Human approval.** A credential can be marked as needing a person's yes (a `ferrowarden_approval` field on the vault item, or the agent key's `approval` patterns). The request is held, you get a prompt through Gotify, ntfy or a webhook, and you approve (for 5 minutes, an hour, as you choose) or deny in the admin UI, or with an approver's one-time code from the notification or the admin API. The value is not read and nothing is sent until you do, and neither the agent's key nor the admin key alone can decide. See [Human approval](docs/approvals.md) and [Read-only and write credentials](docs/read-write-credentials.md).

**A second backend.** Ferrowarden can read its credentials from the KV version 2 engine of **OpenBao or HashiCorp Vault** (`vault.backend = "kv"`) instead of from Vaultwarden, with the same keys, policies, host binding, approvals and scrubbing. A secret is bound to hosts by a `ferrowarden_uris` key in its `custom_metadata`. Ferrowarden signs in with AppRole or a token, refuses a token that can do more than it needs, and reads a value only when a request uses it. With `vault.kv.managed_prefix` set, agents can also create credentials and rotate them in two phases under that one folder, with check-and-set so nothing is overwritten. The default stays Vaultwarden. See [The KV backend](docs/kv-backend.md).

**Agents that create credentials.** An agent key with a `create` pattern can ask Ferrowarden for a **new credential**: `POST /v1/credentials` with a name, a username, the URLs it is for and how to generate the password. A person approves that one operation; Ferrowarden generates the password, stores it in one Vaultwarden collection you chose (`vault.managed.collection`; with the KV backend, one folder, `vault.kv.managed_prefix`) and answers with a placeholder. The agent can set up a new service with `{{vault:name}}` without ever holding its password, and Ferrowarden writes nowhere else. With Vaultwarden the account needs edit rights on that one collection. See [Managed credentials](docs/managed-credentials.md).

**Agents that rotate credentials.** A key with a `rotate` pattern can also ask Ferrowarden to **rotate the password** of a credential in that collection, in two phases so the service is never locked out: after a person approves the start, Ferrowarden generates a new password and stores it beside the current one; the agent changes it at the service with `{{vault:name}}` and `{{vault:name:next}}` and then commits (the old password is kept in the item's history) or aborts. Only items in the managed collection (or under the managed prefix) can be touched, a person's edit made in the meantime is never overwritten, and an operator can clear a stuck rotation from the admin UI. See [Rotating a credential](docs/managed-credentials.md#rotating-a-credential).

**Rotation reminders.** Give any vault item a `ferrowarden_rotate_days` (due that many days after its last password change) or `ferrowarden_rotate_date` (a fixed date, for a CA certificate or a licence) field. Once a day, at a time you choose (UTC), Ferrowarden syncs and sends **one digest** to your notifiers: what is due (7, 3, 1 and 0 days before), what is overdue, and any rotation that an agent started and never finished. Agents see `due_date` and `rotation_due` in their credential listing, so one that maintains a credential can offer to rotate it. Events (`rotation_due`, `rotation_overdue`, `rotation_pending`), a gauge (`ferrowarden_rotation_items`) and an admin endpoint to run the check now come with it. See [Rotation reminders](docs/managed-credentials.md#rotation-reminders).

**Captured sessions.** For APIs that log in and return a token (Portainer, Proxmox), the login request can ask Ferrowarden to capture the token. It stays in Ferrowarden's memory, bound to the agent key and the host it came from, and the agent sees `[CAPTURED:name]`; later requests use `{{session:name}}`. See [Captured sessions](docs/sessions.md).

Ferrowarden narrows how credentials are exposed; it does not remove every risk. Scrubbing has limits, and a credential sent to a service that is allowed to receive it is in that service's hands. The [Security model](docs/security.md) covers the threat model and the limits.

---

## Architecture

![Architecture of the default stack. Inside the Docker Compose host, Ferrowarden logs in to Vaultwarden and syncs ciphertext only. The AI agent reaches Ferrowarden alone, over HTTPS on port 3000 with its agent key and vault placeholders, and gets a scrubbed response. Ferrowarden sends the credential value only in the request to the target service. The operator uses the web vault on port 8443.](docs/diagrams/overview.svg)

The diagram shows the default stack, with Vaultwarden. The agent connects only to Ferrowarden. You manage credentials in Vaultwarden's web vault (published on `:8443`, or behind your reverse proxy), which works with Bitwarden-compatible clients. With the native backend, Ferrowarden holds the vault as ciphertext and decrypts only the one field a request needs, so no decrypted value crosses the network between Vaultwarden and Ferrowarden, and there is no Bitwarden CLI or Node.js in the deployment.

With `enforce_credential_hosts` (the default), a value leaves Ferrowarden only inside the request to a host it is bound to. That host's response is scrubbed of it before the agent sees it, except usernames, TOTP codes, boolean fields and values shorter than 4 characters, which a host that echoes them can show to the agent ([Security Model](docs/security.md)).

With the KV backend the left-hand box is your OpenBao or HashiCorp Vault server, reached over HTTPS. Ferrowarden keeps no value between requests: it reads a secret from the store when a request uses it ([kv-backend.md](docs/kv-backend.md)).

---

## Quick start

```sh
git clone https://github.com/mallard1983/ferrowarden.git
cd ferrowarden
```

### Try it in five minutes (test stack)

The setup scripts build a complete throwaway stack (Vaultwarden, Ferrowarden and a mock API) with a test account and fake credentials, then write the keys you need to `.env.test`. To build a stack with the KV backend instead, see [CONTRIBUTING.md](CONTRIBUTING.md#development-setup).

```sh
./scripts/dev-setup.sh            # Linux/Mac
.\scripts\dev-setup.ps1           # Windows (PowerShell 7)

# Run the integration tests against it
set -a; . ./.env.test; set +a
cargo test --test integration -- --test-threads=1
```

The test stack is a separate Compose project (`ferrowarden-test`) with its own secrets in `secrets-test/`, so it never touches a production stack in the same checkout. If you created a test stack with an earlier version, see [the test stack's project and secrets](docs/cicd.md#the-test-stack-its-own-project-and-secrets) to clean it up.

### Production deployment

Upgrading from 0.1.0? The default stack no longer has a `bw-serve` container: see the [upgrade note](docs/release-notes/v0.2.0.md#upgrading). Still on `bw-serve` in 0.2.0? The backend is removed in 0.3.0: see [Upgrading from bw-serve](docs/native-vault.md#upgrading-from-bw-serve).

This is the Vaultwarden stack (the native backend); for OpenBao or HashiCorp Vault see [the next section](#with-openbao-or-hashicorp-vault). The full walkthrough, with Linux and Windows commands for every step, is in **[docs/setup.md](docs/setup.md)**. In outline:

```sh
# 0. A TLS certificate for Ferrowarden (EC P-256 with a SAN for the host agents use)
mkdir -p certs
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
    -keyout certs/server.key -out certs/server.crt -subj "/CN=ferrowarden" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

# 1. Secrets: your future master password and an admin key
mkdir -p secrets
touch secrets/bw_client_id secrets/bw_client_secret
echo -n "your-vault-master-password" > secrets/bw_master_password
openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 48 > secrets/ferrowarden_admin_key
# Linux hosts only — the container runs as UID 999 (ferrowarden):
sudo chown 999:999 certs/server.key secrets/bw_master_password secrets/ferrowarden_admin_key \
                   secrets/bw_client_id secrets/bw_client_secret
sudo chmod 600 secrets/* && sudo chmod 400 certs/server.key

# 2. Vaultwarden, with signups enabled only to create your account (this also
#    starts traefik, the post-quantum TLS terminator in front of it).
#    The web vault is at https://127.0.0.1:8443 (cp .env.example .env to publish
#    it for a reverse proxy or your LAN and to set its URL).
VAULTWARDEN_SIGNUPS_ALLOWED=true docker compose up -d vaultwarden
#    In the web vault: create your account (same master password), then
#    Settings → Security → Keys → View API key (your personal API key) → write client_id and
#    client_secret into secrets/bw_client_id and secrets/bw_client_secret
#    (with sudo on Linux, since step 1 chowned them).
#    Add Login items; each item's Website URI is the only host it may be sent to.

# 3. Start everything (this also turns signups back off; the web vault stays
#    available for managing credentials — enable two-step login on your account)
docker compose up -d

# 4. Create an agent key: the token is shown ONCE
#    (Linux: the key file is owned by UID 999 with mode 600, so read it with sudo;
#    on macOS/Windows Docker Desktop step 1 did not chown it, so plain cat works.
#    Reading it into a variable keeps it out of shell history; curl's -H argument
#    still holds it, so other users on the host could see it in the process list.)
ADMIN_KEY="$(sudo cat secrets/ferrowarden_admin_key)"   # macOS/Windows: drop sudo
curl -s -X POST https://localhost:3000/v1/admin/keys --cacert certs/server.crt \
  -H "X-Admin-Key: $ADMIN_KEY" \
  -H "Content-Type: application/json"   -d '{"name": "my-agent", "credentials": ["my_api_*"], "methods": ["GET"]}'

# 5. Use the proxy (the item "my_api_token" must list https://api.example.com as a URI)
curl -s -X POST https://localhost:3000/v1/forward --cacert certs/server.crt \
  -H "X-Agent-Key: <token-from-step-4>" -H "Content-Type: application/json" \
  -d '{"request": {"method": "GET", "url": "https://api.example.com/status",
       "headers": {"Authorization": "Bearer {{vault:my_api_token}}"}}}'
```

Behind a TLS reverse proxy such as Pangolin, see [docs/tls.md](docs/tls.md#pangolin).

### With OpenBao or HashiCorp Vault

Already running [OpenBao](https://openbao.org) or HashiCorp Vault? Ferrowarden can sit in front of it instead of Vaultwarden, with the same keys, policies and approvals. A hardened Compose file for Ferrowarden alone, the store's policies and a step-by-step guide are in **[docs/deploy-kv.md](docs/deploy-kv.md)** and [`examples/kv/`](examples/kv/); CI deploys that file against a real OpenBao on every pull request. What the backend does is in [docs/kv-backend.md](docs/kv-backend.md).

---

## Documentation

The [documentation index](docs/README.md) lists every page by what you want to know, and a test keeps it complete. The pages below are the main ones.

| Document | Contents |
|---|---|
| [Architecture](docs/architecture.md) | System design, data flow, component decisions |
| [Security model](docs/security.md) | Threat model, security properties, limits, design rationale |
| [Cryptography](docs/cryptography.md) | Every algorithm, parameter, library and key source in one place, and what is not encrypted |
| [Data inventory](docs/data-inventory.md) | Every file Ferrowarden writes and reads, what is secret and unencrypted, what is only in memory, and what leaves the process; a test keeps it in step with the code |
| [Verifying a release](docs/verifying-releases.md) | Check that a release is what it says: the signed tag, the checksums, the build provenance and the SBOM, and what those prove and do not |
| [Setup guide](docs/setup.md) | Installation with Vaultwarden, first run |
| [Deployment profiles](docs/deployment-profiles.md) | The hardened container (scratch image, read-only, no capabilities) and the dedicated-VM profile with gVisor and outbound firewall rules, with what each does and does not protect against |
| [API reference](docs/api-reference.md) | All endpoints, request and response shapes, error codes |
| [Human approval](docs/approvals.md) | Hold requests that use sensitive credentials until a person approves: vault field and key policy, grants, limits, prompts, the Approvals page, and [payment cards](docs/approvals.md#cards-every-use) (off by default; a person approves every single use) |
| [Read-only and write credentials](docs/read-write-credentials.md) | Give an agent a read-only token it can use freely and a write login it can use only with a person's yes (Proxmox as the example): how sessions inherit the approval, approvers and their one-time codes, approving from a notification, the admin UI or the API, and what an agent sees while it waits |
| [Deploying with OpenBao or HashiCorp Vault](docs/deploy-kv.md) | Step by step: the store's policy, AppRole role and admin UI accounts, the Compose example in `examples/kv/`, the first request, turning on create and rotate, operations and troubleshooting |
| [The KV backend](docs/kv-backend.md) | OpenBao and HashiCorp Vault as the credential store (the default stays Vaultwarden): configuration, the token's policy, how a secret becomes a credential, authentication and renewal, startup checks, events, limits |
| [Managed credentials](docs/managed-credentials.md) | Let agents create credentials and rotate their passwords with generated values they never see: the managed collection, the `create` and `rotate` policies, approval, charsets, the two-phase rotation, stuck rotations and conflicts, a walkthrough; and [rotation reminders](docs/managed-credentials.md#rotation-reminders): due dates on any item, the daily check and its digest |
| [Captured sessions](docs/sessions.md) | Keep a login token (JWT, cookie, ticket) inside Ferrowarden: `capture`, `{{session:name}}`, expiry, scoping, limits, Portainer and Proxmox examples |
| [OpenAPI spec](docs/openapi.yaml) | OpenAPI 3.1 description of the agent and admin API; served at `GET /v1/openapi.json` to holders of a key |
| [The native vault backend](docs/native-vault.md) | Vaultwarden as the credential store (the default): how the vault is read, the item formats it accepts, how they are verified |
| [Operations](docs/operations.md) | Unlock modes, key rotation, monitoring, backup, troubleshooting |
| [Admin web UI](docs/admin-ui.md) | Optional operator UI: sign-in through Vaultwarden (with two-step login) or through the KV store, sessions, HTTPS and reverse proxy, lockouts |
| [Security events](docs/events.md) | Structured event schema for SIEMs; Loki and Wazuh examples in [examples/siem](examples/siem/README.md) |
| [Logging](docs/logging.md) | Log levels, Loki, Wazuh, retention |
| [Notifications](docs/notifications.md) | Push notifications for blocked requests and security events (Gotify, ntfy, generic webhook): what is sent, rate limits, setup |
| [Metrics](docs/metrics.md) | Optional Prometheus endpoint on its own token-protected port: every metric, authentication and TLS, what is never a label, and a Grafana dashboard ([examples/grafana](examples/grafana/README.md)) |
| [TLS](docs/tls.md) | Pangolin reverse proxy and self-signed CA setup |
| [Agent skill](docs/agent-skill.md) | Reference doc for agents using the proxy (non-skill format) |
| [MCP server](docs/mcp.md) | `ferrowarden-mcp`: MCP tools for agent harnesses, with install and configuration for Claude Code and Claude Desktop |
| [SSH operator guide](docs/ssh-guide.md) | Set up a host and its targets so an agent can run commands and write files over SSH, the rules for each tool, and day-two operations |
| [SSH security model](docs/ssh-security.md) | What agent SSH protects against, what it does not, and what is refused whatever the configuration says |
| [ferrowarden-exec](docs/ferrowarden-exec.md) | The wrapper on an SSH target: installing the host programs, what it checks and confines, and the installer `ferrowarden-install` |
| [ferrowarden-compose](docs/ferrowarden-compose.md) | Docker Compose work on a host, for registered projects only, without giving the run user access to Docker |
| [ferrowarden-read](docs/ferrowarden-read.md) | Named root reads: what only root can read, by commands that root defines on the host |
| [Audit archive](docs/audit-archive.md) | An encrypted copy of the audit journal in S3-compatible storage |
| [Roadmap](ROADMAP.md) | The milestones, release by release, and what each one delivered |
| [Changelog](CHANGELOG.md) | Release notes and upgrade steps |
| [Security policy](SECURITY.md) | How to report a vulnerability privately |
| [Contributing](CONTRIBUTING.md) | Development setup, checks, and pull request guidelines |

### Claude Code skill

If you use Claude Code, a ready-made skill is included at `.claude/skills/ferrowarden/`. Copy it to your personal skill directory to load it automatically whenever Claude needs to make a credentialed API call:

```sh
# Linux/Mac
cp -r .claude/skills/ferrowarden ~/.claude/skills/ferrowarden

# Windows (PowerShell)
Copy-Item -Recurse .claude\skills\ferrowarden $env:USERPROFILE\.claude\skills\ferrowarden
```

The skill covers endpoint schemas, placeholder syntax, error handling, and worked examples. It has `user-invocable: false`, so Claude loads it automatically when the task involves credentialed API calls and no slash command is needed.

---

## Security summary

What Ferrowarden is designed to do, and where it stops:

- Credential values are stored in your vault (Vaultwarden, OpenBao or HashiCorp Vault), not in Ferrowarden. With the native backend, Ferrowarden holds the Vaultwarden vault in memory as ciphertext (the same encrypted items the server holds), together with the decrypted item names, ids, URIs and field names, and decrypts one value only when a request needs it. With the KV backend it holds names, bindings and key names, and reads a value from the store only when a request uses it.
- In Ferrowarden's process, values are held as `Zeroizing<String>`, which overwrites the memory when the value is dropped. Copies in the HTTP stack's own buffers are outside its control.
- The agent key is accepted only by the proxy endpoints. It does not authenticate to the vault, and each key's policy is default-deny: it lists the credentials and HTTP methods the key may use.
- Each credential is bound to the hosts in its vault item's URIs (with the KV backend, the `ferrowarden_uris` of the secret); a request that would send it to another host is refused.
- Outbound targets are checked at DNS-resolution time: the vault endpoint is always refused, and private/internal addresses (including cloud metadata) are refused unless listed in `allowed_targets`.
- Over SSH, the target's key stays in Ferrowarden and the agent passes secrets as placeholders: commands run only by the operator's default-deny rules, and every write waits for a person's yes. A command's output can still show the agent a secret Ferrowarden does not know of, such as one in a file the command reads ([docs/ssh-security.md](docs/ssh-security.md)).
- The admin key is enforced environment-only (minimum 32 characters); it cannot be set in a config file.
- Every security-relevant action of the running server is recorded as a structured security event (credential names, not values; failed authentication included; enrolling an approver or a local account with the `ferrowarden` command line is not an event) and can be shipped to stdout, a rotating file or syslog ([docs/events.md](docs/events.md)).
- Every secret value used in a request (passwords, notes, hidden and text fields, card numbers) is scrubbed from the response body and headers (raw, JSON-escaped, URL-encoded and base64 forms), followed by common credential patterns. Error messages are fixed text and carry no value. Usernames, TOTP codes, boolean fields and values shorter than 4 characters are not matched by value ([docs/security.md](docs/security.md)).
- A payment card is off unless the operator opts in at startup (`vault.allow_cards`), and then a person approves every single use of it, for that exact request, with no approval window ([docs/approvals.md](docs/approvals.md#cards-every-use)).
- A credential marked as needing approval is not read from the vault or sent anywhere without a person's decision for that key, item and target. A grant covers the key and origin for the minutes chosen, not only the request that was shown ([docs/approvals.md](docs/approvals.md)).
- A password that Ferrowarden generates for an agent (`POST /v1/credentials`, or a rotation) is not returned to the agent: it is written straight into one managed collection (or, with the KV backend, one folder), after a person approved that one operation, and only a placeholder is returned. A rotation edits only items there and does not overwrite a person's change. The Ferrowarden account (or token) needs write rights there and nowhere else ([docs/managed-credentials.md](docs/managed-credentials.md)).
- A login token captured with `capture` is kept in memory only, per agent key and per origin, and is scrubbed from every response of that key. The agent can still use it while it lives ([docs/sessions.md](docs/sessions.md)).

Limits: scrubbing catches echoes and common patterns, not every transformation a target could apply. The proxy has to use the decrypted credential to make the call, so a compromised Ferrowarden host exposes credentials. Ferrowarden does not stop prompt injection, and the maintainer has not commissioned or published an independent security audit. The [Security model](docs/security.md) lists these and other limits.

To report a vulnerability, follow the [Security Policy](SECURITY.md); please don't open a public issue.

---

## Contributing

Contributions are welcome: bug reports, docs, tests and code. See [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup, the checks to run before a pull request, and the extra bar for security-sensitive changes. Please report vulnerabilities privately as described in the [Security Policy](SECURITY.md), not in public issues.

---

## Licence

Ferrowarden is **source-available** under the [Functional Source License, Version 1.1, ALv2 Future License](LICENSE) (FSL-1.1-ALv2):

- You may use, copy, modify and redistribute it for any purpose **except a Competing Use**: offering it, or something substantially similar, to others as a commercial product or service.
- Self-hosting it for your own or your organisation's internal use, non-commercial education and research, and professional services for a licensee are explicitly permitted.
- Each release **becomes Apache-2.0 two years after it is published**.
- Releases up to and including **v0.1.0 remain under the MIT License** they were published with.

For commercial licensing, open an issue or contact the maintainer. Contributions are accepted under the [Contributor License Agreement](CLA.md).
