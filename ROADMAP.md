# Roadmap

Ferrowarden's goal: an AI agent can do real infrastructure work — call APIs, deploy services, run commands on hosts — **without being handed credential values**. 0.1.0 covers HTTP APIs. The milestones below extend that to more credential types, human control over sensitive actions, the full credential lifecycle, post-quantum cryptography, and SSH.

Each item is a GitHub issue with the motivation, a design sketch, security considerations and acceptance criteria. Discussion and feedback are welcome on the issues — especially on anything labelled [`security`](https://github.com/mallard1983/ferrowarden/labels/security). Plans can change; the [milestones](https://github.com/mallard1983/ferrowarden/milestones) are the source of truth.

## v0.2.0 — Credential coverage and integrations (released)

Make Ferrowarden a drop-in for more services and more agent harnesses. Released on 2026-11-25: see the [release notes](docs/release-notes/v0.2.0.md).

| Issue | Summary |
|---|---|
| [#8](https://github.com/mallard1983/ferrowarden/issues/8) | **Field placeholders** — `{{vault:name:username}}`, custom fields, notes, TOTP |
| [#22](https://github.com/mallard1983/ferrowarden/issues/22) | **Security event log** — complete, structured events for Loki, Wazuh and other SIEMs |
| [#23](https://github.com/mallard1983/ferrowarden/issues/23) | **Strict JSON input** — reject unknown fields, `null` policy values and duplicate keys |
| [#9](https://github.com/mallard1983/ferrowarden/issues/9) | **Per-agent scoping** — limit a key to certain credentials and HTTP methods, with a policy preview |
| [#24](https://github.com/mallard1983/ferrowarden/issues/24) | **Admin web UI** — Vaultwarden sign-in, key and policy management, "check policy" |
| [#10](https://github.com/mallard1983/ferrowarden/issues/10) | **OpenAPI specification** for harnesses and automation tools such as n8n |
| [#11](https://github.com/mallard1983/ferrowarden/issues/11) | **MCP server** (`ferrowarden-mcp`) so any MCP-capable harness can use Ferrowarden |
| [#12](https://github.com/mallard1983/ferrowarden/issues/12) | **Push notifications** for blocked requests and security events (Gotify, webhooks) |
| [#13](https://github.com/mallard1983/ferrowarden/issues/13) | **Prometheus metrics** |
| [#34](https://github.com/mallard1983/ferrowarden/issues/34) | **Hardened container** — no shell, secrets read in Rust, `ferrowarden healthcheck` |
| [#36](https://github.com/mallard1983/ferrowarden/issues/36) | **Native vault backend** — Ferrowarden reads the vault itself; no `bw serve`, Node.js or openssl in the default deployment |

## v0.3.0 — Human in the loop and credential lifecycle (released)

Keep humans in control of sensitive actions, and keep derived and newly created credentials away from the agent too. Released on 2026-12-01: see the [release notes](docs/release-notes/v0.3.0.md).

| Issue | Summary |
|---|---|
| [#48](https://github.com/mallard1983/ferrowarden/issues/48) | **Remove the deprecated `bw-serve` backend** — Vaultwarden is read by the native backend only |
| [#15](https://github.com/mallard1983/ferrowarden/issues/15) | **Server-side session tokens** — capture login JWTs/tickets so the agent is not handed them |
| [#14](https://github.com/mallard1983/ferrowarden/issues/14) | **Human approval** for sensitive credentials, with time-boxed grants |
| [#16](https://github.com/mallard1983/ferrowarden/issues/16) | **Generate and store** new credentials without the agent seeing the value (native vault writes) |
| [#76](https://github.com/mallard1983/ferrowarden/issues/76) | **Write credentials: approval that nothing can bypass** — sessions inherit approval, a cap on a grant, approver one-time codes |
| [#75](https://github.com/mallard1983/ferrowarden/issues/75) | **OpenBao and HashiCorp Vault** (KV version 2) as a second backend: reading, admin UI sign-in through the store, create and rotate with check-and-set, and a deployment guide with its deploy check |

Hardening and quality work in the same release:

| Issue | Summary |
|---|---|
| [#49](https://github.com/mallard1983/ferrowarden/issues/49) | **Renew the internal CA** before it expires |
| [#50](https://github.com/mallard1983/ferrowarden/issues/50) | **CI brings up the shipped `docker-compose.yml`**, including an in-place upgrade |
| [#51](https://github.com/mallard1983/ferrowarden/issues/51) | **`actionlint`** on the workflow files in CI |
| [#52](https://github.com/mallard1983/ferrowarden/issues/52) | **Integration test** for `vault.allow_hidden_passwords = true` |

## v0.4.0 — Post-quantum readiness and crypto agility (released)

Move the cryptography Ferrowarden controls toward post-quantum, and make it swappable by setting rather than by rewrite, before the SSH client is built on it. The reference is NSA's advisory [Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) (December 2026), with CNSA 2.0 as the target. Tracked in [#113](https://github.com/mallard1983/ferrowarden/issues/113). Formats Ferrowarden does not own (Bitwarden's vault format, TOTP, release signing) go in a written mitigation plan.

| Issue | Summary |
|---|---|
| [#102](https://github.com/mallard1983/ferrowarden/issues/102) | **First: a full code audit** for dead and unreachable code (done: [docs/audits/v0.4.0-dead-code.md](docs/audits/v0.4.0-dead-code.md)) |
| [#108](https://github.com/mallard1983/ferrowarden/issues/108) | **Post-quantum TLS** — the `aws-lc-rs` backend, one place that builds every TLS config, and crypto profiles (`compatible`, `cnsa1`, `cnsa2`) per connection class |
| [#109](https://github.com/mallard1983/ferrowarden/issues/109) | **Internal CA** to P-384, with ML-DSA-87 ready for when Vaultwarden's TLS can use it |
| [#110](https://github.com/mallard1983/ferrowarden/issues/110) | **Hashes** — stored hashes say which algorithm made them; SHA-384 in Ferrowarden's own constructions |
| [#111](https://github.com/mallard1983/ferrowarden/issues/111) | **Cryptography inventory** — CNSA status for every use, and the mitigation plan |
| [#112](https://github.com/mallard1983/ferrowarden/issues/112) | **Report the negotiated TLS version and key exchange** of each connection, in metrics and events |
| [#116](https://github.com/mallard1983/ferrowarden/issues/116) | **Post-quantum TLS to Vaultwarden**: a Traefik terminator in front of it (shipped in 0.4.0). `cnsa2` on the vault connection: the stack pins Traefik 3.8.1, the first release with ML-KEM-1024 (traefik/traefik#14453), and lists it (done) |

## v0.5.0 — Agent SSH client (released)

Run commands and deploy files on hosts without the agent holding SSH keys or seeing the secrets it deploys. The design was agreed on 2026-12-02: [docs/design/ssh-v0.5.0.md](docs/design/ssh-v0.5.0.md), tracked in [#20](https://github.com/mallard1983/ferrowarden/issues/20). Reading is free, every write waits for a person's yes, and no command ever gets inside Ferrowarden or the vault.

| Issue | Summary |
|---|---|
| [#20](https://github.com/mallard1983/ferrowarden/issues/20) | **Design and tracking** — the agreed design, the threat model and the work items |
| [#17](https://github.com/mallard1983/ferrowarden/issues/17) | **`POST /v1/ssh/exec`** — operator-defined targets, pinned host keys, keys stay inside Ferrowarden |
| [#18](https://github.com/mallard1983/ferrowarden/issues/18) | **`POST /v1/ssh/write-file`** — write `.env`/config files with substituted secrets through `ferrowarden-exec`, owned by a user no run user is |
| [#19](https://github.com/mallard1983/ferrowarden/issues/19) | **Rules and profiles** — Claude Code-style allow rules, the environment from the vault, approval from credentials, protected paths |
| [#97](https://github.com/mallard1983/ferrowarden/issues/97) | **Hard gate** — no command gets inside Ferrowarden or the vault; hard-coded, not configurable |
| [#98](https://github.com/mallard1983/ferrowarden/issues/98) | **`ferrowarden-exec`** — the forced-command wrapper on the target: secrets by stdin, no shell, checks on the host |
| [#99](https://github.com/mallard1983/ferrowarden/issues/99) | **Plan approval** — approve `terraform apply` for the SHA-384 of the plan file |
| [#100](https://github.com/mallard1983/ferrowarden/issues/100) | **Time conditions on approvals** — not before, and windows (HTTP too) |
| [#101](https://github.com/mallard1983/ferrowarden/issues/101) | **Redaction rules** for secrets Ferrowarden never knew (HTTP too) |
| [#35](https://github.com/mallard1983/ferrowarden/issues/35) | **Append-only audit store** on S3-compatible storage (age-encrypted, Object Lock) for events and SSH recordings |

## v0.6.0 — Root work over SSH (released)

Let an agent read what only root can read on a host, without giving it anything else that root can see. Released on 2026-12-22: see the [release notes](docs/release-notes/v0.6.0.md).

| Issue | Summary |
|---|---|
| [#106](https://github.com/mallard1983/ferrowarden/issues/106) | **`sudo` rules** — named root reads, of files and some kernel state, in a view that holds only the allowed paths, the program and the system's libraries, each call with a signed single-use ticket ([ferrowarden-read](docs/ferrowarden-read.md)). Shipped in 0.6.0, after two full reviews of the project whose findings are fixed ([#192](https://github.com/mallard1983/ferrowarden/pull/192)–[#196](https://github.com/mallard1983/ferrowarden/pull/196), [#199](https://github.com/mallard1983/ferrowarden/pull/199)–[#203](https://github.com/mallard1983/ferrowarden/pull/203)) |

## How the pieces fit

A typical "deploy a new service" task, with what has shipped, is designed to avoid exposing a secret to the agent:

1. **Generate** the service's admin password in the vault (#16), bound to the service's URL and SSH target.
2. **Write** the compose `.env` on the Docker host with the password substituted (#18); the command policy protects that file from being read back (#19).
3. **Start** the stack with an allowed `ferrowarden-compose app up` (#98); on a host that holds a secret file, the run user has no direct Docker access, because that would let it read the file through a container.
4. **Configure** the service through its API with the password and, after login, a captured session token (#15).
5. **Ask a human** first if the target is sensitive (#14, in the web UI #24), and **alert** on anything blocked along the way (#12).
6. **Record** every step as a security event your SIEM can alert on (#22).
