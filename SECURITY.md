# Security Policy

Ferrowarden is built to keep credential values out of AI agents' context, so security reports are welcome. Ferrowarden is an independent project, not affiliated with Vaultwarden, Bitwarden, OpenBao or HashiCorp; report vulnerabilities in those projects to them.

## Supported versions

Only the latest release receives security fixes.

| Version | Supported |
|---|---|
| The latest release (the newest one on the [Releases page](https://github.com/mallard1983/ferrowarden/releases)) | Yes |
| Every earlier release | No: upgrade first |
| Unreleased snapshots (any other commit of `main`) | No |

A fix is released as a new version of the latest release line. It is not backported.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. This creates a private advisory that only the maintainers can see.

## What to include

- What an attacker can achieve, and from which position (agent key holder, network observer, target service, someone who can reach the vault or its web vault, someone who can read the data volume, a process running as the run user on an SSH target)
- Which documented property it breaks, if you can say ([Security model](docs/security.md) lists them), or the documentation statement the code does not live up to
- Steps to reproduce: a `POST /v1/forward` payload, configuration, or a failing test is ideal
- The version or commit you tested, and how you ran it (the shipped Compose files, or something else)
- Whether you want to be named when the advisory is published

Never put real credentials in a report. Use test values.

## What to expect

This is a small, volunteer-maintained project. Expect an acknowledgement within a week. After that there is no fixed timetable: fixes are prioritised by severity and made on a best-effort basis.

## Disclosure

Disclosure is coordinated through the private advisory. Please keep the details private until a fix is released. Once it is, the advisory is published with credit to the reporter (unless you prefer otherwise). If you intend to publish on a date of your own, say so in the report.

## Scope

**In scope:** anything that breaks a guarantee in the [Security model](docs/security.md), for example:

- An agent obtaining a credential **value** (in a response, header, error message, log line, event or notification), or sending a credential to a host not listed in its vault item's URIs
- Reaching the vault endpoint, a notifier, cloud metadata or other blocked internal targets through `/v1/forward`
- Bypassing agent or admin key authentication, the approval requirement, an approver's one-time code or the outbound target policy
- A way for an agent to decide an approval, or to use a card, create, rotate or session that needed a person's yes without it
- Credential values persisting in memory or on disk beyond what the security model and the [data inventory](docs/data-inventory.md) describe, or a file written with a weaker mode than the data inventory says
- A mistake in how the [cryptography](docs/cryptography.md) is used: a MAC that is not checked, a comparison that leaks timing, a random value that is not random enough, a weaker algorithm than the page says
- Through agent SSH ([SSH security model](docs/ssh-security.md)): a command that gets inside Ferrowarden or its vault, or reads a protected file on a host; a write run without a person's yes; a run that gets out of the confinement `ferrowarden-exec` sets; a root helper (`ferrowarden-install`, `ferrowarden-compose`, `ferrowarden-read`) that does more than its ticket and root's configuration allow, or that takes a ticket twice (other than a Compose `status` ticket, which changes nothing)
- Weaknesses in the shipped Docker Compose configuration (network exposure, secrets handling, internal TLS)
- A security statement in the documentation that the code does not make true. The documentation is meant to be exact, so this is a bug even when the code is the safer of the two

**Out of scope:**

- Root on an SSH target host, or its kernel: the root helpers run as root, as the [SSH threat model](docs/ssh-security.md#out-of-scope) says
- The vault server itself (Vaultwarden, OpenBao, HashiCorp Vault): report vulnerabilities to their projects. A way that Ferrowarden misuses their API is in scope
- A compromised host, container runtime or operating system, or anyone who has code execution in the Ferrowarden process: they can read its memory and its secret files, as the [threat model](docs/security.md#out-of-scope) says
- An agent doing what its own key, policy and approvals allow, including when it has been steered by prompt injection. Ferrowarden narrows what a key can do and what the agent can see; it does not stop an agent from misusing access it was given
- Theft of an agent key or the admin key from wherever the operator keeps it
- The contents of the data volume being readable by someone who can read the volume: the files that hold secrets are not encrypted by design, and the [data inventory](docs/data-inventory.md) says which and why. A way to read them without that access is in scope
- A target service that is *bound* to a credential transforming and returning it in a form the scrubber cannot recognise: binding a credential to a host means trusting that host with it
- A person approving a request they should not have, or approving without reading it
- Deployments that turn protections off (`enforce_credential_hosts = false`, `allow_private_targets = true`, `allow_http_credentials = true`, TLS disabled on a network hop, `ui.insecure_http`)
- Denial of service through request volume beyond the documented rate limits
- Reports from an automated scanner with no demonstrated impact on one of the properties above

## Dependencies

`cargo audit` checks `Cargo.lock` against the RustSec advisory database in two places: the release workflow runs it before it builds anything, and a known vulnerability stops the release; and a weekly scheduled run on the default branch opens (or updates) one GitHub issue when it finds one. "Unmaintained" and "yanked" warnings do not stop a release. Reviewed exceptions, each with its reason, are in [`.cargo/audit.toml`](.cargo/audit.toml). The advisories that bear on how Ferrowarden uses a crate are discussed in [docs/security.md](docs/security.md#dependency-security). A vulnerability in a dependency that Ferrowarden's use of it exposes is in scope; report it here as well as upstream.

## Read more

- [Security model](docs/security.md): the threat model, every property and its limits
- [SSH security model](docs/ssh-security.md): what agent SSH protects against and what it does not
- [Cryptography](docs/cryptography.md): every algorithm, parameter and library, and what is not encrypted
- [Data inventory](docs/data-inventory.md): every file written and read, what is in memory, what leaves the process
- [Verifying a release](docs/verifying-releases.md): check that a release is what it says it is
- [The documentation index](docs/README.md)
