<img src="../branding/assets/png/banners/ferrowarden-docs-header.png" width="100%" alt="">

# Documentation

This is the index of Ferrowarden's documentation, for anyone deciding whether to run it, deploying it or using it. Each page is listed once, under the reader who needs it, with the question it answers. A test (`cargo test`) fails when a page of `docs/` is missing from this index or a link in it points at nothing, so the list is complete.

Ferrowarden is a source-available credential proxy that sits in front of Vaultwarden, OpenBao or HashiCorp Vault. It is an independent project and is not affiliated with or endorsed by any of them, or by Bitwarden. The [project README](../README.md) is the short introduction.

- [Evaluating it](#evaluating-it): can I trust it with my credentials?
- [Deploying it](#deploying-it): how do I run it, and how do I run it safely?
- [Using it](#using-it): how do agents and operators work with it?
- [Watching it](#watching-it): how do I see what it does?
- [Developing it](#developing-it): how is it built and released?
- [Beside the docs](#beside-the-docs): the files at the top of the repository.

## Evaluating it

Read these in order to decide whether to run it.

| Page | The question it answers |
|---|---|
| [Security model](security.md) | What does Ferrowarden protect against, what does it not, and how does each property work? |
| [SSH security model](ssh-security.md) | What does agent SSH protect against, what does it not, and what is refused whatever the configuration says? |
| [Cryptography](cryptography.md) | Which algorithms, parameters and libraries does it use, where do the keys come from, and what is stored unencrypted? |
| [Data inventory](data-inventory.md) | Which files does it write and read, what is in each, who can read them, what is held only in memory, and what leaves the process? |
| [Verifying a release](verifying-releases.md) | How do I check that a release is what it says it is: the signed tag, the checksums, the provenance and the SBOM? |
| [Architecture](architecture.md) | What are the parts, where are the trust boundaries, and what happens to a request from start to finish? |
| [Security policy](../SECURITY.md) | How do I report a vulnerability, and what is in scope? |

## Deploying it

| Page | The question it answers |
|---|---|
| [Setup guide](setup.md) | How do I install it with Docker Compose in front of Vaultwarden, create the first key and make the first call? |
| [Deployment profiles](deployment-profiles.md) | How much isolation should I put around it, and what does the hardened container do and not do? |
| [TLS](tls.md) | How do I secure the agent's connection (a reverse proxy or a private CA), and how does the internal CA behind the Vaultwarden connection work and renew? |
| [Deploying with OpenBao or HashiCorp Vault](deploy-kv.md) | How do I run Ferrowarden in front of a KV store, step by step? |
| [The native vault backend](native-vault.md) | How does it read a Vaultwarden vault, which item formats does it accept, and how are those formats verified? |
| [The KV backend](kv-backend.md) | How does it read OpenBao or HashiCorp Vault, and what must the token's policy allow? |
| [Operations](operations.md) | How do I unlock the vault, manage and rotate agent keys and the admin key, monitor it and fix common problems? |
| [SSH operator guide](ssh-guide.md) | How do I set up a host and its targets so an agent can run commands and write files over SSH, which rules do I write for each tool, and what do I do on day two? |

## Using it

| Page | The question it answers |
|---|---|
| [API reference](api-reference.md) | What are the endpoints, request and response shapes and error codes? The machine-readable form is [openapi.yaml](openapi.yaml) |
| [MCP server](mcp.md) | How do I give an agent harness (Claude Code, Claude Desktop) typed tools instead of raw HTTP? |
| [Agent skill](agent-skill.md) | What does an agent need to know to use the proxy: placeholders, errors, examples? |
| [Using it from n8n](integrations/n8n.md) | How do I call Ferrowarden from an n8n workflow? |
| [Human approval](approvals.md) | How do I make a credential need a person's yes before an agent uses it, and how is that yes given? |
| [Read-only and write credentials](read-write-credentials.md) | How do I let an agent read freely but write only with approval, and how do approvers and their one-time codes work? |
| [Captured sessions](sessions.md) | How do I keep a login token (a JWT, a cookie, a ticket) away from the agent? |
| [Managed credentials](managed-credentials.md) | How do agents create credentials and rotate passwords without seeing them, and how do rotation reminders work? |
| [Admin web UI](admin-ui.md) | How do I run the optional operator UI: sign-in, keys, approvals, local accounts and their limits? |
| [Notifications](notifications.md) | How do I get a push message (Gotify, ntfy, a webhook) when something is blocked or needs approval, and what is in it? |

## Watching it

| Page | The question it answers |
|---|---|
| [Security events](events.md) | What does it record, in what format, and how do I ship it to a SIEM? |
| [Logging](logging.md) | What does it log, at which levels, and how do I keep the logs? |
| [Audit archive](audit-archive.md) | How do I keep an encrypted, tamper-resistant off-host copy of the audit journal in S3-compatible storage, and how do I read it? |
| [Metrics](metrics.md) | What does the Prometheus endpoint expose, how is it protected, and what is never a label? |

## Developing it

| Page | The question it answers |
|---|---|
| [CI/CD](cicd.md) | How are changes tested and releases built, and what do I check before a release? |
| [Release notes](release-notes/) | What changed in each release and what must I do to upgrade? (One file per release.) |
| [ferrowarden-exec](ferrowarden-exec.md) | What does the forced command on an SSH target do, in what order, what does it refuse, and what does it not check yet? |
| [ferrowarden-compose](ferrowarden-compose.md) | How does a run user without Docker access run a Compose project on a host with protected files, and what may such a project contain? |
| [ferrowarden-read](ferrowarden-read.md) | How does an agent read what only root can read on a host, such as a log or the firewall rules, and what can it never see? |
| [SSH design for v0.5.0](design/ssh-v0.5.0.md) | Why is agent SSH built the way it is: how agents run commands and local tools over SSH without keys or secrets, and what is refused whatever the configuration says? |
| [Root reads design for v0.6.0](design/root-reads-v0.6.0.md) | Why are root reads built the way they are, which attacks were tried, and what is still open? |
| [Audits](audits/) | What did a review of the whole code base find, and what was done about each finding? (One file per audit.) |
| [Diagrams](diagrams/) | Which figure is used where, what its shapes and colours mean, and how do I change one? |

## Beside the docs

| File | What it is |
|---|---|
| [README](../README.md) | The introduction, the quick start and the properties in brief |
| [Changelog](../CHANGELOG.md) | Every change, release by release |
| [Roadmap](../ROADMAP.md) | The milestones and what each release delivered |
| [Contributing](../CONTRIBUTING.md) | How to set up, test and propose a change |
| [Licence](../LICENSE) | The Functional Source License (FSL-1.1-ALv2): source-available, not open source |
