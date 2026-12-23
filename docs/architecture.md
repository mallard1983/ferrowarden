# Architecture

This page describes how Ferrowarden is built: its components, agent SSH, the path of a forwarded request, and the life of a credential value. It is for operators and reviewers who want to know what handles a credential, and where.

## Overview

Ferrowarden is a source-available credential proxy: a small HTTP service that sits between an AI agent and the services it needs to call. It runs as a sidecar to your vault ([Vaultwarden](https://github.com/dani-garcia/vaultwarden), [OpenBao](https://openbao.org) or HashiCorp Vault): it is not a fork or replacement, and is not affiliated with Vaultwarden, Bitwarden, OpenBao or HashiCorp. By design, the agent is never handed credential values. Instead, it sends requests with named placeholders; Ferrowarden looks up the real values, makes the call on the agent's behalf, and returns the response with known credential values and common credential patterns scrubbed out. It can also run a command, or write a file, on a host over SSH in the same way: the agent names the credentials, and never holds the SSH key or a value ([Agent SSH](#agent-ssh)).

---

## Why this exists

AI agents that manage infrastructure need credentials to do their job. The obvious approaches all have the same failure mode: the credential value ends up somewhere the LLM can see it.

- **Inject credentials into the system prompt**: The value lives in every request and in provider logs.
- **Pass credentials in tool call arguments**: They appear in the conversation history.
- **Have the agent retrieve credentials itself**: Any retrieval response containing a value can be echoed back.

Ferrowarden reduces this exposure by design: the agent works with the name of a credential and the result of an API call that used it, and is not handed the value. [Security model](security.md) describes the controls and their limits.

---

## Components

The parts, the boundaries between them and which side holds which secret. A box is a place that holds what its label says; an arrow is a connection and what crosses it.

![Components and trust boundaries. People: the approver (authenticator app) gives the admin UI an approver name and code; the operator holds the admin key and master password and uses the admin UI and the API. Agent side, holding only an agent key: the AI agent and the optional ferrowarden-mcp bridge call the API listener. Prometheus calls the optional metrics listener with a bearer token. Inside Ferrowarden, one trust domain: the API, admin UI and metrics listeners connect to process memory (vault keys, credential map, the values a request names while it runs, captured sessions, approvals), which writes to the data volume (agent key hashes, approver and local account secrets, the install key, SSH targets, the audit journal, the event file). Memory logs in to and syncs the vault backend over HTTPS; the admin UI sends a login hash to it to verify a sign-in. Memory sends requests with the value to target services and gets their responses, sends prompts and alerts to the notifier, which pushes to the approver, and sends events, never values, to the event sinks. Memory also connects over SSH to an SSH target host, sending the run or file and the values it uses: there the forced command ferrowarden-exec checks and confines the run, and gives a ticket to the root helpers ferrowarden-install, ferrowarden-compose and ferrowarden-read.](diagrams/components.svg)

<details>
<summary>The same diagram as Mermaid text</summary>

```mermaid
flowchart LR
    subgraph agentside["Agent side: holds an agent key, never a credential value"]
        agent["AI agent"]
        bridge["ferrowarden-mcp (optional bridge)"]
    end

    subgraph people["People"]
        operator["Operator<br/>admin key, vault master password"]
        approver["Approver<br/>authenticator app with a TOTP secret"]
    end

    subgraph fwbox["Ferrowarden (one trust domain: the process and its data volume)"]
        api["API listener, TLS<br/>agent key or admin key"]
        ui["Admin UI listener (optional)<br/>sign-in session, approval link page"]
        metrics["Metrics listener (optional)<br/>bearer token"]
        mem["In memory<br/>vault keys, credential map,<br/>the values a request names,<br/>captured sessions, approvals,<br/>the SSH key during a run"]
        vol[("Data volume<br/>agent key hashes, approver and<br/>local account secrets, install key,<br/>SSH targets, audit journal, event file")]
    end

    subgraph vaultside["Vault backend"]
        vault["Vaultwarden, or OpenBao / HashiCorp Vault<br/>holds the encrypted vault"]
    end

    target["Target services<br/>receive the credential value in the request"]
    notifier["Notifier: Gotify, ntfy, webhook<br/>receives prompts: names, host"]
    sinks["Event sinks: stdout, file, syslog<br/>receive events, never values"]
    prom["Prometheus"]

    subgraph sshhost["SSH target host"]
        exec["ferrowarden-exec<br/>forced command: checks, confines"]
        helpers["Root helpers<br/>ferrowarden-install, ferrowarden-compose,<br/>ferrowarden-read"]
    end

    agent -->|"agent key and placeholders"| api
    bridge -->|"agent key"| api
    operator -->|"admin key"| api
    operator -->|"sign-in"| ui
    approver -->|"approver name and code"| ui
    prom -->|"bearer token"| metrics
    api --- mem
    ui --- mem
    metrics --- mem
    mem -->|"login and encrypted vault, HTTPS"| vault
    ui -->|"login hash, to verify a sign-in"| vault
    mem <-->|"request with the value in it, and the response"| target
    mem -->|"approval prompt, alerts"| notifier
    notifier -.->|"push message"| approver
    mem -->|"events"| sinks
    mem --> vol
    mem -->|"SSH: the run or file, and the values it uses"| exec
    exec -->|"signed ticket"| helpers
```

</details>

| Place | Holds | Does not hold |
|---|---|---|
| The agent and the bridge | Its agent key (the bridge reads it from the environment or a file) | Any credential value, the admin key, the master password |
| Ferrowarden, in memory | The admin key, the vault API key, the master password for the length of an unlock, the vault keys, a value for the length of a request, a target's SSH key for the length of a run, captured session values, the hashes of agent keys | Decrypted vault contents beyond names, URIs and field names |
| Ferrowarden, on its volume | Agent key hashes and policies, approvers' TOTP secrets, local accounts' hashes and TOTP secrets, the install key `install_key.pk8` (the secret ML-DSA-87 key that signs tickets for the root helpers on SSH targets), the SSH targets made through the admin API (`ssh_targets.json`: hosts and pinned host keys, no key), the paths `write-file` wrote (`ssh_written.json`), the audit journal (`audit/`), the optional event file ([data-inventory.md](data-inventory.md)) | The vault, any credential value, any SSH key, any agent token |
| The vault backend | The vault, encrypted under keys derived from the master password (Vaultwarden) or the secrets themselves (a KV store) | The master password (Vaultwarden never receives it) |
| A target service | The credential value, for each request that uses it | Other credentials |
| An SSH target host | The values a run or a written file uses, for that run; a file `write-file` wrote, as root, mode `0600` or `0640` | The target's private SSH key (only its public half, in `authorized_keys`), other credentials. A profile's `git_key` is the exception: its private key is sent to the host for the run that uses it ([api-reference.md](api-reference.md#post-v1sshexec)) |
| The notifier | Prompts and alerts: credential names, target host, key name, and for an approval the method, port and path | Values, tokens, queries, bodies |
| The approver | The TOTP secret in an authenticator app | |
| The operator | The admin key, the master password | |

The agent needs only the API listener. The admin UI and the metrics listener are separate ports, with none of the API mounted on them; the vault is on an internal network; and the target policy refuses the vault and notifier hosts as forward targets ([security.md](security.md#14-outbound-target-policy-ssrf-protection)).

### Vaultwarden

Vaultwarden is a self-hosted, open-source Bitwarden-compatible server written in Rust. With the native backend it handles:

- Encrypted storage of credentials at rest (AES-256)
- The human-facing web UI for managing credential names and values
- Multi-device sync for the vault operator

Ferrowarden reads credentials from Vaultwarden itself, with the **native vault backend**: it speaks the Bitwarden client protocol to Vaultwarden and decrypts in process (see [Vault backend](#vault-backend) below). The optional [admin web UI](admin-ui.md) also sends an operator's sign-in to Vaultwarden to be verified.

**Why Vaultwarden instead of a database?**
Using an existing, widely deployed password manager means Ferrowarden does not have to implement encrypted credential storage. Vaultwarden is an independent, community-maintained implementation of the Bitwarden server API. Building equivalent storage from scratch would add risk.

### Vault backend

There are two backends: the native one (`vault.backend = "native"`, the default) and the [KV backend](kv-backend.md) for OpenBao and HashiCorp Vault (`vault.backend = "kv"`). Both implement one internal `Vault` interface (unlock and lock, sync into the credential map, status, and one secret value at a time). The proxy, the refresher, the unlock endpoint, the admin UI and the events use only that interface, which stays so that another backend can be added later ([native-vault.md](native-vault.md)). The `bw serve` backend of 0.1.0, deprecated in 0.2.0, was removed in 0.3.0 ([upgrade note](native-vault.md#upgrading-from-bw-serve)).

### The native backend

Ferrowarden logs in to Vaultwarden with the account's API key, syncs, and derives the vault keys from the master password (KDF, HKDF, user key, RSA key, organisation keys, per-item keys). It implements the formats from the observed wire format and the published algorithm descriptions, with RustCrypto primitives and **no Bitwarden SDK code** (licence reasons, [native-vault.md](native-vault.md)). There is no Node.js and no Bitwarden CLI in the deployment.

- **No decrypted values on the network.** The only traffic between Ferrowarden and Vaultwarden is the login and the encrypted vault sync, over HTTPS on the internal network. Nothing decrypted is ever sent between containers.
- **The vault is held as ciphertext.** At sync, only what the credential map needs is decrypted: names, URIs, field names, the `ferrowarden_uris` value. Which secrets exist is read from the presence of the ciphertext.
- **Decrypt on demand.** A secret is decrypted when a request needs it: only the requested field, one value at a time, into a `Zeroizing<String>`, substituted, then wiped. There is no whole-item fetch and no decrypted copy of the vault.
- Every key is a `Zeroizing` buffer, wiped on drop; the master password is wiped as soon as the user key exists.
- An item that cannot be read safely is **left out**, never read with a weaker method (fail closed, per item), and the sync event says how many and why. This includes items whose collection hides passwords from the account, unless you opt in.
- A change of the account's user key or security stamp locks the vault.
- One container fewer than 0.1.0: the default stack has no `bw-serve` service and no `bw-data` volume.

Trade-off: in file unlock mode one process holds both the API key and the master password. [security.md](security.md#native-backend-one-process-holds-both-secrets) covers it, and manual unlock mode as the hardened option.

A one-shot `internal-certs` service (`ferrowarden internal-certs`, the same binary and image as the proxy: no Node.js, no shell, no openssl) issues Vaultwarden's certificate from a private CA kept in the `internal-pki` volume, so the connection between Ferrowarden and Vaultwarden is HTTPS and verified against that CA ([Security model §6a](security.md#6a-internal-tls-between-ferrowarden-and-vaultwarden)).

### Ferrowarden

Ferrowarden is the proxy. It manages:

- **Agent authentication**: `X-Agent-Key` header check on every request (the token is hashed with SHA-384, and with SHA-256 for keys made by 0.3.x or earlier, and the hashes looked up among the stored ones; the admin key is compared in constant time)
- **Admin authentication**: Separate admin key for management operations
- **Vault lock state**: Tracks whether the vault backend is unlocked; rejects requests when locked
- **Credential cache**: Item names, ids, URIs, field names and which values exist (never values), loaded at unlock and refreshed every `refresh_interval_secs` after a sync. The refresher also notices when the vault has locked (Ferrowarden saw the account's keys change) and, in file mode, unlocks it again
- **Target policy**: Checks every address the target resolves to (inside the DNS resolver, so there is no rebinding gap); refuses the vault endpoint (Vaultwarden, or the KV store) and, unless allowed, private/internal addresses
- **Substitution**: Finds `{{vault:name}}` placeholders, validates names against the cache (known, unambiguous, bound to the target host via the item's URIs), decrypts the one field each placeholder names, on demand, and substitutes it into the URL, headers, and the parsed JSON body
- **Forwarding**: Sends the substituted request to the target with a configurable timeout (default 30 seconds), no redirect following, no HTTP proxy, and a response size cap
- **Scrubbing**: Removes every encoding of each substituted secret value (not usernames, TOTP codes, boolean fields or values under 4 characters) from the response body and headers (error messages are fixed text), then runs regex patterns that redact bearer tokens, API key JSON fields, Proxmox tokens, basic auth in URLs, and PEM private key blocks
- **Captured sessions**: When a login request asks for it (`capture`), reads a token from the raw response (a JSON pointer, a header or a cookie), keeps it in memory under (agent key, name) and bound to the login's origin, and shows the agent `[CAPTURED:name]`. Later requests use `{{session:name}}`; every session value of the key is scrubbed from every response of that key. In memory only, never persisted; cleared on revoke, policy change, vault lock and restart ([sessions.md](sessions.md))
- **Agent key persistence**: On create, writes a SHA-384 hash of the token, tagged with its algorithm (`sha384:<hex>`), to a JSON file (never the plaintext). On startup, loads those hashes so keys survive container restarts.
- **Security event log**: Records every security-relevant action of the running server (forwards with credential names and outcome, SSH runs and writes, failed authentication, key changes, vault lock/unlock, startup/shutdown) as structured events to stdout, an optional rotating file, optional syslog, and a ring buffer, all best-effort ([events.md](events.md))
- **Audit journal**: A local, hash-chained, append-only record of the audit-critical changes (access granted or taken away, SSH runs and writes, unlocks) and of credential uses, expiries and sign-ins, when it is on (it needs a directory). The intent of a change that widens access is written and synced before the change is made, and the change is refused when it cannot be written; a change that only takes access away is made either way. A credential use is recorded but never refused: if its record cannot be written, the use goes through and the failure is reported ([events.md](events.md#the-audit-journal)). An optional archive keeps an encrypted copy off the host ([audit-archive.md](audit-archive.md))

### Agent SSH

Ferrowarden is also an SSH client. `POST /v1/ssh/exec` runs a command on a target the operator defined, and `POST /v1/ssh/write-file` puts a file that holds secrets on it. The agent sends placeholders, never a value. The target's SSH key and every value are read from the vault only after the rules and any approval have passed. The agent never holds them.

- **Ferrowarden decides what may run.** Every command is refused unless a rule of the target allows it. A rule is a write unless the operator marks it a read, and a write waits for a person, for exactly that command.
- **The host decides what a run can reach.** On the target, the forced command `ferrowarden-exec` checks the request again and confines the run (Landlock, seccomp, no new privileges).
- **Root work goes through helpers.** Each runs through `sudo` and checks a ticket that Ferrowarden signs with ML-DSA-87 for that one call (the install key above). It spends the ticket, so a ticket works once; only a Compose `status`, which changes nothing, does not spend it. `ferrowarden-install` writes the file for `write-file`; `ferrowarden-compose` runs a registered Compose project on a host with protected files; `ferrowarden-read` (since 0.6.0) runs a read that root defined.

[ssh-security.md](ssh-security.md) is the security model of agent SSH. [ssh-guide.md](ssh-guide.md) sets up a host.

---

## Data flow

![Sequence of a forwarded request. At unlock and on each refresh, Ferrowarden logs in to Vaultwarden and syncs, receiving ciphertext only. The agent posts to /v1/forward with a placeholder such as Bearer {{vault:my_token}}. Ferrowarden runs steps 1 to 6: authenticate the agent key; extract placeholder names and check key policy; check the vault is unlocked and the target is allowed; validate names against the cache and hold for a person if one needs approval; decrypt that one field in memory into a Zeroizing String; substitute the value. Step 7 forwards the request with the value to the target service, which returns the response body. Step 8 captures session values if asked and scrubs every encoding of every value; step 9 records the security event. The agent gets the scrubbed response. Vaultwarden is not in the request path.](diagrams/forward.svg)

A request can also carry `{{session:name}}` placeholders. They are resolved in step 4 against the session store (the agent key's own sessions, captured from the same origin as the target) instead of the vault, and substituted in step 6. A request with `capture` stores the token it asks for in step 8, from the raw response, before scrubbing; the session store is not part of the vault and holds nothing after a restart.

A credential that needs a person's approval ([approvals.md](approvals.md)) is held at the end of step 4: after every other check, before step 5 reads anything and before any connection is made. The request waits on an in-memory approval (a `watch` channel, no polling, no lock held) for up to `approval.wait_secs`; the decision comes from the admin UI or the admin API, never from the agent's key. Grants, open approvals and denials are in memory only, like sessions.

Vaultwarden is not in the request path. Ferrowarden contacted it earlier (login and sync, then a cheap revision check on every refresh tick), and the only thing it received was ciphertext. Between steps 5 and 8 the credential value exists in Ferrowarden's memory, as a `Zeroizing<String>` that overwrites the memory location when it is dropped (the copies Ferrowarden makes of it, the header values and the body of the request, are wiped when the HTTP library lets go of them; the library's own write buffer and the parsed target `Url` are not, see [security.md](security.md#2-memory-zeroing-on-drop)).

### The life of a forwarded request, in code order

The numbered steps above are the short form. This is the order the code runs the checks in (`src/api/forward.rs`), which is the order that matters: the checks that need no vault run first, a value is read after the last decision, and the response is scrubbed before it is returned. A refusal at any step ends the request there, with an event, and nothing after it runs.

![Flowchart of the checks of a forwarded request in code order. Names only, no value read: 1 rate limit per address and agent key lookup; 2 strict body parse, refusing a Ferrowarden key in any header; 3 key policy for method and credential names; 4 vault unlocked and target policy for scheme, IP and deny list; 5 every name known, unambiguous, bound to this host, no re-prompt, https rule; 6 session placeholders are this key's, live and for this origin. Then 7, the approval gate if needed: the request is held with no value read and nothing sent, the approver says yes or no, and after a yes every check runs again. With the value in memory: 8 read the one field each placeholder names from the vault, one value per placeholder; 9 substitute into URL, headers and body with scheme, host and port unchanged; 10 send, checking each resolved address, with no redirects, no proxy and a timeout; 11 read the target's response in chunks up to the size cap; 12 capture session values from the raw response, then scrub every encoding of every value; 13 record events for the forward, captures and session use. The agent gets the scrubbed response and the value is wiped. Any check that refuses ends the request with an error and an event, and nothing after it runs.](diagrams/forward-checks.svg)

<details>
<summary>The same diagram as Mermaid text</summary>

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent
    participant F as Ferrowarden
    participant V as Vault backend
    participant H as Approver
    participant T as Target service

    A->>F: POST /v1/forward with the agent key
    Note over F: per-address rate limit, then the key is<br/>hashed and looked up
    F->>F: parse the body strictly, reject a Ferrowarden<br/>key in any header, collect the placeholders
    F->>F: key policy: method and credential names<br/>(no vault access yet)
    F->>F: vault unlocked? target URL against the<br/>target policy (scheme, IP, deny list)
    F->>F: every name known, unambiguous, no re-prompt,<br/>bound to this host, https rule (names only)
    F->>F: each session placeholder is this key's,<br/>live, and for this origin
    opt a credential needs approval, or a card is used
        F-->>H: prompt, if no approval is open yet
        Note over F,H: the request is held, no value read,<br/>nothing sent
        H-->>F: approve, or deny, or nobody decides
        F->>F: after a yes: every check above runs again<br/>on the vault and policy as they are now
    end
    F->>V: read the one field each placeholder names
    V-->>F: the value, decrypted for this request
    F->>F: substitute into URL, headers and body,<br/>scheme, host and port must be unchanged
    F->>T: send (each resolved address checked,<br/>no redirects, no proxy, timeout)
    T-->>F: response, read in chunks up to the size cap
    F->>F: capture session values from the raw response,<br/>then scrub every encoding of every value
    F->>F: events: forward, captures, session use
    F-->>A: scrubbed response
    Note over F: the value is wiped when the request ends
```

</details>

Which steps can be skipped: the approval block runs only when something needs approval; reading from the vault is a decryption in memory with the native backend and a request to the store with the KV backend ([native-vault.md](native-vault.md), [kv-backend.md](kv-backend.md)). The approval flow itself is drawn in [approvals.md](approvals.md#the-approval-flow).

---

## Credential lifecycle

This is the native backend. With the [KV backend](kv-backend.md) the store holds the secrets, and a value is read from it for each request and not cached.

1. **At rest**: Encrypted in Vaultwarden (AES-256, key derived from the master password with PBKDF2 or Argon2id).
2. **In transit (Vaultwarden ↔ Ferrowarden)**: The vault as ciphertext, over HTTPS on the internal Docker network, verified against the internal CA. Nothing decrypted is transmitted.
3. **In Ferrowarden's memory, at rest**: Still ciphertext. Only names, URIs and field names are decrypted (the credential map). The vault keys (user key, organisation keys) are `Zeroizing` buffers derived at unlock.
4. **In Ferrowarden's memory, per request**: One field is decrypted on demand into a `Zeroizing<String>`. The `zeroize` crate overwrites the memory location when the binding is dropped, at the end of each proxy request.
5. **In the forwarded request**: Sent as a header or body value to the target service over HTTP/HTTPS. The connection is initiated by Ferrowarden's HTTP client; the value is not stored after the request is sent.
6. **In the response**: The scrubber removes credential-shaped content from the response body before it is returned to the agent.

By design, the agent is not part of steps 1–5.

For agent SSH, step 5 is the SSH connection: the values a run uses go to the host in the request frame, never in argv, and the output is scrubbed of them as a forward's response is, with the same limits: a TOTP code, a username, a boolean field and a value shorter than 4 characters are not matched by value ([security.md](security.md), [ssh-security.md](ssh-security.md)).

---

## Why Rust

The language choice was deliberate for a security-sensitive component:

- **Memory safety**: In safe Rust, the ownership model rules out use-after-free and double-free at compile time, and out-of-bounds access is checked at run time, all without a garbage collector that might delay memory clearing.
- **`Zeroizing`**: The `zeroize` crate provides explicit memory zeroing on drop that the compiler is not allowed to optimise away. In garbage-collected languages, there is no equivalent control: the runtime may move objects, delay collection, or leave copies in memory at unpredictable times.
- **No null pointers, no data races**: In safe Rust, the type system rules these out at compile time.
- **Explicit error handling**: `Result<T, E>` makes each error path visible in the code, and errors are values, not exceptions that can skip a check.
- **Minimal runtime**: No JVM, no interpreter, no runtime that adds its own attack surface.

The tradeoff is longer build times and a steeper learning curve. For a credential proxy, the security properties outweigh the inconvenience.

---

## What Ferrowarden is not

- **Not a secrets manager**: Vaultwarden (or the KV store) handles storage. Ferrowarden only proxies.
- **Not a firewall**: Its outbound [target policy](security.md#14-outbound-target-policy-ssrf-protection) refuses the vault endpoint and, unless allowed, private and internal addresses, and a credential is only sent to the hosts bound to it. Beyond that it does not restrict which public URLs the agent may call without a credential. That is the operator's responsibility (network policy, reverse proxy rules).
- **Not a tamper-proof audit trail on its own**: The [audit journal](events.md#the-audit-journal) is on whenever it has a directory (`audit.journal_dir`, or `audit` beside `keys_file`, which the shipped compose files set). A change that widens access is refused when its intent cannot be written; one that takes access away is made even when nothing can be written, and a record that fails after a change is reported, not undone ([events.md](events.md#event-by-event)). It is a local file: anyone who controls the host can change or delete it. The [audit archive](audit-archive.md) keeps an encrypted copy off the host. The event sinks (stdout, the file, syslog) and the in-memory ring buffer (default 1000 events, lost on restart) carry the full stream, best-effort.
