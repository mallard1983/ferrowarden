<img src="../branding/assets/png/banners/ferrowarden-docs-header.png" width="100%" alt="">

# Security model

This page covers what Ferrowarden is designed to protect against, the security properties it aims to provide, the design decisions behind them, and the limits of its protection. It is for anyone deciding whether to trust Ferrowarden with credentials. Ferrowarden is a sidecar to your vault ([Vaultwarden](https://github.com/dani-garcia/vaultwarden), [OpenBao](https://openbao.org) or HashiCorp Vault), not a fork or replacement, and is not affiliated with or endorsed by the Vaultwarden, Bitwarden, OpenBao or HashiCorp projects. No independent security audit has been published. To report a vulnerability, follow the [Security Policy](../SECURITY.md).

Every design decision here has a rationale, and the limits are stated next to the properties. If something that should be here is missing, that is a gap worth reporting.

---

## Threat model

### Who we trust

| Actor | Trust Level | Rationale |
|---|---|---|
| The operator | Full trust | Holds the admin key, master password, and vault |
| The host OS | Full trust | Ferrowarden cannot protect against OS-level compromise |
| Vaultwarden | Full trust | Chosen by the operator; runs on the same host |
| Docker daemon | Full trust | Same host; controls container isolation |

### Who we do not trust

| Actor | Threat | Mitigation |
|---|---|---|
| The AI agent | Exfiltrates credentials through conversation or logs, or by steering the proxy (sending a credential to a host that echoes it back, or calling the vault directly) | Agent API tokens are scoped to the proxy only; credentials are bound to the hosts in their vault item URIs; internal targets (always including the vault endpoint and the notifier hosts) are blocked; every encoding of each substituted value is scrubbed from responses and errors |
| The model provider | Logs prompt content including credentials | Credential values are not placed in the agent conversation by design: the agent only handles placeholders and scrubbed responses |
| Target services | Return credential values or credential-shaped content in responses | Exact substituted values of the request (raw, JSON-escaped, URL-encoded, base64) are scrubbed from body and headers, then common credential patterns. A value an agent wrote into the target earlier is not scrubbed from a later request that does not use that credential (host binding limits where it can be written; see property 8) |
| A service that logs in and returns a session token | The token reaches the agent, and with it the conversation, a log or an injected request | The agent asks Ferrowarden to capture the token; it is kept in memory, bound to the agent key and the origin, and hidden from every response (property 20) |
| An attacker who compromises the agent process | Reads credential values from agent memory or conversation | Same as AI agent above |
| An agent that asks for credentials it should not make | Creates items, or fills the managed collection | The key's `create` patterns, one human approval per operation, one managed collection, per-key approval limits (property 22) |
| An agent that asks to rotate a credential it should not | Changes the password of one of your items, or locks a service out | The key's `rotate` patterns, only items in the managed collection, one human approval of the start, a two-phase rotation that keeps the old password, and never overwriting a person's edit (property 22) |
| A network observer between agent and Ferrowarden | Reads credentials in transit | Native TLS (rustls) is enabled by default; TLS should be disabled only when both agent and Ferrowarden run on the same host (Ferrowarden warns at startup when it is off, but does not enforce this) |
| Another container or process on the internal Docker network | Reads decrypted credential values off the wire between the vault component and Ferrowarden | There are none: the only traffic to Vaultwarden is the login and the encrypted vault, over verified HTTPS, and a value is decrypted inside Ferrowarden only for the request that needs it |

### Out of scope

The following threats are explicitly out of scope. Mitigation requires infrastructure choices beyond Ferrowarden's responsibility:

- **Host-level compromise**: If an attacker gains code execution on the Ferrowarden host, they can read Ferrowarden's memory or the secret files. This is a physical/OS security problem.
- **Vaultwarden vulnerabilities**: Ferrowarden depends on Vaultwarden's security. Keep Vaultwarden updated.
- **Credential theft at the target service**: Once Ferrowarden forwards a request, the credential is in the target's logs and memory. This is the same risk as any HTTP client.
- **Agent key theft**: If the agent key is compromised, an attacker can use Ferrowarden to make the API calls that key's policy allows. Rotate keys immediately if compromised (see [Operations](operations.md)).

---

## Security properties

### 1. Credential values stay out of the agent's context

The agent sends `{{vault:name}}` placeholders. The substituted values are built in Ferrowarden's memory, used for one outbound HTTP request, and zeroed (every copy Ferrowarden makes is wiped; the HTTP library holds its own copy of what it sends, see [property 2](#2-memory-zeroing-on-drop)). Four controls stop the agent from getting a value back:

1. **Credential host binding** (property 13) — a credential is only sent to the hosts listed in its vault item's URIs, so the agent cannot send it to a service that reflects it.
2. **Outbound target policy** (property 14) — the vault endpoint, cloud metadata and other internal addresses cannot be used as targets.
3. **Exact-value scrubbing** (property 8) — every substituted secret value (passwords, notes, hidden and text fields, card numbers) is removed from the response body and response headers, in its raw, JSON-escaped, URL-encoded and base64 forms. Usernames, TOTP codes, boolean fields and values shorter than 4 characters are not matched by value (property 8).
4. **URL-free errors** — error messages are fixed text; they never include a value or the target URL, which contains substituted values.

**What this means:** Credential values are not part of the agent's request or response, so a model provider logging the conversation does not see them, and an agent that echoes back its context does not echo a value. This holds while the controls above are in place and the credential is bound only to services that do not transform and return it (see below).

**What this does not mean:** It does not prevent the agent from learning that a credential exists (it can list credential names). A target that is *bound* to a credential could still transform it into an unrecognisable form (e.g. reversed, or base64 inside a larger string) and return it — only bind credentials to the services they belong to. It does not prevent the agent from making API calls that would indirectly expose data.

### 2. Memory zeroing on drop

With the native backend a credential value is **decrypted on demand**: only the requested field, for the one request that needs it, into a `Zeroizing<String>` (from the `zeroize` crate). The vault itself stays ciphertext in memory. When the value is dropped — when the request is finished, after the response has been scrubbed (the value is alive during the outbound call, because the scrub set borrows it) — the crate overwrites the memory location with zeros. The vault keys are `Zeroizing` buffers too.

**Why this matters:** In a garbage-collected language, there is no guarantee of when memory is freed or whether it is overwritten. With `Zeroizing`, the zeroing is explicit, deterministic, and happens as part of normal ownership semantics.

**What is wiped, and what is not.** Every copy that Ferrowarden itself makes of a secret is in a `Zeroizing` buffer, sized up front so that it is never moved by growth: the substituted URL, header values and body of a forwarded request (the header values and the body are handed to the HTTP library as the very buffers Ferrowarden made, which are wiped when the library drops them), the login hash and second-factor code of an admin UI sign-in, the manual unlock password, the AppRole login and the KV write bodies, a new agent key's token, and the buffer Ferrowarden reads a forwarded answer into (a wiping buffer sized from `Content-Length`, capped at `max_response_bytes`; a growth wipes the block it leaves). A request body that arrives with a secret in it (the unlock password) is wiped after it is parsed, when nothing else holds it.

**Limitation:** the HTTP stack keeps copies that cannot be wiped from Rust: the bytes hyper writes to the socket (for a forwarded request that includes the credential value in its headers, URL and body; for the Vaultwarden login, the API key secret), the `Url` object that holds the target URL with its substituted values for the life of the request, the response buffer of a created agent key's token, serde_json's scratch space when it parses a string with escapes (a JSON request body that holds a secret, the Vaultwarden token response), and the HTTP stack's own copies of a forwarded answer before Ferrowarden reads it into its buffer. These live for the request and are freed, not overwritten. The decrypted value never passes through a response of the *vault*, so unlike the removed `bw serve` backend there is no copy of it in an HTTP response buffer.

### 3. Admin key never comes from a config file

The `admin_key` field in the `Config` struct is marked `#[serde(skip)]`. It cannot be set from `ferrowarden.toml`. It comes from the environment variable `FERROWARDEN_ADMIN_KEY` or, in a container, from the file named by `FERROWARDEN_ADMIN_KEY_FILE` (a Docker secret). Ferrowarden reads that file itself, into `Zeroizing` memory, and never exports the value into its own environment. The notifier tokens and the unlock password file follow the same rules.

**Why this matters:** A config file is easier to accidentally commit to version control, share, or leave world-readable. A secret file is handled by the deployment system and is not part of the application artifact. Reading the file in the binary, rather than in an entrypoint script that exports it, keeps the key out of `/proc/<pid>/environ`, where anything running as the same user (or anyone who can read the process environment) could take it, and out of `docker inspect`. CI checks this on every run by reading the container's `/proc/<pid>/environ` and confirming it does not contain the key.

**Limit:** the key is in Ferrowarden's memory for as long as it runs (it is compared with every admin request), so an attacker with code execution in the process, or a memory dump, still gets it.

**The 32-character minimum is enforced at startup.** A short key expands the brute-force search space to an attackable range. 32 random alphanumeric characters provides ~190 bits of entropy — well beyond any feasible attack.

### 4. Constant-time token comparison

**Admin key:** the presented key and the configured one are hashed with SHA-384 and the digests compared in constant time (`subtle`), so the time does not depend on where they differ, and a different length does not end the comparison early.

**Agent token:** there is no byte-by-byte comparison to time. Ferrowarden hashes the presented token with SHA-384 (and with SHA-256, for keys made by release 0.3.x or earlier) and looks the hashes up in a map of the stored hashes, so an attacker cannot steer the hash prefix that is compared and learns nothing from timing about how close a guess was.

**Why this matters:** A naive string comparison (`==` or `strcmp`) returns early on the first mismatched byte. An attacker who can measure response time can determine how many bytes of their guess were correct, iterating toward the full key. Constant-time comparison eliminates this timing channel.

### 5. Credential name validation before vault calls

Before fetching any credential value, Ferrowarden validates all placeholder names against the in-memory cache. If any name is unknown, the entire request is rejected immediately.

**Why this matters:** This is a fail-fast design. An agent cannot probe the vault by guessing names, observe which guesses cause slow responses (due to vault lookups), and use timing to enumerate credentials. All unknown names are rejected without a vault call.

The cache is populated at unlock time and refreshed every `refresh_interval_secs` (default 300 seconds): Ferrowarden checks Vaultwarden's revision, syncs the encrypted vault when it changed, then reloads item names, ids and URIs. A credential added in Vaultwarden becomes usable within one refresh interval, without a restart.

Values are decrypted by **item id**, not by name, so a name search can never return a different item than the one validated. If two login items share a name, the name is rejected as ambiguous (`409`) rather than guessing.

### 6. No decrypted values on the network

In the default deployment no component serves decrypted credentials over a network. Ferrowarden holds the vault as ciphertext and decrypts a field inside its own process; the connection to Vaultwarden (on the `internal: true` `vault-internal` network, then from the `traefik` terminator to Vaultwarden on `vaultwarden-backend`, also `internal: true`, with only those two on it) carries the login and the encrypted vault only. Nothing on that network, and nothing that can reach it, can read a credential value from the wire.

This is a deliberate change from 0.1.0, where `bw serve` held the whole vault decrypted and answered `GET /object/password/<id>` to anyone on the network. 0.2.0 replaced it with the native backend and 0.3.0 removed `bw serve`, which took Node.js, the Bitwarden CLI and its npm dependency tree out of the trust base along with one container from the deployment.

### 6a. Internal TLS between Ferrowarden and Vaultwarden

Ferrowarden refuses plain-HTTP vault URLs (the one exception is a loopback address, `localhost` or `127.0.0.1`, which is accepted for tests and local development and is never what the Compose files use), so the stack serves HTTPS for Vaultwarden on the `vault-internal` network: `traefik`, a TLS terminator in front of it, because Vaultwarden's own TLS has no post-quantum key exchange and cannot serve an ML-DSA certificate ([tls.md](tls.md#the-terminator-in-front-of-vaultwarden)). Traefik passes the requests to Vaultwarden as plain HTTP on `vaultwarden-backend`, an `internal: true` network with only the two of them on it; Vaultwarden is on no network Ferrowarden or anything else can reach. A one-shot `internal-certs` service creates a private CA (10 years, renewed in two phases from a year before it ends, with the old and new CA both in the published bundle during the overlap) and a certificate for `vaultwarden` (825 days, never longer than its CA, re-issued automatically within 30 days of expiry; never signed under an expired CA) in the `internal-pki` volume. `traefik` does not mount that volume, which holds the CA key: it mounts `vaultwarden-tls` read-only, where `internal-certs` copies the certificate and its key and nothing else, so a compromise of the process that faces the network cannot issue certificates; Ferrowarden trusts only that CA for the internal hop, through `vault.ca_file`, which points at the public copy in `internal-ca-public`. The CA private keys (the current one, and the next one while it waits) never leave the `internal-pki` volume, which Ferrowarden does not mount; the key of a replaced CA is deleted at the switch, and only its certificate is kept for the overlap. Ferrowarden reads the published bundle at startup and warns (log, admin UI status page, `vault_ca_renewal_due` in the `startup` event) when the newest CA ends within a year. `internal-certs` is `ferrowarden internal-certs`: a one-shot run of the same audited, static binary as the proxy, from the same image. The default deployment has no Node.js, no shell and no openssl for this job. It runs with no network (`network_mode: none`), a read-only root filesystem, all capabilities dropped and `no-new-privileges`, as root only because the existing `internal-pki` volume is root-owned (without capabilities, root cannot read or change files it does not own). Its keys are ECDSA P-384 (the default) or ML-DSA-87 (`PKI_ALGORITHM`) in PKCS#8, created with mode 0600 and written atomically, and nothing it logs contains key material. An existing CA, including one made by an earlier release with openssl, is reused. See [tls.md](tls.md#the-internal-ca-how-it-is-made).

This hop carries Vaultwarden's end-to-end-encrypted vault data and the API-key authentication, and has transport encryption and server authentication too. Under the default `compatible` profile its key exchange is the post-quantum hybrid `X25519MLKEM768`.

### 6b. The Vaultwarden web vault is user-facing

Vaultwarden is the user's password manager, so its web vault is published (`127.0.0.1:8443` by default, configurable via `.env`). This is the same exposure as any self-hosted Vaultwarden: vault data is end-to-end encrypted with the master password, and the server never sees plaintext. Signups are off except while creating the first account, and the `/admin` panel is disabled because no `ADMIN_TOKEN` is set.

What is *not* exposed: Ferrowarden, which holds the vault keys, stays off the web vault's network. The web vault is on a separate `vault-web` network that ferrowarden does not join.

Ferrowarden's target policy treats the web vault like any other internal service: an agent cannot reach the vault endpoint (`https://vaultwarden` on the internal network): it is **always** refused, whatever `allowed_targets` says (property 14). The published web vault is a different target, reached by an address and port on the host; that is a loopback or private address, so it is refused unless `allowed_targets` or `allow_private_targets` permits it like any other, and even if an agent could reach it, it would only see end-to-end-encrypted data without the master password. Do not bind a credential to the vault's own URL.

### 7. No redirect following

Ferrowarden's HTTP client is configured with `redirect::Policy::none()`, so it does not follow HTTP redirects.

**Why this matters:** A target service could respond with a redirect to an attacker-controlled URL. If Ferrowarden followed the redirect, the credential value in the original request's Authorization header could be forwarded to that URL. With redirect following disabled, this attack does not apply — the agent receives the redirect response and decides whether to follow it.

### 8. Response scrubbing

First, every credential value substituted into the request is removed from the response body, every response header value, and any error message — in its raw form and its JSON-escaped, URL-encoded, and base64 (standard and URL-safe, padded and unpadded) encodings. Values shorter than 4 characters are not exact-matched (they would shred ordinary text), and usernames, TOTP codes and boolean fields are not exact-matched at all ([what is scrubbed](#13-credential-host-binding)); payment card codes and expiries are handled by shape instead (property 23). The URL-encoded form is matched with upper and lower case hex. A UTF-8 body that is JSON is checked **member by member, duplicate members included** (a parsed value keeps only the last of two members with one name, so an earlier one is looked at in the text): every string, member name and number, decoded, so a value the target escaped in a way the text match does not know is found too (PHP's `\/`, Go's `\u0026`, every character as `\uXXXX`). A body with nothing to remove keeps its exact bytes; when replacing the value in the text leaves valid JSON with nothing left in any member (and no two members made alike), that is returned, formatting kept. Otherwise the body is scrubbed member by member and re-serialized: a replacement never breaks an escape or leaves a number unquoted, a secret that came back as a JSON number becomes the string `[REDACTED]`, and two member names that scrub alike keep both members (`[REDACTED] (2)`). Last, the text that will be returned is searched once more for every encoding of every value, so a value spread across JSON tokens is removed too. A **response header whose name** holds a value is left out whole. Matches are replaced longest first across all values. Non-UTF-8 bodies are scrubbed byte-wise and returned base64-encoded.

**A compressed body is never returned.** A secret inside gzip, brotli or deflate output does not appear as its own bytes, so no scrubber could find it, and Ferrowarden does not decompress. Two controls keep it out. Ferrowarden always sends `Accept-Encoding: identity` and drops the agent's own `Accept-Encoding`. It also drops `Range` and `If-Range` from the forwarded request: a range could return a secret in slices that each escape an exact-value match. If a target answers with a `Content-Encoding` other than `identity` anyway, the body is replaced with `[WITHHELD: the target compressed this response, and a compressed body cannot be checked for secrets]`, the `Content-Encoding` header is left out of the returned headers, and no [session](sessions.md) is captured from its body (the capture's status is `not_found`; a capture from a header or cookie works as usual). The status and the other headers (scrubbed as above) are returned.

The same exact-value pass also removes every value in the calling key's [captured sessions](sessions.md), replaced with `[CAPTURED:name]` (property 20), and every session value the request sent, even one deleted or replaced while the request was out.

Then the body is run through a set of regex patterns that redact:

- Bearer tokens (`Bearer <value>`)
- API key/secret/password JSON fields (in a JSON body, by member: the whole value of a member named `password`, `secret`, `api_key`, `access_token` and the like, eight characters or more, is replaced, whatever it holds)
- Proxmox PVEAPIToken values
- Basic auth credentials in URLs (`https://user:pass@host/`)
- PEM private key blocks

**Why this matters:** A target service might echo back a credential value in its response (e.g., a 401 that includes the rejected token). Without scrubbing, the agent would receive the value and it would enter its context.

**Limitations:** Exact-value scrubbing catches direct echoes, but a target can transform a value in ways no scrubber recognises. This is why host binding (property 13) is the primary control and scrubbing is defence in depth. **A value an agent writes into a target can come back unscrubbed.** The exact-value pass covers the values of the current request (plus the calling key's session values, above), not every value Ferrowarden holds. An agent that writes a secret into a target in one request (for example `{{vault:pw}}` in a description field) can read it back in a later request that does not use that credential, and the response is not scrubbed of it, because that request has no reason to know the value (`src/api/forward.rs` builds the set from the request's own values). What limits this is host binding: a value can be written only to the hosts its credential is bound to, so it goes only to a service you allowed to receive it, and the agent can read it back only from there. The regex patterns cannot catch all formats of credentials the request did *not* use. The scrubber errs on the side of false positives (over-redacting) rather than false negatives.

### 9. Auth headers never forwarded; `x-fw-*` namespace reserved

There are two separate protections:

**Agent and admin keys are on the outer request, not the inner one.** The agent authenticates by putting `X-Agent-Key` in the HTTP request headers sent to Ferrowarden. The inner `request.headers` field inside the JSON body is what Ferrowarden forwards to the target — a completely different structure. `X-Agent-Key` is read and consumed by Ferrowarden's auth layer and is never inserted into the outbound request. An agent cannot put it there either: a request whose inner `request.headers` has a header named `X-Agent-Key` or `X-Admin-Key` (any case), or any header whose value contains the calling key's token or the admin key (as it is, URL-encoded, JSON-escaped, in base64, or inside `Authorization: Basic`), is refused with `400` and the code `forbidden_header`, and nothing is sent. The values are compared in constant time over every position, and the refusal names the header, never its value. The scan is slow in the size of the headers, so before it runs the names and values of all the headers together may add up to at most 64 KiB (65,536 bytes); more is `400` `invalid_request`, and nothing is scanned or sent. Only the headers are checked: the URL and the body are not searched for these keys.

**The host comes from the URL alone.** The inner request may not set `Host`, `X-Forwarded-Host`, `Forwarded`, `X-Original-URL` or `X-Rewrite-URL` (any case): it is refused with `400` and the code `forbidden_header`, the message names the header, and nothing is sent. This check runs with the one above, before the vault is read and before any approval. See property 13 for why.

**`x-fw-*` headers in the inner request are stripped.** If an agent includes any header whose name starts with `x-fw-` inside its `request.headers` body field, that header is dropped before the request is forwarded. This namespace is reserved for future Ferrowarden-internal use.

**Why this matters:** Together these two properties mean the agent key that made the request and the admin key cannot reach a target service in a forwarded header, whether by accident or by a malicious agent trying to exfiltrate its own key. (Other agents' keys are stored only as hashes and an agent does not hold them; the metrics token is not something an agent is given.)

### 10. Native TLS (transport security)

Ferrowarden serves HTTPS by default using rustls (a pure-Rust TLS implementation). The certificate and key are configured by the operator.

**Why native TLS instead of a reverse proxy?** Anyone who wants this level of infrastructure security is already managing their own certificate chain. A built-in TLS layer avoids the operational dependency on a correctly-configured reverse proxy and removes one failure mode (proxy misconfigured without TLS, Ferrowarden exposed unencrypted).

**TLS can be disabled** by setting `tls_enabled = false`. This is only acceptable when both conditions hold:

1. The agent process and Ferrowarden run on the same physical or virtual host.
2. No network hop exists between them (same Docker network, loopback, or Unix socket equivalent).

When TLS is disabled, Ferrowarden logs a prominent multi-line warning at startup. This is intentional — the operator must be aware they are accepting plaintext HTTP.

**Certificate management is the operator's responsibility.** Ferrowarden does not auto-rotate or provision certificates. Restart ferrowarden after replacing a cert to pick up the new one.

**Crypto backend:** rustls with the `aws-lc-rs` provider, for every TLS client and server, built in one file (`src/tls.rs`). It replaced `ring` because `aws-lc-rs` has the ML-KEM key exchange: by default Ferrowarden offers and prefers the post-quantum hybrid X25519MLKEM768. A connection that negotiates it cannot be decrypted later by a quantum computer from the key exchange alone. Under the default `compatible` profile a peer that does not support it still gets a classical exchange (X25519, P-256 or P-384), and such a connection has no post-quantum protection; `cnsa2` refuses those peers instead ([tls.md](tls.md#crypto-profiles)). The cost is a C compiler at build time (AWS-LC is C); see [cicd.md](cicd.md) and [setup.md](setup.md) for Windows.

**Protocol versions and profiles:** Ferrowarden's own listeners accept **TLS 1.3 only**. Connections Ferrowarden makes use TLS 1.3 and 1.2 under the default `compatible` profile. The `[crypto]` section can set a stricter profile (`cnsa1`, `cnsa2`) for all connections or per class, and a peer that does not meet it fails the handshake. The profiles, the keys and what each refuses are in [tls.md](tls.md#crypto-profiles) and [cryptography.md](cryptography.md#tls).

**CNSA status:** every use of cryptography, TLS and others, is listed in [cryptography.md](cryptography.md#at-a-glance) with its role and its status against CNSA 2.0 and 1.0. What Ferrowarden cannot bring to CNSA 2.0 yet (Bitwarden's vault format, TOTP, release signing, the KV store's TLS, the planned SSH client) is in its [mitigation plan](cryptography.md#cnsa-status-and-the-mitigation-plan), with what limits the exposure meanwhile and what would trigger a change.

### 11. Agent key persistence: SHA-384 hashing, no plaintext on disk

When `FERROWARDEN_KEYS_FILE` is configured, agent keys survive container restarts. Only a hash of each token is written to disk — the plaintext token is never stored. New keys store SHA-384; a key made by release 0.3.x or earlier keeps the SHA-256 it was stored with, because the hash cannot be changed without the token. Startup logs how many such keys there are; replacing one (create a new key, then revoke the old) stores SHA-384.

**Why a plain hash for tokens and not bcrypt/argon2?** Bcrypt and argon2 exist to protect low-entropy secrets (passwords) against offline brute-force. Agent tokens are 48 random alphanumeric characters (~286 bits of entropy). Preimage attacks against 286-bit secrets are computationally infeasible, with SHA-256 or SHA-384 alike. The deliberate slowness of bcrypt/argon2 would add latency to every authentication request with no security benefit against an attacker who would need to try 2^286 values regardless of hash speed.

**What is stored:** A JSON array of entries with nine fields (`StoredKey`, `src/keys.rs`): `id`, `name`, `token_hash`, `created_at` and the key's policy, as the next paragraphs list it. The `token_hash` is the hash of the plaintext token with its algorithm in front: `sha384:` and 96 lowercase hex digits, or `sha256:` and 64 for a key made by 0.3.x or earlier (0.3.x wrote the bare hex; it is read as SHA-256 and written tagged at the next save). Any other value stops the start, naming the entry. The plaintext is gone after the create response: it is not stored anywhere. In memory it is a wiped buffer that lives until the response has been written, and the HTTP stack holds a copy of the response bytes until they are sent.

**Atomic writes:** The key file is written via a rename: a new temporary file with a random name in the same directory (created exclusively, mode 0600, so an existing file or symlink at that name is never opened or truncated), synced, then renamed over the key file; on failure the temporary file is removed. On Unix the directory is synced after the rename too, so that the rename itself survives a power failure. If only that sync fails while the server runs, the change is in effect but a power failure may bring the previous file back (a revoked key returning); the answer, the event, the status and a metric say so ([operations.md](operations.md#a-save-that-is-not-confirmed-on-disk)). A crash or power loss during a write should not leave a corrupt key file — the rename is atomic on the OS filesystems Ferrowarden targets. The old file remains until the rename succeeds, and the temporary file never shares a name with the key file, whatever the key file is called. **Fail closed:** only a key file that does not exist counts as an empty store (first run). One that exists but cannot be read (permissions, an unreachable directory) stops startup with an error that names it, instead of starting with no agent keys.

**The entry also carries the key's policy.** Besides `id`, `name`, `token_hash` and `created_at`, each entry holds the key's `credentials` and `methods` patterns and, when set, its `approval`, `create` and `rotate` patterns (the code is `StoredKey` in `src/keys.rs`). The file is therefore not only hashes: anyone who can read it learns what each key may do, though not how to use it.

**Key revocation** removes the entry from the file. Revoked keys are not reloaded on restart.

### 12. Hop-by-hop header stripping

The following headers are removed in both directions, from the agent's request before it is sent and from the target's response: `connection`, `proxy-connection`, `keep-alive`, `proxy-authenticate`, `proxy-authorization`, `te`, `trailer`, `transfer-encoding`, `upgrade`, and every header that a `Connection` header names. `content-length` is also dropped from the response (the body may have changed size).

**Why this matters:** These headers are specific to a single hop and have no meaning when proxied. Including them could confuse the agent's HTTP client or expose internal connection details.

### 13. Credential host binding

With `enforce_credential_hosts = true` (the default), each credential may only be substituted into a request whose target matches one of the URIs on its Vaultwarden login item:

| URI on the vault item | Matches |
|---|---|
| `https://api.example.com` | `https://api.example.com/...` on port 443 only |
| `http://mock-api:7777` | `http://mock-api:7777/...` only, and only with `allow_http_credentials` on |
| `nas.lan` (no scheme) | `https://nas.lan/...` on any port; never `http` |
| `shop.example:443` (no scheme, a port) | `https://shop.example/...` on port 443 only |

Host matching is exact and case-insensitive (`api.example.com.evil.net` does not match); one trailing dot is ignored, since `shop.example.` names the same host. A port written in the URI always restricts the port, even the scheme's default one.

**Credentials over plain http are off by default.** A request that uses any vault credential must go to an `https://` URL, whatever the item's URIs say and even with `enforce_credential_hosts = false`. An operator with a service that has no TLS (a homelab NAS, say) can set `allow_http_credentials = true` at startup (logged as a warning, and recorded in the `startup` event); even then, with host binding on, a credential goes over `http` only to a URI that says `http://` on purpose, because a URI without a scheme means `https`. With `enforce_credential_hosts = false` there is no binding to check, so the two settings together send credentials over `http` to any target. A payment card never goes over `http`. An item with no URIs cannot be used until a URI is added. The check runs before any value is fetched, and a refused request is never sent (`403`).

Binding applies to every value of an item — username, TOTP, notes and custom fields as well as the password. Where the bindings come from:

- A reserved custom field **`ferrowarden_uris`** (comma- or newline-separated URIs), if present. It gives **secure notes** a binding and overrides a login's URIs, so autofill URIs and agent bindings can differ.
- Otherwise the login's URIs, **excluding** those whose Bitwarden match type is *regex* or *never*.

Items with **master password re-prompt** enabled are refused (`403`) — Vaultwarden's API does not enforce re-prompt itself, so Ferrowarden treats it as "never hand this to an agent". Human approval (property 21) is a different feature: it is how an item that may be used with a person's consent is marked.

**What is scrubbed:** passwords, notes and text/hidden custom fields. Usernames, TOTP codes and boolean fields are **not** treated as secret and are not scrubbed from responses — redacting values such as `admin`, `true` or six-digit numbers would corrupt ordinary output.

Placeholders may not appear in the URL's scheme, host, or port: the host is fixed before substitution, and the request is refused if substitution would change it. This prevents a credential leaking through a DNS lookup of `{{vault:x}}.attacker.example`. Nor may a value change the path: the URL is parsed with its placeholders standing in place, and after substitution each path segment without a placeholder must be the same, with as many segments, and a query or fragment without a placeholder unchanged; and a value may not hold a character that ends its part of the URL (`/`, `\`, `?` or `#` in the path, counting a placeholder that a `..` removed from it; `#` in the query). A segment that held a placeholder may not come out empty (a value of `.` at the end of the path is resolved away), nor hold an encoded `/` or `\` (`%2F`, `%5C`, which some targets decode into separators) that the text around the placeholder did not. Otherwise the request is refused before anything is sent. Without this, a value holding `/` or `..` could send a request to a path the approver was not shown: `/safe/{{vault:x}}/../delete` is shown as `/safe/delete` and, with `x` = `admin/op`, would go to `/safe/admin/delete` (`src/proxy/url_shape.rs`).

The binding looks at the URL's host, so the request's own `Host` header must not say anything else: behind a reverse proxy that serves several names on one address and certificate, a different `Host` would send the credential to a different virtual host than the one it is bound to. Ferrowarden refuses an inner `Host`, `X-Forwarded-Host`, `Forwarded`, `X-Original-URL` or `X-Rewrite-URL` header (`400`, `forbidden_header`; property 9), and sets `Host` from the URL itself. Headers the target or a proxy in front of it might use in other ways (a custom `X-Backend` header, say) are not known to Ferrowarden and are not refused.

**Why this matters:** Without binding, any agent can send any credential to any host it can reach — including one that simply echoes the request back (`httpbin.org/anything`), defeating every other control.

### 14. Outbound target policy (SSRF protection)

Every address a target resolves to is checked inside Ferrowarden's DNS resolver, so the address checked is the address connected to (no DNS-rebinding gap):

- **Always refused:** the vault endpoint (`vault.url`'s host and port, or `vault.kv.address`'s with the KV backend; by host name, and by resolved IP + port), the hosts of the configured [notifier URLs](notifications.md#notifier-hosts-are-off-limits-to-agents) (an agent must not be able to post fake notifications or flood your phone: the notifier's host name on every port, and any address the notifier's host resolves to, on the notifier's port, whatever name or IP literal the request uses, a name listed in `allowed_targets` included), unspecified, multicast and broadcast addresses. **What it cannot recognise:** Ferrowarden knows only the address it is configured with. The same vault reached through another address that resolves to a different IP or port (a public reverse proxy in front of it, a LAN address of another host, a published port) is not recognised as the vault, and is judged like any other target: allowed if it is public, or if it is in `allowed_targets`. There is no setting that lists extra names to refuse. What still holds: a credential is sent only to the hosts it is bound to (property 13), so an agent key that has no credential bound to that address cannot send one there; it can still send a request that carries no credential. What you can do: keep such addresses out of `allowed_targets` and out of every credential's `ferrowarden_uris`, and, because a public address is allowed by default, block the agents' network from reaching the vault's other addresses (a firewall or an egress rule).
- **Always refused, too:** Ferrowarden's own listeners: any address of the machine it runs on (loopback, the unspecified address, or an address one of its interfaces has) on the port of `bind_addr`, `ui.bind` or `metrics.bind` (the last two when set). `allow_private_targets` and `allowed_targets` do not open them. Without this, `allow_private_targets = true`, or an `allowed_targets` entry covering the host or the container network, would let an agent call `https://127.0.0.1:3001/ui/approve/<id>` or the container's own address through `/v1/forward`, and reach the approval page, the sign-in form (whose failures count towards the lockout) and a loopback metrics listener that may have no token. An address counts as the machine's own when a UDP socket can be bound to it, which the kernel allows only for an address one of its interfaces has; if that probe fails for any other reason than "address not available", the address is treated as the machine's own (the check fails closed). Each of these listeners must have a fixed port: a port of 0, which the system would assign, is refused at start, because the policy could not know it. The check compares port numbers, not services: another service on this machine that uses one of these ports is refused too. **What it cannot recognise:** a port published on another host's address (Ferrowarden's UI published by Docker on the host's LAN address, reached from inside the container network by that address), or a name that resolves to another machine that forwards to Ferrowarden. Keep `ui.bind` and `metrics.bind` on addresses that agent networks cannot reach.
- **Refused unless allowed:** loopback, RFC 1918 private, CGNAT (`100.64.0.0/10`), link-local (including `169.254.169.254` cloud metadata), IPv6 ULA (`fc00::/7`) and link-local (`fe80::/10`, and the deprecated site-local `fec0::/10`), `0.0.0.0/8`, the IETF protocol range `192.0.0.0/24`, the documentation ranges TEST-NET-1/2/3 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and `2001:db8::/32` and `3fff::/20`, the benchmarking ranges (`198.18.0.0/15`, `2001:2::/48`), the 6to4 relay anycast `192.88.99.0/24`, the address-embedding IPv6 ranges 6to4 `2002::/16`, Teredo `2001::/32`, NAT64 `64:ff9b::/96`, IPv4-compatible `::/96` (`::a.b.c.d`, deprecated) and IPv4-translated (SIIT) `::ffff:0:0:0/96` (`::ffff:0:a.b.c.d`), the IPv6 discard prefix `100::/64`, and the reserved `240.0.0.0/4`. An IPv4-mapped IPv6 address is judged as the IPv4 address. Allow specific ones with `allowed_targets` (CIDRs, IPs, or host names) or all of them with `allow_private_targets = true`.
- **Allowed:** public addresses.

Host names are compared in one form: lower case, without IPv6 brackets, and without a trailing root dot, so `vaultwarden.` is refused like `vaultwarden`. The deny list never fails open: when the vault's or a notifier's host name can't be resolved, the addresses it last resolved to are kept, and if it has never resolved, **forwarding is paused** (`403`) until it does, because an address the deny list can't name could otherwise be reached by an alias or an IP literal.

`HTTP_PROXY`/`HTTPS_PROXY` environment variables are ignored for forwarded requests, since a proxy would resolve the target itself and bypass this check.

**Why this matters:** The vault endpoint must never be a forward target: it holds the whole encrypted vault and answers the API-key login. With 0.1.0's `bw serve`, which had no authentication, any agent could otherwise have forwarded `GET http://bw-serve:8087/object/password/<name>` and read every password in plaintext; the rule stayed when that backend went.

### 15. Response size limit

Forwarded responses are read in chunks and rejected with `502` once they exceed `max_response_bytes` (default 10 MiB), so a hostile or broken target cannot exhaust Ferrowarden's memory.

### 16. The admin web UI

The optional [admin web UI](admin-ui.md) (`ui.bind`) accepts the **vault master password**, which decrypts the whole vault, so it is held to a stricter standard than the rest of Ferrowarden. It is off by default.

**Threat model.** The assets are the master password and the operator's UI session. The attackers are: a network attacker (sniffing or injecting), a malicious web page the operator visits (CSRF), a script that guesses passwords or codes, a compromised or hostile Vaultwarden, a compromised **agent** (which can reach the API port), and an attacker who reads Ferrowarden's memory or logs after the fact.

| Risk | Control |
|---|---|
| The password crossing the network in clear text | The sign-in form is **only served over HTTPS** (its own TLS, or a trusted proxy's `X-Forwarded-Proto`). Otherwise the page explains why and no form is rendered. `insecure_http` is an explicit, warned-about opt-out |
| An agent reaching the sign-in page | The UI is a **separate listener**; the API router is not mounted on it and the UI is not mounted on the API port. An agent on `:3000` cannot connect to `:3001` itself, and cannot get Ferrowarden to: a forward to any address of the machine on the UI's port (or the API's, or the metrics port) is always refused, whatever `allow_private_targets` and `allowed_targets` say (property 14). That check cannot recognise a published port on another host's address, so keep `ui.bind` internal: the UI port must not be exposed to agent networks |
| The password being stored or replayed | Ferrowarden never stores it. It derives the Bitwarden login hash in a blocking thread (all intermediates `Zeroizing`), wipes the password, and lets **Vaultwarden itself verify** the hash. On success Vaultwarden's response (tokens, encrypted vault keys) is **dropped unread**: no Vaultwarden credential is ever kept. A session only proves that a login succeeded |
| A hostile Vaultwarden burning CPU/RAM | KDF parameters from the server are **bounded** before use (PBKDF2 5 000 to 2 000 000; Argon2id 16 to 1024 MiB, 2 to 10 iterations, 1 to 16 lanes) |
| A fake Vaultwarden capturing the password | Verified HTTPS to `vault.url`, trusting the stack's CA via a **public-only** copy (`internal-ca-public`). The **CA private key is never mounted into the Ferrowarden container**: with it an attacker could mint a certificate for `vaultwarden`. Certificate verification is never disabled |
| Password guessing, and exhausting Vaultwarden's login budget (every attempt comes from one IP) | Per-IP (5 per 15 min) and global (10 per 15 min) lockouts, checked **before** any key derivation or upstream call. The error text is generic |
| CSRF | Every POST needs a CSRF token (constant-time compare) **and** a same-origin proof (`Sec-Fetch-Site`, else `Origin`; neither is refused). Cookies are `__Host-` `HttpOnly` `Secure` `SameSite=Strict` |
| Session theft | 32-byte random ids; only the SHA-384 is stored; idle (15 min) and absolute (8 h) limits; at most 8 sessions; rotation on every sign-in; server-side logout |
| XSS, clickjacking, leakage | No scripts at all (`default-src 'none'`), auto-escaping templates, `frame-ancestors 'none'`, `no-store`, `no-referrer`, HSTS |
| Secrets in logs and events | The password, hash, codes, tokens, cookies and Vaultwarden's error text are never logged or put in an event (Vaultwarden's message goes to the **debug** log only: a TOTP failure message contains the server time and IP). Tests check responses, events and log output against fake tokens |
| Local accounts (`ui.local_accounts`, off by default) | **Weaker than the vault sign-in, and says so** (a startup warning, a banner on every UI page, `ui_local_accounts` in the `startup` event): a second list of people in a file on the volume, holding an **Argon2id** hash (m = 64 MiB, t = 3, p = 1) and a **TOTP secret that is not encrypted at rest** (the server must compute with it; whoever reads the volume can make codes). Held down by: the second factor is mandatory and a code works once (the step is kept across restarts); the hash runs on a blocking thread under the sign-in gate, with the same work for an unknown name; every failure is one identical page and one lockout failure, with no name in the event; the file is 0600, written atomically, validated at start (hash parameters included, so a file cannot make a sign-in allocate more than 64 MiB), and may not be the key file or the approver store. See [admin-ui.md](admin-ui.md#local-accounts) |
| Two-step bypass | WebAuthn, Duo and recovery codes are not accepted: a recovery login deletes the account's two-step providers. A pending sign-in lives 3 minutes, is bound to the client IP and allows 3 wrong codes; there is one per account (16 at most), so one account's sign-in steps cannot displace another's |

**Residual risk.** (1) Anyone who can read Ferrowarden's process memory can read a password in flight, or the login hash of a pending two-step sign-in; the buffers Ferrowarden owns are wiped, but the HTTP stack's internal buffers and swap are outside its control. (2) The UI trusts `trusted_proxies` for the client IP and `X-Forwarded-Proto`: list only proxies you control. (3) Ten failed guesses lock the password form for everyone for 15 minutes: an attacker who can reach the UI can keep the operator out (never in). (4) The master password is still the single factor unless the account has two-step login: enable it in the web vault. Keep the UI behind your reverse proxy's authentication where you can.

---

### 17. A minimal, read-only container

The Ferrowarden image is a static binary on `scratch`, run as UID 999 with a read-only root filesystem, no capabilities and `no-new-privileges`; Vaultwarden and `traefik`, its TLS terminator, are the only other long-running services, both without capabilities and with read-only root filesystems (a one-shot `internal-certs` container, run from the same image, makes the internal certificates; [Deployment Profiles](deployment-profiles.md)). There is no shell, package manager or `curl` to use, and nothing in the image can be modified at run time.

**Why this matters:** most of what an attacker does after getting code execution depends on tools that are already there. Removing them, and the ability to write new ones, shrinks a code-execution bug. The binary checks its own health (`ferrowarden healthcheck`, which verifies the server's own TLS certificate), which is why the image needs no `curl`.

**Limits:** this is attack-surface reduction, not isolation. A container shares the host kernel, so a kernel or runtime escape is outside what it can stop; the *Hardened* profile (a dedicated VM, optionally gVisor, outbound firewall rules) addresses that. A compromised Ferrowarden process can still use the vault and the destinations it is allowed to reach. The Vaultwarden image is a third-party image with a normal userland: restricted, not minimal.

---

### 18. The native vault backend

`vault.backend = "native"` ([native-vault.md](native-vault.md)) is Ferrowarden's own implementation of the Bitwarden client protocol, and the default one (the other is the KV backend, [kv-backend.md](kv-backend.md)). It replaced `bw serve`, which 0.2.0 deprecated and 0.3.0 removed. What it gives:

- **Decrypted vault:** never. Sync decrypts names, URIs and the reserved metadata fields, and nothing else. No item is ever decrypted as a whole: a secret value is decrypted only when a forward uses it, or, for a rotation's pending value, when a commit or abort checks that it is readable.
- **A secret on the wire:** a stored secret's plaintext leaves the process only inside the outbound request that uses it. Toward Vaultwarden everything is ciphertext, a generated or rotated password included.
- **Whole items:** sync fetches every item, and a rotation's start, commit and abort fetch one and write it back, all as ciphertext. No whole item is decrypted.
- **Extra attack surface:** one Rust module (about 3,400 lines of production code, counted with `wc -l` over the `.rs` files of `src/vault/native/` other than the test files; the test files are about 6,700 lines more) and RustCrypto crates. No Bitwarden CLI, no Node.js, no npm dependency tree.
- **Containers:** Vaultwarden and Ferrowarden (and the one-shot `internal-certs`, which only makes certificates).

The cost is that the tests no longer have an independent reference implementation, the Bitwarden CLI, to compare Ferrowarden with. [native-vault.md](native-vault.md#how-formats-are-verified) lists what replaces it: known-answer vectors, a capture from a real web vault, fail-closed exclusion counts and two Vaultwarden versions in CI.

#### Native backend: one process holds both secrets

**The trade-off.** In **file unlock mode** one process holds both the Vaultwarden API key and the master password (before 0.2.0, the `bw-serve` container held the API key and the vault session, and Ferrowarden held the password file's value only while unlocking). A memory-disclosure bug in Ferrowarden would expose both. The mitigations are the same ones the rest of Ferrowarden uses, plus process hardening described below. **Manual unlock mode is the hardened option**: the master password is typed once per boot (through `POST /v1/unlock`), held only for the key derivation, and not on disk; if you can accept typing it after each restart, prefer it. To use it, set `FERROWARDEN_UNLOCK_MODE=manual` and remove the `bw_master_password` secret from the `ferrowarden` service.

**Cryptographic rules, as implemented:**

- **EncString allow-list.** Only type 2 (AES-256-CBC with HMAC-SHA256) for symmetric keys and types 3 and 4 (RSA-OAEP, SHA-256 and SHA-1) for RSA keys are accepted. Type 0 (no MAC), 1, 5, 6, 7 and every unknown number are refused *before* the payload is read. There is no code path that decrypts without a MAC, and nothing is guessed from the data's shape.
- **MAC first.** The HMAC-SHA256 over `iv || ciphertext` is verified in constant time before the cipher sees any ciphertext. A test proves that a ciphertext with valid structure and a wrong MAC is rejected with a MAC failure, where the same ciphertext with a correct MAC fails later in the padding check.
- **Exact lengths.** Symmetric keys (user key, organisation keys, per-item keys) must be exactly 64 bytes; IV 16 bytes, MAC 32 bytes, ciphertext a multiple of 16; RSA keys PKCS#8 of 2048 to 4096 bits. Base64 must be canonical.
- **KDF bounds.** The account's KDF parameters come from the server, so they are bounded (the admin UI's rules) before any work is done.
- **Fail closed, per item.** An item whose name, URIs, field names, per-item key or organisation key cannot be read is excluded and counted by reason in the `vault_sync` event (item ids, never names or values). A user key whose MAC fails is an unlock failure.
- **Memory.** Keys are `Zeroizing` buffers (and the AES key schedule is wiped on drop); decrypted values are `Zeroizing<String>`; no key, ciphertext or value appears in `Debug` output, logs or events. Stored items are ciphertext. The exceptions that cannot be wiped from Rust: buffers inside the HTTP stack (the login form with the API key secret, the bearer token header) and serde's scratch space while parsing the token response.
- **Process hardening (Linux).** `PR_SET_DUMPABLE = 0` and `RLIMIT_CORE = 0` at startup: no core dump, no `ptrace` by other unprivileged processes. Failures are logged. `mlock` is not used (keys live in many small heap allocations; a locked arena would need an extra crate and discipline for little gain): disable swap for the container instead (`memswap_limit` equal to `mem_limit`).
- **Lock.** A changed user key or security stamp locks the vault and drops the keys and the credential map.
- **RSA.** `rsa` 0.10 or later only (earlier releases are affected by RUSTSEC-2023-0071, per the RustSec advisory database; `cargo audit` checks the locked version). Only the account's own organisation-key ciphertexts are decrypted, at unlock and sync; no attacker-driven decryption oracle is exposed.
- **No Bitwarden SDK.** No Bitwarden crate is a dependency (check `Cargo.toml`). The maintainer wrote the code from the wire format and published algorithms; that is a statement about provenance, which the repository cannot show. See [native-vault.md](native-vault.md).

**Format drift.** New Bitwarden clients may write formats not listed here (V2 accounts use COSE EncStrings, type 7). They are refused, the affected items are excluded and counted, and everything else keeps working. Treat a non-zero `excluded` count in a `vault_sync` event as something to look into.

- **Hidden passwords.** An organisation collection shared with the account as "Hide passwords" makes the server mark its items `viewPassword: false`. Ferrowarden would give such a password to an agent, which the collection's owner meant to keep from this account, so Ferrowarden **leaves those items out by default** (reason `hidden_password` in the `vault_sync` event: a count and item ids, never names or values; also in `ferrowarden_vault_excluded_items`). `vault.allow_hidden_passwords = true` (`FERROWARDEN_VAULT__ALLOW_HIDDEN_PASSWORDS`) is the explicit opt-in: it logs a startup warning and the `startup` event records `vault_allow_hidden_passwords`. ([native-vault.md](native-vault.md#hidden-passwords-collections-that-hide-them)).

**Tested against:** Vaultwarden 1.37.5 with a PBKDF2 account and 1.36.0 with an Argon2id account, both in CI ([cicd.md](cicd.md#vaultwarden-versions-in-ci)).

**Not covered:** V2 (COSE) accounts have not been exercised end to end against a live vault. A vault written by the web vault bundled with Vaultwarden 1.37.5 (Argon2id, organisation, trashed and archived items) is covered by a fixture; extension and mobile clients are not.

---

### 19. The metrics listener

The optional [Prometheus endpoint](metrics.md) (`metrics.bind`) is a third listener, off by default. It exposes counts and state, not secrets, but it is still an information source about your vault and your agents, so it is built to leak as little as possible and to be hard to misconfigure.

| Risk | Control |
|---|---|
| An agent, or anything on the agent network, reading the metrics | A **separate listener** on its own port. `/metrics` does not exist on the API or UI ports, and nothing of the API or UI exists on the metrics port: it serves `GET /metrics` only (other paths `404`, other methods `405`). Do not put its port on an agent network |
| Anyone who can reach the port reading them | A **bearer token by default** (`FERROWARDEN_METRICS_TOKEN_FILE`, read in Rust into wiped memory like the other secrets, so the value is never in the process environment; or `FERROWARDEN_METRICS_TOKEN`, which puts it there, as any variable set directly does; never in a config file). The check hashes both sides with SHA-384 and compares the digests in constant time, so neither the token nor its length can be probed by timing. Only a digest of the token is kept after start |
| Running open by accident | A bind address that is **not loopback** with no token is **refused at start**, unless `metrics.allow_unauthenticated = true`, which logs a warning and is recorded in the `startup` event (`metrics_auth: "none"`). A token together with that flag is refused too |
| Guessing the token | Every failure is a `401` and is counted (`ferrowarden_auth_failures_total{kind="metrics"}`); a `metrics_auth` event is emitted at most once per source address per minute, so a scan cannot flood the event stream, and it never contains the token or the presented value. Use a random token of at least 16 characters (Ferrowarden enforces the minimum; `openssl rand` makes 40) |
| The token on the wire | With `tls_enabled = true` the listener serves TLS with the API's certificate. Without it the token and the metrics cross the network **in clear text**: Ferrowarden warns, and the port should be internal-only |
| Secrets, URLs or names in the output | Label values come only from fixed enums and from names the administrator chose (agent key names); no URL, host, IP, header name, placeholder or value can reach a label because the label types have no field for them. Credential names are **not** exported unless `metrics.credential_labels = true`, which is capped at 500 names and logged as a warning. Tested with hostile events, against real traffic on both backends, and by the CI secret gate scanning a scrape |
| Metrics slowing or breaking the proxy | The event consumer has its own bounded queue read with `try_send` from `emit`: a full queue only loses metrics (and counts the loss). A scrape reads in-memory state and makes no call to Vaultwarden or any other service |
| Cardinality attacks | Nothing an agent sends becomes a label value, so an agent cannot create series. Key names and credential names are capped (1000 and 500) and overflow to `_other` |

**What the metrics still tell a reader:** how many agents and credentials there are, how much traffic each agent key (by its name) sends and how often it is refused and why, when the vault was last synced and whether it is locked. That is operational intelligence about your setup. Treat the metrics endpoint, Prometheus and Grafana as part of the system you protect, and keep the token out of dashboards and chat.

### 20. Captured sessions

Some APIs log in first and return a session token (a JWT, a cookie, a ticket). Without help the login works through Ferrowarden, but the token comes back to the agent: a live credential in its context. With `capture` ([sessions.md](sessions.md)) the agent names a value of the login response, Ferrowarden keeps it, and the agent sees `[CAPTURED:name]`. Later requests write `{{session:name}}`.

| Risk | Control |
|---|---|
| The token reaching the agent in the login response | The value is read from the **raw** response, before scrubbing, on any status code, and every encoding of it (raw, JSON-escaped, URL-encoded, four base64 forms) is replaced with `[CAPTURED:name]` in the body and in header values, `Set-Cookie` included |
| The token reaching the agent later, in an echo or an error page | **Every** session value of the calling key is scrubbed from **every** response of that key, whether or not the request used it. A value found at a capture source that could not be stored (`too_long`, `expired`, `limit_reached`) is removed too, as `[REDACTED]` |
| Using a session at a host it did not come from | A session is bound to the origin (scheme, host, port) of the login request and refused anywhere else with `403` before a connection is made |
| One agent key using another's session, or learning that it exists | Sessions are keyed by (agent key, name). Another key's name, an absent name and an expired name give the same `422` (`unknown_session`) |
| A token outliving the access it was captured under | Sessions live in memory only, with a lifetime of at most `sessions.max_ttl_secs`, shortened by the token's own `exp` or the cookie's `Max-Age`/`Expires`. They are cleared when the key is revoked, when its policy changes, when the vault locks, and by a restart. The agent can delete one at any time |
| Token values in events, logs or metrics | Events carry the session name, host and outcome. The store has a `Debug` that prints counts only; values are `Zeroizing` and never serialized. Metrics have no session label. The CI secret gate reads every token the mock login services issued and scans the logs, the event file and a metrics scrape for them |
| A response mentioning the token so the agent can pick it up | Exact-value scrubbing, as above. `too_short` values (under 4 characters) cannot be scrubbed and are not stored |
| An agent filling memory | At most `sessions.max_per_key` live sessions per key (default 32), at most 16 KiB each, at most 8 captures per request |

**What this does not protect against.** It narrows what the agent can *see*, not what it can *do*:

- While a session lives, the agent can use it for any request the key's method policy and the outbound target policy allow to that origin. A prompt-injected agent can act as the logged-in user. Keep TTLs short and policies tight.
- A target that returns a token in a form the scrubber does not know (cut up, hex-encoded, hashed) leaks it. The exact-value scrubber is defence in depth, as for vault credentials (property 8).
- A login response that the target compresses despite `Accept-Encoding: identity` is withheld (property 8), and nothing is captured from its body: a `json:` capture reports `not_found`. A capture from a header or cookie works as usual, since headers are not compressed.
- Tokens in the login response that you did not capture (a refresh token, a second cookie) stay visible. Capture each one you do not want the agent to see.
- The URL-encoded cookie form: Proxmox sets the ticket in a cookie URL-encoded. Capture the ticket from the JSON body; its URL-encoded form is scrubbed from `Set-Cookie`. Captured from the cookie, the raw ticket in the JSON body would be a different string and stay visible.
- A process memory dump contains the sessions, as it contains the vault's keys (property 18).
- There is no key-policy field for sessions in this release. A key that may call a login endpoint may capture; `sessions.enabled = false` turns the feature off. The decision, and why every policy change clears the key's sessions, are in [sessions.md](sessions.md#policy).

### 21. Human approval

A credential can be marked as needing a person's decision before an agent uses it: by a reserved `ferrowarden_approval` field on its vault item, or by a pattern in the agent key's `approval` list ([approvals.md](approvals.md)). Either is enough and neither can switch off the other. The new property: **a value for such an item is never fetched from the vault, and nothing is sent to the target, without a human decision for that key, that item and that target origin.**

| Risk | Control |
|---|---|
| The request being sent, or the value fetched, before anyone decided | The gate is the last check of `/v1/forward`, **before** `fetch_credentials` and before any connection. The request is held (`approval.wait_secs`) and then answered `approval_pending`: it does not proceed on a timeout. Tests assert that the vault was not read and the target saw nothing for pending and denied requests |
| The agent approving its own request | No agent route decides. The decisions are the admin API (the admin key; an agent key is refused with `401`, in any header) and the admin UI, which needs a signed-in session, a sign-in within the last 10 minutes, the CSRF token and a same-origin request. The approval id is unguessable (144 bits) but is **not a capability**: the agent that asked is told the id of its own approval. The page behind a notification link needs the approval's separate link token (256 random bits, in the notification only), and the admin UI needs a session |
| A key policy or a typo switching approval off | The vault field wins: a key's `approval` list can only add. Any value of the field other than `required`, an empty one included, still means required, and is counted as a warning in `vault_sync`. Removing or narrowing a key's `approval` patterns is a **widening**, which the UI asks you to confirm |
| An agent flooding the operator with prompts | Per key: at most `approval.max_pending_per_key` open approvals (3), `approval.max_requests_per_key_per_hour` new prompts in a sliding hour (20) and `approval.max_waiters_per_key` held requests (8); beyond them `429 approval_limit_reached` or an immediate `approval_pending`. These are in addition to the agent rate limiter. A request that waits on an approval that is already open sends no second prompt |
| Re-asking after a denial | A denial stands for `approval.pending_ttl_secs`: the key gets `approval_denied` at once, with no new prompt |
| An approval outliving its authority | Grants and open approvals are in memory only. Revoking the key, changing its policy or locking the vault clears them; a person can revoke a grant; a restart empties them. Each has a time limit chosen by the approver, at most `approval.max_grant_minutes` |
| Values in the prompt, in events or in the page | The prompt and the approval page show what the agent **sent**, with placeholders: nothing has been read from the vault yet, so there is no value to show. Events carry names, host, path (no query), ids and the approver, never a value; the CI secret gate scans them |

**The prompt carries more than other notifications.** Other notifications show the target **host** only. The approval prompt also carries the method, the host's port and the **path** (without the query string, cut to 200 characters), because you cannot decide without them. It never carries the query string, headers, body or a value. The path is chosen by the agent, so treat it as text from the agent. Keep the notifier on a channel you trust ([notifications.md](notifications.md#the-approval-prompt)).

**What this does not protect against.**

- A grant covers the key, the item and the origin for its minutes, **not only the request shown**. A prompt-injected agent can use the window. Use short grants for sensitive items and revoke early.
- The approver decides from what the agent sent. An agent that dresses a destructive request as an innocent one is not stopped by Ferrowarden.
- Approval does not replace host binding, the target policy or scrubbing; after a yes they apply as before.
- The approver identity in events is the vault account signed in to the UI (one account: the events do not tell two people apart there), or, for an approval by code, the name of the approver whose one-time code was accepted.
- **Approving by API or by link takes an approver's code** (TOTP, one use per code; wrong codes are rate-limited by the same limits as the sign-in (5 per client address, 10 in all, in 15 minutes), kept as a separate count from the sign-in's, and **ten wrong codes within 30 days lock that approver** until a person resets it or enrols it again), so the admin key alone cannot approve. The rate limit alone would let someone who holds the admin key guess slowly for weeks; the per-approver lock bounds it at **10 wrong codes per approver in any 30 days**, about 3 in 100,000 per month for a guesser who has the admin key (a code has three valid values in a million at any time). The times of the wrong codes are kept with the approver in the data volume (at most ten, none older than 30 days), and **a correct code does not clear them**: the real approver's approvals give a guesser no fresh count. The lock does not expire. No admin API call clears it: only a signed-in admin in the sudo window (the Approvers page), `ferrowarden approver unlock` in the container, or removing the approver and enrolling it again, none of which the admin key alone can do; a reset gives the approver a fresh ten, which is why it is a person's decision. A locked approver refuses a right code too, with the same answer as a wrong one; the lock is recorded as an `approver_locked` event (again at each start, for every approver that is still locked), every refusal for a locked approver is an event, and the reset is an `approver_unlocked` event. The price: whoever can send ten wrong codes for an approver's name can lock that approver out of code approvals. Since the page behind a notification link needs the approval's own token, which the agent that asked does not have, those parties are **whoever holds the admin key** (through the admin API, with codes) **and whoever received the notification**. An admin-key holder can therefore lock an approver on purpose, and that gives them nothing new: the admin key can already deny approvals and revoke keys, the admin UI's own approval still works, and so does the reset of the lock. The lock fails closed. The approvers' secrets are in `approvers.json` in the data volume, mode 0600 and **not encrypted at rest** (the server computes with them, and the key store, which holds hashes, has no encryption to reuse): whoever can read the volume can make codes. Enrolling takes the admin UI (a signed-in admin, inside the sudo window) or the container; no admin API creates or reveals an approver. The page behind a notification link needs no sign-in, so its protections are the approval's link token (256 random bits, in the notification only: the agent that asked is told the approval's id, not the token; the approval keeps a SHA-384 digest in memory, compared in constant time), the code, the lockout and the form token. The token is in the query of the link, which every UI page answers with `Referrer-Policy: no-referrer` and `Cache-Control: no-store`, and Ferrowarden logs no request address; a reverse proxy in front of the UI that logs full request addresses would write it down. Keep `ui.bind` on an internal address and put TLS in front of it. See [read-write-credentials.md](read-write-credentials.md#approvers-and-their-codes).
- A held request occupies a connection for up to `approval.wait_secs`; a reverse proxy in front of the API needs a read timeout above it ([approvals.md](approvals.md#reverse-proxies-and-timeouts)).

### 22. Generated credentials and the managed collection

An agent key can be allowed to ask for a **new credential**, or for a **new password for a credential** that is already in the managed collection: Ferrowarden generates the password, stores it in one Vaultwarden collection and answers with a placeholder ([managed-credentials.md](managed-credentials.md)). The properties:

- **A generated value never reaches the agent.** It is generated inside Ferrowarden, encrypted there, and sent to Vaultwarden; the answer to the agent, every event, log line and metric carry names and codes only. There is no route that returns it. The value later leaves Ferrowarden only through a placeholder, to the hosts the credential is bound to.
- **Writes go to the managed collection only.** `vault.managed.collection` names one organisation collection. The request for a write takes its target from Ferrowarden's own evaluated state of that collection, not from the request, so no agent policy and no request can aim a write elsewhere. If the collection is not usable (missing, "View only", "Hide passwords", an ambiguous name, no organisation key), nothing is written and nothing falls back to another collection or the personal vault. With file unlock, Ferrowarden does not start when a configured collection is not usable.
- **Every create is approved by a human, for that one operation.** Nothing is generated or written before the approval. The approval is for exactly one operation (the agent key, name, username, URIs, generation options and approval flag) and is used up by the request it lets through: it is never a grant that a second request could reuse.
- **Agents ask, a human decides.** The key's `create` patterns bound what it may *ask for*; they are separate from `credentials` and `methods`. A name that already exists anywhere in the vault is refused before any prompt, so an agent cannot use a create to overwrite or shadow one of your items.
- **Only places Ferrowarden may reach.** Each URI of the new credential is checked against the outbound target policy, and it becomes the credential's host binding. An IP address is refused at creation if the policy refuses it; a host name is checked again every time a request is forwarded to it, so a name that resolves to a refused address can be created but never reached.
- **New cryptography, small and checked.** Items are written in the same format as clients write them (a per-item key wrapped under the organisation key, EncString type 2), by about a hundred lines of Rust built from the format and RustCrypto primitives. It is checked against vectors from Node's `crypto` and cross-read by an independent Node reader in CI ([native-vault.md](native-vault.md#the-write-path-and-the-managed-collection)). Randomness comes from the operating system; the password is picked by rejection sampling, so no character is likelier than another.
- **Rotation changes only the managed collection, and only after a human approved the start.** The `rotate` patterns bound what a key may *ask for*, and a start is approved for exactly one operation (the key, the item, its name and the generation options), like a create. An item can be rotated only if it is in the managed collection, is a login with a password, has no master password re-prompt and has a unique name; anything else is refused before any prompt, and a name that is not in the collection, does not exist, or is outside the key's `credentials` scope all get the same answer. The vault code checks the collection again, on the item as the server holds it **now**, before it writes, and the item written is the one the human approved (a different item that has the name by then is `409 vault_conflict`). A commit or an abort names the rotation it finishes (`rotation_id`: 16 random bytes made at the start and kept in the rotation record on the item) and writes only if the pending value on the item is that one.
- **A rotation never overwrites a person.** The item is edited as a round-trip: read as it is now, only the members Ferrowarden owns are changed (a hidden `ferrowarden_next` field, and on a commit the password, its history entry and its change date), and every other member is sent back as it came. Every write names the revision that was read, so a change made by a person in between makes the write fail (`409 vault_conflict`) instead of replacing it. A person's edit of the notes, URIs or other fields during a rotation is kept, not refused. A person's change of the **password** is never replaced: a start stores, in a second hidden field (`ferrowarden_rotation`), a record of a random rotation id and the ciphertexts of the password it started from and of the pending value (nothing is hashed), and a commit refuses (`409 vault_conflict` or `409 rotation_mismatch`, nothing written) when the password is not that one or the pending value was replaced. That binding is on the item, so it survives a restart. An abort checks only the rotation id, but it still needs an item it can edit: it is refused for an item that is archived or trashed, has master password re-prompt on, or has no pending field or a damaged record, and then a person has to look ([native-vault.md](native-vault.md#editing-an-item-the-rotation)). Vaultwarden compares revisions with a tolerance of a little under two seconds, so on its own an edit made just after Ferrowarden's read could be overwritten; Ferrowarden closes that window by writing only when the server read the item at least 3 seconds after the revision it names, and otherwise waiting and reading again (so a rotation of an item edited moments ago takes a few seconds longer). The KV backend uses the store's check-and-set instead ([native-vault.md](native-vault.md#vaultwardens-one-second-tolerance), [kv-backend.md](kv-backend.md)). See [native-vault.md](native-vault.md#editing-an-item-the-rotation).
- **The service is never locked out.** The new password is only stored beside the old one until the agent commits, so the agent changes the service's password with both in hand (`{{vault:NAME}}` and `{{vault:NAME:next}}`); an aborted or stuck rotation leaves the password as it was, and both a commit and an abort keep the replaced or discarded value in the item's history, so nothing is lost even if the service had already switched. The pending value is reachable only through `{{vault:NAME:next}}`, which has the host binding, scope, approval rules and scrubbing of the item's password, and is not a field an agent can name.

**What you are trusting.** The Ferrowarden account now needs **edit rights on the managed collection** (an owner or admin of the organisation, or a member with "Can edit" and without "Hide passwords"). Until now it only read the vault. A compromised Ferrowarden (or its API key) could therefore create, and with the account's other access, change, items in that collection; keep the collection dedicated and the account's access to everything else as narrow as you can. Anyone with access to the collection in Vaultwarden can read the generated passwords, which is how you get one when you need it.

**What this does not protect against.**

- The agent can *ask* for any name its `create` patterns allow, and a human who approves without reading approves it. The prompt shows the name, username, URIs, length and character set, and the collection.
- A created credential is as safe as the target it is sent to: a service that reveals the password it was given (an echo, a log) can show it. Scrubbing covers the response, not the target's own storage.
- An item written to Vaultwarden is a normal item: whoever can edit the collection can change or delete it, and Ferrowarden does not watch for that.
- A rotation moves the vault and the service in two steps that Ferrowarden cannot make atomic: an agent that changes the service's password and then never commits leaves a vault that is behind the service until a person commits it by asking the agent again, or reads the pending value in Vaultwarden. The pending value is kept for exactly that reason, and a stuck rotation is shown to the operator ([managed-credentials.md](managed-credentials.md#a-rotation-that-is-stuck)).
- An agent that may rotate `x_*` can ask for it as often as it likes; each start needs a human, and the per-key approval limits apply, but a human who approves without reading approves it.

### 23. Payment cards: off by default, a human's approval for every use

A card value is never sent without a human's approval of that exact request.

- **Off by default.** `vault.allow_cards` is `false` unless the operator sets it, at startup, in the configuration. No API, UI control or runtime toggle can change it. Off, a card item is counted (`cards_disabled`), never offered, and none of its values is decrypted.
- **Every use asks.** Any forward that uses a card value is held until a person approves it; no key policy, item field or setting turns that off. The approval (`card_use`) is bound to a fingerprint of the request as the agent sent it (key, method, URL, headers, body, `capture` entries, the card items and values), is consumed by the first request that matches, and never becomes a grant. Grants never cover a card. One approval decides the whole request and makes no grant for the other items it uses.
- **Bound to hosts, only over https.** A card is offered only with a `ferrowarden_uris` binding, and is sent only to those hosts, like any credential, and only to an `https://` URL: neither `allow_http_credentials` nor an `http://` binding nor `enforce_credential_hosts = false` lets a card cross the network in clear text.
- **Checked again after the wait.** The approval wait can be long. After it, every check runs again on the vault, the bindings and the target policy as they are then, and values are fetched from that new plan: a binding removed while the request waited stops it, and a request whose cards changed (or that came to use a card it was not approved for) is refused before any value is read.
- **No session carries a card.** A session is sent later without any approval, so a request that uses a card cannot `capture` one, and no captured value that holds a card number is stored (`card_number`; it is scrubbed from the response).
- **Nothing shows a value.** The approval page, the prompt, the admin API, events (`NAME:number` labels), metrics and logs name the card and the values used (`number`, `code`) and never a value, a digit or the last four digits.
- **Scrubbing.** The number is scrubbed like a password and in every common written form (digits, groups of four with spaces, dashes or plus signs, Amex 4-6-5). The security code and expiry are too short to scrub by value (`MIN_SCRUB_LEN` is 4), so they are marked unscrubbed like a TOTP code, and a response to a request that used a card is scrubbed of the shapes they come back in: JSON members named like a security code (`code` only beside a card-number-like member) or like an expiry (`exp_month`, `exp_year`, `expiry`, `expiration_date` and the like), `cvv=` parameters, any 13 to 19 digit Luhn-valid sequence that starts like a card number (millisecond timestamps and other ids are left alone), a JSON number whose integer digits are one (the whole number goes), and a header whose name holds one. A response body that is not valid UTF-8 is withheld whole rather than scrubbed, since a code in it could be in any encoding. A code that a target writes in some other way is not caught: the human's approval of the request is the protection that matters. ([approvals.md](approvals.md#cards-every-use))

### 24. The KV backend (OpenBao and HashiCorp Vault)

`vault.backend = "kv"` reads the KV version 2 engine of OpenBao or HashiCorp Vault ([kv-backend.md](kv-backend.md)). It is read-only unless you set `vault.kv.managed_prefix`, and the default stays Vaultwarden. The properties, which differ from the native backend's:

- **No master password, and nothing decrypted here.** The store holds the secrets and Ferrowarden holds **a token**: an AppRole login (or a token from a file) that is renewed at two thirds of its lease, replaced by a new login when it cannot be renewed, and dropped by a lock (which revokes nothing). The role ID, the secret ID and the token are `Zeroizing` buffers, read from files, and appear in no log line, event, error, status or `Debug` output (tests look for them in all of those).
- **A tripwire for a token that can write, not least-privilege enforcement.** At startup, and for every token that replaces one (an AppRole login after the first), Ferrowarden asks the server what the token may do (`sys/capabilities-self`, on four paths: the prefix itself and `prefix*`, under `metadata` and `data`, and with a managed prefix the two paths `data/<managed_prefix>*` and `metadata/<managed_prefix>*` too) and **refuses** it when it lacks `list` or `read` (or, under the managed prefix, a write capability it needs) or can do more than that (`create`, `update`, `patch`, `delete`, `sudo`, `root` on the prefix; anything beyond the documented write capabilities under the managed prefix), naming the capability and the path, unless `vault.kv.allow_extra_privilege` says otherwise. A mount that is not KV version 2 refuses it too. A capability on any other path is not seen, and the policy is not audited: keep it narrow yourself.
- **The binding is checked against the store when a value is read.** The request was checked against the listing; the value is read live, and the data answer carries the version's `custom_metadata`. If `ferrowarden_uris` or `ferrowarden_approval` differs from what the request was checked against, the request fails with `409 credential_changed` before the value leaves (nothing is sent) and Ferrowarden refreshes its cache. Narrowing a binding in the store therefore takes effect on the next request, not the next sync.
- **Values are read per request and not cached.** A sync reads metadata (and, once per version of a secret, the data's **key names**, with the values dropped at once and never stored); a value is read when a request uses it, returned in a wiped string and dropped after substitution. Revoking a secret in the store takes effect on the next request. Ferrowarden holds no decrypted copy of the store between requests.
- **Fail closed, per secret.** A secret without `ferrowarden_uris` is never offered (and its data is never read); an unreadable `custom_metadata`, a deleted version and an unexpected response shape leave the secret out or fail the call, never a guess. Ferrowarden's own keys (`ferrowarden_next`, `ferrowarden_rotation` and the other `ferrowarden_*` names) are never offered as fields.
- **Writes are confined to one folder and never overwrite a person.** With `vault.kv.managed_prefix` set, Ferrowarden creates secrets and rotates passwords **only under it** (a rotation of any other secret is refused before anything is read), writes every version with check-and-set (`options.cas`: a change made by someone else is a `409 vault_conflict`, never retried, never overwritten), writes a create's data before its binding (so a half-made secret is not offered) and leaves it unbound (never offered) and says so (`credential_create_unfinished`) if the binding fails: it never deletes, because a delete could take versions another writer added. The generated password is built into the request body in a wiped buffer and is in no log line, event, metric or error. The old password and an aborted pending value stay in the secret's version history (KV keeps the last 10 by default), readable by whoever can read the secret: the policy of the managed folder is their protection. Check-and-set compares version numbers only: a managed secret that is permanently deleted and created again during a rotation step (it restarts at version 1), or whose current version is soft-deleted during one, can take that step's write; do not delete or recreate a managed secret while a rotation is pending. ([kv-backend.md](kv-backend.md#creating-and-rotating-credentials))
- **TLS to the store is required and strict.** `https://` only; `vault.kv.ca_file`, when set, is the only trust anchor; no proxy, **no redirect is followed** (a standby node's `307` would take the token to a host you did not name), every body has a size limit, every request a timeout.
- **Agents never reach the store:** `vault.kv.address` is on the outbound deny list (by name and by resolved address and port), whatever `allow_private_targets` says.
- **Who may sign in to the admin UI is decided by the store's policies.** With the KV backend the account must be able to `update` the sentinel path `<mount>/data/<prefix>.ferrowarden-admin`. A policy for people who edit agent secrets, such as `path "secret/data/agents/*" { capabilities = ["create", "update"] }`, also matches that path (a trailing `*` matches any suffix, a leading dot included), so it would make everyone who holds it an administrator. Ferrowarden cannot tell the two policies apart. Put a `deny` rule for the sentinel path in the editors' policy (an explicit `deny` takes precedence over any grant) or write their paths so they do not reach it; see [admin-ui.md](admin-ui.md#who-may-sign-in-the-sentinel-policy).
- **No name in an event.** Names are not put in `vault_sync`: a secret that was left out is identified by `kv_` and a keyed hash (HMAC-SHA-384 under a random instance key, kept beside the agent key file) of its name, so that reading the event log does not let anyone confirm a guessed name. An operator finds the name with `GET /v1/admin/vault/excluded` (admin key), which the event for it answers with a count only.
- **Limits.** The HTTP stack keeps its own copy of the AppRole login's bytes and of a request's headers, and a value with JSON escapes may be copied once into the parser's buffer: none of these can be wiped from here. A token that can read the data of the prefix is as powerful as the secrets under it: scope the prefix and the policy to what agents need. The admin UI signs in through the store (userpass, login MFA, a sentinel policy): Ferrowarden revokes the token of every sign-in as soon as it knows the answer and keeps only a session, so no person's token is held ([admin-ui.md](admin-ui.md#signing-in-through-the-kv-store)).

### 25. SSH command rules (v0.5.0, in progress)

`POST /v1/ssh/exec` takes the command an agent wants to run on an [SSH target](api-reference.md#ssh-targets) and decides it with the target's **rules** before anything else. **Nothing runs yet**: even a command that a rule allows is answered `ssh_not_available` (501) until the hard gate (#97) and the `ferrowarden-exec` wrapper on the target (#98) exist, and no setting turns that off. What is in place is the decision, so that it can be reviewed on its own. The design is in [design/ssh-v0.5.0.md](design/ssh-v0.5.0.md#rules-and-profiles).

- **Default deny.** A target allows nothing until one of its `rules` allows it. A request that matches no rule is `403` `ssh_no_rule`: it is not held for approval, because an unknown command is a gap in the policy, and the operator closes it by adding a rule. Only the operator writes rules (the admin API or `[[ssh.targets]]`); an agent only names a target and sends argv.
- **Rules are argv, not shell.** A rule's `allow` is read like a plain shell line (white space, `'...'`, `"..."`) and compared with the request's `argv` one element at a time. There is no string for a quote to break out of, and no regex runs over a joined command line. `;`, `|`, `&`, `<`, `>`, `$`, backtick, parentheses, braces and a backslash outside double quotes are **refused in a rule** (they are fine inside quotes, as text). An unquoted `*` alone is exactly one argument and an unquoted `**` alone, as the last word, any number of arguments (none included); a quoted `"*"` and a `*` inside a word are literal. The program is always written out, and is compared as typed (`ls` does not match `/bin/ls`). A rule is a **write unless marked `kind = "read"`**, and a request with `stdin` matches only a rule with `stdin = true`.
- **A fixed list of commands no rule can allow**, checked twice: on the words of a rule when it is saved (a rule that would allow one is refused, with a sentence saying why), and on the concrete `argv` of every request before any rule is looked at, so a `*` or `**` cannot fill one in. The program is compared by its base name (`/usr/bin/bash` is `bash`). The list, in `src/ssh/rules/forbidden.rs`:
  - `sudo`, `doas`, `su`, `runuser`, `pkexec` (there are no sudo rules in v0.5.0, #106);
  - programs that run another program from their arguments: `env`, `xargs`, `nsenter`, `chroot`, `unshare`, `setpriv`, `setsid`, `nohup`, `timeout`, `nice`, `ionice`, `stdbuf`, `taskset`, `flock`, `watch`, `script`, `strace`, `ltrace`, `gdb`, `busybox`, `toybox`, `parallel`, `time`, `command`, `exec`, `eval`, `builtin`, `systemd-run`, `machinectl`, `ssh`;
  - the awk family (`awk`, `gawk`, `mawk`, `nawk`), whose program is its first operand;
  - shells (`sh`, `bash`, `dash`, `zsh`, `ksh`, `mksh`, `fish`, `csh`, `tcsh`, `ash`) and interpreters (`node`, `nodejs`, `deno`, `bun`, `wish`, `Rscript`, `R`, `osascript`, `pwsh`, `powershell`, and any name that starts with `python`, `pypy`, `perl`, `ruby`, `php`, `lua`, `luajit` or `tclsh`), **except** as `interpreter /absolute/script [arguments]`: a rule needs a literal absolute script path and never takes stdin, and a request whose first argument is missing, `-` or an option (`-c`, `-e`), or that carries stdin, is refused. Which files such a script may be is not decided here: the script is code that nobody reviewed at request time, so it is the operator's to keep out of the run user's reach (#98);
  - `find` with `-exec`, `-execdir`, `-ok`, `-okdir`, `-delete`, `-fprint`, `-fprint0`, `-fprintf` or `-fls`;
  - `docker`, `podman`, `nerdctl`, `kubectl`, `crictl`, `ctr`, `lxc`, `incus`, `pct`, `runc`, `crun` with `exec`, `attach`, `debug` or `cp` as any argument. This is conservative; the real container gate is #97;
  - `git` with `-c`, `--config-env`, `--exec-path`, `--upload-pack` or `--receive-pack` anywhere in its arguments (including the abbreviations git accepts), and `-u` with `clone`, `fetch`, `pull` or `ls-remote`.

  The list is not a sandbox: it covers the commands that are code runners by design, not every program that can run code (a `git` rebase `--exec`, a build tool, an editor). It cannot see through a link under another name. The wrapper and the run user's limits (#98) are what hold when this layer is wrong.
- **Protected paths, as arguments.** A target's `protected_paths` are absolute patterns (`*` is one component, `**` zero or more) that no command may name; a pattern protects the path and everything under it. Each argument after the program is read as a path in several ways: as it is, after each `=`, `:` and `,` (`--file=/x`, `if=/x`, `host:/x`), between those characters, and from the first `/` of an option (`-f/x`). An absolute path is normalised (`//`, `.` and `..` are resolved lexically) and refused if a pattern covers it or one of its parents. A relative path has no known working directory, so it is refused when it could be the tail of a protected path (`.env` against `/opt/stacks/*/.env`), and always when it starts with `..` after normalising; this over-refuses on purpose, and a pattern ending in `*` refuses every one-word argument. It applies to every rule of the target, and the refusal is `403` `ssh_path_protected`. **This is the weaker layer**: it cannot see symlinks, a command that reads a protected file without naming it (`grep -r . /opt`), or a path a program builds or reads from its own configuration. The second layer is the host's: a protected file is owned so that no run user can read it (#98).
- **Nothing the agent typed is repeated.** The three refusals (`ssh_command_forbidden`, `ssh_path_protected`, `ssh_no_rule`) say only which check refused, and the event of a request holds no text of `argv`. When a rule matched, the event records which one: its place in the target's list, the text the operator wrote and its kind.
- **Rules are checked when read, too.** A rule or pattern that fails its checks fails the start (configuration file) or the load of the targets file, naming the target and the entry, as a pin the profile refuses does. A change of rules or protected paths is an `ssh_target_change` event that carries both lists before and after.

---

## Security event log

Every security-relevant action of the running server produces one structured event with a stable schema (see [events.md](events.md)). The one exception: enrolling or removing an approver (`ferrowarden approver`) or a local account (`ferrowarden ui-account`) from the command line, and taking the tag off the keys made before 0.4.0 to go back to 0.3.x (`ferrowarden keys untag-sha256`, with the server stopped), run as a separate process and are not events ([events.md](events.md#actions)):

- every forwarded request (agent key id and name, method, target URL as the agent sent it, credential names, outcome, a reason code when it failed, the HTTP status, duration);
- failed agent and admin authentication (missing or invalid key), with source IP and request ID;
- credential listings, key creation and revocation, vault unlock/lock/sync, startup (security-relevant settings) and shutdown;
- captured sessions: each capture, each use, each expiry and each deletion, by session name (never the value);
- admin UI sign-ins (success, failure with a fixed reason, lockouts, the first step of a two-step login), sign-outs and session expiry;
- rate limiting (aggregated: at most one event per client IP per minute), and requests rejected for an invalid body or query.

Events carry the client IP and a request ID that is also returned in the `X-Request-Id` response header. A request body is read before the handler runs, but a parse error is held back and only returned after authentication succeeds, so an unauthenticated caller learns nothing from parse errors (it can make the server parse a body up to the size limit before being refused; the rate limiter sits in front).

Credential values, agent tokens and their hashes, the admin key, the master password and the API prefix are never recorded, and a failed-authentication event does not contain the presented key. Agent-supplied strings are truncated and JSON-escaped, so they cannot forge log lines. `scripts/check-no-secrets.sh` (run in CI) fails the build if any seeded secret shows up in the container logs or the event file.

Events are written to stdout (default), optionally a rotating file and syslog (UDP, TCP or TLS), and to an in-memory ring buffer (default 1000 events) behind `GET /v1/admin/audit`. Logging never blocks or fails a request; if the sink queue overflows, events are dropped for the sinks and an `events_dropped` event reports the count.

**Recommendation:** ship the events to a persistent sink (Loki, Wazuh, a file, syslog) so the trail survives a restart, and alert on repeated `agent_auth` failures, any `credential_host_not_allowed` or `target_blocked` forward, and `admin_auth` failures.

**Push notifications.** Ferrowarden can also send the important events to Gotify, ntfy or a generic webhook ([notifications.md](notifications.md)). A notification is built from an allow-listed set of event fields only (credential *names*, target *host*, key name, source IP, request id, reason code), never a value, token, query string, header or body (the approval prompt also carries the method, the port and the path, see property 21); the notifier tokens come only from the environment or a secret file and are never logged; and a slow or failing notifier cannot delay a request or an event sink, at the cost that notifications are best effort.

---

## Deployment security checklist

Before going to production:

- [ ] Vaultwarden's `SIGNUPS_ALLOWED` is set to `false`
- [ ] The Vaultwarden web vault is published only where you need it (`VAULTWARDEN_PUBLISH`); if it is reachable from the internet, it is behind a TLS reverse proxy — ideally with SSO in front — and your account has two-step login enabled
- [ ] The `vault-internal` and `vaultwarden-backend` networks are `internal: true` and Vaultwarden is on no network but `vaultwarden-backend` and its own `vaultwarden-egress` (as in the shipped Compose file), so only `traefik` reaches it
- [ ] You chose the unlock mode on purpose: `file` keeps the master password on disk and in the same process as the API key; `manual` is the hardened option (property 18)
- [ ] The `internal-pki` volume (internal CA key) is backed up or treated as regenerable, and not copied elsewhere
- [ ] Every vault item agents use has URIs for exactly the hosts it belongs to, and `enforce_credential_hosts` is `true`
- [ ] `allowed_targets` lists only the internal hosts/ranges agents need; `allow_private_targets` is `false`
- [ ] If a reverse proxy fronts Ferrowarden, `trusted_proxies` is set to its address (and nothing else), and its read timeout for the API is above `approval.wait_secs` (60 seconds by default, 300 at most) if you use [human approval](approvals.md)
- [ ] If agents may create credentials: `vault.managed.collection` is a dedicated collection (your own items are not in it), the Ferrowarden account has **Can edit** on it and nothing wider than it needs, and agent keys have `create` patterns only for the names they should make
- [ ] Credentials that should not be used without a person (root tokens, firewalls) carry a `ferrowarden_approval` field or are listed in the agent key's `approval` patterns, and a notifier delivers the prompt
- [ ] The admin UI is disabled (`ui.bind` empty) unless you use it; if enabled, it is served over HTTPS (never `ui.insecure_http`), its port is not reachable from agent networks, and the Vaultwarden account has two-step login. `ferrowarden` mounts `internal-ca-public`, never `internal-pki` (see [admin-ui.md](admin-ui.md))
- [ ] TLS is configured — either Ferrowarden's built-in TLS or a TLS-terminating proxy (Pangolin, Caddy, Nginx). See [docs/tls.md](tls.md) for both options. If TLS is disabled, Ferrowarden and the agent must run on the same host with no network hop.
- [ ] `tls_cert_file` and `tls_key_file` point to valid, non-expired certificates
- [ ] All secret files are `chmod 600` and owned by the deployment user
- [ ] The admin key (`secrets/ferrowarden_admin_key`) is at least 32 random characters
- [ ] The `ferrowarden` service keeps the shipped hardening (`read_only`, `cap_drop: [ALL]`, `no-new-privileges`); you chose a [deployment profile](deployment-profiles.md) that matches what the vault protects
- [ ] `ferrowarden.toml` (if used) is in `.gitignore` and not committed
- [ ] Agent keys are created with meaningful names so the audit log is interpretable
- [ ] Structured log output is being shipped to a persistent sink
- [ ] A process exists to rotate agent keys if they are compromised (see [Operations](operations.md))

---

## Dependency security

The project uses `cargo audit` to scan `Cargo.lock` for known vulnerabilities in dependencies, in two places:

- **The release workflow** runs it in its `audit` job before anything is built. A known vulnerability in a crate the release is built from **stops the release**; "unmaintained" and "yanked" warnings are shown and do not. It runs on a dry run too.
- **A weekly run** (`.github/workflows/audit.yml`, Mondays, on the default branch) repeats the check, so an advisory published after the last release is noticed within a week. When it finds a vulnerability it opens one GitHub issue, or updates it, and closes it when a later run is clean. It is not a required check and fails no pull request.

CI does not run it on every pull request. You can run it yourself at any time:

```sh
cargo audit
```

Its answer changes with the advisory database, so this page cannot say what it will report today. A vulnerability advisory is fixed by updating the dependency (`cargo update -p <crate>`), not accepted. The one exception mechanism is the reviewed list in [`.cargo/audit.toml`](../.cargo/audit.toml), each entry with the reason it does not apply; it is empty. That file also records the two warnings the audit shows today and why they do not stop a release: `chrono` (the datetime library) is marked as unmaintained, and so is `basic-toml`, which `askama_derive` uses at build time only. These are maintenance notices, not vulnerabilities, and there is no replacement with equivalent functionality yet. Subscribe to the [RustSec advisory database](https://rustsec.org/) for new advisories.
