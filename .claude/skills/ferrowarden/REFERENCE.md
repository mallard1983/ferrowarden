# Ferrowarden Reference

## Endpoints

Paths are relative to the configured base URL, which may include an operator-chosen prefix (e.g. `/k7f3q9/v1/forward`). `/health` is never prefixed.

### GET /v1/credentials

Returns the names of all credentials available for use in placeholders. Names only -- values are never returned.

**Headers:** `X-Agent-Key: <token>`

**Response 200:**
```json
["proxmox_api_token", "nas_api_key", "grafana_service_account"]
```

---

### POST /v1/forward

Substitutes placeholders, forwards the request, and returns the scrubbed response.

**Headers:** `X-Agent-Key: <token>`, `Content-Type: application/json`

**Request body:**

| Field | Type | Required | Notes |
|---|---|---|---|
| `request.method` | string | yes | GET, POST, PUT, PATCH, DELETE, HEAD |
| `request.url` | string | yes | Must start with `http://` or `https://` |
| `request.headers` | object | no | String values only. `x-fw-*` headers are stripped. |
| `request.body` | string or JSON | no | JSON string → sent as raw text. Object/array → sent as JSON (`Content-Type: application/json` added if absent) |
| `capture` | array | no | 1-8 entries `{ "from": "json:/pointer" \| "header:Name" \| "cookie:name", "as": "name", "ttl_secs": n }` (`ttl_secs` optional). Keeps a login token inside Ferrowarden; the response shows `[CAPTURED:name]`. `null` and `[]` are errors |

**Response 200:**

| Field | Type | Notes |
|---|---|---|
| `status` | number | HTTP status from the target |
| `headers` | object | Response headers from the target (hop-by-hop stripped) |
| `body` | string | Target response body; substituted values and credential patterns replaced with `[REDACTED]` |
| `body_encoding` | string | `"utf8"`, or `"base64"` when the response was binary |
| `captures` | array | Only when the request had `capture`: `[{ "as", "status", "expires_at" }]` per entry. `status`: `captured`, `not_found`, `not_a_string`, `ambiguous`, `too_short`, `too_long`, `expired`, `limit_reached`, `card_number`, `vault_locked`. `expires_at` only for `captured`. Never a value |

---

### GET /v1/sessions

Lists the sessions your key captured: `[{ "name", "host", "expires_at" }]`, sorted by name. Never values.

### DELETE /v1/sessions/{name}

Forgets one captured session. `204`, or `422` when the name is unknown, expired or not yours.

---

### GET /v1/openapi.json

Returns the OpenAPI 3.1 description of the operations your key can call, as JSON. Use it if your framework can read OpenAPI or you want the exact request and response schemas. `servers[0].url` is the base URL to use.

**Headers:** `X-Agent-Key: <token>`

---

### POST /v1/credentials

Ask Ferrowarden to create a credential with a generated password. You get the name and a placeholder, never the password. Needs a `create` pattern on your key that matches `name`, and a human's approval of this request (it is held like an approval-gated forward).

**Headers:** `X-Agent-Key: <token>`, `Content-Type: application/json`

**Body**

```json
{ "name": "agent_keycloak_admin", "username": "admin",
  "uris": ["https://keycloak.example.com"],
  "generate": { "length": 32, "charset": "alphanumeric" },
  "approval_required": false }
```

`name` 1-128 characters. `username` optional, 1-256. `uris` 1-16 absolute http(s) URLs (the hosts the credential is bound to; each must be reachable by Ferrowarden's target policy). `generate.length` 16-128 (default 32); `generate.charset` `alphanumeric` (default), `ascii` (letters, digits, `-_.~!@#%^*+=:,`), `hex`, `base64url`. `approval_required` default false. Strict JSON: no other fields, no `null`.

**Response `201`:** `{ "name": "...", "placeholder": "{{vault:...}}", "cache_refreshed": true }`.

| Status / `code` | Meaning | Action |
|---|---|---|
| 403 `credential_create_out_of_scope` | Your key may not create that name | Tell the user; do not try other names |
| 403 `credential_create_disabled` | Creating is not configured | Tell the user |
| 403 `approval_pending` | Not decided yet (`approval_id`) | Ask the user to approve it, then retry the **identical** request. For a **payment card** this happens on every use: the approval covers that one request only |
| 403 `approval_denied` | A human refused | Stop; tell the user |
| 409 `credential_exists` | The name is taken | Choose another name |
| 429 `approval_limit_reached` | Too many open approvals | Do not retry now |
| 502 `vault_write_failed` | The vault refused the write; nothing created | Tell the user; a retry needs a new approval |
| 503 `managed_collection_unavailable` | The storage collection cannot be written to (`reason`) | Tell the user |

---

### POST /v1/credentials/{name}/rotate, /rotate/commit and /rotate/abort

Rotate the password of a credential in the managed collection, in two phases. You never get a password. Needs a `rotate` pattern on your key that matches the name. `{name}` is the credential's name URL-encoded (every character other than a letter, a digit, `-` `_` `.` `~` as `%XX`; a space is `%20`, a `/` is `%2F`).

- **`/rotate`** (start; a human approves it): optional body `{ "generate": { "length": 16-128 (default 32), "charset": "alphanumeric" | "ascii" | "hex" | "base64url" } }`. **`202`**: `{ "name", "current": "{{vault:name}}", "next": "{{vault:name:next}}", "rotation_id" }`. Keep the `rotation_id` (the detailed listing shows it too). `{{vault:name:next}}` works only while the rotation is pending.
- **`/rotate/commit`**: the new password becomes the password (the old one is kept in the item's history). Body `{ "rotation_id": "..." }` (required). **`200`**: `{ "name", "placeholder" }`. No approval.
- **`/rotate/abort`**: throw the pending password away (the value is kept in the item's history). Same body. **`200`**. No approval. Abort only after the service confirmed that it rejected the change; if the outcome is unknown, check which password the service accepts first (commit or abort accordingly), or ask the user.

| Status / `code` | Meaning | Action |
|---|---|---|
| 403 `credential_rotate_out_of_scope` | Your key may not rotate that name | Tell the user; do not try other names |
| 403 `credential_not_managed` | Not an item in the managed collection (the same answer whether or not it exists) | Tell the user |
| 403 `approval_pending` | Start only: not decided yet (`approval_id`) | Ask the user to approve it, then retry the **identical** request |
| 403 `approval_denied` | A human refused | Stop; tell the user |
| 409 `rotation_in_progress` | Start only: one is already pending | Commit or abort it first |
| 409 `no_rotation_pending` | Commit or abort with none pending | Start one first |
| 409 `rotation_mismatch` | The pending value is not the one your `rotation_id` names; nothing was written | Read the listing for the current `rotation_id` |
| 409 `vault_conflict` | Someone changed or deleted the item; nothing was overwritten | Read the credential again and retry; tell the user if it persists |
| 422 `credential_not_rotatable` | Not a login with a password, or re-prompt is on | Tell the user |
| 429 `approval_limit_reached` | Too many open approvals | Do not retry now |
| 502 `vault_write_failed` | The vault refused the write; nothing changed | Tell the user; a retry of a start needs a new approval |
| 502 `vault_write_unknown` | The write may have been applied | Read `GET /v1/credentials?detail=true` before retrying |
| 503 `managed_collection_unavailable` | The storage collection cannot be written to (`reason`) | Tell the user |

---

### POST /v1/ssh/exec

Runs one command on an SSH target the operator defined, as a limited user, and returns its output with secrets removed. No MCP tool: call it over HTTP. Ask the operator for the target names and what each allows; there is no endpoint that lists them.

**Headers:** `X-Agent-Key: <token>`, `Content-Type: application/json`

**Request body** (any other field is `400`):

| Field | Type | Required | Notes |
|---|---|---|---|
| `target` | string | yes | The target's name |
| `argv` | array of strings | yes | The program, then its arguments. No shell: pipes, `&&`, `;`, redirects, globs and `$VAR` are plain characters. At most 1,024 elements. Must match one of the target's rules word for word. `{{vault:...}}` or `{{session:...}}` in it is `422` `ssh_placeholder_in_argv` |
| `stdin` | string | no | Up to 1 MiB. `{{vault:...}}` placeholders in it are replaced just before it is sent (`{{session:...}}` is `400`). The way to pass a secret; each credential must be bound to the target (`403` naming the credential, no `code`) |
| `timeout_secs` | number | no | 1 to 3600, default 120 (1800 for a Compose change) |

**Response 200** (whenever the command ran, whatever its exit code):

| Field | Type | Notes |
|---|---|---|
| `exit_code` | number or null | `null` after a signal or a timeout |
| `signal` | number or null | The signal that ended the program |
| `stdout`, `stderr` | string | Separate. Secrets and redaction-rule matches show as `[REDACTED]`; output that is withheld whole is `[WITHHELD: ...]` |
| `stdout_encoding`, `stderr_encoding` | string | `"utf8"`, or `"base64"` for output that is not text |
| `truncated` | boolean | Output was cut to the size limit, or withheld whole |
| `duration_ms` | number | |
| `timed_out` | boolean | The run was ended at `timeout_secs`; it may have done part of its work |
| `ended_cleanly` | boolean | `false`: a process was left over; the next run on the host may be refused (`409` `ssh_refused`, `unsettled`) |
| `bind_file_sha384` | string | Only after a rule that makes a plan file (`terraform plan -out=PATH`): the plan's hash |
| `failed_prepare` | number | Only when a command the operator's rule runs first (number 0, 1, ...) ended the run: `exit_code` is that command's, and yours was never started |

A write rule (the default) is **held** for a person's approval: `403` `approval_pending` with `approval_id` (and `runs_after` when the approver chose a later start): ask the user to approve it in the admin UI, then retry the **identical** request once. The approval is used up by the request, whatever the run does. `approval_denied`: stop. `429` `approval_limit_reached`: do not retry now. `409` `outside_window` (with `runs_after` when a window opens within 8 days): wait. `409` `ssh_no_plan`: an `apply` bound to a plan needs the plan command run first.

Refusals, none to be worked round: `403` `ssh_no_rule`, `ssh_command_forbidden`, `ssh_path_protected`, `protected_container`; `404` `ssh_target_not_found`; `409` `ssh_target_disabled`, `ssh_rule_needs_write_key`; `409` `ssh_refused` with `reason` `target_busy` or `unsettled` (nothing ran; retry later), `403` `ssh_refused` with `reason` `protected_container` or `uid0`, and `502` `ssh_refused` for any other `reason`; `409` `ssh_target_changed`, `key_changed`, `credential_changed` (nothing ran; send it again); `502` `ssh_failed`; `503` `ssh_targets_busy`. A call to `ferrowarden-compose PROJECT ACTION` answers `ok` or `refused REASON` in `stdout` (`503` `ssh_compose_unavailable`, `502` `ssh_compose_unknown`). A call to `ferrowarden-read NAME CHOICE...` runs a root read the operator defined; it adds `409` `ssh_read_refused` (the helper refused it and no command ran; the message has its reason) and `503` `ssh_read_unavailable` (tell the operator).

---

### POST /v1/ssh/write-file

Writes one file on an SSH target as root (`0600`, or `0640` for a group the operator named), replacing anything at the path. Secrets go in `content` as `{{vault:...}}` placeholders, so you make the file without seeing them. **Every request is held for a person's approval**, one-shot: the next write asks again.

**Request body** (any other field is `400`):

| Field | Type | Required | Notes |
|---|---|---|---|
| `target` | string | yes | A write target (a read target is `409` `ssh_write_needs_write_key`) |
| `path` | string | yes | Absolute, no `.` or `..` component, no `*`; inside a place the operator allowed for the target (`403` `ssh_write_not_allowed`) |
| `content` | string | yes | 1 byte to 1 MiB. `{{vault:...}}` placeholders are replaced just before it is written; each credential must be bound to the target (`403` naming the credential, no `code`) |

**Response 200:** `{ "written": true, "path": "...", "bytes": N }`. Afterwards the path is protected: you cannot read it back, and a command that names it is `403` `ssh_path_protected`. `502` `ssh_write_unknown`: the file may or may not be in place; tell the user. `503` `ssh_write_unavailable`: tell the operator.

---

### GET /health

Returns `200 OK` with no body. No authentication required. Used by health checks.

---

## Error codes

| Status | Error | Cause | Action |
|---|---|---|---|
| 400 | Bad Request | Invalid URL scheme, or a method other than GET/HEAD/POST/PUT/PATCH/DELETE/OPTIONS (TRACE, CONNECT are refused); placeholder in URL host/port; invalid request JSON (extra fields, duplicate keys, header names differing only by case) | Use `http://` or `https://`; check method; keep placeholders out of the host; fix the request JSON and don't send extra fields |
| 401 | Unauthorized | Missing or invalid `X-Agent-Key` | Token is wrong or revoked; notify the operator |
| 403 | Forbidden | Credential not bound to this host, or target blocked (internal address / vault backend) | Do not try other hosts. Tell the user which credential/host was refused |
| 403 | Forbidden | "Credential X is not available to this agent key" (your key's scope excludes it; same answer whether or not it exists) | Do not retry with other names. Tell the user which credential you needed |
| 403 | Forbidden | "Method M is not allowed for this agent key" | Do not switch methods to work around it. Tell the user which method you needed |
| 403 | Forbidden | `code` `approval_pending` (with `approval_id`): a human has to approve this credential and has not yet | Tell the user to approve it in the Ferrowarden admin UI, quoting the id; when they have, **retry the same request**. Do not use other credentials, hosts or methods |
| 403 | Forbidden | `code` `credential_create_out_of_scope` / `credential_create_disabled` (creating a credential) | Tell the user; do not try other names |
| 409 | Conflict | `code` `credential_exists`: a credential with that name exists | Choose another name |
| 403 | Forbidden | `code` `approval_denied`: a human refused it | Stop; do not retry or look for another way. Tell the user |
| 429 | Too Many Requests | `code` `approval_limit_reached`: too many open or recent approval requests for your key | Do not retry now; tell the user |
| 403 | Forbidden | "Session X may not be sent to H: it was captured from another origin" | Do not work around it. Log in to that host with its own `capture`, or tell the user |
| 409 | Conflict | Credential name matches several vault items | Tell the user; the operator must rename one |
| 422 | Unprocessable Entity | Malformed placeholder, unknown name, or value/field the item lacks | Copy a placeholder from `GET /v1/credentials?detail=true` |
| 422 | Unprocessable Entity | "Session X is unknown or expired; log in again" | Repeat the login request with `capture`, then retry |
| 429 | Too Many Requests | Rate limit exceeded | Wait `Retry-After` seconds; retry once |
| 502 | Bad Gateway | Target unreachable, timed out, or response too large | Check URL; notify the operator if it persists |
| 503 | Service Unavailable | Vault is locked or vault backend unreachable | Notify the operator to unlock the vault |

All error responses: `{ "error": "message" }`

---

## Placeholder rules

- Syntax: `{{vault:NAME}}` (password), `{{vault:NAME:username}}`, `{{vault:NAME:totp}}`, `{{vault:NAME:notes}}`, `{{vault:NAME:field:FIELD}}`.
- NAME/FIELD: a plain word (letters, digits, `_ - .`) or a single-quoted string for anything else: `{{vault:'Proxmox (prod)':field:'api secret'}}` (escape `\'` and `\\`).
- Easiest: `GET /v1/credentials?detail=true` returns every placeholder ready to copy, plus `bound_to` hosts. An entry also has `due_date` (`YYYY-MM-DD`, UTC), `rotation_due: true` (7 days left or fewer, overdue included) and `rotation_overdue: true` when the operator gave the credential a rotation date; all three are absent otherwise. `rotation_due` is your cue to offer a rotation (below) or to tell the user.
- Names are case-sensitive. `proxmox_api_token` != `Proxmox_API_Token`.
- Placeholders are valid in the path, query or user info of `request.url` (never the scheme, host or port), any header value in `request.headers`, and anywhere in `request.body` (inside JSON strings/keys or a plain string body).
- Each credential only works for the host(s) the operator bound it to; any other host returns 403.
- `GET /v1/credentials` lists only what your key may use; a name outside that is refused with 403 even if it exists.
- An unknown name causes the entire request to be rejected (422) before any outbound call is made.
- Multiple different placeholders in one request: allowed.
- Same placeholder repeated: allowed.
- `{{session:NAME}}` uses a value captured earlier: NAME is a plain word (1-64 of letters, digits, `_ - .`), no quoting. It works in the same places, only for the scheme/host/port it was captured from, and only for your key.

---

## Rate limits

| Route group | Sustained rate | Burst |
|---|---|---|
| Agent endpoints (`/v1/credentials` (GET and POST), `/v1/forward`, `/v1/sessions`, `/v1/ssh/exec`, `/v1/ssh/write-file`) | 120 req/min (operator-configurable) | 20 (operator-configurable) |
| Admin endpoints (`/v1/admin/*`, `/v1/unlock`) | 30 req/min | 5 |

Limits are per source IP. `Retry-After` header on 429 gives seconds until the next token is available.

---

## Constraints

- Redirects are not followed. A 301/302 response is returned as-is.
- Request timeout to target: 30 seconds by default (operator-configurable).
- Responses larger than 10 MiB (default) are rejected with 502.
- `X-Agent-Key` and `X-Admin-Key` on the outer request are never forwarded to the target.
- Headers beginning with `x-fw-` inside `request.headers` are stripped before forwarding.
- Response body and header values are scrubbed for every credential value used in the request (raw, JSON-escaped, URL-encoded, base64), plus: Bearer tokens, API key/secret/password JSON fields, PEM private key blocks, Basic auth credentials in URLs, and Proxmox PVEAPIToken values. The scrubber may over-redact; treat the body as the target's intent, not a verbatim copy.

## MCP tools (`ferrowarden-mcp`)

When the harness runs `ferrowarden-mcp`, the same API is available as two tools. The bridge holds the agent key and the base URL; the agent never handles either.

| Tool | Does | Arguments |
|---|---|---|
| `list_credentials` | `GET /v1/credentials?detail=true` | none |
| `http_request` | `POST /v1/forward` | `method`, `url`, `headers` (optional), `body` (optional), `capture` (optional) |

Results have structured content (as the API returns it; the credential list is under `credentials`) and a text rendering. A non-success answer from Ferrowarden itself is a tool error carrying the HTTP status, Ferrowarden's message, the request id and one line of guidance (`403`: do not retry with other credentials, hosts or methods, tell the user; `422`: copy a placeholder from `list_credentials`; `429`: wait `Retry-After` seconds; `503`: the vault is locked, tell the user). A `404` or `500` from the target is a normal result with that status.
