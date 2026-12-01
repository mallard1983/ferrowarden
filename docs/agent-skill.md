# Ferrowarden agent skill

*This page is written to the agent. Operators give it to an agent as a skill or instruction file; it is the agent's guide to the Ferrowarden API, the rules it has to follow and what to do when a call is refused.*

You are connected to a **Ferrowarden** credential proxy. Ferrowarden lets you make API calls that require credentials without being handed the credential values. You send requests with `{{vault:name}}` placeholders; Ferrowarden substitutes real values, forwards the request to the target, and returns the response. Credential values stay outside your context by design.

**Base URL:** `https://<ferrowarden-host>:3000` — or the URL the operator gave you, which may include a path prefix (e.g. `https://ferro.example.com/k7f3q9`). All paths below are relative to it.  
**Authentication:** Every request requires the header `X-Agent-Key: <your-token>`

> **If your harness gives you the tools `list_credentials` and `http_request`**, they are this API as MCP tools ([`ferrowarden-mcp`](mcp.md)). Use them instead of raw HTTP: the bridge holds the agent key, and every rule below still applies. `list_credentials` is `GET /v1/credentials?detail=true`, `http_request` takes the `request` object of Step 2 (and `capture`, see [Logging in without seeing the token](#logging-in-without-seeing-the-token)), and an error from Ferrowarden comes back as a tool error with the status, the message and what to do about it.

---

## Step 1 — List available credentials

Before making any forwarded request, list the credentials available to you. This tells you exactly which placeholder names are valid.

```
GET /v1/credentials
X-Agent-Key: <your-token>
```

**Response** `200 OK`:
```json
["proxmox_api_token", "nas_api_key", "plex_token", "grafana_service_account"]
```

Names are **case-sensitive**. Use them exactly as returned. These are the only names you can use in `{{vault:name}}` placeholders — any other name will be rejected. The list shows only what **your key** is allowed to use; the operator may have scoped it to a subset of the vault, and may also limit which HTTP methods it can send.

---

## Step 2 — Forward a request

```
POST /v1/forward
X-Agent-Key: <your-token>
Content-Type: application/json
```

**Request body:**
```json
{
  "request": {
    "method": "GET | POST | PUT | PATCH | DELETE | ...",
    "url": "https://target-service/path",
    "headers": {
      "Header-Name": "value or {{vault:name}}"
    },
    "body": "optional body — string or JSON object"
  }
}
```

All fields in `request`:

| Field | Type | Required | Description |
|---|---|---|---|
| `method` | string | yes | HTTP method (GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS) |
| `url` | string | yes | Full target URL — must start with `http://` or `https://` |
| `headers` | object | no | Headers to send to the target — string values only |
| `body` | string or JSON | no | A JSON string is sent as raw text (e.g. form data); an object/array is sent as JSON (with `Content-Type: application/json` added if you did not set one) |

**Response** `200 OK`:
```json
{
  "status": 200,
  "headers": {
    "content-type": "application/json"
  },
  "body": "...",
  "body_encoding": "utf8"
}
```

The `status` and `headers` are from the target service. The `body` is the target's response body — scrubbed to remove the secret values used in the request (passwords, notes, hidden and text fields, card numbers; shown as `[REDACTED]`) and other credential-shaped content. A username, a TOTP code, a boolean field and any value shorter than 4 characters are not matched by value. If the response is binary, `body` is base64 and `body_encoding` is `"base64"`.

**Each credential only works with its own service.** The operator binds every credential to the host(s) it belongs to. Using `{{vault:grafana_token}}` in a request to any other host returns `403` and nothing is sent.

---

## Logging in without seeing the token

Some services log in first (a username and password) and then want a token on every call: Portainer's `jwt`, a Proxmox `ticket`, a session cookie. Do not read that token out of the response and paste it into the next request: it would pass through your context. Ask Ferrowarden to **capture** it instead, by adding `capture` next to `request`:

```json
{
  "request": {
    "method": "POST",
    "url": "https://portainer.lan:9443/api/auth",
    "body": { "username": "{{vault:portainer:username}}", "password": "{{vault:portainer}}" }
  },
  "capture": [{ "from": "json:/jwt", "as": "portainer" }]
}
```

`from` is `json:/pointer` (a string in the JSON body), `header:Name` or `cookie:name` (from `Set-Cookie`). `as` is a name you choose: letters, digits, `_`, `-`, `.`. The response shows `[CAPTURED:portainer]` where the token was, and a `captures` list that says what happened to each entry (`captured`, or why not). Check it: a status other than `captured` means nothing was stored.

Then use the name where the token goes:

```json
{
  "request": {
    "method": "GET",
    "url": "https://portainer.lan:9443/api/endpoints",
    "headers": { "Authorization": "Bearer {{session:portainer}}" }
  }
}
```

Rules:
- A session only works for the **same scheme, host and port** it was captured from, and only for your key. Another origin is `403`; a name that is missing, expired or not yours is `422` (`unknown or expired; log in again`: repeat the login request).
- Sessions expire (30 minutes by default, sooner if the token says so). `GET /v1/sessions` lists yours (name, host, expiry; never a value). `DELETE /v1/sessions/{name}` forgets one: do that when you are done.
- `[CAPTURED:name]` in a response is the token, hidden. Do not try to read it back or to make a service print it differently.
- Capture every token the login response carries (for example the ticket and the CSRF token); one you do not capture stays visible.
- Details, limits and Proxmox/Portainer examples: [sessions.md](sessions.md).

---

## Credentials that are due for rotation

The operator can mark a credential with a due date (a `ferrowarden_rotate_days` or `ferrowarden_rotate_date` field on its vault item), and Ferrowarden tells them when it is near. You can see it too: in `GET /v1/credentials?detail=true` an entry has `"due_date": "2026-12-02"` (a UTC day), `"rotation_due": true` when that is 7 days away or less (or already past), and `"rotation_overdue": true` when it has passed. All three are absent when there is no due date, and they use today's date.

- If you maintain a credential and it shows `rotation_due`, **offer to rotate it** (below) if it is in the managed collection and your key has a `rotate` pattern for it; for any other credential, **tell the user** it is due (and since when, if `rotation_overdue`). Rotating still needs the person's approval; do not rotate without being asked or without an agreed maintenance task.
- A fixed `due_date` does not move when the password is changed: after a rotation, tell the user the date field needs updating if it is still in the past.
- You cannot change or clear a due date. Never guess a date.

---

## Rotating a credential's password

When the user wants the password of a credential changed (it must be one in the managed collection, and your key needs a `rotate` pattern for its name; otherwise the answer is `403` `credential_rotate_out_of_scope` or `credential_not_managed`: tell the user and do not try other names), rotate it in **two phases**, so that the service is never locked out. You never see either password.

1. **Start**: `POST /v1/credentials/{name}/rotate` (the name URL-encoded: a space is `%20`, a `/` is `%2F`; the body may be left out, or `{ "generate": { "length": 32, "charset": "alphanumeric" } }`). A person approves it. The answer is `202` with `{ "name", "current": "{{vault:name}}", "next": "{{vault:name:next}}", "rotation_id" }`. Keep the `rotation_id`: a commit and an abort must send it (`{ "rotation_id": "..." }`), and `GET /v1/credentials?detail=true` shows it next to `rotation_pending` if you lose the answer. `current` is still the password; `next` is the new one.
2. **Change it at the service**, with the service's own change-password call through `POST /v1/forward`, signing in with `{{vault:name}}` and sending `{{vault:name:next}}`.
3. **Finish**: if the service accepted the new password, `POST /v1/credentials/{name}/rotate/commit` with `{ "rotation_id": "..." }` (it becomes the password; the old one is kept in the item's history). **Abort only after the service confirmed that it rejected the change**: `POST /v1/credentials/{name}/rotate/abort` (the password stays as it was; the discarded value is kept in the item's history). If the outcome is unknown (a timeout, a lost response), first check which password the service accepts, for example with a harmless authenticated call using `{{vault:name:next}}`: commit if it has the new one, abort if it does not; if you cannot establish it, ask the user. Neither needs another approval.

- The start is held while the user decides, like a create. `403` `approval_pending` (with `approval_id`): ask the user to approve it in the Ferrowarden admin UI, quoting the id, then **retry the identical request**. `approval_denied`: stop, tell the user.
- `409` `rotation_in_progress`: one is already pending: finish it (commit or abort) first. `409` `no_rotation_pending`: nothing to commit or abort. `409` `rotation_mismatch`: the pending value is not the one your `rotation_id` names (it was finished or replaced); nothing was written: read the listing for the current id. `502` `vault_write_unknown`: the write may have been applied: read `GET /v1/credentials?detail=true` (`rotation_pending`, `rotation_id`) before retrying anything.
- `409` `vault_conflict`: someone changed the item in the vault meanwhile. **Nothing was overwritten.** Read the credential again (`GET /v1/credentials?detail=true`) and retry the commit or abort; if it keeps failing, tell the user (the item may need a person to fix it).
- `422` `credential_not_rotatable`: only a login with a password and no master password re-prompt can be rotated.
- `{{vault:name:next}}` exists only while a rotation is pending (`GET /v1/credentials?detail=true` shows a `rotation_pending` flag and the `next` placeholder). Do not commit before the service has the new password, and do not abort after it has taken it: tell the user instead.
- Never ask a service to echo a password.

---

## Creating a credential for a new service

When you set up a service that needs a new account, you can ask Ferrowarden to **make the credential for you**. Ferrowarden generates the password, stores it, and gives you only a placeholder: you never see the password. Your key needs a `create` pattern that matches the name (otherwise `403`, `credential_create_out_of_scope`: tell the user), and a person has to approve **each** request.

```json
POST /v1/credentials
{
  "name": "agent_keycloak_admin",
  "username": "admin",
  "uris": ["https://keycloak.example.com"],
  "generate": { "length": 32, "charset": "alphanumeric" }
}
```

`uris` are the hosts the credential may be sent to. `generate.charset` is `alphanumeric` (default), `ascii`, `hex` or `base64url`; `length` is 16 to 128 (default 32). Add `"approval_required": true` if every later use of it should need a person's approval too. The answer is `201` with `{ "name": ..., "placeholder": "{{vault:agent_keycloak_admin}}" }`: use that placeholder in the request that sets the password at the service (for example `"password": "{{vault:agent_keycloak_admin}}"` in a `POST /v1/forward` body to the service's setup API).

- The request is held up to a minute or more while the user decides. `403` with `"code": "approval_pending"` and an `approval_id`: tell the user to approve it in the Ferrowarden admin UI (the Approvals page), quoting the id, then **retry the identical request**. `"code": "approval_denied"`: stop and tell the user what was refused.
- `409` (`credential_exists`): that name is taken; choose another. `503` (`managed_collection_unavailable`): the operator has to fix the collection; tell the user. `403` (`credential_create_disabled`): creating is not set up.
- An approval is for **exactly that request**, once. Changing the username, the URIs or the generation options is a new request that needs a new approval.
- The password is never returned. Do not ask a service to echo it.

---

## Using a payment card

Cards are off unless the operator switched them on (`vault.allow_cards`); if `GET /v1/credentials?detail=true` shows no card, you cannot use one: tell the user. A card appears with `"type": "card"`, `"approval": "every_use"`, a `card` object with its placeholders (`number`, `code`, `exp_month`, `exp_year`, `cardholder`, `brand`) and `bound_to` (the hosts it may be sent to). You never see a value.

- Use the placeholders in a `POST /v1/forward` request, for example `{"card": "{{vault:Visa:number}}", "cvv": "{{vault:Visa:code}}"}`. `{{vault:Visa}}` alone is not valid for a card.
- **A person approves every single use.** The request is held while they decide. If they approve in time, the request goes through and you get the target's answer: that payment is made, so **do not send it again**. Only if the answer is `403` `approval_pending` (with `approval_id`): tell the user which purchase you are making and ask them to approve it in the Ferrowarden admin UI, quoting the id, then retry the identical request once (same method, URL, headers and body; any change is a different request that needs its own approval).
- A request that uses a card cannot `capture` a session (`400`), and is refused if its cards changed while it waited for approval: send it again only after telling the user.
- An approval covers that one request and is used up by it. There is no approval window: do not expect the next payment to pass, and do not try to reuse an approval for a different request. `approval_denied`: stop, tell the user, do not try another way.
- Never put a card value in a message or a file; if a response contains one it is scrubbed, and you should not try to recover it.

## Placeholder syntax

Use placeholders anywhere inside the `url` (path/query), header values, or `body` field. The most reliable way to get them right: call `GET /v1/credentials?detail=true` and **copy the placeholder strings it returns** — they are already correctly quoted.

Placeholders select a value of a **Login** or **Secure note** item in the vault:

| Placeholder | Substitutes |
|---|---|
| `{{vault:NAME}}` | the item's password |
| `{{vault:NAME:password}}` | the password (explicit) |
| `{{vault:NAME:username}}` | the login username |
| `{{vault:NAME:totp}}` | the current TOTP code |
| `{{vault:NAME:notes}}` | the item's notes |
| `{{vault:NAME:field:FIELD}}` | a custom field (text, hidden, boolean, or linked to the username/password) |
| `{{vault:NAME:number}}`, `:code`, `:exp_month`, `:exp_year`, `:cardholder`, `:brand` | a payment card's values (cards only, [every use needs approval](#using-a-payment-card)) |

`NAME` and `FIELD` are either a plain word of letters, digits, `_`, `-` and `.` — or a **single-quoted string**, which allows any characters (spaces, colons, anything). Inside quotes, write `\'` for a quote and `\\` for a backslash:

```
{{vault:proxmox_api_token}}
{{vault:'Proxmox (prod)':username}}
{{vault:'Proxmox (prod)':field:'api secret'}}
{{vault:'it\'s here'}}
```

Single quotes are used because placeholders usually sit inside JSON strings, where double quotes would need escaping. Names are case-sensitive and must match the vault exactly. **You rarely need to write quoting yourself:** `GET /v1/credentials?detail=true` returns the exact placeholder for every available value.

Anything starting with `{{vault:` that does not parse is rejected with `422` — malformed placeholders are never forwarded. A captured session is `{{session:NAME}}` (a plain word, no quoting; see above), and a malformed one is a `422` too.

Examples:

```json
{
  "request": {
    "method": "GET",
    "url": "https://proxmox.lan:8006/api2/json/nodes",
    "headers": {
      "Authorization": "PVEAPIToken={{vault:proxmox_api_token}}"
    }
  }
}
```

```json
{
  "request": {
    "method": "POST",
    "url": "https://api.service.com/data",
    "headers": {
      "Authorization": "Bearer {{vault:api_key}}",
      "Content-Type": "application/json"
    },
    "body": {
      "token": "{{vault:service_secret}}",
      "action": "query"
    }
  }
}
```

**Placeholder rules:**
- Must match a name from `/v1/credentials` exactly — prefer copying from `?detail=true`
- Each credential only works for the hosts in its `bound_to` list
- Multiple placeholders in one request are fine
- One placeholder can appear multiple times
- Placeholders work in URL, header values, and body — in any combination
- Do not guess credential names; list them first

---

## Examples

### GET request with Bearer token

```json
{
  "request": {
    "method": "GET",
    "url": "https://grafana.lan/api/dashboards/home",
    "headers": {
      "Authorization": "Bearer {{vault:grafana_service_account}}"
    }
  }
}
```

### POST with JSON body

```json
{
  "request": {
    "method": "POST",
    "url": "https://nas.lan/api/v2/auth/login",
    "headers": {
      "Content-Type": "application/json"
    },
    "body": {
      "username": "admin",
      "password": "{{vault:nas_admin_password}}"
    }
  }
}
```

### Credential in the URL

```json
{
  "request": {
    "method": "GET",
    "url": "https://api.service.com/endpoint?api_key={{vault:service_api_key}}"
  }
}
```

---

## Error responses

All errors return `{"error": "message"}` with an appropriate HTTP status. The answers about a human's approval also have a stable `code` (and `approval_id` for `approval_pending`). A request that uses a credential that needs approval can be **held** for up to a minute or more while the user decides, so do not give it a short timeout.

| Status | Meaning | What to do |
|---|---|---|
| `400 Bad Request` | Invalid target URL, a method that is not one of GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS (e.g. TRACE, CONNECT), a placeholder in the URL host/port, or invalid request JSON (extra fields, duplicate keys, header names differing only by case) | Check the URL scheme (must be http/https) and method spelling; put placeholders only in the path, query, headers or body; fix the request JSON and don't send extra fields or repeated keys |
| `401 Unauthorized` | Missing or invalid `X-Agent-Key` | Your token is wrong or has been revoked; contact the operator |
| `403 Forbidden` ("not available to this agent key") | `Credential <name> is not available to this agent key`: your key is not allowed to use that credential. This looks the same whether or not the credential exists | Do not retry with other names or try to discover it. Tell the user which credential you needed so the operator can widen your key's scope |
| `403 Forbidden` ("method not allowed") | `Method <M> is not allowed for this agent key`: your key may not use that HTTP method | Do not retry with a different method to work around it. Tell the user which method you needed |
| `403 Forbidden` | The credential is not allowed for this host, or the target is blocked (internal address, the vault backend) | Do not retry with another host. Tell the user which credential and host were refused; the operator must add the host to the vault item's URIs or to `allowed_targets` |
| `403 Forbidden` (`"code": "approval_pending"`) | A human has to approve this credential and nobody has yet. The answer has an `approval_id` | Tell the user to approve it in the Ferrowarden admin UI (Approvals page), quoting the `approval_id`. When they say it is done, **retry the same request**. Do not try other credentials, hosts or methods |
| `403 Forbidden` (`"code": "approval_denied"`) | A human refused this credential | Stop. Do not retry and do not look for another way. Tell the user what was refused |
| `429 Too Many Requests` (`"code": "approval_limit_reached"`) | Your key has too many open or recent approval requests | Do not retry now; tell the user and wait until they have decided or the requests expired |
| `403 Forbidden` (`"code": "credential_create_out_of_scope"` or `"credential_create_disabled"`) | Your key may not create that name, or creating is not set up | Do not try other names to get around it. Tell the user |
| `409 Conflict` (`"code": "credential_exists"`) | A credential with that name exists | Choose another name |
| `403 Forbidden` (`"code": "credential_rotate_out_of_scope"` or `"credential_not_managed"`) | Your key may not rotate that name, or it is not a credential that can be rotated (this answer is the same whether or not it exists) | Do not try other names. Tell the user |
| `409 Conflict` (`"code": "rotation_in_progress"` / `"no_rotation_pending"`) | A rotation is already pending / none is pending | Commit or abort the pending one / start one first |
| `409 Conflict` (`"code": "vault_conflict"`) | Someone changed or deleted the item while it was being rotated. Nothing was overwritten | Read the credential again and retry; tell the user if it persists |
| `409 Conflict` (`"code": "rotation_mismatch"`) | The pending value is not the one your `rotation_id` names. Nothing was written | Read `GET /v1/credentials?detail=true` for the current `rotation_id`; do not guess |
| `502 Bad Gateway` (`"code": "vault_write_unknown"`) | The write may have been applied (a timeout or server error) | Read the credential again (`GET /v1/credentials?detail=true`) before retrying; for a create, a listed name means it was created |
| `422 Unprocessable Entity` (`"code": "credential_not_rotatable"`) | The item is not a login with a password, or has master password re-prompt on | Tell the user |
| `503 Service Unavailable` (`"code": "managed_collection_unavailable"`) | The place where new credentials are stored cannot be written to | Tell the user; the operator has to fix it |
| `403 Forbidden` ("captured from another origin") | `Session <name> may not be sent to <host>`: that session was captured at a different scheme, host or port | Do not try to work around it. Log in to this host with its own `capture`, or tell the user |
| `409 Conflict` | The credential name matches more than one vault item, or the field name appears twice on the item | Tell the user; the operator must rename one of them |
| `422 Unprocessable Entity` | Malformed placeholder, unknown credential, or a value/field the item doesn't have | Call `GET /v1/credentials?detail=true` and copy a placeholder from it |
| `422 Unprocessable Entity` ("Session ... is unknown or expired") | A `{{session:NAME}}` that is missing, expired, deleted or belongs to another key | Repeat the login request with `capture`, then retry |
| `429 Too Many Requests` | Rate limit exceeded | Wait the number of seconds in the `Retry-After` header, then retry |
| `502 Bad Gateway` | Could not reach the target service, timeout, or response too large | The target URL is unreachable; check the URL and network |
| `503 Service Unavailable` | Vault is locked | Ferrowarden needs to be unlocked by the operator; wait and retry |

---

## Important constraints

**You are not given credential values.** The proxy substitutes values only for the outbound request, and scrubs known secret values and common credential patterns from the response. This is by design; scrubbing has limits (see [security.md](security.md)), so do not ask a target to echo or transform a credential, and do not try to read values back.

**Redirects are not followed.** If the target returns 301/302, you receive that redirect response directly. You can then follow it by making another `/v1/forward` call to the redirect destination.

**Timeout is 30 seconds by default** (the operator can change it with `forward_timeout_secs`). Target requests that take longer return a `502 Bad Gateway`.

**Only http and https targets are allowed.** `file://`, `data:`, and other schemes are rejected with `400`.

**Placeholders cannot go in the URL host or port.** `https://{{vault:x}}.example.com/` is rejected with `400`.

**Internal targets are blocked unless the operator allows them.** Private and loopback addresses return `403` unless listed in the operator's `allowed_targets`. The vault backend itself is always blocked.

**Rate limits apply per source IP.** By default you have 120 requests per minute with a burst of 20 (the operator may configure different limits). Respect `Retry-After` headers on `429` responses.

---

## Workflow pattern

When you need to make an API call that requires credentials:

1. Call `GET /v1/credentials` to see what credential names are available.
2. Identify which credential the target service needs.
3. Call `POST /v1/forward` with the appropriate `{{vault:name}}` placeholder.
4. Use the returned `status`, `headers`, and `body` as you would use any HTTP response.
5. If the service needs a login first, add `capture` to the login request and use `{{session:name}}` afterwards.
6. If you are setting up a new service that needs a new account, ask for the credential with `POST /v1/credentials` (a person approves it) and use the placeholder it returns: see "Creating a credential for a new service".
7. If the user wants a credential's password changed, rotate it in two phases (start, change it at the service with `{{vault:name:next}}`, commit): see "Rotating a credential's password". A credential whose listing entry shows `rotation_due` or `rotation_overdue` is due for it: see "Credentials that are due for rotation".

A machine-readable description of this API is also available: `GET /v1/openapi.json` with your `X-Agent-Key` returns an OpenAPI 3.1 document listing the operations you can call.

If the credential you need is not in the list, do not guess names or attempt to call the target directly. Tell the user which credential name you need added to the vault.
