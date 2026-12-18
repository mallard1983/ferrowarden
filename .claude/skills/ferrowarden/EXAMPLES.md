# Ferrowarden Examples

## 1. GET request with Bearer token

**Task:** Query the Grafana API using the stored service account token.

Step 1 -- list credentials:
```
GET /v1/credentials
X-Agent-Key: ag_abc123...
```
Response: `["grafana_service_account", "proxmox_api_token", "nas_api_key"]`

Step 2 -- forward the call:
```json
POST /v1/forward
X-Agent-Key: ag_abc123...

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

Response:
```json
{
  "status": 200,
  "headers": { "content-type": "application/json" },
  "body": "{\"title\":\"Home\",\"panels\":[...]}"
}
```

---

## 2. POST with JSON body containing a password

**Task:** Authenticate against the NAS API.

```json
POST /v1/forward
X-Agent-Key: ag_abc123...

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

---

## 3. Credential in the URL (query parameter)

```json
POST /v1/forward
X-Agent-Key: ag_abc123...

{
  "request": {
    "method": "GET",
    "url": "https://api.service.com/v1/data?api_key={{vault:service_api_key}}&limit=100"
  }
}
```

---

## 4. Proxmox PVEAPIToken format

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

---

## 5. Multiple credentials in one request

```json
{
  "request": {
    "method": "POST",
    "url": "https://internal-api.lan/sync",
    "headers": {
      "Authorization": "Bearer {{vault:sync_api_key}}",
      "X-Source-Token": "{{vault:source_service_token}}",
      "Content-Type": "application/json"
    },
    "body": { "action": "pull" }
  }
}
```

---

## 6. Log in and keep the token out of context (Portainer)

Step 1: log in, and ask Ferrowarden to capture the `jwt` of the answer.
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

Response (the token is not in it):
```json
{
  "status": 200,
  "headers": { "content-type": "application/json" },
  "body": "{\"jwt\":\"[CAPTURED:portainer]\"}",
  "body_encoding": "utf8",
  "captures": [{ "as": "portainer", "status": "captured", "expires_at": "2026-01-01T12:30:00Z" }]
}
```

Step 2: use it.
```json
{
  "request": {
    "method": "GET",
    "url": "https://portainer.lan:9443/api/endpoints",
    "headers": { "Authorization": "Bearer {{session:portainer}}" }
  }
}
```

If step 2 returns `422` ("Session portainer is unknown or expired; log in again"), repeat step 1. If `captures[0].status` is not `captured`, nothing was stored: do not retry blindly; read the status (`not_found` means the pointer is wrong) and tell the user if it persists.

---

## 7. Proxmox: read with the token, write through the login under approval

**Reading** uses the read-only API token (`proxmox_ro`, an item the operator made from a token with a read-only role), and needs no approval:
```json
{
  "request": {
    "method": "GET",
    "url": "https://pve.lan:8006/api2/json/nodes",
    "headers": { "Authorization": "PVEAPIToken=root@pam!ro={{vault:proxmox_ro}}" }
  }
}
```

**Writing** logs in with the write item (`proxmox_write`), which the operator marked as needing approval. Expect the login to be **held** while your human is asked: if they approve in time the call simply returns the ticket answer; if not you get `403` with `code` `approval_pending` and an `approval_id`. Then tell your human that approval `approval_id` is waiting (it needs their approver code, in the link of the notification, the admin UI or the admin API) and **retry the same request unchanged** once they have said yes. `approval_denied` means stop. The ticket and token you capture carry that approval: every request that uses `{{session:pve_ticket}}` is covered by it, for the minutes the human chose (at most the item's cap), and asks again after that. Do not try to use the session from another host or another key; it will not work.

Send the login as a JSON object, not a form string. Ferrowarden puts a credential into a string body exactly as stored, with no URL-encoding, so a password such as `a&b` would break an `application/x-www-form-urlencoded` body. Inside a JSON object body the value is substituted into the parsed structure, so `"` and `\` in it are escaped correctly. Capture both values of the login answer:
```json
{
  "request": {
    "method": "POST",
    "url": "https://pve.lan:8006/api2/json/access/ticket",
    "body": {
      "username": "{{vault:proxmox_write:username}}",
      "password": "{{vault:proxmox_write}}"
    }
  },
  "capture": [
    { "from": "json:/data/ticket", "as": "pve_ticket" },
    { "from": "json:/data/CSRFPreventionToken", "as": "pve_csrf" }
  ]
}
```

With the ticket captured, reads that need the cookie and writes that need the CSRF header too:
```json
{
  "request": {
    "method": "POST",
    "url": "https://pve.lan:8006/api2/json/nodes/pve/qemu/100/status/stop",
    "headers": {
      "Cookie": "PVEAuthCookie={{session:pve_ticket}}",
      "CSRFPreventionToken": "{{session:pve_csrf}}"
    }
  }
}
```

---

## 8. Handling a 422 -- unknown credential name

Response:
```json
{ "error": "Placeholder references unknown credential: nas_password" }
```

Correct action:
1. Call `GET /v1/credentials` again.
2. Find the actual name (e.g. `nas_admin_password`).
3. Retry with the correct name.
4. If the needed credential does not appear in the list, tell the user: "I need a credential named `nas_admin_password` added to the vault before I can complete this."

---

## 9. Handling a 429 -- rate limit

Response headers include `Retry-After: 3`.

Correct action: wait 3 seconds, then resend the identical request once.

---

## 10. Handling a 503 -- vault locked

```json
{ "error": "Vault is locked" }
```

Correct action: do not retry. Tell the user: "Ferrowarden's vault is locked. The operator needs to unlock it before I can make credentialed API calls."

## Set up a new service without seeing its password

The user asks you to deploy Keycloak with an admin account. Ask Ferrowarden to make the credential:

```
POST /v1/credentials
{ "name": "agent_keycloak_admin", "username": "admin",
  "uris": ["https://keycloak.example.com"],
  "generate": { "length": 32, "charset": "alphanumeric" } }
```

After a minute with no decision:

```
403 { "error": "Approval required: ...", "code": "approval_pending", "approval_id": "2m3x8Qk0Zr1YtV5pUa9bLw" }
```

Tell the user: "Please approve request 2m3x8Qk0Zr1YtV5pUa9bLw (creating agent_keycloak_admin) in the Ferrowarden admin UI." When they say it is done, send the **identical** request again:

```
201 { "name": "agent_keycloak_admin", "placeholder": "{{vault:agent_keycloak_admin}}", "cache_refreshed": true }
```

Use the placeholder where the password belongs:

```
POST /v1/forward
{ "request": { "method": "POST", "url": "https://keycloak.example.com/admin/setup",
    "body": { "username": "{{vault:agent_keycloak_admin:username}}",
              "password": "{{vault:agent_keycloak_admin}}" } } }
```

You never saw the password. If the user needs it, it is in Vaultwarden in the managed collection.

## Rotate a service account's password without seeing it

The user asks you to change the password of `agent_keycloak_svc`. Start a rotation:

```
POST /v1/credentials/agent_keycloak_svc/rotate
```

After a minute with no decision:

```
403 { "error": "Approval required: ...", "code": "approval_pending", "approval_id": "2m3x8Qk0Zr1YtV5pUa9bLw" }
```

Tell the user: "Please approve request 2m3x8Qk0Zr1YtV5pUa9bLw (rotating agent_keycloak_svc) in the Ferrowarden admin UI." When they say it is done, send the **identical** request again:

```
202 { "name": "agent_keycloak_svc", "current": "{{vault:agent_keycloak_svc}}", "next": "{{vault:agent_keycloak_svc:next}}", "rotation_id": "6WnQ3xZk0m1YtV5pUa9bLw" }
```

Change the password at the service. Keycloak has no change-password call that takes the old and the new password together; use its **Admin REST API**, authenticated with an admin token captured through Ferrowarden (never read the token yourself):

```
POST /v1/forward
{ "request": { "method": "POST", "url": "https://keycloak.example.com/realms/master/protocol/openid-connect/token",
    "headers": { "Content-Type": "application/x-www-form-urlencoded" },
    "body": "grant_type=password&client_id=admin-cli&username={{vault:keycloak_admin:username}}&password={{vault:keycloak_admin}}" },
  "capture": [{ "from": "json:/access_token", "as": "kc_admin" }] }

POST /v1/forward
{ "request": { "method": "PUT",
    "url": "https://keycloak.example.com/admin/realms/lab/users/USER-ID/reset-password",
    "headers": { "Content-Type": "application/json", "Authorization": "Bearer {{session:kc_admin}}" },
    "body": { "type": "password", "value": "{{vault:agent_keycloak_svc:next}}", "temporary": false } } }
```

(The password goes into a form body as it is, without encoding: it must not contain `&`, `+` or `%`, or use a service-account client with a client secret that does not.) (Written from Keycloak's documented Admin REST API for current releases, not re-verified against a running Keycloak: check the paths against your version. The user id is in `GET /admin/realms/lab/users?username=...`.) Keycloak answers `204` when it took the password.

If the service answers success, commit:

```
POST /v1/credentials/agent_keycloak_svc/rotate/commit   { "rotation_id": "6WnQ3xZk0m1YtV5pUa9bLw" }
200 { "name": "agent_keycloak_svc", "placeholder": "{{vault:agent_keycloak_svc}}" }
```

Abort (`POST /v1/credentials/agent_keycloak_svc/rotate/abort`, same body) only if Keycloak **confirmed that it rejected** the change, and tell the user. If you do not know (a timeout, a lost answer), first find out which password Keycloak accepts (a harmless authenticated call with `{{vault:agent_keycloak_svc:next}}`): commit if it takes the new one, abort if it does not, and ask the user if you cannot tell. `409` `rotation_mismatch` means the pending value is not the one your id names: read `GET /v1/credentials?detail=true` for the current `rotation_id`. If the commit answers `409` with `"code": "vault_conflict"`, someone edited the item meanwhile: nothing was overwritten, so read the credential again and retry. You never saw either password.

## Run a command on a host, and put a secret on stdin

The operator told you the targets: `docker1-ro` (commands that only look) and `docker1-rw` (commands that change the host). Look first, on the read target:

```
POST /v1/ssh/exec
{ "target": "docker1-ro", "argv": ["docker", "ps", "--all"], "timeout_secs": 60 }
200 { "exit_code": 0, "signal": null, "stdout": "CONTAINER ID   IMAGE ...\n", "stderr": "", "stdout_encoding": "utf8", "stderr_encoding": "utf8",
      "truncated": false, "duration_ms": 412, "timed_out": false, "ended_cleanly": true }
```

A `200` means the command ran: read `exit_code`. To log the host in to a registry, the secret goes on stdin as a placeholder, never in `argv` (the operator must have bound `registry_token` to `docker1-rw`, or the answer is `403` with no `code`):

```
POST /v1/ssh/exec
{ "target": "docker1-rw",
  "argv": ["docker", "login", "--username", "svc", "--password-stdin", "registry.lab"],
  "stdin": "{{vault:registry_token}}\n" }
403 { "error": "Approval required: ...", "code": "approval_pending", "approval_id": "..." }
```

That is a write, so a person must approve it. Tell the user: "I want to run `docker login` on `docker1-rw` with the registry token; please approve approval `<approval_id>` in the Ferrowarden admin UI." When they say it is done, send the **identical** request once. The approval is used up by it: do not send it again to check. If the answer is `403` `ssh_no_rule`, do not try other arguments or programs: tell the user the exact command you need so the operator can add a rule.

---

## Write a config file that holds a secret

```
POST /v1/ssh/write-file
{ "target": "docker1-rw", "path": "/srv/stacks/app/.env",
  "content": "DB_PASSWORD={{vault:app_db_password}}\nAPP_ENV=prod\n" }
```

It is always held for approval (`403` `approval_pending`, then retry the identical request once the user has approved). On success: `200 { "written": true, "path": "/srv/stacks/app/.env", "bytes": <size of the finished file> }`. The file now belongs to root and its path is protected: you cannot read it back, and a command that names it is refused. If the answer is `502` `ssh_write_unknown`, the file may or may not be in place: tell the user and do not send it again unless they ask.
