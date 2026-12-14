# Read-only and write credentials

Most of what an agent does with a service is reading: list the nodes, check a status, fetch a log. A little of it writes: stop a VM, delete a volume, change a setting. The two do not deserve the same trust. This guide is for operators who want that split. It shows how to give an agent **a read-only credential it can use freely and a write credential it can only use with a person's yes**, with Proxmox as the example, and how that yes is given: by an **approver's one-time code**, so that the admin key alone cannot approve.

It puts together features that are described in full elsewhere: [human approval](approvals.md), [captured sessions](sessions.md), the [admin UI](admin-ui.md) and [notifications](notifications.md). Read this first for the picture, and those for the details.

## The two credentials

Proxmox (like Portainer and many others) offers two ways in. An **API token** can be limited to read-only roles in Proxmox itself. A **login** (user and password, answered with a ticket) has the rights of the user, so it can write.

Make two items in the vault:

| Item | What it holds | In Ferrowarden |
|---|---|---|
| `proxmox_ro` | The API token's secret (the item's password), for a token that Proxmox gives only a read-only role such as `PVEAuditor` | Used freely. No approval |
| `proxmox_write` | The login of a user that may write (username `root@pam` or a dedicated account, and its password) | Marked as needing approval, with a cap on how long an approval may last |

For `proxmox_write`, add these custom fields to the item (on a [KV secret](kv-backend.md), the same keys in `custom_metadata`):

| Field | Value | Why |
|---|---|---|
| `ferrowarden_uris` | `https://pve.lan:8006` | Binds the item to the Proxmox host ([host binding](security.md#13-credential-host-binding)). Both items need it |
| `ferrowarden_approval` | `required` | A request that uses the item is held until a person approves |
| `ferrowarden_approval_max_minutes` | `15` | The longest approval may last 15 minutes. `0` would mean every single use asks again |
| `ferrowarden_windows` | `Mon-Fri 02:00-05:00` | Optional: the item may be used only in these windows ([time conditions](approvals.md#time-conditions)) |
| `ferrowarden_redact` | `{"json_fields":["apiKey"],"patterns":["ghp_[A-Za-z0-9]{36}"]}` | Optional: extra things to remove from the response of any request that uses the item, for secrets Ferrowarden never knew ([api-reference.md](api-reference.md#post-v1forward)) |

`ferrowarden_approval_max_minutes` does not make the item need approval; it only caps an approval that is already needed. Both fields are needed ([approvals.md](approvals.md#write-credentials-sessions-and-the-cap-on-a-grant)).

Give the agent's key both names in its `credentials` list, and nothing about approval in the key's policy: the item itself says it needs one.

## What the agent does

**Reading** uses the token, with no approval and no wait:

```json
{ "request": { "method": "GET", "url": "https://pve.lan:8006/api2/json/nodes",
  "headers": { "Authorization": "PVEAPIToken=root@pam!ro={{vault:proxmox_ro}}" } } }
```

**Writing** logs in with the write item and captures the ticket and the CSRF token (the agent never sees them, only `[CAPTURED:pve_ticket]`), then uses `{{session:pve_ticket}}` for the write:

```json
{ "request": { "method": "POST", "url": "https://pve.lan:8006/api2/json/access/ticket",
    "body": { "username": "{{vault:proxmox_write:username}}", "password": "{{vault:proxmox_write}}" } },
  "capture": [ { "from": "json:/data/ticket", "as": "pve_ticket" },
               { "from": "json:/data/CSRFPreventionToken", "as": "pve_csrf" } ] }
```

The login request uses `proxmox_write`, so it is **held for approval**. This is the point where the person decides.

**Sessions inherit approval.** A request that uses `{{session:pve_ticket}}` is treated as if it used `proxmox_write`: it needs the approval too, and the approval's cap is the cap of the item the session came from (the smallest cap among everything the request uses). Capturing the ticket is not a way around the item's setting, and a request that has only a session and no vault placeholder is gated all the same. The prompt and the approval page say which session and which credential. See [sessions.md](sessions.md#sessions-and-approval).

## What the agent sees while it waits

Nothing needs doing by the agent except to wait and retry:

1. The login request is **held** for up to `approval.wait_secs` (60 seconds by default). A person is notified at once. If they approve while it waits, the request goes on and the answer is the Proxmox ticket answer (with the token scrubbed to `[CAPTURED:pve_ticket]`).
2. If nobody has decided when the wait ends, the answer is `403` with `code` `approval_pending` and an `approval_id`. The message tells the agent to ask its human to approve and then **retry the same request**. The approval stays open for `approval.pending_ttl_secs` (10 minutes by default), so a retry after the approval passes.
3. If a person denies it, the answer is `403` with `code` `approval_denied`. The agent should stop and tell its human what was refused, not look for another way.
4. After an approval, requests that use the item or the session pass without a prompt until the approval ends (at most 15 minutes here). Then the next one asks again.

The [MCP server](mcp.md) turns these answers into text for the agent.

## Approvers and their codes

Approving is a person's decision, so it takes a person's second factor. **An approval through the admin API, or through the link in a notification, needs an approver's one-time code.** The admin key alone approves nothing: a script, a leaked key or an agent that found it cannot approve its own request. (The admin UI is the exception, because signing in there is itself the proof: the vault master password (with the account's two-step login, when it has one), an account of the KV store with its login MFA, or a [local account](admin-ui.md#local-accounts) with a TOTP code. The approval is recorded as the account that signed in, and no code is asked for.)

An **approver** is a name and a secret for an authenticator app (Aegis, Google Authenticator, 1Password, Bitwarden Authenticator, anything that does TOTP). The code is the usual six digits that change every 30 seconds (RFC 6238, SHA-1). Ferrowarden checks the current code and the ones either side of it, in constant time, and **a code works once**: Ferrowarden keeps the step of the last code each approver used, in the data volume, so a code that was typed (or watched, or captured) cannot be sent again, not even after a restart. Wrong codes count towards a lockout, the same limits as the admin UI's sign-in (5 per client address and 10 in all, in 15 minutes), and while it holds even a right code is refused. **Each approver also locks itself:** ten wrong codes within 30 days, from any addresses, and that approver refuses every code, a right one included. The times of the last wrong codes are kept with the approver in the data volume (at most ten; one older than 30 days is dropped at the next check). **A correct code does not clear them**, so the real approver's approvals give a guesser nothing back. The lock does not pass with time. It ends when a person resets it (a signed-in admin, on the Approvers page, inside the sudo window; or `ferrowarden approver unlock NAME` in the container) or enrols the approver again; a reset clears the record, so the approver has ten again. No admin API call can reset it, so the admin key alone cannot clear the count and keep guessing. The caller sees the answer for a wrong code (`403` `approver_code_invalid`), also for every code sent to an approver that is already locked; an `approver_locked` event is recorded when the lock happens (and once for each locked approver at start), and every refusal for a locked approver is an `approval_granted` failure event with `approver_state` `locked`. This bounds someone who holds the admin key and guesses slowly, over weeks: **at most 10 wrong codes per approver in any 30 days**, about 3 in 100,000 per month (a code has three valid values in a million at any time) for a guesser who has the admin key.

With no approver enrolled, nothing can be approved by API or by link. The admin UI still works.

### Enrolling

There are two ways, and neither is the admin API: **holding the admin key must not be enough to make an approver**, or the code would protect nothing.

- **In the admin UI.** Sign in, open **Approvers**, type a name and press Enrol. The page shows the `otpauth://` link and the secret **once**: scan or type it into your authenticator app before you leave the page. (This build draws no QR code, because the project has no QR library; every authenticator app can take the link or the secret as text.) The page needs a sign-in within the last 10 minutes. It also lists the approvers (names and dates, never a secret), removes them, and shows a **Reset lock** button on an approver that wrong codes have locked (see above).
- **On the host, in the container.** Access to the container is more than the admin key. This is also the way to enrol the first approver on the KV backend ([kv-backend.md](kv-backend.md)):

  ```sh
  docker compose exec ferrowarden /app/ferrowarden approver add alice     # prints the otpauth:// link, once, on stdout
  docker compose exec ferrowarden /app/ferrowarden approver list          # names and dates
  docker compose exec ferrowarden /app/ferrowarden approver remove alice
  docker compose exec ferrowarden /app/ferrowarden approver unlock alice  # clears a lock and the count of wrong codes
  ```

  `add` prints only the link on stdout, so it can be read or redirected (`... approver add alice > alice.uri`); the message to you goes to stderr. Put the link in your authenticator app and delete the file. Add `-T` to `docker compose exec` when you redirect the output, so that no terminal adds carriage returns.

Names are 1 to 64 letters, digits, `-`, `_` or `.`, and are what events record. Give each person their own: two people sharing one approver cannot be told apart, and cannot both approve in the same 30 seconds.

### Where the secrets are

In `approvers.json`, next to the agent key file (`/data/approvers.json` in the Compose files; `approvers_file` / `FERROWARDEN_APPROVERS_FILE` sets another path). It is written atomically, mode 0600, and the server reads it again for each use, so an approver added or removed on the host takes effect at once. **The secrets are not encrypted at rest**: the server has to compute with them, and the key file, which holds only hashes of tokens, has no encryption to reuse. So the file's protection is the volume's: whoever can read it can make codes. The admin key and the data volume are two separate things to protect, which is what makes the code a second factor. Secrets are never logged, never in an event, never returned after enrolment, and wiped from memory after use. Back the file up like the key file, or enrol again.

## Approving

Every way records who approved: the approver's name (or, in the admin UI, the account that signed in) is in the `approval_granted` event, with `via` saying how.

**From the notification.** The prompt reads like this (the link is `<ui.public_url>/approvals/<id>?k=<token>`, so set `ui.public_url`; the token is the approval's own and is in the notification only):

> Key "homelab-agent" wants to use proxmox_write for POST pve.lan:8006/api2/json/access/ticket. You can approve for at most 15 minutes (the cap of proxmox_write). Approve or deny: https://ferrowarden-admin.example.com/approvals/2m3x8Qk0Zr1YtV5pUa9bLw (approving needs an approver code) Approval 2m3x8Qk0Zr1YtV5pUa9bLw, open until 12:10 UTC.

The link opens a page that **needs no sign-in**. It shows the request as the agent sent it (never a value), and a form with the approver's name, the current code and the length of the approval: the same choice the admin UI gives (presets up to the cap, or a number of minutes). **The link alone approves nothing.** A right code approves; Deny needs no code. The page is served only while the approval is pending (a decided or expired one gets a neutral "no longer pending"), its form has a token made for that one approval, the page and its forms need the approval's link token as well as its id (a missing or wrong one is the same "no longer pending" page and is never counted against an approver), and it works when the UI listens on a local address only: the link's host is whatever `ui.public_url` says, and the page is served by the UI listener like every other. See [approvals.md](approvals.md#deciding).

**In the admin UI.** Sign in, open **Approvals**, review the request and choose Approve (with a length) or Deny. No code: your sign-in is the proof.

**With the admin API.** The admin key **and** an approver's code:

```sh
curl -s -X POST https://ferrowarden.example.com:3000/v1/admin/approvals/2m3x8Qk0Zr1YtV5pUa9bLw/approve \
  -H "X-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"minutes": 15, "approver": "alice", "code": "123456"}'
```

| Answer | Meaning |
|---|---|
| `200` | Approved. For a request this long: `{"status": "approved", "kind": "forward", "minutes": 15, ...}` |
| `400` `approver_code_required` | No `approver` or no `code` in the body: the admin key alone is not enough |
| `400` `grant_too_long` | `minutes` is above the cap; the message names it. No code was used up |
| `403` `approver_code_invalid` | Wrong, already used, not an enrolled approver, or none enrolled. The answer is the same for each, and it counts towards the lockout |
| `429` `approver_locked` | Too many wrong codes from this address. Wait 15 minutes |
| `409` | The approval is no longer pending |

The code is checked after the rest of the body, so a mistyped length does not spend one. Every kind of approval needs a code (a forward, a one-request approval, a create, a rotation, a card use); denying an approval and ending a grant do not. This is a change to the API: see the [changelog](../CHANGELOG.md).

## Limits

- A grant is bound to the agent key, the credentials and the origin, not to the request that was shown. Within the cap, anything that key sends to that host with those credentials passes. Use short caps for write credentials.
- The approver decides from what the agent sent. An agent that disguises a destructive call as an innocent one is not stopped by Ferrowarden.
- The code protects against the admin key alone. It does not protect against someone who has both the key and the volume, or the approver's phone.
- An approver is locked by ten wrong codes within 30 days, and the lock stays until a signed-in admin resets it, `ferrowarden approver unlock` is run in the container, or the approver is enrolled again. Someone who holds the admin key, or who has the notification link of a pending approval (its id and its link token), can send those ten and lock an approver out of code approvals. That fails closed, the admin UI's approval still works, the reset works, and the `approver_locked` event says it happened. The same lock limits a patient guesser to ten wrong codes per approver in any 30 days; a correct code does not start the count again.
- Whoever holds the admin key, or the notification link of a pending approval, can use up the instance-wide lockout (10 wrong codes in 15 minutes) and so stop code approvals for 15 minutes. That is fail-closed, and approving in the admin UI still works: do not expose the UI port publicly ([approvals.md](approvals.md#deciding)).
- The page behind a notification link is reachable by anyone who can reach the UI listener, but it opens only with the approval's id **and** its link token (256 random bits, in the notification only). The agent that asked knows the id of its own approval and not the token. So the parties who can spend an approver's budget of wrong codes are whoever holds the admin key (through the admin API, with codes) and whoever received the notification. Someone with the admin key can lock an approver on purpose, and that gives them nothing they did not have: the admin key can already deny approvals and revoke keys, and the admin UI's own approval and the reset of a lock still work. Its other protections are the code, the lockout and the form token; keep the UI on an internal address, with TLS ([admin-ui.md](admin-ui.md)). A reverse proxy in front of the UI that logs full request addresses writes the link token (it is in the query) into its log.
- Enrolling, removing or unlocking with `ferrowarden approver` on the host is not recorded as an event, because it is a separate process from the server. Enrolling, removing and resetting a lock in the admin UI is (`approver_enrol`, `approver_remove`, `approver_unlocked`).

## The test stack

`scripts/dev-setup.sh` (and `.ps1`) enrol a pool of test approvers on every test instance through the CLI above and write their links to files in `secrets-test/` (mode 600, never printed). The integration tests read the files, and take an approver that has not been used in the current 30-second step, because a code works once per approver and step; the pool is there so that a test does not wait for the next step. See [cicd.md](cicd.md).
