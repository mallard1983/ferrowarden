# Security events

This page is the reference for Ferrowarden's security events: the schema, every action and reason code, and the sinks. It is for operators and for anyone writing alerts or a parser for them.

Ferrowarden writes one structured **security event** for every security-relevant thing it does: each forwarded request, each failed authentication, each key change, each vault lock and unlock, and its own startup and shutdown. The events have a fixed, documented schema, so a SIEM (Loki, Wazuh, Elastic, ...) can alert on them without a custom parser.

Events go to:

- **stdout** (default on), where Docker logging picks them up;
- a **rotating JSON-lines file** (off by default);
- **syslog**, RFC 5424 over UDP, TCP or TLS (off by default);
- an **in-memory ring buffer** that backs `GET /v1/admin/audit`.

Application logs (startup messages, warnings) are separate and still go through `tracing`; see [logging.md](logging.md). Event lines are told apart from application log lines by `event.dataset == "ferrowarden.security"`.

---

## Schema (`schema_version` 1)

One JSON object per line. Field names follow the [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/index.html) (nested objects, not dotted keys). Fields that do not apply to an event are **omitted**, never `null`.

```json
{
  "@timestamp": "2026-11-21T16:09:27.906Z",
  "message": "forward blocked: credential not bound to target host",
  "event": {
    "kind": "event",
    "dataset": "ferrowarden.security",
    "action": "forward",
    "category": ["web"],
    "type": ["access", "denied"],
    "outcome": "failure",
    "reason": "credential_host_not_allowed",
    "duration": 98918
  },
  "source": { "ip": "172.18.0.1" },
  "http": { "request": { "method": "GET" }, "response": { "status_code": 403 } },
  "url": { "original": "http://mock-api:7777/mock-api/api/unbound", "domain": "mock-api" },
  "service": { "name": "ferrowarden", "version": "0.3.0" },
  "ferrowarden": {
    "schema_version": 1,
    "request_id": "01a1fede-aa62-717e-b0dd-10a8660ac84d",
    "key": { "id": "a35c6bd3-1a1e-48ea-8e90-ebc0718399c4", "name": "monitoring-agent" },
    "credentials": ["test_unbound"]
  }
}
```

| Field | Meaning |
|---|---|
| `@timestamp` | UTC, RFC 3339 with milliseconds and `Z` |
| `message` | Short human summary built from fixed text only |
| `event.kind` | Always `event` |
| `event.dataset` | Always `ferrowarden.security` |
| `event.action` | What happened; see [Actions](#actions) |
| `event.category`, `event.type` | ECS classification, derived from the action (and, for `forward`, whether it was denied) |
| `event.outcome` | `success`, `failure` or `unknown` |
| `event.reason` | A fixed code explaining a failure; see [Reason codes](#reason-codes). Never free text from a request |
| `event.duration` | Nanoseconds. Only on `forward` |
| `source.ip` | Client IP: the TCP peer, or the rightmost untrusted `X-Forwarded-For` entry when the peer is in `trusted_proxies` |
| `http.request.method` | Method the agent asked for (`forward`) |
| `http.response.status_code` | The HTTP status Ferrowarden returned to the caller (for a successful `forward`, the target's status). A **number** |
| `http.response.body.bytes` | Size in bytes of the target's response body (before scrubbing and encoding). A **number**, only on a successful `forward`. A size, never content; it feeds the [response size metric](metrics.md#the-metrics) |
| `url.original` | The URL **as the agent sent it, before substitution** (placeholders, never values), truncated to 2048 characters |
| `url.domain` | Host parsed from that URL |
| `tls.version_protocol`, `tls.version` | On a successful `forward` to an `https://` target: `tls` and the TLS version that request's handshake with the target negotiated, `1.3` or `1.2`. Left out (the whole `tls` object) for plain HTTP and for a forward that failed |
| `tls.curve` | The key-exchange group of that handshake: `X25519MLKEM768` or `MLKEM1024` (post-quantum), `X25519`, `secp256r1` or `secp384r1` (classical), or `other`. `ferrowarden.details.tls_post_quantum` is `true` for the first two. See [tls.md](tls.md#what-each-connection-negotiated) |
| `tls.cipher` | The cipher suite by its IANA name, e.g. `TLS_AES_256_GCM_SHA384`. `tls.established` is `true` |
| `service.name`, `service.version` | `ferrowarden` and its version |
| `ferrowarden.schema_version` | Integer, see [Stability](#stability) |
| `ferrowarden.request_id` | UUID v7, also returned in the `X-Request-Id` response header |
| `ferrowarden.key` | `{ "id", "name" }` of the agent key that made the request. Never the token |
| `ferrowarden.credentials` | Placeholder labels the request used, e.g. `grafana_token` or `'Proxmox (prod)':username`. Never values |
| `ferrowarden.sessions` | Names of the [captured sessions](sessions.md) the request used (`{{session:NAME}}`), e.g. `["portainer"]`. Names only, never values. Left out when the request used none |
| `ferrowarden.details` | Small, action-specific object; see below |

Every string that comes from a request (URL, method, key and field names) is truncated (URL 2048 characters, an `error` detail 256, an approval's `path` 200, everything else 128) and only ever written through JSON serialisation, so a hostile value cannot add or alter log lines.

### Request IDs

Every response, including `/health`, 404s and 429s, carries an `X-Request-Id` header. Ferrowarden always generates it itself (UUID v7, time-ordered); an `X-Request-Id` sent by the client is ignored. The same value is in `ferrowarden.request_id` of every event the request produced, which ties a SIEM alert back to one request and to a log line in your reverse proxy if it forwards the header.

---

## Actions

| `event.action` | category / type | Emitted when |
|---|---|---|
| `forward` | web / access (+ `denied` when blocked) | Every `POST /v1/forward` after the agent key was accepted: success (with the target's status) or failure with a reason. When the [approval](approvals.md) gate ran, `details.approval` says how it ended: `granted_by_grant`, `approved_while_waiting`, `one_shot` (an item that needs approval for every use, approved for that one request), `card_use`, `pending`, `denied` or `limit_reached`. A request that got through on a person's decision (`granted_by_grant`, `approved_while_waiting`, `one_shot` or `card_use`) also names it: `approval_id`, `grant_id` (when the decision made a grant), `approver` and `via`, as `approval_granted` writes them, or `details.approvals` with one such object per decision when several decisions covered the request ([who approved an action](#who-approved-an-action)). A success to an `https://` target carries `tls` (version, group and cipher suite its handshake negotiated) and `details.tls_post_quantum` |
| `credentials_list` | web / access | `GET /v1/credentials` after agent authentication. Details: `detail` (bool), `count` |
| `agent_auth` | authentication / start | **Failures only.** Reason `missing_key` or `invalid_key`. Details: `endpoint`. Success is implied by `forward` and `credentials_list` carrying `ferrowarden.key` |
| `admin_auth` | authentication / start | **Failures only**, on any admin route including `/v1/unlock`. Reason `missing_admin_key` or `invalid_admin_key`. Details: `endpoint` |
| `metrics_auth` | authentication / start | **Failures only**, on the [metrics listener](metrics.md) (`GET /metrics` without the right bearer token). Reason `missing_metrics_token` or `invalid_metrics_token`, status `401`. **Aggregated**: at most one event per source IP per minute, `details.suppressed` counts the failures since the previous one (the exact total is `ferrowarden_auth_failures_total{kind="metrics"}`). Never the token, the right one or the one presented |
| `rate_limited` | network / denied | A request was answered `429`. **Aggregated**, see below. Details: `limiter` (`agent`, `admin` or `notify_test`), `suppressed` |
| `request_rejected` | web / denied | An authenticated request had an invalid body or query. Reason `invalid_json` or `invalid_request`. Details: `endpoint`, `error` (the sanitised message the client received). Also: a POST to the [admin UI](admin-ui.md) refused for a missing or wrong CSRF token or a failed same-origin check (`invalid_request`, status `403`, `error` = `csrf_check_failed` or `origin_check_failed`) |
| `key_create` | iam / creation | Admin created an agent key. Details: `key_id`, `key_name`, `credentials` and `methods` (the key's policy; `["*"]` = everything) |
| `key_policy_change` | iam / change | Admin changed a key's policy with `PATCH`. Details: `key_id`, `key_name`, `before` and `after` (each `{ "credentials": [...], "methods": [...] }`). Failures (unknown id `key_not_found`, invalid body) carry the reason and `key_id` |
| `policy_preview` | iam / access | Admin previewed a draft policy (`POST /v1/admin/keys/{id}/preview`); nothing is changed. Details: `key_id`, `key_name`, `request_checked` (bool) |
| `key_revoke` | iam / deletion | Admin revoked a key. Details: `key_id`, `key_name`; an unknown id is a `404` failure with reason `key_not_found` |
| `key_list` | iam / access | Admin listed keys. Details: `count` |
| `audit_read` | web / access | Admin read `/v1/admin/audit`. Details: `limit`, `count` |
| `status_read` | web / access | Admin read `/v1/admin/status`, or `/v1/admin/vault/excluded` (what the last sync left out, [api-reference.md](api-reference.md#get-v1adminvaultexcluded)): details `view` = `excluded` and `count`, never a name or an id |
| `openapi_read` | web / access | An agent key or the admin key fetched the [OpenAPI document](api-reference.md#openapi-description) (`GET /v1/openapi.json`). Details: `variant` (`agent` or `admin`, which view was served). The agent's key is on the event when an agent key was used |
| `vault_unlock` | authentication / start | Details: `mode` = `manual` (`POST /v1/unlock`), `file` (startup) or `reunlock` (automatic, after the vault was locked); with the [KV backend](kv-backend.md#authentication-and-renewal) `mode` is the sign-in method, `approle` or `token`, at startup and after a lock. Failure reason `unlock_failed` (with the native backend also: the API key was rejected, or the vault key failed its integrity check) |
| `vault_lock` | configuration / change | The vault went from unlocked to locked. Details: `cause`: `forward_vault_locked`, `vault_locked`, `security_stamp_changed` and `vault_key_changed` (the account's password or keys changed, so the keys held in memory are no longer valid); with the KV backend `token_expired` (the token ended, or an AppRole login that followed was rejected) and `token_revoked` (the server stopped accepting it before its end, and nothing could replace it). A lock also drops the credential map. (`bw_serve_locked`, from the `bw-serve` backend removed in 0.3.0, no longer occurs.) Emitted on the transition only |
| `vault_sync` | configuration / info | Credential refresh. Always on failure (reason `sync_failed`, details `stage`); on success **only when the credential count changed, items were left out, or the number of items with an unusable `ferrowarden_approval`, `ferrowarden_rotate_days` or `ferrowarden_rotate_date` field changed** (details `credential_count`, `previous`; and `warnings.approval_field_invalid`, the number of items whose `ferrowarden_approval` field is not `required` (they still need approval), when that number changes; and `warnings.approval_max_minutes_invalid`, the number of items whose `ferrowarden_approval_max_minutes` is not a whole number from 0 to `approval.max_grant_minutes` (it counts as 0: every use needs approval), and `warnings.approval_max_minutes_without_approval`, the number of items that have one but no `ferrowarden_approval` (the cap does not make them need approval), each when that number changes; and `warnings.rotation_field_invalid`, the number of items with a `ferrowarden_rotate_days` or `ferrowarden_rotate_date` field that cannot be used ([rotation reminders](managed-credentials.md#rotation-reminders); the item is not tracked by that field), with `rotation_field_invalid_ids` (up to 20 random item ids, never names), when that number changes; and `warnings.managed_collection`, the reason code (`not_found`, `read_only`, `hides_passwords`, `ambiguous_name`, `no_organization_key`) when the [managed collection](managed-credentials.md) is configured but cannot be written to, once each time that changes, with no request and no name). A sync that could not read some items safely (fail closed, per item) adds `excluded` (a count), `excluded_reasons` (reason code to count: `unsupported_encstring_type`, `malformed_encstring`, `mac_failure`, `bad_key_length`, `missing_org_key`, `item_key_undecryptable`, `invalid_utf8`, `decrypt_failure`, `missing_name`, `malformed_item`, `hidden_password`: the item's collection hides passwords from the account and `vault.allow_hidden_passwords` is off, `cards_disabled`: a card item and `vault.allow_cards` is off, `card_unbound`: a card with no `ferrowarden_uris`; with the [KV backend](kv-backend.md#secrets-that-are-left-out): `deleted`, `no_binding`, `malformed_metadata`, `malformed_data`, `unreadable`, `invalid_path`, `limit_reached` and `too_deep`) and `excluded_ids` (up to 20 item ids: random UUIDs, never names or values; with the KV backend `kv_` and 16 hex digits of the HMAC-SHA-384 of the secret's name under a random instance key, never a path and not guessable: [kv-backend.md](kv-backend.md#secrets-that-are-left-out)). One such event per sync |
| `startup` | configuration / start | Once at start. Details: `version`, `tls_enabled`, `vault_backend` (`native` or `kv`), `vault_allow_hidden_passwords` (bool: items whose collection hides passwords are usable, [native-vault.md](native-vault.md#hidden-passwords-collections-that-hide-them)), `cards_enabled` (bool: `vault.allow_cards`, [native-vault.md](native-vault.md#card-items)), `unlock_mode` (`file` or `manual`; with the KV backend the sign-in method, `approle` or `token`), with the [KV backend](kv-backend.md#events-and-status) also `kv_mount`, `kv_auth` (`approle` or `token`), `kv_namespace_set` (bool), `ui_kv_require_mfa` (bool: `false` lets an account without login MFA sign in to the admin UI, [admin-ui.md](admin-ui.md#uikv_require_mfa)) and `kv_flavour` (`openbao`, `vault` or `unknown`; never the address, a path, a file name or a token), `enforce_credential_hosts`, `allow_private_targets`, `allowed_targets` (count), `trusted_proxies` (count), `api_prefix_set` (bool; **the prefix itself is never logged**), `agent_key_count`, `sinks`, `ui_enabled`, `ui_tls` (the UI listener serves TLS), `ui_insecure_http` (the sign-in form is served over plain HTTP: a security downgrade), `ui_local_accounts` (bool: [local accounts](admin-ui.md#local-accounts) are on, which is less secure than signing in through the vault), `notify_senders` (which of `gotify`, `ntfy`, `webhook` are configured), `notify_allow_http` (a notifier may use plain `http://`), `sessions_enabled` (bool: [captured sessions](sessions.md) are switched on), `approval_wait_secs`, `approval_pending_ttl_secs`, `approval_max_grant_minutes` and `ui_public_url_set` (bool; the URL itself is not logged), `metrics_enabled`, `metrics_auth` (`token` or `none`: whether `/metrics` asks for a bearer token), `metrics_tls` (the metrics listener serves TLS), `metrics_credential_labels` (credential names are metric labels), `reminders_enabled` (bool: the daily [rotation check](managed-credentials.md#rotation-reminders) is on), `reminders_check_at` (its UTC time, `HH:MM`), `vault_ca_certs` (how many certificates `vault.ca_file`, or `vault.kv.ca_file` with the KV backend, holds; `0` when it is not set), `vault_ca_not_after` (RFC 3339: the latest end among them, which is the newest CA; absent when there are none) and `vault_ca_renewal_due` (bool: that end is within a year, so `internal-certs` has not renewed: it is not running, or the CA is your own; [operations.md](operations.md#internal-ca-renewal)) |
| `shutdown` | configuration / end | On SIGTERM or Ctrl-C. Details: `signal`. Sinks are flushed before the process exits |
| `events_dropped` | configuration / info | The sink queue overflowed and events were not delivered to the sinks. Details: `dropped`. `event.outcome` is `unknown` |
| `ui_login` | authentication / start (+ `denied` when refused) | A sign-in to the [admin UI](admin-ui.md), with the vault master password or, with the KV backend, with an account of the store ([admin-ui.md](admin-ui.md#signing-in-through-the-kv-store)). `event.outcome` is `success`, `failure`, or `unknown` for **step one of a two-step login** (the password was right, a second factor is pending; reason `two_factor_required`). Reasons: `invalid_credentials`, `two_factor_required`, `two_factor_failed`, `login_locked_out` (details `scope`: `ip` or `global`), `upstream_rate_limited`, `upstream_error`, `second_factor_missing` and `not_authorized` (the KV sign-in only), `insecure_transport` (the form was refused because the connection is not HTTPS; at most one event per 30 s, `details.suppressed` counts the rest). Details: `method` (`vaultwarden`; `kv_userpass` with the KV backend; `local` for a [local account](admin-ui.md#local-accounts), whose every failure is `invalid_credentials`, `401`, and never has an `account`), `provider` (`authenticator`, `email` or `yubikey`) on second-factor steps, and `account` (the store username, after it passed the format check) **only** on a success and on `not_authorized`, where the password was right: never on another failure, because a password typed into the username box must not reach the log. Never the password, a code, a hash, a token or anything Vaultwarden or the store said ([kv-backend.md](kv-backend.md#the-admin-ui)) |
| `ui_logout` | authentication / end | The operator signed out of the admin UI |
| `ui_session_expired` | authentication / end | An admin UI session that ran out (idle or absolute limit) was detected on its next request |
| `ui_two_factor_email_sent` | authentication / info | The UI asked Vaultwarden to email a second-factor code (failure: reason `upstream_rate_limited` or `upstream_error`). Never the code |
| `session_capture` | authentication / creation | One event per `capture` entry of a forward, after the target answered. Details: `session` (the name), `status` (the capture status: `captured`, `not_found`, `not_a_string`, `ambiguous`, `too_short`, `too_long`, `expired`, `limit_reached`, `card_number` or `vault_locked`: [sessions.md](sessions.md#statuses-and-limits)) and, on success, `expires_at` and, when the request needed approval, `source_items` (the credential names the session inherits approval from). `event.outcome` is `failure` with reason `capture_failed` for every status but `captured`. `url.domain` is the target host. Never the value |
| `session_use` | authentication / access | A forward that used one or more `{{session:NAME}}`. `ferrowarden.sessions` lists the names; `details.source_items` lists the credentials they inherit approval from (names, when any); `url.domain` is the host. `event.outcome` is `failure` when a session was refused: reason `unknown_session` (absent, expired or another key's) or `session_host_not_allowed` (captured from another origin). A forward that fails for any other reason leaves no `session_use` |
| `session_expire` | authentication / end | The sweep removed a session whose lifetime ran out. Details: `session`. `ferrowarden.key` is the key that held it. No request: no `source.ip` |
| `session_delete` | authentication / deletion | A session was removed before it expired. Details: `session` and `cause`: `agent` (`DELETE /v1/sessions/{name}`), `key_revoke`, `key_policy_change`, `vault_lock` or `source_changed` (a credential it was captured with is gone, replaced, unbound from its host or hidden from the key). One event per session, so revoking a key that held three sessions records three events |
| `credential_create` | iam / creation | An agent key asked to **create a credential** (`POST /v1/credentials`, [managed-credentials.md](managed-credentials.md)); one event per request that got past authentication and field validation, success or failure. `ferrowarden.key` is the agent key and `ferrowarden.credentials` the credential name. Details: `collection_id` (the managed collection, once it is known to be usable), `cache_refreshed` on success. On failure the `reason` says why: `credential_create_out_of_scope`, `credential_create_disabled`, `credential_exists`, `managed_collection_unavailable`, `approval_pending`, `approval_denied`, `approval_limit_reached`, `vault_write_failed`, `vault_write_unknown`, or another (`target_blocked`, `vault_locked`, ...). Once a person has approved the create, the event, success or failure, also has `approval_id`, `approver` and `via` ([who approved an action](#who-approved-an-action)); a create makes no grant, so there is no `grant_id`. **Never a value.** A successful one is notified in the opt-in `admin` category |
| `credential_rotate_start`, `credential_rotate_commit`, `credential_rotate_abort` | iam / change | The three steps of **rotating a credential's password** ([managed-credentials.md](managed-credentials.md#rotating-a-credential)): the start (`POST /v1/credentials/{name}/rotate`, after a human's approval), the commit (the new password becomes the password) and the abort (the pending password is thrown away). One event per request that got past authentication and validation, success or failure. `ferrowarden.credentials` is the credential name; `ferrowarden.key` is the agent key, absent when an operator aborted. Details: `by` (`agent` or `admin`), `collection_id` and `item_id` (the vault item, once they are known), `cache_refreshed` on success, `charset` and `length` on a start, and for an operator's abort `approver` and `via` (`api` or `ui`). On failure the `reason` says why: `credential_rotate_out_of_scope`, `credential_not_managed`, `credential_not_rotatable`, `rotation_in_progress`, `no_rotation_pending`, `rotation_mismatch`, `vault_conflict`, `vault_write_failed`, `vault_write_unknown`, `managed_collection_unavailable`, `credential_create_disabled`, `approval_pending`, `approval_denied`, `approval_limit_reached`, or another (`vault_locked`, ...). Once a person has approved the start, its event, success or failure, also has `approval_id`, `approver` and `via`, and no `grant_id` ([who approved an action](#who-approved-an-action)); a commit has none of them, and an operator's abort has no `approval_id` (its `approver` and `via` are the operator's, as above). **Never a value.** A successful commit or abort is notified in the opt-in `admin` category (the start has its approval prompt) |
| `rotation_due`, `rotation_overdue`, `rotation_pending` | iam / info | The daily [rotation check](managed-credentials.md#rotation-reminders), one event per item per check. `rotation_due`: a reminder stage (7, 3, 1 or 0 days before the due date) was reached since the last completed check. `rotation_overdue`: the due date has passed (every check, until the item is rotated). `rotation_pending`: a rotation was started and never committed or aborted, and the item has not been edited for over 24 hours. `ferrowarden.credentials` is the credential name. Details: `item_id` (the vault item), and for `rotation_due` and `rotation_overdue` `due_date` (`YYYY-MM-DD`, UTC), `days_left` (negative when overdue) and `rule` (`days`: from `ferrowarden_rotate_days`, `date`: from `ferrowarden_rotate_date`); for `rotation_pending` `revision_date` (the item's last edit, RFC 3339). **Never a value.** These are the system's own events: no `ferrowarden.key`, no request, no `source.ip`. They are not notified one by one: the digest is built from `rotation_check` |
| `rotation_check` | iam / info | One per completed rotation check: the summary the [digest](notifications.md#the-rotation-digest) is built from. Details: `trigger` (`schedule`, `startup`: the check time had passed before Ferrowarden started, or `api`: `POST /v1/admin/reminders/run`), `date` (the UTC day), `gap_days` (days since the last completed check that this one covers, 0 to 7), `tracked` (items with a due date), `due_count`, `overdue_count` and `pending_count` (how many events of each kind were emitted), and `due`, `overdue` and `pending`: the first ten items of each, as `{credential, due_date, days_left}` (`{credential, revision_date}` for pending). Emitted even when there is nothing to report, so the audit trail shows that the check ran; a check that did not run (the vault was locked, or the sync failed) emits nothing. Names and dates only |
| `approval_requested` | iam / info | A forward that needs [human approval](approvals.md) opened a new approval (an approval that is already open is reused and records nothing new). The request id and source IP are the request that opened it. `ferrowarden.key` is the agent key, `ferrowarden.credentials` the credential **names**, `url.original` the URL as the agent sent it. Details: `kind` (`forward`), `approval_id`, `reasons` (item name to `vault_field` and/or `key_policy`; bounded to what is left of one UDP datagram once the rest of the event and the syslog header are counted, so many long names cannot make the event too large for it: entries are listed in order until the next would not fit, and `reasons_omitted` is how many were left out, absent when none were; the approver's view always has the full list), `max_minutes` (the longest grant the approver may give: the smallest `ferrowarden_approval_max_minutes` among the credentials, at most `approval.max_grant_minutes`; `0` means one request only), `max_minutes_credential` (the credential that set it, when one did), `one_shot`, `sessions` (when the request uses sessions whose source credentials need approval: `session` and `credential`), `host` (with the port when it is not the default), `path` (without the query, at most 200 characters), and `expires_at`. This is the event the notifier turns into the prompt. It has **no link**: the link carries the approval's own token ([approvals.md](approvals.md#deciding)), so only the notifier's copy of the event has it, and the buffer behind the audit views, the sinks and the metrics never see it. Never a value. The same event is written for a request to **create** a credential, with `kind` `create` and a `create` object (`name`, `username`, `uris`, `generate` (`charset`, `length`), `approval_required`, `collection`) instead of the request: no URL, method, host or path |
| `approval_granted` | iam / change | A person approved. Details: `via` (`api`, `ui` or `link`: the page behind a notification link), `approver` (the name of the approver whose one-time code was accepted, for `api` and `link`; the account signed in to the UI, for `ui`: the vault account's email after a Vaultwarden sign-in, otherwise the username followed by how it signed in, `name (kv)` or `name (local)`, so that a KV account and a local account of the same name are told apart), `approval_id`, `grant_id`, `minutes` (the length chosen), `max_minutes` (the most it could have been; `max_minutes_credential` names the credential that set it), `grant_expires_at`, `host`. A request that needs approval for every use (a cap of `0`) is approved for one request: `approval_granted` has `kind` `forward`, `one_shot` true, `max_minutes` 0 and no grant. A decision on an approval that was not pending is a `failure` (reason `invalid_request`, status `409`). A code that was not accepted is a `failure` too, with the `approval_id` and the `approver` name as given (only if it can be an approver's name; otherwise `invalid`), never a code or a secret: reason `two_factor_failed` and status `403` (`approver_code_invalid`), or reason `login_locked_out` and status `429` (`approver_locked`) while the lockout holds. A code for an approver that is locked already is the first kind (`403`, `approver_code_invalid`: the caller is told what it is told for a wrong code) with `details.approver_state` `locked`: the code was not checked. Every such refusal is an event, so a lock shows in the log of refusals even if the `approver_locked` event was lost. A request without a code is a `request_rejected` event |
| `approver_locked` | iam / change | An approver was locked: the tenth wrong code within 30 days was sent for it, over the admin API or the page behind a notification link (right codes in between do not reset the count). From then on it refuses every code, a right one included, until a signed-in admin resets the lock in the admin UI, `ferrowarden approver unlock NAME` is run in the container, or it is removed and enrolled again. Written once, at the moment of the lock, with outcome `success` (the lock took effect) and status `403`. Details: `approver` (the name), `failed_codes` (10), `window_days` (30). Written again, with `found_at_startup` `true` and no status, once for each approver that is locked when Ferrowarden starts (a lock survives a restart; this makes it visible if the first event was lost). Never a code. The caller of the tenth code gets the answer for a wrong code: nothing in the response tells that the approver is locked. Worth an alert: someone guessed ten times, or a person mistyped ten times in a month ([read-write-credentials.md](read-write-credentials.md#approvers-and-their-codes)) |
| `approver_unlocked` | iam / change | A signed-in admin reset an approver's lock on the Approvers page: the lock and the record of wrong codes are cleared, so the approver has its ten again. Details: `approver` (the name), `by` (the signed-in account, written as for `approval_granted`), `via` `ui`, `was_locked` (false when the reset cleared a count short of the lock). Never a code or a secret. `ferrowarden approver unlock` inside the container is not an event of the server (it is a separate process), like enrolling and removing there. There is no admin API for it |
| `approver_enrol`, `approver_remove` | iam / creation, deletion | An approver was enrolled or removed on the admin UI's Approvers page. Details: `approver` (the name), `by` (the signed-in account, written as for `approval_granted`), `via` `ui`. Never a secret. Enrolling or removing with `ferrowarden approver` inside the container is not an event of the server (it is a separate process): it changes the approver file, which is in the data volume |
| `ssh_target_create`, `ssh_target_change`, `ssh_target_delete` | iam / creation, change, deletion | An [SSH target](api-reference.md#ssh-targets) was made, changed or removed with `POST`, `PATCH` or `DELETE /v1/admin/ssh/targets`: one event for each change, and one for each refused attempt that got as far as the store (a failure, with the reason: `invalid_request` for a target the rules refuse, `ssh_target_conflict` for a name or a host and user that is taken and for a target of the configuration file, `ssh_target_not_found`, `ssh_target_changed` for a `base` that is not the target's version). A body that cannot be parsed, a `PATCH` that changes nothing (`{}`, or `base` alone) and a `DELETE` with a query other than `base` are refused before that and recorded as `request_rejected`, not as a target event. Details: `by` (who made it: `admin_api` for the admin API), `via` `api`, `target` (the name, or `invalid` when the name given is not one a target can have), and on success `effective_profile` (for a creation and a change, not a deletion) and the target's `host`, `port`, `user`, `key` (the vault item's name), `host_keys` and `profile` as `after` (for a creation), `before` (for a deletion) or both (for a change, with `changed`, the list of the fields that differ: `host`, `port`, `user`, `key`, `host_keys`, `profile`, `rules`, `protected_paths`, `write_paths`, `profiles`). The target also has its `write_paths` (each `path` and, when it has one, `group`), its `rules` (each `allow`, `kind`, `stdin` and, when it has one, `profile`), its `protected_paths` and its `profiles` (each profile's `env`, `cwd` and `pin_env`), **as the operator wrote them, in full**: a profile's variable names and values are policy, literal text or `{{vault:...}}` placeholders (an item's name, never its value), recorded as rules are ([security.md](security.md#25-ssh-command-rules-profiles-and-the-approval-decision-v050-in-progress)); a literal secret typed into a profile would be in every one of these events, so secrets go in `env` as placeholders. It also has its `version` (what an `ssh_exec` event names as `target_version`). **`host_keys` are SHA-256 fingerprints (`SHA256:...`), never the keys.** The event is written after the change has been committed, by the same task that committed it, so a request that is cancelled in between (the client went away) still leaves its event; like every event it is best-effort (see [Delivery guarantees](#delivery-guarantees)): a process that stops between the two leaves the change without its event, so the targets themselves, not the event log, are the record of what exists. Listing targets is not an event. Targets in `[[ssh.targets]]` are the configuration file's and make no event. A command that ran is an `ssh_exec` event |
| `ssh_target_loaded` | iam / info | At start, one for each target of the configuration file (`[[ssh.targets]]`), which never passes through the admin API and so has no create or change event: details `by` `config`, `target`, `effective_profile` and `after`, the same shape as in a change event (host, port, user, key item, host key fingerprints, profile, `rules`, `protected_paths`, `profiles`, `version`). It puts the policy of those targets in the audit stream at every start, so the `target_version` of an `ssh_exec` event can be matched with the policy that decided even after the file has changed. A target's policy is held to the same size limit as one the API makes, so this event fits one syslog datagram too |
| `ssh_exec` | process / access (+ `denied` when refused by a rule or the policy) | A request to [`POST /v1/ssh/exec`](api-reference.md#post-v1sshexec) that got past authentication and had a body that could be read (a body that cannot be parsed, or that has an unknown or duplicate member, is a `request_rejected` event and no `ssh_exec` event, exactly as for `POST /v1/forward`: there is no command to describe): one event for each, a run or a refusal. A command a rule allows goes through the approval gate first (a request that needs a person's approval is `approval_pending`, `approval_denied` or `approval_limit_reached`, status 403 or 429; `ssh_target_changed`, status 409, for a request that entered the gate for a version of the target that is not the target's now: if the gate sees that on entry no approval is opened and nobody is asked; if the target changed or was deleted while the request was held, the approval it had opened (its `approval_requested` is already written) is cleared and recorded as `approval_expired` with the cause `ssh_target_change` or `ssh_target_delete`, and the prompt that went out can no longer be approved. A request that passed the gate, or needed none, is checked against the target once more before anything is fetched, and gets `ssh_target_changed` too if it changed. `key_changed`, status 409, when the agent key was revoked or its policy changed after the request authenticated and before it opened or used an approval, in which case, when the gate refuses on entry, nothing was opened, counted or asked, and when the change is found after an approval was given (a held request woken by the decision), the prompt and the decision did happen, and nothing ran and the approval was not used by this request), and one that passed the gate, or needed none, is run (status 200 when the command ran, whatever its exit code, and an event with `outcome` success; `ssh_failed`, status 502, or `ssh_refused`, status 403, 409 or 502, when it could not be made or the wrapper ran nothing; a one-shot approval it used is spent in every case, a timed grant is not and covers later matching requests), a write rule on a target whose SSH key is a read key with `ssh_rule_needs_write_key` (status 409; nobody is asked), a command the rules refuse with `protected_container` (the container gate), `ssh_command_forbidden`, `ssh_path_protected` or `ssh_no_rule` (status 403, recorded as denials), or an earlier check refuses it (`invalid_request`, `ssh_target_not_found`, `credential_out_of_scope`). `ferrowarden.credentials` lists the credential names the request names: the target's SSH key item (once the target is found), then the placeholders of `stdin` as written (`name`, `name:username`, ...), then, once a rule matched, those of the `env` of the rule's profile (item names, never values). On a refusal that comes earlier the list is incomplete: an unknown target records none of these names, and a target whose key item the agent key may not use records that key item but not the names in `stdin`, so the list is not every credential the request asked for. Details: `target` (the name, or `invalid` when what was sent is not a name a target can have), `args` (how many arguments followed the program: a number, so `argv` with only the program is `0`). **No text of `argv` is recorded: not the arguments, and not the program (`argv[0]`) either.** A `{{vault:...}}` placeholder there is refused, but a secret an agent typed literally (a bare password, a program name that is one, or a token split across two arguments) is not something Ferrowarden can recognise, so no scrubbing could keep it out of the event. That is why no text of `argv` is recorded: if it were, even a refused request would put such a secret in the log. When a rule matched (whatever the answer: a request that passed the gate or needed none has no reason when it ran and `ssh_failed` or `ssh_refused` when it did not, and the reason is `approval_pending`, `approval_denied`, `approval_limit_reached` or `ssh_target_changed` for one the gate stopped, with the same fields), the event also has `rule_index` (the rule's place in the target's list, from 0), `rule_program` (the program as the rule names it, its first word) `rule_kind` (`read` or `write`) and, when the rule names one, `profile` (the profile's name; never its variables, values or `cwd`): operator text, never the agent's. For a matched request whose credentials were then looked up (the profile's against the key's policy, all of them in the credential map: a refusal at either records no decision), the event also has the approval decision, which the gate acts on (a request that needs approval is held before anything runs): `approval_required` (a bool: the request would be held for a person's approval), `write_rule` (a bool: the rule is a write, which is held whatever its credentials) and `approval` (a list of the credentials that need approval, each `{ "credential": ITEM, "reasons": [...] }` with `vault_field` and/or `key_policy`, as in an approval request; names and fixed codes only). The list is bounded twice: at most 64 entries, sorted by item name, each name cut to 128 characters, as `ferrowarden.credentials` is; and to what is left of one UDP datagram (65,507 bytes) once the rest of the event and the syslog header are counted, since 64 long names can pass that on their own. Entries are listed in order until the next would not fit; when any are left out, `approval_omitted` is how many. So the event fits one syslog datagram however many items `stdin` names, and however long their names are. `approval_required` and `write_rule` are of every credential, listed or not. A read rule on a write target is held through its key item's `vault_field`. Once the target is found, `target_version` is the version of the target the request was checked against (as in the API, `sha384:` and hex), so which policy decided can be told even if the target changes afterwards: it matches the `version` in the `before`/`after` of that target's change events. The rest of the rule's text is not recorded, since a configured rule may hold a literal argument; the rule itself is in the target, and in the change event of a target the admin API changed. A refusal by the rules has none of the three. When the matched rule has `bind_file`, the request is bound to the latest recorded plan of that file and the event also has `bind_file_sha384` (the SHA-384 of that plan in lower-case hex, 96 characters: the file the approval covers), never the plan's output or its path; a request refused as `ssh_no_plan` has none. Agents pass secrets as `{{vault:...}}` placeholders in `stdin`, never in `argv`. `timeout_secs` (once it has been checked). When a command runs, the event also carries `exit_code` or `signal`, `timed_out`, `ended_cleanly`, `truncated`, `withheld`, `bytes_in` (what was sent to the wrapper), `bytes_out` (the output received, before scrubbing), and the SSH key exchange (`ssh_kex`, `ssh_post_quantum`); the approval attribution (`approval_id`, `grant_id`, `approver`, `via`) comes with the approval of a run. When the gate ran, the event also has `approval_result` (what the gate decided: `pending`, `denied` or `limit_reached` for a refusal, `granted_by_grant`, `approved_while_waiting` or `one_shot` for a request that passed; absent when no approval was needed, and when the gate stopped the request because the target changed) and `approval_shape` (`one_shot` or `grant`), and, once a request was approved, the same attribution fields: `approval_id`, `grant_id` (a grant), `approver` and `via` for one decision, or, when several grants cover the request's credentials, `approvals` instead (see [Who approved an action](#who-approved-an-action)); `approval` stays the credential list. The attribution is written before the `approval` list is sized, and the list gives way to it, so the event still fits one datagram. Never the argv, which is shown only to the approver, behind authentication. **Never `stdin`, environment values or output.** A run that went through the gate and whose written credentials were all looked up also has `written_scrubbed` (how many recorded credential names, each an item or an item and its field, so `item` and `item:username` count as two, had their current values added to what the output is scrubbed of; not how many were found in the output) and, when some recorded credential's item is gone from the credential map and was skipped, `written_skipped` (how many distinct items); a run refused by that lookup has neither (numbers only: [api-reference.md](api-reference.md#post-v1sshexec)). `http.response.status_code` is the status the agent got |
| `ssh_write_file` | process (the category of `ssh_exec`) | A request to [`POST /v1/ssh/write-file`](api-reference.md#post-v1sshwrite-file) that got past authentication and had a body that could be read (an unparseable body, an unknown or missing member is a `request_rejected` event): one event for each, a write or a refusal, with the status the agent got. Details: `target` (the name, or `invalid`), `target_version` once the target is found, `path` (cut to what fits one datagram), `mode` (`0600` or `0640`), `group` when there is one, `template_bytes` (the size of the template as sent, placeholders unreplaced; no digest of it: with no placeholder it is the file), the approval fields of an `ssh_exec` event (`approval_required`, `write_rule` true, `approval`, `approval_result`, `approval_shape` `one_shot`, `approval_id`, `approver`, `via`), and, when the host answered with a refusal, `installer_reason` (one of the installer's own fixed reasons, or `unknown`). A write the host confirmed also has `size` (the bytes written), `ssh_kex` and `ssh_post_quantum`. `ferrowarden.credentials` lists the target's key item and the placeholders of the content. Reasons: `ssh_write_unavailable`, `ssh_write_not_allowed`, `ssh_write_needs_write_key`, `ssh_write_limit`, `ssh_write_refused`, `ssh_write_unknown`, and the gate's and the earlier checks' as for `ssh_exec`. **Never the content, a value, or a hash of the content** (it would let someone test a guess at a value). The `approval_requested` event of such an approval has `write_file` true and, as for a command, never the path, the template or a value |
| `approval_denied` | iam / denied | A person denied (no code is needed to deny; from the admin API the approver is `admin_api`, from the link's page `notification_link`). Details: `via`, `approver`, `approval_id`, `host`. A retry that is then refused at once is a `forward` event with reason `approval_denied`, not another `approval_denied` |
| `approval_expired` | iam / end | An open approval ended without a decision, **or an approved one-shot that no request used was cleared** (an `ssh_exec` command, create, rotate, card use or every-use forward that was approved and not used yet, removed by a target change or deletion, a key revoke or policy change, or a vault lock: the same event, so every approval can be followed to its end, and the `approval_id` tells which). Details: `approval_id`, `host`, and `cause`: `timeout` (the sweep, after `approval.pending_ttl_secs`), `key_revoke`, `key_policy_change`, `vault_lock`, `ssh_target_change` or `ssh_target_delete` (the last two: an `ssh_exec` approval whose [SSH target](api-reference.md#ssh-targets) was changed or deleted) |
| `grant_revoked` | iam / deletion | A grant ended early: a person revoked it (`approver`, `via`) or it was cleared (`cause`: `key_revoke`, `key_policy_change`, `vault_lock`, `ssh_target_change` or `ssh_target_delete`). Details: `grant_id`, `approval_id`, `host`. `ferrowarden.credentials` lists the item names |
| `grant_expired` | iam / end | The sweep removed a grant whose minutes ran out. Details: `grant_id`, `approval_id`. No request, so no `source.ip` |
| `notify_test` | configuration / info | An operator sent a test [notification](notifications.md) (`POST /v1/admin/notify/test`, or the button on the admin UI status page). Details: `via` (`api` or `ui`), `senders` (how many were enabled), `failed` (how many did not accept it). `event.outcome` is `failure`, reason `upstream_error`, when any sender failed. A second test within 10 seconds is a `rate_limited` event with limiter `notify_test`. Never a URL, a path or a token |

### Captured sessions

The four `session_*` actions record what happens to a [captured session](sessions.md) by its **name**. No event field can hold the value: it never leaves the session store. A login that captures a token produces, in order, one `session_capture` per entry and the `forward` event; a later request that uses it produces a `session_use` and a `forward` event with `ferrowarden.sessions`. A request refused because a session is unknown or bound to another origin has a `session_use` with `outcome` `failure` and the same reason as its `forward` event.

None of these actions notifies by default. A `forward` failed with `session_host_not_allowed` is a `blocked` [notification](notifications.md), as `credential_host_not_allowed` is.

### Approvals

The six `approval_*` and `grant_*` actions record what happens to a [human approval](approvals.md). Each of them (except the grant ones) carries `details.kind`: `forward`, `create`, `rotate`, `card_use` or `ssh_exec`. An `ssh_exec` approval ([approvals.md](approvals.md#ssh-commands)) is a command on an SSH target: `approval_requested` has `target`, `rule_index`, `rule_program`, `write_rule`, `one_shot`, `profile` and `reasons` instead of a request to an origin, **never the command's argv**, the rule's text, the target's host or its user; `host` in `approval_granted` (a grant's, and a one-shot approved through the admin API, the UI or the link), `approval_denied`, `approval_expired`, `grant_revoked` and `grant_expired` is the target's name; `approval_requested` has `target` instead and no `host`, and an `approval_granted` that failed (a wrong code, an approval that was not pending) has neither. When the target is changed or deleted, the open approvals, the grants and the approved commands not yet used **of the version it no longer has** are removed, each recorded with the cause `ssh_target_change` or `ssh_target_delete`: `approval_expired` for an open or an approved-unused approval, `grant_revoked` for a grant. A one-shot (a write rule, or a credential that needs approval and whose cap is `0`) has no `grant_id` or `minutes`, like a card use; any other `ssh_exec` approval makes a grant like a forward's. A `card_use` approval (one request that uses a payment card, [approvals.md](approvals.md#cards-every-use)) has a `card_use` object in `approval_requested` (the card names and the names of the values used, `also_uses`, never a value), `host` and `path`, and the `forward` event has `approval` `card_use` once it got through and `card_use: true` on every forward that reached the card gate. A create, rotate or card-use approval never produces a grant: `approval_granted` for it has no `grant_id` or `minutes`. A request that needs one produces, in order: `approval_requested` (once per new approval), then the decision (`approval_granted` or `approval_denied`, or `approval_expired` when nobody decides) and the `forward` event with `details.approval`. None of them can carry a value: no value has been read when they are written. `approval_requested` is the one that notifies, in the `approval` category; the rest do not notify by default.

### Who approved an action

An action that got through the approval gate because a person decided names that decision in its own event, so you do not have to match it to an `approval_granted` event by key, credential and time. These are the events:

- `forward`, when `details.approval` is `granted_by_grant`, `approved_while_waiting`, `one_shot` or `card_use`. A request that was refused at the gate (`pending`, `denied`, `limit_reached`) names none. A request that got through and then failed (the target could not be reached) still names the decision.
- `ssh_exec`, when `details.approval_result` is `granted_by_grant`, `approved_while_waiting` or `one_shot` (the event's `details.approval` is the list of credentials that need approval, so the gate's result is in `approval_result`; `approval_shape` is `one_shot` or `grant`). A request stopped at the gate (`pending`, `denied`, `limit_reached`) names none. A request that passed the gate is run: a one-shot approval is used up by it, whatever the run then does, while a timed grant stays live for later matching requests. When several grants cover the request's credentials (a grant for each of two held credentials, say), the event has no top-level `approval_id`, `grant_id`, `approver` or `via`: it has `approvals`, a list of `{ "approval_id", "grant_id", "approver", "via" }`, one for each decision, in a fixed order, and so does a `forward`. For `ssh_exec` the list is bounded: it takes at most half of what is left of one UDP datagram once the rest of the event is counted, lists the first decisions that fit, and `approvals_omitted` is how many it left out (absent when none was).
- `credential_create` and `credential_rotate_start`, once the approval was used. A create or a start that failed after that (the vault write failed) still names it. A commit and an abort need no approval and name none (an operator's abort has its own `approver` and `via`, which are the operator's, not an approval's).

They carry the fields of `approval_granted` under the same names:

| Detail | Value |
| --- | --- |
| `approval_id` | The approval that was decided |
| `grant_id` | The grant that approval made. Absent for an approval of one operation: a create, a rotation start, a card use, and a forward that needs approval for every use (`one_shot`). Those make no grant |
| `approver` | The approver, as `approval_granted` records it |
| `via` | `api`, `ui` or `link`: the door the decision came through |

The values are those of the decision as it was made, kept with the grant or the approved operation and copied into the event when the action used it. Revoking or ending the grant afterwards does not change events already written. A request through a [session](sessions.md) whose source credential needs approval is held to the source's approval, so it names that decision, with its grant when the decision made one (a source that needs approval for every use makes none).

A forward can need several credentials, and each can be covered by a different grant (one approved earlier, another while the request waited). The request then names every decision: the four fields are not set on the event, and `details.approvals` lists one object per decision with the same fields (`grant_id` left out when there is none). A grant that covers several of the credentials is listed once.

No code, link token or secret is part of these fields. They are event details only: the [metrics](metrics.md) do not use them as labels, and the notifier does not read them.

### The `via` detail

The key and audit events (`key_create`, `key_list`, `key_revoke`, `key_policy_change`, `policy_preview`, `audit_read`) carry `ferrowarden.details.via`: `"api"` when the request came through the JSON admin API, `"ui"` when the operator used the [admin UI](admin-ui.md). Both paths run the same code, so the rest of the event is identical. The [SSH target](api-reference.md#ssh-targets) events carry it too; the admin UI does not manage targets yet, so today it is always `api`. `audit_read` also has `details.filtered: true` when the UI filtered the list. Tokens are never part of any event.

### A save that is not confirmed

A change to a store is saved by renaming a new file into place and then syncing the directory. When only that last sync fails, the change is in effect but a power failure may bring the previous version back. The change's event is still a success, and carries `details.durability: "uncertain"`. The detail is **absent** when the save is confirmed, so its presence is the signal. It is on `key_create`, `key_policy_change` and `key_revoke`, on `ssh_target_create`, `ssh_target_change` and `ssh_target_delete`, and on `approver_enrol`, `approver_remove` and `approver_unlocked` (the [admin UI](admin-ui.md)'s Approvers page); the admin API answers of the key and target events say the same (`"durability": "uncertain"`, [api-reference.md](api-reference.md#admin-endpoints)). Every such save is also counted in `ferrowarden_store_sync_failures_total{store}` and the store is listed in `stores_unconfirmed` of `GET /v1/admin/status` until a later save of it is confirmed. What to do: [operations.md](operations.md#a-save-that-is-not-confirmed-on-disk).

Authentication happens **before** the request body is looked at. A caller without a valid key therefore gets `401` and an `agent_auth` / `admin_auth` event, never a parse error or a `request_rejected` event.

### Rate limiting is aggregated

A flood of `429`s must not flood the event stream. For each client IP and limiter, Ferrowarden emits at most one `rate_limited` event per 60 seconds. `details.suppressed` is the number of `429`s since the previous event for that IP (0 for the first). The table behind this is bounded (20,000 addresses) and pruned at most every 5 seconds; the `429`s of an address that was pruned before its next event, or that could not be tracked because the table was full, are never lost: they appear as `details.suppressed_other_clients` in the next `rate_limited` event. The `429` responses themselves are not affected.

### Examples

A successful forward:

```json
{"@timestamp":"2026-11-21T16:09:25.075Z","message":"forward succeeded","event":{"kind":"event","dataset":"ferrowarden.security","action":"forward","category":["web"],"type":["access"],"outcome":"success","duration":21662683},"source":{"ip":"172.18.0.1"},"http":{"request":{"method":"GET"},"response":{"status_code":200}},"url":{"original":"http://mock-api:7777/mock-api/api/audited","domain":"mock-api"},"service":{"name":"ferrowarden","version":"0.3.0"},"ferrowarden":{"schema_version":1,"request_id":"01a1fede-9f3e-76eb-985e-c6beffe1e906","key":{"id":"a35c6bd3-1a1e-48ea-8e90-ebc0718399c4","name":"integration-test"},"credentials":["grafana_service_account"]}}
```

A failed agent authentication (the presented key is never logged, not even a prefix):

```json
{"@timestamp":"2026-11-21T16:09:24.110Z","message":"agent authentication blocked: no agent key presented","event":{"kind":"event","dataset":"ferrowarden.security","action":"agent_auth","category":["authentication"],"type":["start"],"outcome":"failure","reason":"missing_key"},"source":{"ip":"172.18.0.1"},"http":{"response":{"status_code":401}},"service":{"name":"ferrowarden","version":"0.3.0"},"ferrowarden":{"schema_version":1,"request_id":"01a1fede-9b8e-7625-aec4-0a429b12598a","details":{"endpoint":"/v1/credentials"}}}
```

`details.endpoint` is the route template (`/v1/forward`, `/v1/admin/keys/{id}`), not the raw path: it never contains the `api_prefix` or an id from the URL.

An authenticated request with a bad body:

```json
{"@timestamp":"2026-11-21T16:09:33.259Z","message":"request blocked: invalid JSON body","event":{"kind":"event","dataset":"ferrowarden.security","action":"request_rejected","category":["web"],"type":["denied"],"outcome":"failure","reason":"invalid_json"},"source":{"ip":"172.18.0.1"},"http":{"response":{"status_code":400}},"service":{"name":"ferrowarden","version":"0.3.0"},"ferrowarden":{"schema_version":1,"request_id":"01a1fede-bf4b-77a0-ae8d-a73ed5b694e9","key":{"id":"a35c6bd3-1a1e-48ea-8e90-ebc0718399c4","name":"integration-test"},"details":{"endpoint":"/v1/forward","error":"Invalid JSON: duplicate key \"k\" (line 1, column 105)"}}}
```

A key creation (id and name only; never the token or its hash):

```json
{"@timestamp":"2026-11-21T16:09:23.487Z","message":"agent key created","event":{"kind":"event","dataset":"ferrowarden.security","action":"key_create","category":["iam"],"type":["creation"],"outcome":"success"},"source":{"ip":"172.18.0.1"},"http":{"response":{"status_code":201}},"service":{"name":"ferrowarden","version":"0.3.0"},"ferrowarden":{"schema_version":1,"request_id":"01a1fede-991d-7505-b535-ee18d0f043d7","details":{"key_id":"0dcc9fd5-eba6-4290-9887-8fe440e0e17b","key_name":"lifecycle-test-key"}}}
```

The startup event (shown formatted):

```json
{
  "@timestamp": "2026-11-21T16:08:26.697Z",
  "message": "ferrowarden started",
  "event": { "kind": "event", "dataset": "ferrowarden.security", "action": "startup",
             "category": ["configuration"], "type": ["start"], "outcome": "success" },
  "service": { "name": "ferrowarden", "version": "0.3.0" },
  "ferrowarden": {
    "schema_version": 1,
    "details": {
      "version": "0.3.0", "tls_enabled": false, "unlock_mode": "file",
      "enforce_credential_hosts": true, "allow_private_targets": false,
      "allowed_targets": 1, "trusted_proxies": 0, "api_prefix_set": false,
      "agent_key_count": 3, "sinks": ["stdout", "file"]
    }
  }
}
```

---

## Reason codes

`event.reason` is always one of these. New codes are added to the list over time; existing ones are not renamed or repurposed within a schema version.

| Reason | Typical HTTP status | Meaning |
|---|---|---|
| `missing_key` | 401 | No `X-Agent-Key` header |
| `invalid_key` | 401 | Unknown agent key |
| `missing_admin_key` | 401 | No admin key presented |
| `invalid_admin_key` | 401 | Wrong admin key |
| `rate_limited` | 429 | Client exceeded the rate limit |
| `invalid_json` | 400 | Body is not valid, strict JSON |
| `invalid_request` | 400 | Valid JSON or query that is not acceptable (unknown field or parameter, bad value) |
| `target_blocked` | 403 | The outbound target policy refused the destination |
| `invalid_target_url` | 400 | URL cannot be parsed, or a substituted value tried to change the scheme, host, port or path |
| `forbidden_header` | 400 | A header of the forwarded request is `X-Agent-Key` or `X-Admin-Key`, or its value carries the calling key or the admin key, or it is named `Host`, `X-Forwarded-Host`, `Forwarded`, `X-Original-URL` or `X-Rewrite-URL` (nothing was sent) |
| `credential_host_not_allowed` | 403 | A credential is not bound to the target host |
| `credential_exists` | 409 | A request to create a credential named a vault item that already exists |
| `managed_collection_unavailable` | 503 | The managed collection cannot be written to (missing, "View only", "Hide passwords", ambiguous name, no organisation key) |
| `credential_create_disabled` | 403 | `vault.managed.collection` is not set |
| `credential_create_out_of_scope` | 403 | The agent key has no `create` pattern for that name |
| `vault_write_failed` | 502 | Vaultwarden refused the credentials before anything was written, or the write was never sent: nothing was created or changed |
| `vault_write_unknown` | 502 | The write timed out, the connection was lost, the server failed or answered with an unrecognised error: it may have been applied |
| `credential_create_unfinished` | 502 | KV backend only: a create wrote the data and could not write the binding (or the outcome of either write is not known). The secret may exist, **possibly without its binding**; a person must look at it, then finish it (the approval setting first if asked for, then `ferrowarden_uris`) or delete its metadata, before the name can be created again |
| `rotation_mismatch` | 409 | A commit or an abort named a rotation that is not the pending one; nothing was written |
| `credential_rotate_out_of_scope` | 403 | The agent key has no `rotate` pattern for that name |
| `credential_not_managed` | 403 | A rotation named an item that is not in the managed collection (or does not exist, or is outside the key's `credentials` scope: one answer for all three) |
| `credential_not_rotatable` | 422 | The item is not a login with a password, or has master password re-prompt on |
| `rotation_in_progress` | 409 | A rotation of the item is already pending |
| `no_rotation_pending` | 409 | A commit or abort with no rotation pending |
| `vault_conflict` | 409 | The item was changed in the vault by someone else (or needs a person to fix it); nothing was overwritten |
| `credential_changed` | 409 | A credential's approval setting (either backend) or host binding (KV backend) changed in the vault after the request was checked, seen when its value was read; nothing was sent or run, and Ferrowarden refreshes at once: send the request again. A forward or an SSH command |
| `policy_changed` | 409 | A key policy save named the policy it was based on (the admin UI always does, the API with `base`) and the stored policy is no longer that one; nothing was saved |
| `ssh_target_not_found` | 404 | No SSH target has that name (`PATCH` or `DELETE`, or a `POST /v1/ssh/exec` that names it) |
| `ssh_target_disabled` | 409 | `POST /v1/ssh/exec`: the target's policy holds a rule or a profile variable that a fixed list of this version refuses (the target was loaded disabled, after an upgrade added to a list), so nothing may run on it. Checked right after the target is found, before the key's policy, the container gate and the rules: no approval is opened or used and no credential is read, and the event has no rule, decision or `target_version`. Not a denial and not notified: it is the operator's to fix (the start logged it, `GET /v1/admin/status` lists `ssh_targets_disabled`). Nothing was run or sent. The `ssh_target_loaded` event of a configured target that is disabled has `disabled: true` and `disabled_reason` (the sentence, cut to the length of an event's text). |
| `ssh_target_changed` | 409 | An SSH target change or deletion named the `version` it was based on (`base`), and the target is no longer that version: it was changed, or deleted and made again under the same name. Nothing was changed. Also `POST /v1/ssh/exec`, the `reason` of an `ssh_exec` event: the target was changed or deleted while a request that needed approval was being checked or held; send the request again. Two cases: when the gate sees the change as the request reaches it, no approval is opened; when the change comes while the request is held, the approval it already opened (and announced with `approval_requested`) is cleared and recorded as `approval_expired`. A request woken by an approval that the change removed before it could use it gets the same answer: the prompt and the decision did happen, and what is guaranteed is that the approval was not used by this request and nothing ran. Either way the request is not let through. A request that needs no approval is checked against the target once more before anything is fetched, and gets the same answer |
| `key_changed` | 409 | The agent key was revoked, or its policy was changed, after the request authenticated and before it opened or used an approval (any approval kind: forward, create, rotate, card use, SSH). Two cases: when the gate refuses on entry, nothing was opened, counted or asked, and nothing ran; when the change is found after an approval was given (a held request woken by the decision), the prompt went out and the decision was made, and what is guaranteed is that nothing ran and that the approval was not used by this request. A request still held on an approval nobody had decided when the key changed or the vault locked is answered the same (`key_changed`, `ssh_target_changed` when its SSH target changed, or `503` `{"error":"Vault is locked"}` with no `code` for a locked vault): its approval was removed, so the answer carries no `approval_id`. Send the request again (a revoked key then fails to authenticate). A vault locked in the same window is `503` with `{"error":"Vault is locked"}` and no `code` (the event's reason is `vault_locked`), with the same two cases. An SSH target that is being changed through the admin API is refused as `ssh_target_changed` at every version until the change is settled |
| `ssh_target_conflict` | 409 | An SSH target of that name, or with that host and user, exists already; or the target is defined in the configuration file (`[[ssh.targets]]`) and the admin API cannot change or delete it. The answer's `code` tells the two apart: `ssh_target_conflict` and `ssh_target_read_only` |
| `protected_container` | 403 | `POST /v1/ssh/exec`: the command would get inside Ferrowarden, the vault or a container of their deployment, or reach their data (`exec`, `attach`, `cp`, `export`, `commit` or `debug` on one, `run` or `create` sharing their volumes or namespaces, `nsenter -t`), or is a container runtime command line the gate cannot read with certainty. Checked before every rule, so no rule or approval passes it, and it never opens an approval ([security.md](security.md#25-ssh-command-rules-profiles-and-the-approval-decision-v050-in-progress)). Nothing was run or sent. Recorded as a denial; no text of the command and no rule is in the event; notified in the `blocked` category. (The wrapper's own `protected_container` refusal, #98, is `ssh_refused` with the `reason` member.) |
| `ssh_command_forbidden` | 403 | `POST /v1/ssh/exec`: the command is one of the forms Ferrowarden never allows, whatever the rules say (a shell with `-c`, `sudo`, a program that runs another program, `find -exec`, `kubectl exec`, `git -c`, ... [security.md](security.md#25-ssh-command-rules-v050-in-progress)). Nothing was run or sent. Recorded as a denial; no text of the command is in it |
| `ssh_path_protected` | 403 | `POST /v1/ssh/exec`: an argument names a path that the target protects (`protected_paths`). Recorded as a denial |
| `ssh_no_rule` | 403 | `POST /v1/ssh/exec`: no rule of the target allows the command (a target allows nothing until a rule does). Recorded as a denial |
| `ssh_no_plan` | 409 | `POST /v1/ssh/exec`: the rule that matched has `bind_file` and no plan of that file is recorded for the target's host and port (none was made, Ferrowarden restarted, or the target that made it was changed or deleted since). Nobody is asked; not a denial and not notified |
| `ssh_rule_needs_write_key` | 409 | `POST /v1/ssh/exec`: the rule that matched is a write rule, and the target's SSH key is a read key. Nobody is asked and nothing is fetched or sent; not a denial and not notified. The event names the rule |
| `ssh_refused` | 403, 409 or 502 | The wrapper on the target ran nothing (`ferrowarden-exec` answered `refused`): `target_busy` and `unsettled` are 409, `protected_container` and `uid0` 403, anything else 502 |
| `ssh_failed` | 502 | A run could not be made or finished: no connection, a host key that is not pinned, a key the server declined, an answer that is not the protocol, or a key the vault cannot give |
| `credential_out_of_scope` | 403 | A placeholder names a credential the agent key's policy does not allow. Identical whether or not the credential exists. `ferrowarden.credentials` lists the placeholders the agent sent |
| `method_not_allowed` | 403 | The request method is not in the agent key's `methods` |
| `reprompt_required` | 403 | The vault item has master password re-prompt enabled |
| `unknown_credential` | 422 / 404 | A placeholder names a credential or field that does not exist |
| `ambiguous_credential` | 409 | More than one vault item has that name |
| `ambiguous_field` | 409 | More than one field on the item has that name |
| `malformed_placeholder` | 422 | A `{{vault:...}}` or `{{session:...}}` placeholder does not parse |
| `unknown_session` | 422 | A `{{session:NAME}}` names a session that is absent, expired or another agent key's (the answer is the same for all three) |
| `session_host_not_allowed` | 403 | A session was captured from another origin than the target |
| `sessions_disabled` | 400 | `capture` or `{{session:...}}` while `sessions.enabled` is `false` |
| `capture_failed` | n/a | A `session_capture` event whose status is not `captured`; the status is in `details.status` |
| `approval_pending` | 403 | A credential needs [approval](approvals.md) and nobody has decided yet (the request was held, then answered). The answer's `code` and the `approval_id` are the same text |
| `approval_denied` | 403 | A person denied the approval, now or in the last `approval.pending_ttl_secs` |
| `approval_limit_reached` | 429 | The key has too many open approvals or new prompts this hour |
| `vault_locked` | 503 | The vault is locked. The response is `{"error":"Vault is locked"}` with no `code` (and no `approval_id`): `vault_locked` is the reason recorded in the event, not a response code |
| `shutting_down` | 503 | Ferrowarden is stopping and the request's approval is not open (an open one is answered `approval_pending` with its id). Retry once it is back; nothing was run |
| `upstream_error` | 502 | The target (or the vault) could not be reached or failed |
| `response_too_large` | 502 | The target's response exceeded `max_response_bytes` |
| `key_not_found` | 404 | Revoke, policy change or preview of an unknown key id |
| `unlock_failed` | varies | Vault unlock failed |
| `sync_failed` | n/a | Credential refresh failed |
| `internal_error` | 500 | Unexpected internal error |
| `invalid_credentials` | 401 | Admin UI: wrong master password |
| `two_factor_required` | 303 / 422 | Admin UI: the password was right and a second factor is needed (outcome `unknown`), or the account has only second factors the UI cannot complete (outcome `failure`, `422`) |
| `two_factor_failed` | 401 | Admin UI: a second-factor code was rejected |
| `second_factor_missing` | 403 | Admin UI with the KV backend: the store signed the account in without a login-MFA step and `ui.kv_require_mfa` is on; the token was revoked and no session started |
| `not_authorized` | 403 | Admin UI with the KV backend: the password (and code) were right, but the account may not `update` the sentinel path `<mount>/data/<prefix>.ferrowarden-admin`; the token was revoked; `details.account` names the account |
| `login_locked_out` | 429 | Admin UI: refused before any work because too many sign-ins failed (per IP or global), or because 16 other accounts already have a sign-in waiting for its second factor |
| `upstream_rate_limited` | 429 | Admin UI: Vaultwarden answered `429` |
| `insecure_transport` | 400 | Admin UI: the request was not over HTTPS, so the sign-in form was not served |
| `missing_metrics_token` | 401 | Metrics listener: no bearer token presented |
| `invalid_metrics_token` | 401 | Metrics listener: wrong bearer token |

---

## Sinks and configuration

All settings live in the `[events]` section of `ferrowarden.toml` or in `FERROWARDEN_EVENTS__*` environment variables (two underscores after `EVENTS`). The defaults:

```toml
[events]
stdout = true               # JSON lines on stdout
buffer_size = 1000          # events kept in memory for GET /v1/admin/audit
queue_size = 10000          # events that may wait for the sink writer
file = ""                   # path of a JSON-lines file; empty = off
file_max_bytes = 52428800   # rotate at 50 MiB
file_keep = 10              # events.jsonl.1 ... events.jsonl.10 (at most 1000)
syslog = ""                 # udp://, tcp:// or tls://host:port; empty = off
syslog_facility = "auth"
syslog_ca_file = ""         # extra CA bundle for tls://
```

| TOML key | Environment variable |
|---|---|
| `stdout` | `FERROWARDEN_EVENTS__STDOUT` |
| `buffer_size` | `FERROWARDEN_EVENTS__BUFFER_SIZE` |
| `queue_size` | `FERROWARDEN_EVENTS__QUEUE_SIZE` |
| `file` | `FERROWARDEN_EVENTS__FILE` |
| `file_max_bytes` | `FERROWARDEN_EVENTS__FILE_MAX_BYTES` |
| `file_keep` | `FERROWARDEN_EVENTS__FILE_KEEP` |
| `syslog` | `FERROWARDEN_EVENTS__SYSLOG` |
| `syslog_facility` | `FERROWARDEN_EVENTS__SYSLOG_FACILITY` |
| `syslog_ca_file` | `FERROWARDEN_EVENTS__SYSLOG_CA_FILE` |

Invalid settings (an unknown URL scheme, `file_keep = 0` or above 1000, an unknown facility) stop Ferrowarden at startup with an error; the offline commands (`keys`, `approver`, `ui-account`) do not rotate the file and still run. The file settings are checked only when `events.file` is set, and the facility only when `events.syslog` is set: a bad value of a sink that is not in use is not an error.

### stdout

On by default. Each event is one line, written with a single `write` call, so it cannot interleave with an application log line. Docker's logging driver (and Loki/Alloy/Promtail on top of it) sees both; filter on `event.dataset == "ferrowarden.security"` to select events.

### File

Appends JSON lines to `file`, creating the directory and the file (mode `0640` on Unix) if needed. When a write would take the file past `file_max_bytes`, the file is rotated: `events.jsonl` becomes `events.jsonl.1`, `.1` becomes `.2`, and so on; the file beyond `file_keep` is deleted. Output is flushed after every batch of events. If a flush fails (disk full), the lines stay buffered and are written by the next successful flush; a rotation never goes ahead past lines that could not be written, and the failure is logged.

In Docker, put the file on a volume so it survives the container. The Ferrowarden user (UID 999) must be able to write to the directory. A Wazuh agent reads it with a `localfile` entry using `<log_format>json</log_format>`.

### Syslog

RFC 5424 messages: `APP-NAME` is `ferrowarden`, `MSGID` is the event action, and the message body is the event JSON. Facility is configurable (`auth`, `authpriv`, `daemon`, `local0` to `local7`, or a number 0-23). Severity follows the event: failures are `warning` (4), successes `info` (6), `events_dropped` and `internal_error` are `err` (3).

| URL scheme | Transport |
|---|---|
| `udp://host:port` | One datagram per event. A datagram holds at most 64 KiB, and many collectors accept less (RFC 5424 asks only for 2048 bytes); an event that does not fit is lost to that sink (and counted as its failure), alone: the socket is kept and the events after it are sent as usual. Ferrowarden keeps its own events small (a target's policy is limited to 24 KiB of JSON so its change event fits), but for a complete audit trail use `tcp://` or `tls://` |
| `tcp://host:port` | Octet-counting framing (RFC 6587): `<length> <message>` |
| `tls://host:port` | Same framing inside TLS (rustls). The server certificate is verified against the public web roots plus `syslog_ca_file`, and the host name must match |

TCP and TLS reconnect automatically with exponential backoff (1 s up to 60 s). Events produced while the collector is unreachable are not buffered for it; they still reach the other sinks and the ring buffer.

### In-memory ring buffer

The last `buffer_size` events are kept in memory and returned by `GET /v1/admin/audit` (newest first, `?limit=` up to the buffer size, default 100). It is lost on restart: use a sink for durable storage.

---

## Delivery guarantees

- **Logging never changes a response.** Emitting an event does not block and cannot fail a request.
- Events are queued to a single writer task (up to `queue_size`). If the queue is full, the event is **dropped for the sinks** (it is still in the ring buffer) and counted. Nothing is written on the request path, not even to stderr, which could be a full pipe: the writer task later logs a warning and emits an `events_dropped` event with the number of events lost.
- **A remote sink cannot hold up the local ones.** The syslog sink has its own bounded queue (also `queue_size`) and its own task. While it is stalled, stdout and the file keep receiving every event; the events its queue cannot take are dropped for syslog only and reported in an `events_dropped` event with `details.sink` set to `remote`.
- A sink that fails (disk full, collector down) is reported with an application log warning, at most once a minute per sink, and delivery continues to the other sinks. Every failed write or flush is also counted in `ferrowarden_event_sink_failures_total{sink}` ([metrics.md](metrics.md)), so a sink that has stopped taking events can be alerted on.
- The [push notifier](notifications.md) is not a sink: it has its own bounded queue, fed straight from `emit`, so a stalled sink cannot delay a notification and a stalled notifier cannot delay a sink. Events that do not fit in its queue are counted and reported in the next notification.
- On SIGTERM or Ctrl-C, Ferrowarden stops accepting connections, emits `shutdown` and flushes the sinks before it exits. If the flush cannot complete (a sink failed to write, or the writer did not answer in time) an error is logged saying that events may be missing; it is not reported as a clean shutdown.

---

## What is never logged

Credential values, agent tokens and their hashes, the admin key, the vault master password (and the login hash derived from it), second-factor codes, admin UI session ids and CSRF tokens, anything the vault backend said in an error response, and the `api_prefix` value never appear in an event. A failed-authentication event does not contain the presented key, not even a prefix. The `scripts/check-no-secrets.sh` gate, run in CI, greps the container logs and the event file for every seeded secret and fails the build if one shows up.

Agent-supplied data that **is** logged (URLs before substitution, key names, credential labels) comes from the agent and is treated as data: truncated and JSON-escaped. An agent that puts a real secret literally into a URL has disclosed it itself.

---

## Stability

`ferrowarden.schema_version` is `1`. Within a schema version, fields are not removed or renamed and their meaning does not change; new fields, new actions and new reason codes may be added, so parse tolerantly. A breaking change bumps `schema_version`, is announced in the [changelog](../CHANGELOG.md) under **Upgrading**, and is called out in this document.

## SIEM examples

Ready-made Loki/Alloy and Wazuh configuration (Alloy pipeline, LogQL queries, ruler alerts, Wazuh decoders and rules) is in [`examples/siem/`](../examples/siem/README.md).
