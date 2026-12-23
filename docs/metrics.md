<img src="../branding/assets/png/banners/ferrowarden-docs-header.png" width="100%" alt="">

# Prometheus metrics

This page is for operators who want to monitor Ferrowarden with Prometheus and Grafana: how to turn the metrics listener on, what it exposes and what it never does.

Ferrowarden can expose request volume, outcomes, latency, rate limiting, authentication failures and vault state to Prometheus, and ships a Grafana dashboard for them.

Metrics are **optional and off by default**. They run on **their own listener**, protected by a **bearer token** unless you say otherwise. No metric carries a credential value, a URL, a host, an IP address, a header name or a placeholder.

## Contents

- [Turn it on](#turn-it-on)
- [Authentication and TLS](#authentication-and-tls)
- [Scrape it with Prometheus](#scrape-it-with-prometheus)
- [How the numbers are made](#how-the-numbers-are-made)
- [The metrics](#the-metrics)
- [What is never a label](#what-is-never-a-label)
- [Credential names as labels (opt-in)](#credential-names-as-labels-opt-in)
- [The Grafana dashboard](#the-grafana-dashboard)
- [Useful queries](#useful-queries)

## Turn it on

Set a bind address and give the listener a token:

```toml
# ferrowarden.toml
[metrics]
bind = "0.0.0.0:9095"
```

```yaml
# docker-compose.yml, under ferrowarden
environment:
  FERROWARDEN_METRICS__BIND: "0.0.0.0:9095"
  FERROWARDEN_METRICS_TOKEN_FILE: "/run/secrets/metrics_token"
secrets:
  - metrics_token
```

```sh
# At least 16 characters, printable ASCII without spaces.
openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 40 > secrets/metrics_token
```

| Setting | Environment | Default | Meaning |
|---|---|---|---|
| `metrics.bind` | `FERROWARDEN_METRICS__BIND` | empty (off) | Address and port of the metrics listener, for example `0.0.0.0:9095`. It must not be the port of `bind_addr` or `ui.bind` |
| (none) | `FERROWARDEN_METRICS_TOKEN` or `FERROWARDEN_METRICS_TOKEN_FILE` | none | The bearer token. Setting both is an error, and so is setting either without `metrics.bind`: the start stops and names the variable, because the listener the token is for is off. The file form is the one for Docker secrets; the value is read by Ferrowarden, held in wiped memory and never put in the process environment, a log or an event. There is no config-file setting for it |
| `metrics.allow_unauthenticated` | `FERROWARDEN_METRICS__ALLOW_UNAUTHENTICATED` | `false` | Serve `/metrics` with no token on a non-loopback address. See [below](#authentication-and-tls) |
| `metrics.credential_labels` | `FERROWARDEN_METRICS__CREDENTIAL_LABELS` | `false` | Add one counter labelled with vault item names. See [the warning](#credential-names-as-labels-opt-in) |

The metrics listener serves `GET /metrics` and nothing else: every other path is `404`, every other method on `/metrics` is `405`. It is never merged into the agent API or the admin UI, and `/metrics` does not exist on their ports.

## Authentication and TLS

**A bearer token is the default.** A scrape sends `Authorization: Bearer <token>`:

- No header, another scheme, or a wrong token gets `401` with `WWW-Authenticate: Bearer`.
- The token is compared in constant time (the SHA-384 digests of both sides, so even its length is not learned) and is only kept as a digest after start.
- Each failure is counted in `ferrowarden_auth_failures_total{kind="metrics"}`, and reported as a `metrics_auth` [security event](events.md) at most **once per source address per minute**, with the number of failures suppressed since the last one (`details.suppressed`), the way `rate_limited` is. The event never holds a token, the right one or the one presented.

**Running without a token** is allowed in two cases:

- The bind address is a loopback address (`127.0.0.1:9095`, `[::1]:9095`): only that machine can reach it. Ferrowarden logs that no token is set.
- You set `metrics.allow_unauthenticated = true`. Anyone who can reach the port can then read the metrics, and Ferrowarden says so in a warning at start. Use it only on a network you control end to end.

A bind address that is **not** loopback, with no token and without `allow_unauthenticated`, is **refused at start**. Setting a token and `allow_unauthenticated` together is also refused: pick one. The `startup` event reports `metrics_enabled`, `metrics_auth` (`token` or `none`), `metrics_tls` and `metrics_credential_labels`.

**TLS.** If `tls_enabled = true` the metrics listener serves TLS with the same certificate and key as the API (`tls_cert_file`, `tls_key_file`). Point Prometheus at it with `scheme: https` and `tls_config.ca_file`. If TLS is off, the listener speaks plain HTTP and **the token crosses the network in clear text**: keep that port on an internal-only network (a Docker network that is not published, a management VLAN) and do not publish it to the internet. Ferrowarden logs a warning when a token is used without TLS.

## Scrape it with Prometheus

A scrape configuration is in [`examples/prometheus/prometheus.yml`](../examples/prometheus/prometheus.yml):

```yaml
scrape_configs:
  - job_name: ferrowarden
    scheme: http                       # https when tls_enabled = true
    # tls_config:
    #   ca_file: /etc/prometheus/ferrowarden-ca.crt
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/ferrowarden_metrics_token
    static_configs:
      - targets: ["ferrowarden:9095"]
```

`credentials_file` keeps the token out of the configuration file; Prometheus re-reads it, so rotating the token is "write the new file, restart Ferrowarden".

The scrape is OpenMetrics text (`Content-Type: application/openmetrics-text; version=1.0.0; charset=utf-8`), which Prometheus 2.x and later accept. Counters appear as `<name>_total`.

## How the numbers are made

- **Counters and histograms** are fed by the [security event stream](events.md): the metrics consumer is one more reader of it, like the [push notifier](notifications.md). `EventLog::emit` hands each event to a bounded queue (4096) with `try_send`, and one task turns events into counter and histogram updates. Emitting an event therefore never waits for metrics: a full queue drops the event from the *metrics only* and counts it in `ferrowarden_metrics_events_dropped_total`. Nothing the consumer does can delay a request, a sink or a notification.
- **Gauges** are read from the live state when you scrape: vault lock state, credential count, last sync, keys, UI sessions, captured sessions, the counters other parts of Ferrowarden keep (dropped events, notifications).
- Scrapes are served one at a time. A scrape reads in-memory state only; it makes no call to the vault or any other service.
- Series are never removed. A revoked agent key **keeps its series** (a counter that vanishes and returns looks like a reset), so the number of `key` values only grows with the number of keys you have ever used. A restart resets all counters, as Prometheus expects.

## The metrics

Every name starts with `ferrowarden_`. Types are as exposed (the counter `events` is `ferrowarden_events_total`).

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `ferrowarden_build_info` | gauge, always 1 | `version`, `vault_backend` | Version and vault backend (`native` or `kv`) |
| `ferrowarden_events_total` | counter | `action`, `outcome`, `reason` | Every [security event](events.md) by its action, outcome (`success`, `failure`, `unknown`) and reason code (empty when none) |
| `ferrowarden_forward_requests_total` | counter | `outcome`, `reason`, `key` | Forward requests. `outcome` is `success` or `failure`; `reason` is the [reason code](events.md#reason-codes) of a failure (`target_blocked`, `credential_host_not_allowed`, `unknown_credential`, `vault_locked`, `upstream_error`, ...); `key` is the agent key's **name** (empty if the request had none) |
| `ferrowarden_forward_duration_seconds` | histogram | `outcome` | Time to serve a forward, in seconds. Buckets 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30 |
| `ferrowarden_forward_response_bytes` | histogram | none | Size of the **upstream** response body of successful forwards, before scrubbing. Buckets 256 B doubling to 32 MiB. The same size is in the `forward` event as `http.response.body.bytes` |
| `ferrowarden_rate_limited_total` | counter | `limiter` | Requests answered `429`: `agent`, `admin` or `notify_test`. Counts the 429s that were folded into an event too (`suppressed`), so it lags by at most the ones not yet reported (an event per client address per minute) |
| `ferrowarden_auth_failures_total` | counter | `kind` | Failed authentications: `agent` (agent key), `admin` (admin key), `ui` (admin UI sign-in, including a lockout; a sign-in refused for not being HTTPS is not counted), `metrics` (this endpoint; every failure is counted) |
| `ferrowarden_vault_unlocked` | gauge | none | 1 when the vault is unlocked, 0 when locked |
| `ferrowarden_vault_credentials` | gauge | none | Credentials in the cache (names only, never values) |
| `ferrowarden_vault_excluded_items` | gauge | none | Items the vault backend ([native](native-vault.md) or [KV](kv-backend.md#secrets-that-are-left-out)) left out at its last rebuild, because they could not be read safely or because their collection hides passwords from the account (`vault.allow_hidden_passwords` off) |
| `ferrowarden_vault_last_sync_timestamp_seconds` | gauge | none | Unix time of the last successful sync (the sync and the listing both worked); 0 before the first. Seconds since: `time() - ferrowarden_vault_last_sync_timestamp_seconds` |
| `ferrowarden_agent_keys` | gauge | none | Agent keys |
| `ferrowarden_events_dropped_total` | counter | none | Security events dropped because a queue was full: the queue in front of all sinks, or the syslog sink's own queue (when syslog falls behind, the local sinks still get the event) |
| `ferrowarden_journal_bytes` | gauge | none | Size of the [audit journal](events.md#the-audit-journal)'s segments together, in bytes (0 when the journal is off), as of the last write. It is measured again from the directory at each new segment (each start, and each time one passes 64 MiB): a segment an operator moved away is still counted until then. Ferrowarden deletes a segment only after the [audit archive](audit-archive.md) has stored it (without an archive, never): compare it with `audit.journal_warn_bytes`, which `GET /v1/admin/status` reports as `journal.over_limit` |
| `ferrowarden_journal_failures_total` | counter | none | Records the audit journal could not write, or not in the time their caller waits (10 seconds; 5 for a change that only takes access away, 2 for a forward), since the start. Forwards are never refused for it. While the journal cannot be written, every change that grants or widens access is refused with `503` `journal_unavailable` (revoking, denying, locking and deleting still work). Alert on `increase(ferrowarden_journal_failures_total[5m]) > 0`: the journal's disk is full or failing |
| `ferrowarden_archive_uploaded_total` | counter | none | Journal segments the [audit archive](audit-archive.md) uploaded (and deleted from the disk) since the start. 0 when the archive is off |
| `ferrowarden_archive_failures_total` | counter | none | Audit archive uploads that failed since the start. A failure stops that round; the segments stay on the disk and are tried again, and nothing is refused. Alert on `increase(ferrowarden_archive_failures_total[1h]) > 0`. 0 when the archive is off |
| `ferrowarden_archive_pending_segments` | gauge | none | Complete segments not uploaded yet, as of the archive's last round. 0 when the archive is off |
| `ferrowarden_archive_failing` | gauge | none | 1 while the archive's last round could not upload everything, else 0. Alert when it stays 1. 0 when the archive is off |
| `ferrowarden_event_sink_failures_total` | counter | `sink` | Failed writes and flushes of each configured [event sink](events.md#sinks-and-configuration): `sink` is `stdout`, `file` or `syslog`. Each failure counts (the log warning about it comes at most once a minute). It counts failed operations, not lost events. For `stdout` and `syslog` a failed write is an event that sink lost. The file sink keeps lines that reached its buffer and tries them again on the next flush. It loses the current event when the file cannot be opened. It loses the lines still buffered when it gives up on the handle after three failures in a row. So its count can be higher or lower than what was lost. Events dropped because a queue was full never reached the sink and are in `ferrowarden_events_dropped_total` instead. Alert on `increase(ferrowarden_event_sink_failures_total[5m]) > 0`: a syslog collector that refuses the [crypto profile](tls.md#crypto-profiles) shows up here |
| `ferrowarden_tls_key_exchanges_total` | counter | `class`, `version`, `group` | TLS key exchanges completed, inbound and outbound: what each peer agreed to. Under TLS 1.3 the key exchange comes before the certificate is checked, so a connection refused afterwards (an untrusted certificate, a peer that aborts) is counted too; under TLS 1.2 the client checks the server's certificate first, so an outbound TLS 1.2 connection refused for its certificate is not; whether connections succeed is in each class's own signals (a failed forward, `ferrowarden_event_sink_failures_total`, the notifications counter). `class` is the kind of connection: `listeners` (inbound, to the API, the admin UI and the metrics listener, including the container health check and `ferrowarden-mcp`), `vault` (Vaultwarden or the KV store), `forward` (targets), `notify` (push notifications), `syslog` (the TLS syslog sink) or `archive` (the [audit archive](audit-archive.md)'s store). `version` is `1.3` or `1.2`; `group` is the key exchange: `X25519MLKEM768` or `MLKEM1024` (post-quantum), `X25519`, `secp256r1` or `secp384r1` (classical), or `other`. Every label comes from these fixed lists, never a host. Every series that can occur exists from the start, at 0, so that a scrape before the first key exchange of a series gives `increase()` its starting point: each class with each group under TLS 1.3, and the five classes besides `listeners` (which speak TLS 1.3 only) with the classical groups under TLS 1.2, 56 series. A key exchange made before Prometheus first scraped the series (on a TLS metrics listener, the first scrape makes one) is not seen by `increase()`; the counter itself has every one since start. Each forward makes a handshake of its own; the other clients count one per new connection. To see which connections still fall back to a classical key exchange: `sum by (class, group) (increase(ferrowarden_tls_key_exchanges_total{group!~"X25519MLKEM768\|MLKEM1024"}[1h]))`. The target of a forward is in the `tls` fields of its [event](events.md#schema-schema_version-1); see [tls.md](tls.md#what-each-connection-negotiated) |
| `ferrowarden_ssh_key_exchanges_total` | counter | `target_class`, `kex` | SSH key exchanges completed with targets: what each server agreed to, counted once its host key matched a pin, so a connection refused afterwards (no strict key exchange, a user key the server declines) is counted too. `target_class` is `read` or `write`. `kex` is the key exchange: `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com` or `mlkem1024nistp384-sha384` (post-quantum), `curve25519-sha256`, `ecdh-sha2-nistp384` or `ecdh-sha2-nistp256` (classical), or `other`. Every label comes from these fixed lists, never a host or a target name, and every series exists from the start, at 0. Under the `compatible` profile the log warns once per class and key exchange when a server took a classical one |
| `ferrowarden_store_sync_failures_total` | counter | `store` | Saves of a store file that were [not confirmed on disk](operations.md#a-save-that-is-not-confirmed-on-disk): the file was renamed into place (the change is in effect) but the sync of its directory failed, so after a power failure the previous version may come back. `store` is `agent_keys`, `approvers`, `ui_accounts`, `ssh_targets`, `reminders`, `kv_keys` or `ssh_written`: a fixed list, never a path. Every save of the server that is not confirmed counts, whether or not anyone is told in an answer. The `approver`, `ui-account`, `keys untag-sha256` and `ssh-targets remove` commands run as a separate process: their saves are not counted here, and they say so on standard error; all seven series exist from the start, at 0. Only Unix syncs the directory, so on Windows it stays 0. Alert on `increase(ferrowarden_store_sync_failures_total[5m]) > 0`: the disk is failing. `GET /v1/admin/status` lists the stores whose last save is still unconfirmed (`stores_unconfirmed`) |
| `ferrowarden_metrics_events_dropped_total` | counter | none | Events not counted in these metrics because the metrics queue was full (see [How the numbers are made](#how-the-numbers-are-made)) |
| `ferrowarden_notifications_total` | counter | `sender`, `result` | Push notifications: `sender` is `gotify`, `ntfy` or `webhook` with `result` `sent`, `failed` or `skipped` (an approval prompt not sent because its approval had expired first); `sender="all"` carries `suppressed` and `dropped`, which the notifier keeps for all senders together |
| `ferrowarden_ui_sessions` | gauge | none | Admin UI sessions signed in now (0 when the UI is off) |
| `ferrowarden_session_captures_total` | counter | `outcome` | `capture` entries of forward requests, by the capture status: `captured`, `not_found`, `not_a_string`, `ambiguous`, `too_short`, `too_long`, `expired`, `limit_reached`, `card_number`, `vault_locked` or `key_changed` ([captured sessions](sessions.md#statuses-and-limits)). All eleven series exist from the start |
| `ferrowarden_session_uses_total` | counter | `outcome` | Forward requests that used a `{{session:NAME}}`: `success`, `unknown_session` or `session_host_not_allowed` |
| `ferrowarden_sessions_active` | gauge | none | Captured sessions that are live now, all agent keys together. Read from memory when you scrape. A session's name, key and host are never exported |
| `ferrowarden_approval_requests_total` | counter | `outcome` | [Approvals](approvals.md) by how they ended: `granted`, `denied`, `expired` (open approvals that ran out or were cleared) and `limit_reached` (a request refused because the key was over its approval limits). All four series exist from the start |
| `ferrowarden_credential_rotations_total` | counter | `stage`, `outcome` | Requests to [rotate a credential's password](managed-credentials.md#rotating-a-credential), by `stage` (`start`, `commit` or `abort`) and by how they ended: `success`, or the reason they were refused or failed (`approval_denied`, `approval_pending`, `approval_limit_reached`, `credential_rotate_out_of_scope`, `credential_not_managed`, `credential_not_rotatable`, `rotation_in_progress`, `no_rotation_pending`, `rotation_mismatch`, `vault_conflict`, `vault_write_failed`, `vault_write_unknown`, `managed_collection_unavailable`, `credential_create_disabled`) or `other`. Every stage and outcome exists from the start. No name, key or value is a label |
| `ferrowarden_credential_creates_total` | counter | `outcome` | Requests to [create a credential](managed-credentials.md) by how they ended: `created`, or the reason they were refused or failed (`approval_denied`, `approval_pending`, `approval_limit_reached`, `credential_exists`, `managed_collection_unavailable`, `credential_create_disabled`, `credential_create_out_of_scope`, `vault_write_failed`, `vault_write_unknown`, `credential_create_unfinished`) or `other`. All twelve series exist from the start (the list is `CREATE_OUTCOMES` in `src/metrics/mod.rs`). No name, key or value is a label |
| `ferrowarden_approvals_pending` | gauge | none | Approvals waiting for a decision now, all agent keys together. Read from memory when you scrape; ids, keys and names are never exported |
| `ferrowarden_approval_grants_active` | gauge | none | Grants that are live now, all agent keys together |
| `ferrowarden_forward_approval_total` | counter | `result` | Forward requests that needed approval, by how they ended at the gate: `granted_by_grant`, `approved_while_waiting`, `card_use` (a payment card, approved for that one request), `one_shot` (a credential that needs approval for every use, approved for that one request), `pending` (answered `approval_pending`) or `denied` |
| `ferrowarden_card_uses_total` | counter | `outcome` | Forward requests that used a payment card, by how they ended at the card gate: `approved`, `denied`, `pending` or `limit_reached`. No card value or name is ever exported |
| `ferrowarden_rotation_items` | gauge | `state` | Items with a [rotation reminder](managed-credentials.md#rotation-reminders) (`ferrowarden_rotate_days` or `ferrowarden_rotate_date`) by `state`: `due` (7 days left or fewer, not yet overdue), `overdue`, and `pending` (a rotation started and not finished for over a day). Computed from the credential cache and today's UTC date at every scrape, so it follows every sync and every check; counts only, no item name is ever a label. All three series exist from the start |
| `ferrowarden_forward_credential_uses_total` | counter | `credential` | Only with [`metrics.credential_labels`](#credential-names-as-labels-opt-in) |

Not exported: process metrics (CPU, memory, file descriptors). `prometheus-client` does not provide them for Linux without extra dependencies, and the container runtime or node exporter already does.

## What is never a label

Label values come from two places only:

1. **Fixed sets in the code:** `action`, `outcome`, `reason` (and the capture and session-use outcomes), `limiter`, `kind`, `state` (the rotation reminder states), notification `sender` and `result`, `stage`, `result`, `sink`, `store`, the TLS `class`, `version` and `group`, the SSH `target_class` and `kex`, the version and the vault backend. A value from a request that is not in the set (for example an unknown limiter name) becomes `other`.
2. **Names an administrator chose:** the agent key name in `key` (set when the key was created) and, if you opt in, vault item names.

Never a label, and never anywhere in the output: URLs, paths, query strings, hosts, IP addresses, header names or values, placeholders (`{{vault:...}}`), request or response bodies, credential values, tokens, the `api_prefix`. The code has no field to hold them: the label types are built from `&'static str` enums plus the two names above, and the consumer ignores the free-form parts of an event. Tests feed it hostile events with every one of those and check that none reaches a scrape; the integration suite makes real requests with recognisable paths, queries, headers and secrets and checks a scrape of both instances, and the [secret gate](cicd.md) scans a scrape after every CI run.

The `key` label is capped for safety at 1000 distinct names; any more count under `key="_other"`. Key names are escaped by the OpenMetrics encoder (quotes, backslashes and newlines cannot break a line).

## Credential names as labels (opt-in)

By default **no credential name appears in the metrics**. A name such as `proxmox_api_token` tells whoever can read the metrics what the vault holds, and one label per credential adds a series per credential.

If you need per-credential usage, set `metrics.credential_labels = true`. It adds:

```
ferrowarden_forward_credential_uses_total{credential="grafana_service_account"} 12
```

- It counts **successful** forwards only, once per request per item name, using the item name (the selector, for example `:username`, is dropped). Names in refused requests are text the agent typed, and are not counted.
- At most **500** distinct names. Beyond that, further names count under `credential="_other"` (a vault item really named `_other` merges into it).
- **Warning:** enabling this means anyone who can scrape Ferrowarden, or read your Prometheus and Grafana, can list the names of the credentials agents use. Treat the metrics endpoint, Prometheus and every dashboard viewer as part of the audience for your vault's item names. The startup event records `metrics_credential_labels`, and Ferrowarden logs a warning.

## The Grafana dashboard

[`examples/grafana/ferrowarden-dashboard.json`](../examples/grafana/ferrowarden-dashboard.json) has panels for:

- request rate by outcome, and blocked requests by reason
- forward latency (p50 and p95), response size, and forward requests by agent key
- authentication failures and rate limiting
- vault state, credential count, items left out and time since the last sync, and the number of agent keys
- notifications, dropped events and event sink failures
- TLS key exchanges by connection class and group, and the classical key exchanges of the last hour

It uses a Prometheus **datasource variable** (no fixed UID), so it imports into any Grafana. See [`examples/grafana/README.md`](../examples/grafana/README.md) to import it, including provisioning. The dashboard and its queries are tested against real instances (every panel query returns data) in the way described there.

## Useful queries

```promql
# Requests per second by outcome
sum by (outcome) (rate(ferrowarden_forward_requests_total[5m]))

# Blocked requests by reason (anything that failed on policy)
sum by (reason) (rate(ferrowarden_forward_requests_total{outcome="failure"}[5m]))

# p95 forward latency
histogram_quantile(0.95, sum by (le) (rate(ferrowarden_forward_duration_seconds_bucket[5m])))

# The vault has not synced for ten minutes (alert)
time() - ferrowarden_vault_last_sync_timestamp_seconds > 600

# The vault is locked (alert)
ferrowarden_vault_unlocked == 0
```

Metrics complement the [event sinks](events.md#sinks-and-configuration) and [push notifications](notifications.md); they are counts and trends, not an audit trail. An event that did not fit in a queue is counted as dropped in the sinks and in the metrics, not recovered.
