# Operations

This page is for the operator who runs Ferrowarden day to day: unlocking the vault, managing agent keys, rotating the admin key, monitoring, troubleshooting, and backup and recovery. The examples assume the Vaultwarden stack of [setup.md](setup.md). For the KV backend (OpenBao or HashiCorp Vault), [deploy-kv.md](deploy-kv.md#operations) has its operations (renewal, rotating the secret ID, upgrading) and [its troubleshooting table](deploy-kv.md#troubleshooting).

## Unlock modes

Ferrowarden starts locked regardless of mode. The vault must be unlocked before the proxy will serve any requests. The modes below are for the native (Vaultwarden) backend. The KV backend has no master password: it is unlocked while Ferrowarden holds a token the store accepts, `unlock_mode` is `file` unless you say otherwise, and `manual` is a startup error ([kv-backend.md](kv-backend.md#authentication-and-renewal)).

### File mode (`unlock_mode = "file"`)

Ferrowarden reads the master password from the path specified in `unlock_file` (the password alone, on one line; line endings after it are removed, and a file with a second line of text stops the unlock with an error that says so), uses it to unlock the vault (Ferrowarden logs in with the API key, syncs, and derives the vault keys from it), zeroes the value from memory, and then begins serving.

This all happens before the HTTP server starts accepting connections. If the unlock fails (wrong password, Vaultwarden unreachable, the API key rejected), Ferrowarden exits with an error. No requests are possible until the issue is corrected and the process is restarted.

**Use this mode when:**
- Running in Docker with a Docker secret or a bind-mounted password file
- You want restarts without anyone present (the container restarts and unlocks automatically)
- You accept that the master password exists on disk (protected by file permissions and Docker secret management)

**The file is read at startup and again whenever the vault has to be unlocked again, and each time the value is zeroed once the vault is unlocked.** Ferrowarden keeps the path, not the password: if the vault locks (the account's password or keys changed, or a sync found them different), the refresher or the next request reads the file again and unlocks without you. So the file has to stay readable by the Ferrowarden user (UID 999) for as long as the process runs, and the plaintext master password stays on disk with it: anyone who can read the file or a backup of `secrets/` has the master password. That is the trade-off of this mode; [manual mode](#manual-mode-unlock_mode--manual) is the alternative.

### Manual mode (`unlock_mode = "manual"`)

Ferrowarden starts and immediately begins listening. All credential proxy requests return `503 Service Unavailable` until an operator posts the master password to `POST /v1/unlock`.

```sh
curl -X POST https://<ferrowarden-host>:3000/v1/unlock \
  -H "X-Admin-Key: $ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"password": "your-master-password"}' \
  --cacert certs/server.crt
```

**Use this mode when:**
- You want explicit human confirmation at every boot (an audit or compliance requirement)
- You want the master password never to exist on disk at the deployment host
- You can tolerate a brief period after restart where the proxy is unavailable

---

## Checking the vault backend

`vault.backend` is `native` (the default, [native-vault.md](native-vault.md)) or `kv` ([kv-backend.md](kv-backend.md)). The `bw-serve` backend was removed in 0.3.0, and a configuration that still names it fails at startup with a pointer to the [upgrade note](native-vault.md#upgrading-from-bw-serve). Ferrowarden keeps no copy of the vault between runs.

1. **After an upgrade or a change.** `GET /v1/admin/status` reports the backend as `vault_backend`: `native` (Vaultwarden) or `kv`. So do the startup event, the `ferrowarden_build_info` metric and the admin UI's status page. With `kv`, the status also shows the mount and how long the token has left. A `vault_sync` event with an `excluded` count means some items were left out: see its `excluded_reasons`. Most reasons mean an item could not be read safely; `hidden_password` means its collection hides passwords from this account (`vault.allow_hidden_passwords` is off, [native-vault.md](native-vault.md#hidden-passwords-collections-that-hide-them)).
2. **From a 0.1.0 deployment.** Follow the [0.2.0 release notes](release-notes/v0.2.0.md#upgrading) first: it gives the ferrowarden service the `bw_client_id` / `bw_client_secret` secrets and sets `FERROWARDEN_VAULT_CLIENT_ID_FILE`, `FERROWARDEN_VAULT_CLIENT_SECRET_FILE`, `FERROWARDEN_VAULT__URL` and `FERROWARDEN_VAULT__CA_FILE` (`ui.vaultwarden_*` still work as deprecated aliases). Outside Compose, set those yourself. Keys written by 0.1.0 are not supported: the key file fails to load at startup, naming the entry, until you remove it from the file and create a new key (see [Keys created with 0.1.0](#keys-created-with-010)). Then upgrade.

A leftover `bw_serve_url` is ignored, with a warning at startup. With the native backend, a change of the account's password or keys locks the vault (`vault_lock`, cause `vault_key_changed` or `security_stamp_changed`): in file mode, update the password file, then restart.

---

## Seeding test credentials

The throwaway test stack ([CONTRIBUTING.md](../CONTRIBUTING.md#development-setup)) seeds a standard set of fake credentials into its Vaultwarden. This is part of the test stack, not of the production `docker-compose.yml`. The seeder is idempotent: it skips a credential whose name already exists, so it is safe to run again.

### Credential definitions

The test credentials are defined in [`tests/seed/credentials.json`](../tests/seed/credentials.json). Each entry has a `name` (the placeholder name used in `{{vault:name}}`), a `value` (an obviously fake test value), a `note` and the `uris` the credential may be sent to. The file holds richer items too (custom fields, TOTP, cards, organisation items); the existing entries show the shapes.

Edit this file to add, rename or remove credentials for your test environment.

### Running the seeder

`./scripts/dev-setup.sh` (or `.\scripts\dev-setup.ps1`) runs the seeder when it builds the stack. To run it by itself, for example after editing `credentials.json`, use the `vault-seeder` service of `docker-compose.test.yml`. The card values and the SSH keys come from files that the setup run wrote; without them the seeder records the `test_card` item and the two `test_ssh_*` key items as failed.

```sh
TEST_CARD_NUMBER="$(cat secrets-test/test_card_number)" \
TEST_CARD_CODE="$(cat secrets-test/test_card_code)" \
TEST_SSH_READ_PRIVATE_KEY="$(cat secrets-test/test_ssh_read_key)" \
TEST_SSH_READ_PUBLIC_KEY="$(cat secrets-test/test_ssh_read_key.pub)" \
TEST_SSH_WRITE_PRIVATE_KEY="$(cat secrets-test/test_ssh_write_key)" \
TEST_SSH_WRITE_PUBLIC_KEY="$(cat secrets-test/test_ssh_write_key.pub)" \
  docker compose -f docker-compose.test.yml run --rm vault-seeder
```

The seeder waits for Vaultwarden to become ready (60 seconds by default), creates each credential of `credentials.json` that does not exist yet, and then seeds the item whose collection hides passwords from the test account ([native-vault.md](native-vault.md#hidden-passwords-collections-that-hide-them)).

### Adding test credentials

Add entries to `tests/seed/credentials.json`:

```json
{
  "name": "my_new_service_token",
  "value": "test-my-service-00000000",
  "note": "Token for my-new-service integration tests",
  "uris": ["http://mock-api:7777"]
}
```

Run the seeder again. Existing credentials are unchanged; only the new entry is created.

### Resetting to a clean state

To start over, follow the reset steps in [CONTRIBUTING.md](../CONTRIBUTING.md#development-setup): remove the test stack's volumes and seed secrets, then run the setup script again.

---

## Managing agent keys

Replace `<ferrowarden-host>` in the examples below with the hostname or IP of the machine running Ferrowarden. If the agent is on the same host, use `localhost`. TLS is on by default; use `--cacert certs/server.crt` with a self-signed cert, or `-k` to skip verification (dev only).

### Approving sensitive credentials

A credential that should not be used without a person is marked in the vault (a `ferrowarden_approval` custom field with the value `required`) or per key (the key's `approval` patterns). An agent that uses it is held, you get a notification, and you decide in the admin UI (Approvals), on the page behind the notification's link, or with the admin API. Approving through the API or the link takes an **approver's one-time code**, not just the admin key: enrol an approver first (`docker compose exec ferrowarden /app/ferrowarden approver add NAME`, or the admin UI's Approvers page). See [approvals.md](approvals.md) and [read-write-credentials.md](read-write-credentials.md). The day-to-day:

```sh
# What is waiting, and which grants are live
curl -s https://<ferrowarden-host>:3000/v1/admin/approvals -H "X-Admin-Key: $ADMIN_KEY"
# Approve for 15 minutes (the approver's name and the code from their authenticator app), or deny (no code)
curl -s -X POST https://<ferrowarden-host>:3000/v1/admin/approvals/<id>/approve \
  -H "X-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"minutes": 15, "approver": "alice", "code": "123456"}'
curl -s -X POST https://<ferrowarden-host>:3000/v1/admin/approvals/<id>/deny -H "X-Admin-Key: $ADMIN_KEY"
# End a grant early
curl -s -X DELETE https://<ferrowarden-host>:3000/v1/admin/grants/<grant-id> -H "X-Admin-Key: $ADMIN_KEY"
```

Check that a notifier delivers the prompt (`POST /v1/admin/notify/test`) and that `ui.public_url` is set, or the prompt has no link. A reverse proxy in front of the API needs a read timeout above `approval.wait_secs`. Grants and open approvals are in memory: a restart or a vault lock clears them.

### Creating keys

```sh
curl -X POST https://<ferrowarden-host>:3000/v1/admin/keys \
  -H "X-Admin-Key: $ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name": "descriptive-agent-name", "credentials": ["uptime_kuma_*"], "methods": ["GET"]}' \
  --cacert certs/server.crt
```

`credentials` and `methods` are **required**: a key has no access until you say what it may use. `["*"]` allows everything, `[]` nothing; `null` is rejected. See [Key policy](api-reference.md#key-policy) for the pattern rules. Prefer the narrowest policy the agent needs (see [Staged rollout with scoped keys](#staged-rollout-with-scoped-keys)).

Name keys descriptively. The name appears in the security events: if something unexpected happens, the name is how you identify which agent was responsible.

The token is shown once. Store it immediately in the agent's secret management (an environment variable, another vault, and so on).

### Listing keys

```sh
curl https://<ferrowarden-host>:3000/v1/admin/keys \
  -H "X-Admin-Key: $ADMIN_KEY" \
  --cacert certs/server.crt
```

Token values are never returned: only the ID, name, creation time, policy (`credentials`, `methods`, `approval`, `create` and `rotate`) and `policy_version`. Send `policy_version` back as `base` in a `PATCH` to make the save fail with `409` `policy_changed` if the policy was changed in the meantime.

### Using the admin UI instead

The same operations are available in the [admin web UI](admin-ui.md#managing-keys) (when `ui.bind` is set): create a key and copy its token from the page that is shown once, edit a policy with **Check policy** (what it gains and loses, which placeholders it reaches) before saving, check a sample request, and revoke. Creating, revoking and saving need a sign-in within the last 10 minutes. Events carry `via: "ui"`.

### Changing a key's policy

```sh
curl -X PATCH "https://<ferrowarden-host>:3000/v1/admin/keys/$KEY_ID" \
  -H "X-Admin-Key: $ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"credentials": ["uptime_kuma_*", "lab_*"]}' \
  --cacert certs/server.crt
```

A field you leave out is unchanged; a field you send replaces the old value (`null` and `{}` are rejected). The change takes effect for the very next request with that key's token, and is recorded as a `key_policy_change` event with the policy before and after.

### Keys created with 0.1.0

A key written by 0.1.0 that was never given a policy has no `credentials` and `methods` in the key file, and is no longer supported. A key file with such an entry fails to load at startup, with an error that names the entry (its id and name) and says to revoke it. Remove the entry from the key file, restart, and create a new key with a policy. A 0.1.0 key that was given a policy with `PATCH` was saved with both lists and loads as any other.

### Keys made before 0.4.0, and going back to 0.3.x: the key file

Release 0.3.x stored a token's SHA-256 as bare hex. This release reads such an entry as `sha256:<hex>`, so the key keeps working, and writes it back that way the next time the key file is saved (any create, revoke or policy change). A new key is stored as `sha384:<hex>`. An old key cannot move to SHA-384 by itself, since that needs the token: startup logs how many keys are still SHA-256, and replacing one (create a new key, give the agent its token, revoke the old one) stores SHA-384.

0.3.x reads `token_hash` as plain text, so once the file has been saved by this release, 0.3.x starts but none of its keys authenticate. Restoring a backup from before the upgrade loses every key change made since. To go back without losing them, take the tag off the old keys with this release's own command, before you switch the image back:

```sh
docker compose stop ferrowarden
docker compose run --rm --no-deps ferrowarden keys untag-sha256
```

`keys untag-sha256` runs in the Ferrowarden image you already run, as the same user and with the same configuration, so it reads the key file at `keys_file` and nothing else is given to another program. It runs only with Ferrowarden stopped: the server holds a lock on the key file (`agent_keys.json.lock` beside it) while it runs, and the command refuses with "Ferrowarden is running with this key file; stop it first" rather than race a save of the server. It reads the file once, as startup does (a file that does not load is refused and left as it was), writes each key made before 0.4.0 with its bare SHA-256 hex as 0.3.x wrote it, and changes nothing else: the policies stay as they are. The new file is written the way Ferrowarden always writes it, to a new owner-only (0600) file beside the old one, renamed over it in one step. It prints how many keys it found and how many are from before 0.4.0, and writes nothing when no entry in the file is tagged `sha256:` (whatever its layout), so running it twice is harmless. Each run syncs the key file's directory (Unix), whether or not it wrote: if it warns that the directory could not be synced, the file may not survive a power failure, so check the disk and run it again, and start 0.3.x only after a run without that warning. Then start 0.3.x: the keys made by 0.3.x work, with their current policies. Keys created after the upgrade (`sha384:`) load but never authenticate in 0.3.x: revoke them there and create new ones.

### Staged rollout with scoped keys

Give every agent its own key and only the access it needs, then widen on demand. The preview endpoint shows the effect of a policy before you save it, without touching the vault values or the network.

**In the admin UI** (see [Managing keys](admin-ui.md#managing-keys)): create the key on `/ui/keys/new`, then open it and use **Check policy** (what the draft gains and loses, the placeholders it reaches) and **Check request** (would this exact call be allowed) before **Save policy**; a change that widens access asks for confirmation. The curl examples below do the same through the API.

**A read-only monitoring key.**

```sh
curl -X POST https://<ferrowarden-host>:3000/v1/admin/keys \
  -H "X-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name": "monitoring-agent", "credentials": ["uptime_kuma_*", "grafana_token"], "methods": ["GET", "HEAD"]}' \
  --cacert certs/server.crt
```

The agent sees only those credentials in `GET /v1/credentials`, and a `POST` or a placeholder for anything else is refused with `403` before the vault or the target is touched.

**A lab-only key.** Name your lab credentials with a common prefix and scope by it:

```sh
-d '{"name": "lab-agent", "credentials": ["lab_*"], "methods": ["*"]}'
```

A credential added to the vault later as `lab_new_switch` is reachable automatically; `prod_db` never is.

**Check with preview before saving.** Say the lab key should also read `grafana_token`:

```sh
curl -X POST "https://<ferrowarden-host>:3000/v1/admin/keys/$KEY_ID/preview" \
  -H "X-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"credentials": ["lab_*", "grafana_token"],
       "request": {"method": "GET", "url": "https://grafana.lan/api/health",
                   "headers": {"Authorization": "Bearer {{vault:grafana_token}}"}}}' \
  --cacert certs/server.crt
```

The response lists what the key would reach (`credentials`), what the draft adds and removes against the saved policy (`gained`, `lost`) and whether that request would be allowed (`request_check`, with the same status and reason a real forward would give). Nothing is saved: run the `PATCH` when you are happy.

**Watch for probing.** A scoped key that keeps asking for credentials outside its scope, or for methods it may not use, produces `forward` failures with reason `credential_out_of_scope` or `method_not_allowed` (the SIEM examples alert on both). That is either a misconfigured agent or an agent being steered; the response is the same whether or not the credential exists, so nothing is revealed to it.

### Revoking keys

```sh
KEY_ID="550e8400-e29b-41d4-a716-446655440000"

curl -X DELETE "https://<ferrowarden-host>:3000/v1/admin/keys/$KEY_ID" \
  -H "X-Admin-Key: $ADMIN_KEY" \
  --cacert certs/server.crt
```

Revocation is immediate. The token is removed from in-memory state and, if `FERROWARDEN_KEYS_FILE` is configured, from the key store file. A later request that uses the revoked token receives `401 Unauthorized`. Revoking an id that does not exist returns `404 Not Found`. The key is not loaded again at the next container restart.

**Rotate keys when:**
- You suspect the token was exposed (logs, error messages, screen sharing)
- An agent instance is decommissioned
- Routine key rotation policy (recommended: every 90 days)
- The agent process or host was compromised

After revoking, create a new key and update the agent's configuration.

---

## Rotating the admin key

> **This requires a container restart.** The admin key is read once at startup from the Docker secret file, and there is no hot reload. Plan for a brief outage (about 30 seconds) during the restart.

The admin key controls all key management and the admin API. Rotate it:

- If you suspect it was exposed (logs, screen sharing, error messages)
- After any team member with access departs
- On a routine schedule (recommended: every 90 days)
- Immediately after any security incident

### Rotation procedure

**1. Generate a new key:**

Linux/Mac:
```sh
openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 48
```

Windows (PowerShell):
```powershell
$chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'.ToCharArray()
$rng   = [Security.Cryptography.RandomNumberGenerator]::Create()
$buf   = [byte[]]::new(1)
-join (1..48 | ForEach-Object { $rng.GetBytes($buf); $chars[$buf[0] % $chars.Length] })
```

**2. Write the new key to the secret file** (the old key is still active until restart):

Linux/Mac:
```sh
# On Linux the file is owned by UID 999 (setup Step 1), so write it with sudo
printf '%s' "NewKeyHere" | sudo tee secrets/ferrowarden_admin_key > /dev/null
sudo chmod 600 secrets/ferrowarden_admin_key
sudo chown 999:999 secrets/ferrowarden_admin_key   # Linux only: the container runs as UID 999
```

Windows (PowerShell):
```powershell
[IO.File]::WriteAllText("secrets\ferrowarden_admin_key", "NewKeyHere", [Text.UTF8Encoding]::new($false))
```

**3. Restart the ferrowarden container** to pick up the new key:

```sh
docker compose restart ferrowarden
```

The container reads the secret file at startup, so the new key takes effect as soon as the process starts. The old key stops working.

**4. Check that the new key works** before closing your terminal:

```sh
NEW_KEY="NewKeyHere"
curl -s https://<ferrowarden-host>:3000/v1/admin/status \
  -H "X-Admin-Key: $NEW_KEY" \
  --cacert certs/server.crt
# Should return the status, not 401: {"locked":false,"vault_backend":"native",...} (see "Admin status" below)
```

**5. Update any scripts or automation** that use the old admin key.

### If the key is compromised

Treat a compromised admin key as a full-access breach of key management:

1. Rotate the key immediately (procedure above).
2. List all agent keys, because an attacker may have created new ones:
   ```sh
   curl https://<host>:3000/v1/admin/keys -H "X-Admin-Key: $NEW_KEY" --cacert certs/server.crt
   ```
3. Revoke any keys you do not recognise.
4. Review the in-memory audit log for the period the key was exposed (the shipped [events](events.md) are the durable record):
   ```sh
   curl https://<host>:3000/v1/admin/audit -H "X-Admin-Key: $NEW_KEY" --cacert certs/server.crt
   ```
5. Rotate all agent keys as a precaution: an attacker may have read the key list.

---

## Debugging a container with no shell

The `ferrowarden` image is a static binary on `scratch`: there is no `sh`, `ls`, `cat` or `curl` in it, so `docker exec -it ferrowarden sh` fails with "executable file not found". That is deliberate (see [Deployment profiles](deployment-profiles.md)). The same goes for a custom `entrypoint:` wrapper script around the binary. The `vaultwarden` container still has a shell.

What to use instead:

```sh
# Logs: startup errors, configuration problems, security events.
docker compose logs --tail 100 ferrowarden

# Is it healthy, as Docker sees it? What did the last checks say?
docker compose ps
docker inspect -f '{{json .State.Health}}' $(docker compose ps -q ferrowarden)

# Run the health check by hand (the binary exists, so exec works for it).
docker compose exec ferrowarden /app/ferrowarden healthcheck; echo "exit $?"
docker compose exec ferrowarden /app/ferrowarden --version

# Copy a file out, e.g. the event file or the key store (hashes only).
docker compose cp ferrowarden:/data/events/events.jsonl ./events.jsonl

# What configuration does the container have? (Variables only; the admin key
# is a file path, never a value.)
docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' $(docker compose ps -q ferrowarden)
```

For anything that needs tools, start a **temporary debug container that joins the Ferrowarden container's namespaces**. It brings its own tools and leaves the hardened container untouched:

```sh
FW=$(docker compose ps -q ferrowarden)

# Network view: same IP, same ports. Test what Ferrowarden can reach, or
# check its listener from inside.
docker run --rm -it --network container:$FW nicolaka/netshoot \
  curl -sk https://vaultwarden/alive

# Process view: see its process (and /proc/<pid>/root, with ptrace).
docker run --rm -it --pid container:$FW --cap-add SYS_PTRACE busybox ps

# Read a volume without touching the container (the key store, read-only).
docker run --rm -v ferrowarden_ferrowarden-keys:/data:ro busybox ls -l /data
```

Volume names are prefixed with the Compose project name (`docker volume ls`). The debug container is `--rm`: exiting removes it. Never mount the Docker socket into it.

## Monitoring

### Structured log output

Ferrowarden writes one JSON security event per security-relevant action to stdout (and optionally to a rotating file and syslog; see [events.md](events.md)). A forward:

```json
{
  "@timestamp": "2026-11-21T16:09:25.075Z",
  "message": "forward succeeded",
  "event": {
    "kind": "event",
    "dataset": "ferrowarden.security",
    "action": "forward",
    "category": ["web"],
    "type": ["access"],
    "outcome": "success",
    "duration": 21662683
  },
  "source": { "ip": "172.18.0.1" },
  "http": { "request": { "method": "GET" }, "response": { "status_code": 200 } },
  "url": { "original": "https://proxmox.lan:8006/api2/json/nodes", "domain": "proxmox.lan" },
  "ferrowarden": {
    "schema_version": 1,
    "request_id": "01a1fede-9f3e-76eb-985e-c6beffe1e906",
    "key": { "id": "a35c6bd3-1a1e-48ea-8e90-ebc0718399c4", "name": "homelab-agent" },
    "credentials": ["proxmox_api_token"]
  }
}
```

Ship these logs to Loki, Elasticsearch, Wazuh or any JSON log aggregator for persistent storage. The in-memory buffer behind `GET /v1/admin/audit` is lost on restart. Every response carries an `X-Request-Id` header; the same ID is in the events for that request.

### Grafana and Loki

If you are running Loki and Grafana in your homelab:

```yaml
# In docker-compose.yml, add to ferrowarden service:
logging:
  driver: loki
  options:
    loki-url: "http://loki:3100/loki/api/v1/push"
    loki-external-labels: "service=ferrowarden"
```

Useful LogQL queries:

```logql
# All requests from a specific agent key (Loki's json parser flattens
# ferrowarden.key.name to ferrowarden_key_name)
{service="ferrowarden"} | json | ferrowarden_key_name="homelab-agent"

# All failed security events
{service="ferrowarden"} | json | event_dataset="ferrowarden.security" | event_outcome="failure"

# Requests using a specific credential. ferrowarden.credentials is a list:
# extract it as JSON and match a whole element (with its quotes), so that
# proxmox_api_token does not also match proxmox_api_token_backup.
{service="ferrowarden"} | json event_action="event.action", creds="ferrowarden.credentials" | event_action="forward" | creds=~`.*"proxmox_api_token".*`
```

### Creating and rotating credentials for agents

Agents can ask Ferrowarden to create a credential, or to rotate the password of one in the managed collection, with a password they never see ([managed-credentials.md](managed-credentials.md)). To switch it on with Vaultwarden (with the KV backend, set `vault.kv.managed_prefix` instead: [kv-backend.md](kv-backend.md#creating-and-rotating-credentials)):

1. In Vaultwarden, make a dedicated **organisation collection** (for example `Ferrowarden managed`) and give Ferrowarden's account **Can edit** on it, with "Hide passwords" off. An owner or admin of the organisation works.
2. Set `vault.managed.collection` (`FERROWARDEN_VAULT__MANAGED__COLLECTION`) to its name or id, and restart. With file unlock, Ferrowarden refuses to start when the collection is not usable, and says why.
3. Give a key a `create` list: `curl -s -X PATCH .../v1/admin/keys/<id> -H "X-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" -d '{"create": ["agent_*"]}'`. It is the key's own permission; it does not follow from `credentials` or `methods`. To let it also **rotate** passwords of items in the collection, give it a `rotate` list the same way (`-d '{"rotate": ["agent_*"]}'`).

Every create (kind `create`), and the start of every rotation (kind `rotate`), is held for approval: approve with `POST /v1/admin/approvals/<id>/approve` and a body of just `{"approver": "NAME", "code": "123456"}` (neither has a duration), or in the admin UI. A rotation that an agent started and never finished shows under "Rotations in progress" on the Approvals page, where you can abort it (or with `POST /v1/admin/credentials/<name>/rotate/abort`). The managed collection and whether it is usable are in `GET /v1/admin/status` (`managed_collection`) and on the UI's status page.

If it stops working later (someone made the collection "View only", turned on "Hide passwords", renamed it, or deleted it), agents get `503 managed_collection_unavailable` with a `reason`, and the log and a `vault_sync` event say so once. Nothing is written elsewhere in the meantime. Items created by agents have a `ferrowarden_created_by` field naming the key.

### Admin status

```sh
curl https://<ferrowarden-host>:3000/v1/admin/status \
  -H "X-Admin-Key: $ADMIN_KEY" \
  --cacert certs/server.crt
```

```json
{
  "locked": false,
  "vault_backend": "native",
  "credential_count": 12,
  "agent_key_count": 2,
  "managed_collection": { "configured": false, "usable": false },
  "cards_enabled": false,
  "stores_unconfirmed": [],
  "journal": { "on": true, "failing": false },
  "archive": { "on": false },
  "ssh_targets_disabled": []
}
```

`ssh_targets_disabled` lists the SSH targets this version loaded disabled (see [after an upgrade](#ssh-targets-this-version-refuses-to-use)); it is `[]` normally. `managed_collection` says whether agents can create credentials ([managed-credentials.md](managed-credentials.md)): with a collection set it has its `name`, `id` and `usable`, or the `reason` it cannot be written to. `stores_unconfirmed` is normally empty; see the next section. `cards_enabled` is `vault.allow_cards`. `journal` and `archive` are the status of the [audit journal](events.md#the-audit-journal) and the [audit archive](audit-archive.md), shown shortened above. With the KV backend there is also a `kv` object, with the mount and how long the token has left.

### A save that is not confirmed on disk

Ferrowarden saves a store (the agent keys, the approvers, the local accounts, the SSH targets, the paths `write-file` has written (`ssh_written.json`), the reminders' date, the KV id key) by writing a temporary file, renaming it over the store and, on Unix, syncing its directory and each directory above it on the same device (it stops where the device number changes; a bind mount of a directory from the same device as its parent does not stop it, so the directories above it must be readable too), so that the rename (and any directory the save made) survives a power failure. The start syncs the directory of every store it uses (the local accounts only with the admin UI and `ui.local_accounts` on), and refuses one it cannot open or sync. It takes the lock of each store it uses while it does (the local accounts only with `ui.local_accounts` on), so an `approver` or `ui-account` command that is saving at that moment finishes first and its change is synced too; a change such a command makes after the start is its own to confirm, and the command warns when its sync fails. If the disk starts failing **while the server runs**, only that last sync may fail. The change is then in effect (a revoked key is revoked now, in memory and in the file), so the save is not reported as an error, but after a power failure the **previous version of the file may come back**: a revoked agent key returning is the case that matters.

You are told in four places:

- the admin API answer of the change carries `"durability": "uncertain"` ([api-reference.md](api-reference.md#admin-endpoints)), and the change's [event](events.md#a-save-that-is-not-confirmed) has the detail `durability: "uncertain"` (absent when the save is confirmed);
- `GET /v1/admin/status` lists the store in `stores_unconfirmed`, and the admin UI's status page shows an **Unconfirmed saves** warning, until the next save of that store is confirmed. A restart empties the list: at start Ferrowarden syncs every store directory (and refuses to start if it cannot), so whatever survived the restart is on disk from then on;
- `ferrowarden_store_sync_failures_total{store}` counts every such save ([metrics.md](metrics.md)): alert on `increase(...[5m]) > 0`;
- the log has a warning naming the file.

What to do: check the disk and the volume (`dmesg`, the SMART status, free space, a read-only remount). Once the disk is healthy, a later save of the store confirms it: any change to it, such as a policy change that does nothing new, or the next key you create. **After the next restart, check that the change is still there**: that a key you revoked is not in `GET /v1/admin/keys`, and a target you removed is not in `GET /v1/admin/ssh/targets`. If it came back, make the change again. Changes made with `ferrowarden approver`, `ui-account`, `keys untag-sha256` or `ssh-targets remove` inside the container say so on standard error instead, since they run as a separate process.

A `locked: true` response means all proxy requests are failing. Unlock the vault (manual mode) or check the startup logs for why the file-mode unlock failed.

### Prometheus metrics

Ferrowarden can expose request counts, outcomes, latency, rate limiting, authentication failures and vault state on a separate, token-protected port for Prometheus, with a ready-made Grafana dashboard. Set `metrics.bind` and a token (`FERROWARDEN_METRICS_TOKEN_FILE`), restart, and scrape `/metrics`:

```sh
curl -H "Authorization: Bearer $(cat secrets/metrics_token)" http://<ferrowarden-host>:9095/metrics
```

Useful alerts: `ferrowarden_vault_unlocked == 0` (every proxy request is failing), `time() - ferrowarden_vault_last_sync_timestamp_seconds > 600` (the vault copy is stale), and a rising `ferrowarden_auth_failures_total`. To rotate the metrics token, write the new secret file, restart Ferrowarden and update the file Prometheus reads (`credentials_file`). Setup, every metric, TLS and the privacy rules are in [metrics.md](metrics.md); the dashboard is in [`examples/grafana`](../examples/grafana/README.md).

### Connection limits

Each listener (the API, the admin UI, the metrics) limits what a client can hold open before it has shown a key:

- **The headers of a connection's first request have 15 seconds to arrive**, counted from the connect (with TLS, from the end of the handshake, which has 10 seconds of its own). After that the connection is closed.
- **An HTTP/1 connection that has had a request may be idle for 150 seconds.** The headers of the next request have to arrive in that time. After that the connection is closed. These times aren't settings.
- **An HTTP/2 connection** on which nothing arrives for 30 seconds is pinged, and closed if there's no answer within 15 seconds.
- **At most `connections.max` connections** are open per listener (default 512), and at most `connections.max_per_address` from one address (default 256). One over a limit is closed before anything is read from it, and the log has a warning with the address, at most once a minute.

There's no limit on how long a request takes once its headers are in: a request held for an approval and a slow upload go on until their own limits.

**Behind a reverse proxy** every client comes from the proxy's address. List it in `trusted_proxies`: then only `connections.max` applies to it. The proxy has to close idle connections to Ferrowarden before Ferrowarden does, or it can send a request on a connection that is just being closed, and its client gets a 502. The defaults of nginx (60 s), Traefik (90 s) and Caddy (120 s) are below the 150 seconds, so there's nothing to set. If you raised your proxy's idle time, keep it below 150 seconds. Docker can have the same effect as a proxy: with its userland proxy or Docker Desktop, every client can appear as the bridge's gateway. That's why the limit per address is high. Lower it if your clients connect directly and you know how many connections one needs.

**File descriptors.** Each connection uses one, and three listeners at 512 can use 1536. If the process may open fewer (`ulimit -n`, the container's `nofile`), raise that or lower `connections.max`. Out of descriptors, Ferrowarden accepts no new connection until some close.

### Push notifications

Ferrowarden can push blocked requests, repeated authentication failures, vault lock and unlock failures, and (opt-in) admin changes to Gotify, ntfy or a generic webhook. Configure a sender (`[notify]`, `FERROWARDEN_NOTIFY__*`), put its token in a secret file (`FERROWARDEN_NOTIFY_*_TOKEN_FILE`), restart, then check it:

```sh
curl -X POST https://<ferrowarden-host>:3000/v1/admin/notify/test \
  -H "X-Admin-Key: $ADMIN_KEY" --cacert certs/server.crt
```

The admin UI status page shows the same test as a button, with the enabled senders, the categories and the counters (sent, failed, suppressed, dropped). Notifications are best effort and rate limited; they do not replace shipping the [events](events.md) to a persistent sink. Setup, what a notification contains, and limits are in [notifications.md](notifications.md).

---

## Upgrading

1. **Read the Upgrading notes of the release, and of each release you skip, before you restart.** They are in [release-notes/](release-notes/), for example [0.6.0](release-notes/v0.6.0.md#upgrading-from-050). Some releases need a change to the configuration before the new version will start: 0.6.0, for one, refuses an unknown key. Make those changes first.
2. [Back up](#backup-and-recovery).
3. Check out the release tag ([verify it](verifying-releases.md#1-the-tag-is-signed-by-the-maintainer) first), and rebuild and restart:

```sh
git fetch --tags
git checkout vX.Y.Z
docker compose up -d --build
```

(`git pull` instead of the checkout follows the branch rather than a release.)

- **With SSH targets, [upgrade the host programs](ssh-guide.md#upgrade-the-host-programs) with Ferrowarden.**
- **Afterwards, check [the status](#admin-status):** the vault is unlocked, and `ssh_targets_disabled` is empty ([why a target is disabled](#ssh-targets-this-version-refuses-to-use)).

With the KV backend, the steps are the same, run from `examples/kv` ([deploy-kv.md](deploy-kv.md#upgrading)).

---

## Troubleshooting

The entries below are for the Vaultwarden stack unless they say otherwise. For the KV backend, see [the troubleshooting table in deploy-kv.md](deploy-kv.md#troubleshooting).

### Ferrowarden exits at startup with "the native vault backend ... requires the Vaultwarden API key"

The native vault backend (`vault.backend = "native"`, the default) does not have what it needs: `FERROWARDEN_VAULT_CLIENT_ID[_FILE]` and `FERROWARDEN_VAULT_CLIENT_SECRET[_FILE]` (your Vaultwarden personal API key), and `vault.url` (`FERROWARDEN_VAULT__URL`) if Vaultwarden is not at `https://vaultwarden`. This is what a 0.1.0 configuration meets first. The bundled `docker-compose.yml` sets all of them; if you maintain your own Compose file, copy the `FERROWARDEN_VAULT_*` lines and the `bw_client_id` / `bw_client_secret` secrets from it.

### Ferrowarden exits at startup because Vaultwarden is unreachable

Ferrowarden signs in and unlocks before it serves anything, and exits if it cannot (the restart policy then tries again). In the bundled Compose file it starts as soon as the Vaultwarden container has started, so a few restarts on first boot are normal. If it keeps failing, check `docker compose logs vaultwarden traefik` (Ferrowarden reaches Vaultwarden through `traefik`, [tls.md](tls.md#the-terminator-in-front-of-vaultwarden)), that `vault.url` is right, and that `vault.ca_file` (`/ca-public/ca.crt`) exists in the container (run `docker compose up -d` so `internal-certs` populates `internal-ca-public`).

### SSH targets this version refuses to use

A version of Ferrowarden may add an entry to a fixed list: the commands no rule can allow, the container gate, or the variables no profile may set. A target saved (or configured) before that, whose rule or profile is now refused, does **not** stop the start. It is **loaded disabled**: every request to it gets `409` `ssh_target_disabled` before anything else is looked at, nothing is run and no approval is opened. Request-time enforcement of the lists is unconditional either way.

**After an upgrade, check** that none are:

- `GET /v1/admin/status` has `"ssh_targets_disabled": ["NAME", ...]` (`[]` when none, `null` when the targets could not be read just then: not known, not none), and the admin UI's status page shows a **Disabled SSH targets** warning (or **Could not be checked**);
- the start logs a warning for each, naming the target and the entry (`rules[2]: this rule would allow a command Ferrowarden never allows: ...`, or `profile NAME: env may not set ...`), and the `ssh_target_loaded` event of a configured target has `disabled: true` and `disabled_reason`;
- `GET /v1/admin/ssh/targets` shows the same sentence as `disabled` on the target.

To fix one: for a target the API made, `PATCH /v1/admin/ssh/targets/NAME` with `rules` (or `profiles`) that replace what is refused (a change that leaves it is refused with `400` and the same sentence), or `DELETE` it; for a configured one, change `[[ssh.targets]]` and restart. A disabled target is not an error of `ferrowarden ssh-targets check`.

### Ferrowarden exits at startup with "ssh targets: ..."

A target, from the configuration file (`[[ssh.targets]]`) or from the targets file the admin API writes (`ssh_targets.json`), fails its checks, and the error names it. (A rule or a profile variable that a fixed list of this version refuses is not such a failure: the target [loads disabled](#ssh-targets-this-version-refuses-to-use).) The usual cause is a stricter profile: after `[crypto] ssh` (or `[crypto] profile`) is raised, a pinned host key of a type the new profile does not allow (an Ed25519 pin under `cnsa1`, say) makes the target invalid. Ferrowarden does not start without it, because a target that silently went missing would be worse; and the admin API could not repair it anyway, as the store refuses every change while it holds a target it refuses.

Check before restarting. Put the new setting in the configuration: `ferrowarden.toml`, or `FERROWARDEN_CRYPTO__SSH` in the `environment:` of the `ferrowarden` service in your Compose file. A line in `.env` alone does not reach the container, because the shipped Compose file does not pass that variable on; to keep the value in `.env`, also add this to the service's `environment:`

```yaml
      FERROWARDEN_CRYPTO__SSH: "${FERROWARDEN_CRYPTO__SSH:-}"
```

(empty when `.env` does not set it, which Ferrowarden reads as unset: the class follows `[crypto] profile`). Then run the check the server runs at start in a new container, which reads the configuration as it is now:

```sh
docker compose run --rm --no-deps ferrowarden ssh-targets check
```

It changes nothing, so it can run beside the running server, which keeps the setting it started with until it is restarted. Not `docker compose exec`: that runs in the running container, whose environment is the old one. To try a value before writing it down, give it to that one run: `docker compose run --rm --no-deps -e FERROWARDEN_CRYPTO__SSH=cnsa1 ferrowarden ssh-targets check`.

It names the first target that fails. Then:

- **A configuration file target:** change it there (its `host_keys`, or its own `profile`), or remove it.
- **A target the API made:** while the old setting still runs, change the target through the admin API (`PATCH /v1/admin/ssh/targets/NAME`, [api-reference.md](api-reference.md)) so that it passes under the new profile, or delete it. If the server already stopped, remove it offline and add it again afterwards with a key and pins the new profile allows:

  ```sh
  docker compose run --rm --no-deps ferrowarden ssh-targets remove NAME
  ```

  It refuses while a server runs: it takes the key file's lock, which a running server holds until it exits (and while the command holds it, no server can start). The removal takes only that entry out of the file and checks nothing else. It records no event, as the server is not running (like `approver remove`).

Run `ssh-targets check` again until it passes, then start Ferrowarden.

### "FERROWARDEN_ADMIN_KEY must be set"

Neither `FERROWARDEN_ADMIN_KEY` nor `FERROWARDEN_ADMIN_KEY_FILE` is set. In the Compose files the second is set to `/run/secrets/ferrowarden_admin_key`. Ferrowarden reads that file itself (there is no entrypoint script) and never copies the key into its environment. Check that:
1. `secrets/ferrowarden_admin_key` exists and is non-empty, and is listed under the service's `secrets:`
2. On a Linux host, UID 999 can read it. The message then says `cannot read ... as UID 999`; fix it with `sudo chown 999:999 secrets/ferrowarden_admin_key`
3. `FERROWARDEN_ADMIN_KEY_FILE` points at the mounted path (`/run/secrets/...`), not at the host path

If both variables are set, `FERROWARDEN_ADMIN_KEY` wins and the file is not read.

### "FERROWARDEN_ADMIN_KEY must be at least 32 characters"

The key is too short. Generate a new one:

**Linux/Mac:**
```sh
openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 48 > secrets/ferrowarden_admin_key
```

**Windows (PowerShell):**
```powershell
$chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'.ToCharArray()
$rng   = [Security.Cryptography.RandomNumberGenerator]::Create()
$buf   = [byte[]]::new(1)
$key   = -join (1..48 | ForEach-Object { $rng.GetBytes($buf); $chars[$buf[0] % $chars.Length] })
[IO.File]::WriteAllText("secrets\ferrowarden_admin_key", $key, [Text.UTF8Encoding]::new($false))
```

### `503 Service Unavailable` on all requests

The vault is locked. Check `GET /v1/admin/status`. If `locked: true`:
- **File mode**: Check the startup logs for unlock errors. The password file may be wrong or the file may be missing. If the vault locked (the account's password or keys changed), Ferrowarden notices on the next refresh (`refresh_interval_secs`, default 5 minutes) and re-unlocks it automatically from the password file.
- **Manual mode**: The vault needs to be unlocked via `POST /v1/unlock`.

### `422 Unprocessable Entity` — unknown credential

The placeholder name does not match any login item in the vault. Options:
1. Check the credential name spelling — names are case-sensitive.
2. The credential was added recently: Ferrowarden syncs with Vaultwarden and refreshes its list every `refresh_interval_secs` (default 5 minutes). Wait, or restart / re-unlock to refresh immediately.
3. The item is not usable here: Logins and secure notes are listed, a payment card only when `vault.allow_cards` is on, and identities and SSH keys are never listed ([native-vault.md](native-vault.md)).

### `403 Forbidden` with `approval_pending` or `approval_denied`

A credential needs a person's approval ([approvals.md](approvals.md)). `approval_pending` means nobody decided in `approval.wait_secs`: open the Approvals page (or `GET /v1/admin/approvals`), decide, and have the agent retry the same request. No prompt arrived? Check that `approval` is in `notify.events` and that a notifier is configured (Ferrowarden logs a warning once when it is not). `approval_denied` repeats for `approval.pending_ttl_secs` after a denial. `429 approval_limit_reached`: the key has too many open or recent approval requests; decide or wait for them to expire. A gateway timeout instead of these answers: the reverse proxy's read timeout is shorter than `approval.wait_secs`.

### `503` with `managed_collection_unavailable`, or `403` with `credential_create_disabled`

`POST /v1/credentials` ([managed-credentials.md](managed-credentials.md)). `credential_create_disabled`: `vault.managed.collection` is not set. `managed_collection_unavailable` carries a `reason`: `not_found` (no collection with that id or name in the account's vault: check the setting and that the account is a member of the organisation), `read_only` (the account has "View only": set **Can edit**), `hides_passwords` (turn "Hide passwords" off for the account), `ambiguous_name` (two collections have that name: set the id), `no_organization_key` (the organisation's key could not be read: the member may not be confirmed). Ferrowarden checks again on every sync, so it recovers on its own once it is fixed. `credential_create_out_of_scope`: the agent key has no `create` pattern for that name. `409 credential_exists`: the name is taken in the vault.

### `403 Forbidden` — credential not allowed for this host

The error names the credential and host. The target does not match any URI on the vault item. Add the service's URL (for example `https://api.example.com` or `nas.lan`) to the item's URIs in Vaultwarden (with the KV backend, to the secret's `ferrowarden_uris`); the change applies after the next refresh.

### `403 Forbidden` — target not allowed

The target resolved to a private or internal address that is not in `allowed_targets`, or it is the vault endpoint (Vaultwarden's address, or the KV store's; always refused). Add the host name, IP or CIDR to `FERROWARDEN_ALLOWED_TARGETS` and restart Ferrowarden.

### `409 Conflict` — ambiguous credential

Two or more login items share that name. Rename one of them in Vaultwarden.

To list what credentials ferrowarden knows about:

```sh
curl https://<ferrowarden-host>:3000/v1/credentials \
  -H "X-Agent-Key: $AGENT_TOKEN" \
  --cacert certs/server.crt
```

### Native login fails at startup

```sh
docker compose logs ferrowarden
```

- A rejected API key (`401`/`invalid_client`): `secrets/bw_client_id` and `secrets/bw_client_secret` must be the **personal** API key of the account (web vault, Settings, Security, Keys, View API key), with no trailing newline.
- TLS errors: the certificate `traefik` serves for Vaultwarden was not issued by the CA in `internal-pki`. Run `docker compose run --rm internal-certs`, restart `traefik`, then restart `ferrowarden`.
- A wrong master password in `secrets/bw_master_password` is an unlock failure (`vault_unlock`, reason `unlock_failed`), not a login failure.
- Vaultwarden is not fully started when the login is attempted: check that it is healthy.
- `bw_client_id` or `bw_client_secret` is wrong: check them against the API key in Vaultwarden's settings.
- The server URL is wrong: check that `vault.url` matches your Vaultwarden instance.

### Admin web UI

The optional UI is described in [admin-ui.md](admin-ui.md). Common problems:

- **"HTTPS is required" instead of the sign-in form** — the request did not arrive over HTTPS. Serve the UI behind a TLS proxy that sends `X-Forwarded-Proto: https` and list the proxy in `trusted_proxies`, enable Ferrowarden's own TLS, or (local testing only) set `ui.insecure_http`.
- **"Too many attempts"** — the per-IP (5 failures) or global (10 failures) lockout is active for 15 minutes. Behind a proxy, check `trusted_proxies`: without it every client looks like the proxy. Restarting Ferrowarden clears the lockouts.
- **"Ferrowarden could not complete the sign-in with Vaultwarden"** — the account email is unknown (Ferrowarden could not reach Vaultwarden to read it), Vaultwarden is unreachable at `vault.url`, or its certificate is not trusted. Check that `docker compose cp ferrowarden:/ca-public/ca.crt ./published-ca.crt` copies the file out (if it is missing, run `docker compose up -d` so the `internal-certs` one-shot populates `internal-ca-public`), and set `FERROWARDEN_LOG_LEVEL=ferrowarden=debug` to see Vaultwarden's own message in the log.
- **"Request rejected"** — a CSRF or same-origin check failed, for example because the proxy rewrites `Host` without sending `X-Forwarded-Host`, or the page was open for over 15 minutes before submitting.
- **"This account requires a second factor that the admin UI cannot complete"** — the account's only second factors are WebAuthn, Duo or a recovery code. Add an authenticator app, email or YubiKey in the web vault.

### Login with a hand-written tool fails after a client upgrade

Current Bitwarden clients raise an account's PBKDF2 iterations (e.g. 100,000 → 600,000) automatically on login. Anything that derives the master password hash itself must read the count from `POST /identity/accounts/prelogin` instead of assuming it; the bundled setup and seeder scripts do.

### Internal certificate renewal

`internal-certs` (`ferrowarden internal-certs`, from the Ferrowarden image) runs on every `docker compose up` and re-issues Vaultwarden's certificate when it is within 30 days of expiry (it is valid for 825 days), when it is missing, when its names no longer match `VAULTWARDEN_CERT_SANS`, or when it was not signed by the current CA, or when its key algorithm is not `PKI_ALGORITHM`. The CA is kept unless its algorithm is not the configured one ([tls.md](tls.md#changing-the-algorithm)) or its name constraints do not permit a configured name: such a name is left out of the certificate until a next CA that permits it takes over, on the first run on or after the date the log gives (30 days after it is published, or 14 days before the current CA expires if that is earlier; a published next CA is kept instead of replaced when the current CA is that close to its end, [tls.md](tls.md#adding-a-name-or-a-domain)). Import the published bundle wherever you imported `ca.crt` before that date ([tls.md](tls.md#adding-a-name-or-a-domain)). To renew without restarting the stack, run `docker compose up internal-certs` (or `docker compose run --rm internal-certs`). `traefik`, which serves it, only loads the certificate at start, so restart it after a renewal: `docker compose restart traefik` (and `ferrowarden` too when the CA itself switched, below). The output says what it did (`Internal CA exists`, `Vaultwarden certificate is valid`, or the reason it issued a new one). See [tls.md](tls.md#the-internal-ca-how-it-is-made).

### Internal CA renewal

The CA itself lasts 10 years and is renewed by the same `internal-certs` run, in two phases: a next CA is made and published beside the current one when the current one has a year or less left, and it takes over when 90 days or less are left and it has been in the published bundle for 30 days (the rules and the order of the steps are in [tls.md](tls.md#renewing-the-ca)). It needs no action from you except one: **if you imported `ca.crt` anywhere** (a browser, an operating system, the Bitwarden CLI), restart Ferrowarden and import the published bundle again once the first phase has run.

**Check the CA's expiry.** The published file is what Ferrowarden trusts. Its first certificate is the current CA:

```sh
docker compose cp ferrowarden:/ca-public/ca.crt ./published-ca.crt
openssl x509 -in published-ca.crt -noout -subject -enddate     # the current CA
# every certificate in the bundle:
openssl crl2pkcs7 -nocrl -certfile published-ca.crt | openssl pkcs7 -print_certs -text -noout | grep -E 'Subject:|Not After'
```

With the stack stopped, read the volume instead: `docker run --rm -v ferrowarden_internal-ca-public:/ca:ro alpine cat /ca/ca.crt > published-ca.crt` (use your Compose project name for the volume). A bundle of one certificate is a CA that has not started renewing; two are an overlap (before the switch: current and next; after it: new and previous).

**What the log lines mean** (`docker compose logs internal-certs`):

| Line | Meaning |
|---|---|
| `The internal CA ... expires on DATE (N days left). Created the next CA (...)` | The prepare phase ran. Restart Ferrowarden (`docker compose restart ferrowarden`; it reads the bundle only at start, and `docker compose up -d` does not restart a running container) so it trusts both CAs, and import the published bundle wherever you imported `ca.crt` ([tls.md](tls.md#importing-a-bundle-of-two-cas)). The switch comes when 90 days are left, and no sooner than 30 days after the bundle is published (the following line gives the date). |
| `Not switching to the next CA ... yet: ...` | The next CA has not been in the published bundle for 30 days (the overlap). The line gives the date of the switch; import the bundle before it. `not the usual 30 days` means the next CA was published too close to the current CA's end, and the switch is 14 days before that end. `is not known` means `ca-next.published` was lost while the next CA was in the published bundle. For a CA replaced only because it is ending, the switch is then 14 days before its end, never a new 30 days; for one replaced for its algorithm or names, the 30 days count from the run that found the next CA without a record. |
| `The next CA ... does not permit ... but it is kept` | A name was added too close to the current CA's end to replace the next CA without cutting off devices that imported it. It is switched to as planned; the added name comes with the CA prepared after that. |
| `Not switching yet: the next CA ... was not in the published ca.crt` | The bundle was published just now; the switch happens on a later run so clients can take it first. |
| `Not switching yet: the next CA ... is not valid until ...` | The system clock is behind the next CA's start date. Fix the clock; nothing is switched until the next CA is valid. |
| `Switching to the next CA ...` | The switch ran: the new CA is `ca.crt`, the Vaultwarden certificate was issued again. Restart both (`docker compose restart traefik ferrowarden`): `traefik` loads the new certificate only at start, and Ferrowarden reads the CA bundle only at start, so until it restarts it does not trust the new CA. |
| `WARNING: the internal CA ... expired on ...` | The stack was not running through the whole window. A new CA was made and used at once; everything that imported the old `ca.crt` must import the new one. |
| `Finishing an interrupted switch to the next CA` | An earlier run was cut short; this one completed it. |
| `The previous CA ... expired on ... and was removed from the bundle` | The overlap is over. |
| an error naming `ca-next.crt` or `ca-next.key` | The next CA is incomplete, mismatched or expired. Nothing was changed. Follow the message: remove both `ca-next` files and run again. |

**What Ferrowarden itself shows.** The `startup` event has `vault_ca_certs`, `vault_ca_not_after` and `vault_ca_renewal_due` ([events.md](events.md)). `vault_ca_renewal_due: true` means the newest CA in `vault.ca_file` ends within a year and has not been renewed, so `internal-certs` is not running or the CA is your own. Ferrowarden then logs a warning at startup and the admin UI status page shows an "Internal CA" line. The page shows what Ferrowarden loaded when it started, not the file as it is now: a bundle renewed since is not trusted until Ferrowarden restarts, so the line stays until then. Ferrowarden raises no event when `internal-certs` renews: the CA files are outside its process, and `internal-certs` logs the renewal itself. Restart Ferrowarden after a switch to refresh these values.

**Force a renewal early.** Two different cases; pick the one that matches why you are doing it. `ferrowarden_internal-pki` is the volume name for Compose project `ferrowarden`; use yours (`docker volume ls`). Each block runs in a subshell with `set -e`: pasted into a terminal, it stops at the first command that fails, so `docker compose up -d` never runs after a failed change to the CA files (it would bring the stack back on the old CA), and the terminal stays open.

*Case 1: a planned renewal (the CA key was not exposed).* This is the switch done by hand, with the old CA kept in the bundle until it expires. The old certificate goes in front of those already in `ca-previous.crt` (the CAs of earlier switches that have not expired), as the automatic switch does, so none of them is lost. There is no lead time: clients that imported the old `ca.crt` fail until they import the new bundle, so be ready to import it at once. The Vaultwarden certificate is issued under the new CA. A next CA waiting for the switch (`ca-next.*`) was made before the new CA and ends before it, so the run removes it (the log says so, `not worth switching to`) and it leaves the bundle; a new one is made when the new CA is a year from its end.

```sh
( set -e
docker compose stop traefik ferrowarden   # traefik serves the certificate and loads it only at start
docker run --rm -v ferrowarden_internal-pki:/pki alpine sh -c 'cat /pki/ca.crt $(ls /pki/ca-previous.crt 2>/dev/null) > /pki/ca-previous.new && mv /pki/ca-previous.new /pki/ca-previous.crt && rm /pki/ca.crt /pki/ca.key'
docker compose up -d        # internal-certs makes the new CA, issues the certificate and publishes the bundle
docker compose cp ferrowarden:/ca-public/ca.crt ./vault-ca.crt   # new CA first, then the old one
)
```

*Case 2: the CA key is, or may be, compromised.* The old CA must not stay in the bundle: anything that still trusts it would trust a certificate made with the stolen key. Delete every CA file instead of keeping the old certificate, and make every client forget the old CA. Save the old bundle first so you know exactly what to remove from clients, then remove it from them at once, without waiting for the new CA (see below):

```sh
( set -e
docker compose cp ferrowarden:/ca-public/ca.crt ./old-ca.crt        # to identify what to remove from clients
docker compose stop traefik ferrowarden   # traefik serves the certificate and loads it only at start
docker run --rm -v ferrowarden_internal-pki:/pki alpine sh -c 'rm -f /pki/ca.crt /pki/ca.key /pki/ca-next.crt /pki/ca-next.key /pki/ca-next.published /pki/ca-previous.crt'
# A web vault certificate of your own (VAULTWARDEN_WEB_CERT_DIR) signed by the compromised CA: replace it before you run this block, so traefik never serves it again
docker compose up -d        # a new CA, a new certificate, and a bundle with the new CA only
docker compose cp ferrowarden:/ca-public/ca.crt ./vault-ca.crt
)
```

In both cases `traefik` stays stopped until `internal-certs` has issued the new certificate and copied it to `traefik`'s volume: `docker compose up -d` starts it only after `internal-certs` exits successfully. If `up` reports that `internal-certs` failed, the block stops there and the web vault stays down; fix what its log names, run `docker compose up -d` again, and when it succeeds copy the new bundle with `docker compose cp ferrowarden:/ca-public/ca.crt ./vault-ca.crt`, the block's last step, which did not run. Do not start or restart `traefik` by hand in between, as it would serve whatever its volume still holds. Do not give any client the new CA until the checks for your case pass.

Each case has its own checks, because the bundles differ: after case 1 it holds the new CA and the old ones, after case 2 the new CA only. The published vault is at `127.0.0.1:8443` by default; use your `VAULTWARDEN_PUBLISH` and port. `-no-CAstore` needs OpenSSL 3.0 or later, an ML-DSA-87 CA 3.5 or later. The certificate checked is the one `traefik` serves for the name `vaultwarden`, the one Ferrowarden gets, whatever the web vault serves.

*After case 1:* the bundle holds two or more certificates (one only if every old CA has already expired: `internal-certs` drops expired CAs from it), and the served certificate is accepted under the new CA alone, the bundle's first certificate:

```sh
openssl crl2pkcs7 -nocrl -certfile vault-ca.crt | openssl pkcs7 -print_certs -noout | grep -c subject    # 2 or more (1 if every old CA has expired)
openssl x509 -in vault-ca.crt -out new-ca.crt    # the first certificate: the new CA
openssl s_client -connect 127.0.0.1:8443 -servername vaultwarden -verify_hostname vaultwarden -CAfile new-ca.crt -no-CApath -no-CAstore -verify_return_error </dev/null  # must succeed: Verification: OK
```

Only when both pass, import `vault-ca.crt` wherever you imported the old `ca.crt` ([tls.md](tls.md#importing-a-bundle-of-two-cas)). The old CA stays in the bundle until it expires, so nothing has to be removed from clients. If a check fails, change no client: run `docker compose logs internal-certs`, fix what it names, run `docker compose stop traefik ferrowarden` and then `docker compose up -d`, copy the bundle again with `docker compose cp ferrowarden:/ca-public/ca.crt ./vault-ca.crt`, and repeat the checks.

*After case 2:* the bundle holds one certificate, and the served certificate is rejected under the old CA and accepted under the new one:

```sh
openssl crl2pkcs7 -nocrl -certfile vault-ca.crt | openssl pkcs7 -print_certs -noout | grep -c subject    # 1
openssl s_client -connect 127.0.0.1:8443 -servername vaultwarden -verify_hostname vaultwarden -CAfile old-ca.crt -no-CApath -no-CAstore -verify_return_error </dev/null    # must fail: unable to get local issuer certificate
openssl s_client -connect 127.0.0.1:8443 -servername vaultwarden -verify_hostname vaultwarden -CAfile vault-ca.crt -no-CApath -no-CAstore -verify_return_error </dev/null  # must succeed: Verification: OK
```

**Remove the old CA from every client's trust store right away** (browsers, operating systems, the Bitwarden CLI, other services: every client that imported it, identified by `old-ca.crt`). Do not wait for the new CA or for these checks: as long as a client trusts the old CA, it accepts any certificate made with the stolen key. Until it has the new CA it cannot reach the vault, which is the safe failure. Only when all three checks pass, import `vault-ca.crt` on those clients. If a check fails, give no client the new CA: run `docker compose logs internal-certs`, fix what it names, run `docker compose stop traefik ferrowarden` and then `docker compose up -d`, copy the bundle again with `docker compose cp ferrowarden:/ca-public/ca.crt ./vault-ca.crt`, and repeat the checks. Do not run the case 2 block again: its first line would overwrite `old-ca.crt` with the new bundle.

**A web vault certificate of your own** (`VAULTWARDEN_WEB_CERT_DIR`, [tls.md](tls.md#the-web-vaults-certificate)) is not touched by any of this. If the compromised CA signed it, put its replacement in place before you run the case 2 block, so that `traefik` never serves the old one again, and check it with the name you browse with (`-servername vault.example.com -verify_hostname vault.example.com`) against the CA that issued the new one, with `-no-CApath -no-CAstore`.

After case 2, a certificate signed with the old key still verifies on any machine where the old CA remains trusted, so removing the old CA from clients is not optional.

---

## Backup and recovery

This section is for the Vaultwarden stack. With the KV backend the credentials are in the store, so back them up there ([deploy-kv.md](deploy-kv.md#backups-and-the-store)); what Ferrowarden keeps is the volume that holds `/data` (item 2 below) and your secret files, and what this section says about both goes for that stack too.

### What to back up

1. **Vaultwarden data volume** (`vaultwarden-data`): Contains the encrypted vault. This is the critical data — lose this, lose your credentials.
2. **Ferrowarden's own data** (`ferrowarden-keys` volume, `/data` in the container). **A copy of it is as sensitive as the secret files**: some of it is secret, and none of it is encrypted. It holds:
   - `agent_keys.json`: the hashes and policies of every issued agent key. If it is lost, every agent key stops working (agents get 401), the tokens cannot be recovered, and you must issue new keys and re-create their policies.
   - `approvers.json`: **every approver's TOTP secret**. Whoever has it can make their codes.
   - `ui_accounts.json`, with local accounts: their password hashes and **TOTP secrets**.
   - `install_key.pk8`: **the private key that signs tickets** for the root helpers on your SSH targets.
   - `ssh_targets.json` and `ssh_written.json`: the SSH targets made through the admin API, and the paths `write-file` has written on them.
   - `audit/`: the [audit journal](events.md#the-audit-journal), or the part of it that isn't in the [audit archive](audit-archive.md) yet.
   - `kv_id_key` (the KV backend only), `reminders_state.json`, and empty `.lock` files.

   [data-inventory.md](data-inventory.md#what-a-copy-of-the-data-volume-gives-an-attacker) says file by file what somebody with a copy gets.
3. **Secret files** (`secrets/`): The master password, client credentials, and admin key. Store these separately from the vault data (a compromised backup should not yield both the encrypted vault and the master password).
4. **Internal PKI** (`internal-pki` volume) — optional. It only secures the internal Ferrowarden → Vaultwarden hop; if lost, `internal-certs` creates a new CA and certificate on the next `docker compose up`. It holds the CA private key, so treat the backup like the secret files. (`internal-ca-public` is a copy of `ca.crt`, and `vaultwarden-tls` a copy of the server certificate and its key, that `internal-certs` rebuilds on every start; they need no backup.)
5. **The web vault's own certificate**, if you set `VAULTWARDEN_WEB_CERT_DIR` (for example `certs/web/`, [tls.md](tls.md#the-web-vaults-certificate)): `vaultwarden.pem`, the certificate chain and its key. Nothing regenerates it: back it up on the same media as the secret files (the key is a secret), in a directory of its own, or be ready to get it issued again, for the same names, from the CA your devices trust.

Compose prefixes volume names with the project name, which defaults to the directory name (`ferrowarden`, so `ferrowarden_vaultwarden-data`). Check yours with `docker volume ls`. The commands below use `ferrowarden_`; substitute your project name if it differs. The archives keep numeric owners and modes (`tar` with `--numeric-owner -p`), which matters because Ferrowarden's files are owned by UID 999 with mode 600.

### Backing up

Stop the stack first so the files are not written mid-copy. The secret files go to a **separate** destination from the vault (`/backup-secrets` below stands for other media or an encrypted store), so that one stolen backup never holds both the encrypted vault and the master password. The volumes that hold secrets in clear text, Ferrowarden's own and the PKI's, go to `/backup-keys`: keep it with `/backup-secrets`, not with `/backup`.

Each block runs in a subshell with `set -e`: pasted into a terminal, it stops at the first command that fails, before `docker compose up -d`, and leaves the terminal open.

```sh
( set -e
docker compose down
sudo mkdir -p /backup /backup-web-cert
sudo install -d -m 0700 /backup-secrets /backup-keys

docker run --rm -v ferrowarden_vaultwarden-data:/data:ro -v /backup:/backup alpine \
  tar czpf /backup/vaultwarden-data.tar.gz --numeric-owner -C /data .

# These two hold keys and TOTP secrets: keep /backup-keys with /backup-secrets
for vol in ferrowarden-keys internal-pki; do
  docker run --rm -v "ferrowarden_${vol}:/data:ro" -v /backup-keys:/backup alpine \
    tar czpf "/backup/${vol}.tar.gz" --numeric-owner -C /data .
done

# Keep this copy apart from /backup (other media, or encrypt it)
sudo cp -a secrets/. /backup-secrets/   # Linux: the files are owned by UID 999

# With VAULTWARDEN_WEB_CERT_DIR: the web vault's own certificate and key. web_cert_dir
# asks Compose where traefik's /web comes from, so quoting and interpolation in .env are
# read as Compose reads them; it prints nothing when /web is the default volume. The
# contents are copied, so a second backup replaces the first instead of nesting.
# It holds a key: keep /backup-web-cert with /backup-secrets, apart from /backup.
web_cert_dir() {
  docker compose create traefik > /dev/null &&
  docker inspect --format '{{range .Mounts}}{{if and (eq .Destination "/web") (eq .Type "bind")}}{{.Source}}{{end}}{{end}}' \
    "$(docker compose ps -aq traefik)"
}
WEB_CERT_DIR="$(web_cert_dir)"
if [ -n "$WEB_CERT_DIR" ]; then
  sudo cp -a "$WEB_CERT_DIR/." /backup-web-cert/
fi

docker compose up -d
)
```

### Restoring

```sh
( set -e
# A restore keeps what each volume held in a -previous volume (below) until you remove
# it. While one is there this stops, before anything is changed: a restore run over it
# would keep that older copy and lose what was made since. Leave resume=no. Set
# resume=yes only to run this again after a restore that stopped part way (an error,
# or the terminal closed); it then keeps each complete copy that restore made and
# makes again one that was cut off.
resume=no
if [ "$resume" != yes ]; then
  for vol in vaultwarden-data ferrowarden-keys internal-pki; do
    if docker volume inspect "ferrowarden_${vol}-previous" >/dev/null 2>&1; then
      echo "ferrowarden_${vol}-previous is left from an earlier restore. If that restore stopped part way, set resume=yes and run this again. If it finished, check that the stack runs as it should, remove the -previous volumes (docker volume rm) and run this again"
      exit 1
    fi
  done
fi

# Stop the stack
docker compose down

# Restore the volumes (the archives carry the original owners and modes).
# The PKI archive is optional: without it the internal-pki volume is left as it is, and
# internal-certs makes a new CA on the next up if the volume holds none (a new host).
# Then every client that imported the old ca.crt rejects the vault until it imports the
# new bundle (docker compose cp ferrowarden:/ca-public/ca.crt ./vault-ca.crt; see
# "Importing a bundle of two CAs" in docs/tls.md).
# A backup made with this page before v0.6.0 has all three in /backup. Which of the
# two a backup is goes by its keys archive, and the two are never mixed: with
# /backup-keys/ferrowarden-keys.tar.gz the keys and the PKI come from /backup-keys,
# without it (and with no PKI archive there either) both come from /backup, and a
# backup with neither stops here.
# The audit journal's place in the keys volume: `audit` (beside keys_file) unless you
# set audit.journal_dir to another directory in it; then its path there. One outside
# the volume is not in the backup: move it apart yourself before the start below.
journal=audit
keys_from=/backup-keys
if sudo test ! -e "$keys_from/ferrowarden-keys.tar.gz"; then
  if sudo test -e "$keys_from/internal-pki.tar.gz"; then
    echo "$keys_from has a PKI archive and no keys archive: choose a backup that has both"
    exit 1
  fi
  keys_from=/backup
fi
# The journals are moved to /backup-keys (below): made 0700 first, as for a backup,
# when it is not there (a backup from before v0.6.0 has none).
sudo install -d -m 0700 /backup-keys
for vol in vaultwarden-data ferrowarden-keys; do
  if [ "$vol" = vaultwarden-data ]; then from=/backup; else from=$keys_from; fi
  if sudo test ! -e "$from/${vol}.tar.gz"; then
    echo "No $from/${vol}.tar.gz: choose a backup that has it"
    exit 1
  fi
done
for vol in vaultwarden-data ferrowarden-keys internal-pki; do
  from=$keys_from
  if [ "$vol" = vaultwarden-data ]; then
    from=/backup
  fi
  if [ "$vol" = internal-pki ] && sudo test ! -e "$from/${vol}.tar.gz"; then
    echo "No $from/${vol}.tar.gz: skipping it"
    continue
  fi
  # Into a volume of its own first: an archive that can't be read whole stops here,
  # with the volume as it was.
  # One left by an earlier run is removed; one that can't be stops the restore.
  if docker volume inspect "ferrowarden_${vol}-restore" >/dev/null 2>&1; then
    docker volume rm "ferrowarden_${vol}-restore"
  fi
  docker volume create "ferrowarden_${vol}-restore"
  docker run --rm -v "ferrowarden_${vol}-restore:/data" -v "$from:/backup" alpine \
    tar xzpf "/backup/${vol}.tar.gz" --numeric-owner -C /data
  docker volume create "ferrowarden_${vol}"
  # A volume that is still there: its journal's newest segments may not be archived yet,
  # so it is moved apart first; then the volume is emptied, so that nothing made after
  # the backup (an SSH target, say) is left beside what the backup holds.
  if [ "$vol" = ferrowarden-keys ]; then
    docker run --rm -e j="$journal" -v "ferrowarden_${vol}:/data" -v /backup-keys:/out alpine \
      sh -c 'if [ -d "/data/$j" ]; then mv "/data/$j" "/out/audit-current-$(date +%Y%m%d%H%M%S)"; fi'
  fi
  # What the volume held before the restore is kept in a volume of its own, in its
  # `data` directory, before anything in the volume is removed: a copy that fails
  # leaves it to put back (cp -a /keep/data/. into the emptied volume). `complete`
  # beside it is written once the copy is whole. With resume=yes, one with `complete`
  # is from the restore that stopped later on and holds what the volume held before
  # that one: it is kept as it is. One without is a copy cut off, and the volume was
  # not touched yet: it is made again. Remove the -previous volumes once the stack
  # runs as it should (docker volume rm): the next restore stops while one is there.
  docker volume create "ferrowarden_${vol}-previous"
  docker run --rm -v "ferrowarden_${vol}:/data:ro" -v "ferrowarden_${vol}-previous:/keep" alpine \
    sh -c 'if [ -e /keep/complete ]; then echo "Keeping the copy of the restore before"; exit 0; fi
      rm -rf /keep/data && mkdir /keep/data && cp -a /data/. /keep/data/ && sync && touch /keep/complete'
  docker run --rm -v "ferrowarden_${vol}:/data" -v "ferrowarden_${vol}-restore:/from:ro" alpine \
    sh -c 'find /data -mindepth 1 -delete && cp -a /from/. /data/'
  docker volume rm "ferrowarden_${vol}-restore"
done

# Restore secret files from their separate backup
sudo cp -a /backup-secrets/. ./secrets/
sudo chown 999:999 secrets/*   # Linux only: the container runs as UID 999
sudo chmod 600 secrets/*

# With VAULTWARDEN_WEB_CERT_DIR (restore .env first): the web vault's certificate, back
# into the directory Compose resolves (cp -a keeps root and mode 0600 on Linux).
web_cert_dir() {
  docker compose create traefik > /dev/null &&
  docker inspect --format '{{range .Mounts}}{{if and (eq .Destination "/web") (eq .Type "bind")}}{{.Source}}{{end}}{{end}}' \
    "$(docker compose ps -aq traefik)"
}
WEB_CERT_DIR="$(web_cert_dir)"
if [ -n "$WEB_CERT_DIR" ]; then
  sudo mkdir -p "$WEB_CERT_DIR"
  sudo cp -a /backup-web-cert/. "$WEB_CERT_DIR/"
fi

# The restored journal would give numbers again that the archive already has: keep it
# apart, with the keys' backup, and let the next start make a new one (audit-archive.md,
# "After a restore"). Nothing is started here: see below first.
docker run --rm -e j="$journal" -v ferrowarden_ferrowarden-keys:/data -v /backup-keys:/out alpine \
  sh -c 'if [ -d "/data/$j" ]; then mv "/data/$j" "/out/audit-restored-$(date +%Y%m%d%H%M%S)"; fi'
)
```

**Don't start the stack yet if agents can reach it.** Stop them, or close their way to the proxy. Keep the admin UI and the approval links to yourself too (its port closed, or on a network only you reach): a local account or an approver the backup brought back could sign in or approve. Then start it from the same directory (or with the same `-p` / `COMPOSE_PROJECT_NAME`), do the checks below, and only then let agents and other people back:

```sh
docker compose up -d
```

Start the stack under the same Compose project name as the backup. A different name creates new, empty `<project>_…` volumes and ignores the ones you just restored. After the restore, check that `agent_keys.json` is owned by 999 (the Ferrowarden image has no shell, so look with a throwaway container): `docker run --rm -v ferrowarden_ferrowarden-keys:/data:ro alpine ls -ln /data`.

**A restored `/data` is as old as the backup, and so is what it allows.** Nothing in the files says that they're older than they should be, so check these by hand, with agents still kept away:

- **Agent keys revoked since the backup work again**, and policies narrowed since then are wide again. Compare the keys with the `key_revoke` and `key_policy_change` records since the backup (the audit archive has them, or your event log), and revoke and narrow them again. If you can't tell, revoke every key and issue new ones.
- **Approvers and local accounts removed since the backup are back**, with the authenticator secrets they had. Remove them again. An approver enrolled since then is gone.
- **SSH targets** deleted or narrowed since then are back as they were, with their rules: delete them again, and narrow them and their rules again. The paths `write-file` has written since then are forgotten, so a command that reads one is no longer refused: add them to the targets' `protected_paths`.
- **`install_key.pk8`** replaced since the backup is the old one again: hosts that trust only the new key refuse its tickets. If you replaced it because somebody had a copy, don't use it again: delete it and let the next start make another (if you set `ssh.install_key_file`, Ferrowarden makes none: put a new key there yourself before you start), and put the new public key on the hosts.
- **The audit journal** was moved to `/backup-keys` by the commands above, so the start made a new one ([why](audit-archive.md#after-a-restore)): `audit-restored-…` is the backup's, and `audit-current-…` the one the volume held, if it was still there. Keep both: segments that weren't archived yet are only there.

If the backup itself may have been read by somebody else, treat everything in it as leaked: new agent keys, approvers enrolled again, local accounts made again, a new install key, and a new [internal CA](#internal-ca-renewal) by its case 2, the CA key compromised: the old CA leaves every bundle and trust store at once, not when it expires. If the secret files' backup may have been read too, also [a new admin key](#rotating-the-admin-key), and new vault credentials: on Vaultwarden, change the Ferrowarden account's master password and rotate its API key, and on the KV backend a new secret ID ([deploy-kv.md](deploy-kv.md#operations)); then put the new values in `secrets/`.

Ferrowarden keeps no copy of the vault between runs: it signs in with the API key from the secret files and syncs on every start. Apart from the files listed above, there is nothing else to restore. With a web vault certificate of your own, put it back in `VAULTWARDEN_WEB_CERT_DIR` (on Linux, `vaultwarden.pem` owned by root with mode 0600, as [tls.md](tls.md#the-web-vaults-certificate) says) before starting the stack, then check that the web vault serves it for the name you browse with: `openssl s_client -connect 127.0.0.1:8443 -servername vault.example.com -verify_hostname vault.example.com -CAfile <its CA> -no-CApath -no-CAstore -verify_return_error </dev/null`.
