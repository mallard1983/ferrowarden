# Deploying Ferrowarden in front of OpenBao or HashiCorp Vault

This guide is for an operator who already runs [OpenBao](https://openbao.org) (or HashiCorp Vault) and wants Ferrowarden in front of it, so that AI agents use credentials stored there without holding them. It ends with Ferrowarden running from [`examples/kv/`](../examples/kv/), signed in to your store with AppRole, with the admin UI signing in through the store too.

It shows commands; it does not repeat the reference. For what each setting means, how a secret becomes a credential, the startup checks and the limits, read [kv-backend.md](kv-backend.md). The commands below use OpenBao's `bao`; [HashiCorp Vault](#hashicorp-vault) has the same commands under the name `vault`.

**The marked commands of steps 2 and 5 are tested.** CI runs the shell blocks marked `<!-- deploy-check: ... -->` in this guide, as written (with `https://api.example.com` replaced by the check's mock), with `sh -eu` inside a real OpenBao container, and brings the example up on the result ([cicd.md](cicd.md#deploy-check)). Not run: the commands around them (the `git clone`, `mkdir`, `cp` and `export` lines, reading the operator token, `bao status`, creating `example-token`), and in step 5 the `sed` and `mv` that edit `.env` and the `docker compose stop`, `logs` and `up -d` (the check edits `.env` and starts the stack with its own commands). A marked command that stops working fails the `Deploy check` job.

- [What you need](#1-what-you-need)
- [On the store](#2-on-the-store)
- [On the Ferrowarden host](#3-on-the-ferrowarden-host)
- [The first agent key and a request](#4-the-first-agent-key-and-a-request)
- [Turning on create and rotate](#5-turning-on-create-and-rotate)
- [HashiCorp Vault](#hashicorp-vault)
- [Operations](#operations)
- [Troubleshooting](#troubleshooting)

## 1. What you need

- **An OpenBao or HashiCorp Vault server, reachable over TLS**, already initialised and unsealed, and **its CA certificate as a file** (the certificate that signed the server's own, in PEM). Ferrowarden refuses `http://`, even on loopback, and trusts **only** that CA for the store. If the server's certificate comes from a public CA, use that CA's certificate file all the same: the file you name is the only trust anchor.
- **A KV version 2 mount** (`secret/` below; you can make one in step 2).
- **An operator token** that can write policies, auth methods and secrets (a root token is fine for the setup, then put it away). It is used only in step 2 and never given to Ferrowarden.
- **The `bao` command line** (or `vault`), version 2 or later, on the machine where you do step 2. It can be your workstation: it only needs to reach the server.
- **Docker with Compose v2** and **git** on the machine that will run Ferrowarden, which must reach the store's address. The image is built from the repository, so there is nothing to pull.
- `openssl` for the certificate and the admin key.

## 2. On the store

The shell snippets are for bash. Get the repository and work from the example's directory, as the commands below expect:

```sh
git clone https://github.com/mallard1983/ferrowarden.git
cd ferrowarden/examples/kv
mkdir -p ca secrets certs
```

Put the store's CA certificate in `ca/kv-ca.crt` (public part only), tell the command line where the store is, and read the operator token without echoing it:

```sh
cp /path/to/your-store-ca.crt ca/kv-ca.crt
export BAO_ADDR=https://openbao.example.com:8200
export BAO_CACERT="$PWD/ca/kv-ca.crt"
read -rs -p 'Operator token: ' BAO_TOKEN; echo; export BAO_TOKEN
bao status
```

`bao status` should say `Initialized true` and `Sealed false`. If it fails with a certificate error, fix that first: [the troubleshooting list](#troubleshooting) has it.

The policies, the role and everything else below use the mount `secret` and the prefix `agents/`. If yours differ, change them in the policy files **and** in `.env` ([kv-backend.md](kv-backend.md#configuration)); the policy files are the `hcl` blocks of [kv-backend.md](kv-backend.md#the-tokens-policy) with those names in them.

### The KV mount

Skip this if `secret/` already is a KV version 2 mount (`bao secrets list -detailed` shows `map[version:2]` in its options).

<!-- deploy-check: store -->
```sh
bao secrets enable -path=secret -version=2 kv
```

### The policy

[`policies/ferrowarden-read.hcl`](../examples/kv/policies/ferrowarden-read.hcl) lets Ferrowarden **read and list under `agents/` and nothing more** (and ask the store about itself: its own token, the mount and its own capabilities). It is the read-only policy of [kv-backend.md](kv-backend.md#the-tokens-policy), and the safe default: a token that can write to the prefix itself (`agents/` or `agents/*`, in the data or the metadata) refuses the start. Ferrowarden asks the store about those four paths only, so a write grant on any other path, such as a sub-folder like `agents/managed/*`, is not seen; the policy is what keeps the token narrow.

<!-- deploy-check: store -->
```sh
bao policy write ferrowarden-read policies/ferrowarden-read.hcl
```

### The AppRole role

Ferrowarden signs in with [AppRole](https://openbao.org/docs/auth/approle/): a role ID and a secret ID, two files it reads at every login.

<!-- deploy-check: store -->
```sh
bao auth enable approle
bao write auth/approle/role/ferrowarden \
  token_policies=ferrowarden-read token_no_default_policy=true \
  token_ttl=1h token_max_ttl=24h token_type=service
```

What the settings do:

- `token_policies` and `token_no_default_policy`: the token has the policy above and nothing else.
- `token_type=service`: a batch token cannot be renewed, and Ferrowarden renews its token at two thirds of its lease.
- `token_ttl=1h`, `token_max_ttl=24h`: the token lives an hour at a time and for a day at most. When a renewal is refused or the maximum is near, Ferrowarden signs in again by itself with the two files.
- **No `secret_id_num_uses`**: Ferrowarden signs in again every day and at every start, so a single-use secret ID would lock it out after the first day. `secret_id_ttl` is up to you: unset (the default) a secret ID does not expire and you rotate it when you choose ([operations](#rotating-the-secret-id)); set (`secret_id_ttl=720h`) it expires on its own and **you must replace the file before it does**.
- To confine the role to the Ferrowarden host, add `secret_id_bound_cidrs` and `token_bound_cidrs` with the address the store sees the host connect from.

Read the role ID and **generate a secret ID, into files that are private before anything is written to them** (a subshell keeps `umask 077` to itself). Neither value is printed:

<!-- deploy-check: store -->
```sh
(
  umask 077
  bao read  -field=role_id      auth/approle/role/ferrowarden/role-id      > secrets/kv_role_id
  bao write -f -field=secret_id auth/approle/role/ferrowarden/secret-id    > secrets/kv_secret_id
)
```

### A first secret

A credential is a secret under the prefix, with the hosts it may be sent to in its `custom_metadata` (`ferrowarden_uris`, required: a secret without it is never offered). Put the value in a private file first, so that it is never in your shell history or a process list. This example reads it from the keyboard; use whatever fits (a password manager's export, `openssl rand` for a value you are making up):

```sh
(umask 077; read -rs -p 'API token: ' t; printf '%s' "$t" > example-token; unset t; echo)
```

<!-- deploy-check: seed -->
```sh
bao kv put -mount=secret agents/apps/example-api password=@example-token
bao kv metadata patch -mount=secret \
  -custom-metadata=ferrowarden_uris="https://api.example.com" \
  agents/apps/example-api
rm example-token
```

Its credential name is the path below the prefix, `apps/example-api`, and an agent uses it as `{{vault:'apps/example-api'}}` (quoted, because of the `/`). More keys in the secret (`username`, `totp`, `notes`, any other as a `field:`) and more `custom_metadata` (`ferrowarden_approval`, `ferrowarden_rotate_days`, ...) are in [kv-backend.md](kv-backend.md#how-a-secret-becomes-a-credential).

### The admin UI's accounts

The admin UI is where you approve requests, manage agent keys and see what happened. With the KV backend it signs people in **through the store**: a userpass account with the `ferrowarden-ui-admin` policy and a TOTP code as a second factor. The reasons, the checks and what is recorded are in [admin-ui.md](admin-ui.md#signing-in-through-the-kv-store); this is the setup, for one person. The policy, [`policies/ferrowarden-ui-admin.hcl`](../examples/kv/policies/ferrowarden-ui-admin.hcl), allows exactly one thing, an `update` on a path that does not hold a secret, which is how Ferrowarden asks "may this account administer me?". Give it only to the people who may.

Once, for the whole store: the policy, the userpass method, and the TOTP method every account will use.

<!-- deploy-check: ui -->
```sh
bao policy write ferrowarden-ui-admin policies/ferrowarden-ui-admin.hcl
bao auth enable userpass
METHOD_ID=$(bao write -field=method_id identity/mfa/method/totp issuer=Ferrowarden period=30 key_size=20 algorithm=SHA1 digits=6)
```

For each person (`alice` here; their password goes into a private file, which you then hand over and delete):

<!-- deploy-check: ui -->
```sh
UI_USER=alice
(umask 077; tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 32 > "$UI_USER-password")
bao write "auth/userpass/users/$UI_USER" password=@"$UI_USER-password" token_policies=ferrowarden-ui-admin
ENTITY_ID=$(bao write -field=id identity/entity name="$UI_USER")
bao write identity/entity-alias name="$UI_USER" canonical_id="$ENTITY_ID" mount_accessor="$(bao read -field=accessor sys/auth/userpass)"
echo "{\"mfa_method_ids\": [\"$METHOD_ID\"], \"identity_entity_ids\": [\"$ENTITY_ID\"]}" | bao write "identity/mfa/login-enforcement/ferrowarden-ui-$UI_USER" -
```

Then the person's authenticator secret. The link is shown **once** (anyone who sees it can make the codes), so it goes straight to them; the command prints it on your terminal:

<!-- deploy-check: ui -->
```sh
bao write -field=url identity/mfa/method/totp/admin-generate method_id="$METHOD_ID" entity_id="$ENTITY_ID"
```

For a second person, set `UI_USER` to their name and run the second block and this one again (`METHOD_ID` is the one of the first block: the same shell session still has it, or read it again from the store). **Each account must have exactly one login enforcement, listing exactly one TOTP method**: that is why the enforcement above is named after the person. More about it, and the failures the page can show, in [admin-ui.md](admin-ui.md#login-mfa).

## 3. On the Ferrowarden host

Still in `examples/kv/`, on the machine that will run Ferrowarden (the same one if it is your workstation).

**If you ran step 2 on another machine,** the three files it wrote are there, not here: `ca/kv-ca.crt`, `secrets/kv_role_id` and `secrets/kv_secret_id`. Make the directories private first, then copy the files over an encrypted channel (scp, or your configuration management), and delete the copies on the other machine once Ferrowarden runs:

```sh
mkdir -p ca certs && (umask 077; mkdir -p secrets)
scp you@workstation:path/to/examples/kv/ca/kv-ca.crt ca/
(umask 077; scp you@workstation:'path/to/examples/kv/secrets/kv_*' secrets/)
```

**Ferrowarden's own TLS certificate**, for the agent listener and the admin UI. A self-signed one is the quick start (the SAN must name the host agents use); [tls.md](tls.md) has the other ways, a reverse proxy included:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
    -keyout certs/server.key -out certs/server.crt -subj "/CN=ferrowarden" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

**The admin key**, the key that manages Ferrowarden itself:

```sh
openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 48 > secrets/ferrowarden_admin_key
```

**Ownership and modes.** On a Linux host Ferrowarden runs as UID 999 and Compose keeps a secret file's owner and mode, so give the files to that user (Docker Desktop on Windows and macOS needs none of this). The CA certificate is public and stays readable:

```sh
sudo chown 999:999 certs/server.key secrets/kv_role_id secrets/kv_secret_id secrets/ferrowarden_admin_key
sudo chmod 600 secrets/*
sudo chmod 400 certs/server.key
chmod 644 ca/kv-ca.crt
```

**The settings.** Copy the example `.env` and set the store's address, plus whatever else differs (the ports, the mount and the prefix, private hosts agents may reach):

```sh
cp .env.example .env
${EDITOR:-nano} .env
```

Nothing secret goes in `.env`; the example Compose file has no secret, address or token of its own ([the file](../examples/kv/docker-compose.yml) is worth reading once: it is the same hardened container as the main `docker-compose.yml`, with the store's settings, the two AppRole files as Compose secrets and the CA mounted read-only).

**Start it:**

```sh
docker compose up -d --build
docker compose ps
```

`ferrowarden` should reach `healthy` within a minute (the first start builds the image). Then ask it where it stands, with the admin key from a header file so that it is never an argument (on a Linux host `sudo` reads the file):

```sh
(umask 077; printf 'X-Admin-Key: %s\n' "$(sudo cat secrets/ferrowarden_admin_key)" > admin.hdr)
curl -s --cacert certs/server.crt -H @admin.hdr https://localhost:3000/v1/admin/status
```

The answer has `"vault_backend": "kv"` and `"locked": false`, and a `kv` object with the mount, `"auth": "approle"`, the `flavour` (`openbao`) and `token_ttl_secs`. If the container is restarting or `locked` is `true`, `docker compose logs ferrowarden` says why: [troubleshooting](#troubleshooting).

The admin UI is at `https://localhost:3001/ui/login` (published on loopback; [admin-ui.md](admin-ui.md#https-is-required) says how to put it behind a TLS reverse proxy). Sign in with the account of step 2: user name, password, then the authenticator code. A TOTP code works once, so wait for the next one after a failed try.

## 4. The first agent key and a request

An agent gets its own key, scoped to the credentials and HTTP methods it may use (default-deny). The token is shown **once**:

```sh
curl -s --cacert certs/server.crt -H @admin.hdr -H 'Content-Type: application/json' \
  -d '{"name": "my-agent", "credentials": ["apps/example-api"], "methods": ["GET"]}' \
  https://localhost:3000/v1/admin/keys
```

The agent then calls Ferrowarden instead of the API, with a placeholder where the credential goes (`my-agent`'s token in `X-Agent-Key`):

```sh
curl -s --cacert certs/server.crt -H 'X-Agent-Key: <the token>' -H 'Content-Type: application/json' \
  -d '{"request": {"method": "GET", "url": "https://api.example.com/status",
       "headers": {"Authorization": "Bearer {{vault:'"'"'apps/example-api'"'"'}}"}}}' \
  https://localhost:3000/v1/forward
```

Ferrowarden reads the secret at that moment, checks that `api.example.com` is one of its `ferrowarden_uris` (while `enforce_credential_hosts` is `true`, its default, and the example sets it explicitly), sends the call, and scrubs the value from the answer. The agent's side, the placeholder forms and the policies are in the [README](../README.md#production-deployment) and [agent-skill.md](agent-skill.md); to hold a request until a person approves it, set `ferrowarden_approval=required` in the secret's `custom_metadata` ([approvals.md](approvals.md)).

## 5. Turning on create and rotate

With a **managed prefix**, an agent key whose policy allows it can ask Ferrowarden to **create** a credential (a person approves, Ferrowarden generates the password and writes the secret) and to **rotate** one in two phases. Ferrowarden then writes under that one folder and nowhere else ([kv-backend.md](kv-backend.md#creating-and-rotating-credentials)). It needs more than read-only in the token's policy, and only there.

[`policies/ferrowarden-managed.hcl`](../examples/kv/policies/ferrowarden-managed.hcl) is the read-only policy plus the write section for `agents/managed/`: `create`, `update` and `read` on the data, `read`, `list` and `patch` on the metadata, never `delete`. Apply it, and give the role this policy instead of the first one:

<!-- deploy-check: managed -->
```sh
bao policy write ferrowarden-managed policies/ferrowarden-managed.hcl
bao write auth/approle/role/ferrowarden \
  token_policies=ferrowarden-managed token_no_default_policy=true \
  token_ttl=1h token_max_ttl=24h token_type=service
```

Then set the folder in `.env` and recreate the container (Compose does that when the environment changed). The old container revokes its token as it stops, so the new one signs in at once and gets a token with the new policy (a token keeps the policies it was issued with: without that revocation the change would wait for the old token to run out):

```sh
sed 's|^KV_MANAGED_PREFIX=.*|KV_MANAGED_PREFIX=agents/managed/|' .env > .env.new && mv .env.new .env
docker compose stop ferrowarden
docker compose logs ferrowarden | grep Stopping   # the old container's stop: was its token revoked?
docker compose up -d
```

(Or edit the line in `.env` by hand. `sed -i` is not used because macOS's `sed` reads it differently.)

**The revocation at stop needs `update` on `auth/token/revoke-self`**, which the policies in this guide have. With a policy made before that line existed, the revocation is refused: the stop log says `the KV token could not be revoked ... Forbidden`, nothing else goes wrong, and the old token stays valid, with its old policy, until its lease ends (up to `token_max_ttl`). That is why the commands above stop the container first and read its stop log before `docker compose up -d`: recreating the container removes the old one, and its log with it. If the log says the token could not be revoked, add the path to the policy and revoke the old token yourself, by its accessor, which does not print the token (`vault` instead of `bao` for HashiCorp Vault; it needs an operator token):

```sh
bao list auth/token/accessors
bao token lookup -accessor <accessor>   # find the one with display_name "approle" and the old policy
bao token revoke -accessor <accessor>
```

The status now has `managed_collection` with `"configured": true` and `"usable": true`, and `"name": "agents/managed/"`.

The start checks that the two agree, in one direction ([kv-backend.md](kv-backend.md#a-token-that-can-do-more-is-refused)): **a managed prefix without the write policy** stops the start with ``the token has no `create` capability on `secret/data/agents/managed/*`, which Ferrowarden needs to create and rotate credentials under vault.kv.managed_prefix``, naming the first capability that is missing. Do the policy first and the setting second, as above.

The other direction is **not** checked: a role with the write policy and no managed prefix starts, and holds write capabilities it never uses. Do not leave it that way. To go back to read-only, empty `KV_MANAGED_PREFIX`, give the role `ferrowarden-read` again (the `bao write auth/approle/role/ferrowarden` command of step 2) and recreate the container in the same three steps as above (`docker compose stop ferrowarden`, read its stop log, `docker compose up -d`): the old container revokes its token as it stops, so the new one signs in at once with the narrower policy (if the stop log says the token could not be revoked, revoke it by its accessor as shown above, before it would matter). (A token keeps the policies it was issued with; revoking it on the way down is what makes the change take effect now, not when the old token ends. A container that was killed instead of stopped does not revoke, and the old token runs out at the end of its lease.)

## HashiCorp Vault

Ferrowarden talks to the HTTP API that OpenBao and HashiCorp Vault share, and tells them apart only to report the `flavour` in its status and `startup` event. Nothing in `examples/kv/` or `.env` changes. The same API is tested against both in CI, with the same stack ([kv-backend.md](kv-backend.md#how-it-is-tested)): the required checks `Integration tests (OpenBao)` and `Integration tests (HashiCorp Vault)`.

What differs is on your side of step 2:

- The command line is **`vault`**, with the same arguments for every command in this guide, and its environment variables are `VAULT_ADDR`, `VAULT_CACERT` and `VAULT_TOKEN`:

  ```sh
  export VAULT_ADDR=https://vault.example.com:8200
  export VAULT_CACERT="$PWD/ca/kv-ca.crt"
  read -rs -p 'Operator token: ' VAULT_TOKEN; echo; export VAULT_TOKEN
  vault status
  ```
- With a namespace (Vault Enterprise, HCP Vault, OpenBao namespaces), `export VAULT_NAMESPACE=...` for the commands and set `KV_NAMESPACE` in `.env`. The userpass mount, the AppRole role and the policies are then in that namespace.
- HashiCorp Vault has been under the Business Source License (BUSL-1.1) since 2023. Ferrowarden only talks to it over HTTP, with no linked code and no SDK, so that licence does not touch Ferrowarden's ([kv-backend.md](kv-backend.md#openbao-and-hashicorp-vault)). Using Vault is subject to its own terms, which are for you to read.

## Operations

**Logs.** `docker compose logs -f ferrowarden`. Security events (JSON lines on standard output, [events.md](events.md)) include `startup` (with `vault_backend: "kv"`, the mount and the flavour, never the address), `vault_unlock` (`mode: "approle"`), `vault_lock` (`cause: "token_expired"` or `"token_revoked"`) and `vault_sync` (what was left out, and why).

**Token renewal is automatic.** Ferrowarden renews at two thirds of the token's lease and signs in again with the two files when a renewal is refused or the maximum lifetime is near ([kv-backend.md](kv-backend.md#authentication-and-renewal)). While it cannot sign in at all (the store is down, the secret ID is gone) it keeps its list of credentials and keeps working while the store answers and its token lives (a value is read from the store for each request, so with the store down requests fail with the vault unavailable); when the token ends the vault locks, `vault_lock` is logged, the credential map is dropped, and the next request or refresh tries to sign in again.

### Rotating the secret ID

The secret ID is the one long-lived credential Ferrowarden holds. Replace it from time to time, and whenever it may have been seen:

```sh
bao list auth/approle/role/ferrowarden/secret-id          # the accessors of the existing ones
(umask 077; bao write -f -field=secret_id auth/approle/role/ferrowarden/secret-id > secrets/kv_secret_id.new)
sudo chown 999:999 secrets/kv_secret_id.new
sudo cp -p secrets/kv_secret_id secrets/kv_secret_id.old   # the way back, until the new one works
sudo mv secrets/kv_secret_id.new secrets/kv_secret_id
docker compose up -d --force-recreate ferrowarden
docker compose logs --tail 20 ferrowarden                 # "Vault unlocked via file mode"
bao write auth/approle/role/ferrowarden/secret-id-accessor/destroy secret_id_accessor=<the old accessor>
sudo rm secrets/kv_secret_id.old
```

**Recreate the container; a restart is not enough.** Compose mounts each secret file into the container on its own, and `mv` gives the host a new file: a running container keeps seeing the old one and would sign in with the old secret ID. Whether a plain restart picks up the new file depends on Docker and the platform, and this guide does not rely on it. `--force-recreate` mounts the new file, and the sign-in in the log shows it works **before** you destroy the old one: destroy the old accessor only after that line. If the new secret ID does not work the log says `the KV store rejected the AppRole login`; the old one still works until you destroy it, so put `secrets/kv_secret_id.old` back in place (`sudo mv secrets/kv_secret_id.old secrets/kv_secret_id`) and recreate again. Delete the `.old` copy only once the new secret ID has signed in. (On Docker Desktop, skip `sudo` and `chown`.)

### The role ID

The role ID is not secret on its own, and it only changes if you delete and recreate the role: then write the new value to `secrets/kv_role_id`, make a new secret ID and restart.

### Upgrading

As for the Vaultwarden stack ([Operations: Upgrading](operations.md#upgrading)): get the new release, rebuild, restart. With SSH targets, [upgrade the host programs](ssh-guide.md#upgrade-the-host-programs) too. From `examples/kv`:

```sh
git fetch --tags
git checkout vX.Y.Z   # verify the tag first: verifying-releases.md
docker compose up -d --build
```

The state (agent keys, approvers, the id key) is on the `ferrowarden-data` volume and stays. [CHANGELOG.md](../CHANGELOG.md) lists what to do for a given release. Back the volume up, but keep the copy with your secret files: it holds no credential of the store, but it does hold the approvers' authenticator secrets and the key that signs tickets for SSH hosts ([what it holds and what a restore brings back](operations.md#backup-and-recovery)). The commands of that page are for the Vaultwarden stack (its volumes and its `traefik`); on this one, from `examples/kv`, they are the ones below. The volume is `ferrowarden-kv_ferrowarden-data` (the Compose project is `ferrowarden-kv`), and the secret files are the three in `secrets/` (the admin key and the two AppRole files) and `certs/server.key`: back those up apart, as for the other stack.


```sh
# Backup: the stack stopped, so that the store and the journal are not written meanwhile.
( set -e
docker compose stop ferrowarden
sudo install -d -m 0700 /backup-keys
docker run --rm -v ferrowarden-kv_ferrowarden-data:/data:ro -v /backup-keys:/backup alpine \
  tar czpf /backup/ferrowarden-data.tar.gz --numeric-owner -C /data .
docker compose start ferrowarden
)
```

A restore is the one of [operations.md](operations.md#backup-and-recovery) for one volume. Keep agents and everybody but yourself away from the proxy and the admin UI until you have checked it, as that page says.

```sh
( set -e
vol=ferrowarden-kv_ferrowarden-data
journal=audit   # audit.journal_dir in the volume, if you set it
# resume=yes only to run this again after a restore that stopped part way (an error, or
# the terminal closed). Otherwise a ${vol}-previous volume left from an earlier restore
# stops this before anything is changed: run over it, the restore would keep that older
# copy and lose what was made since. Remove it (docker volume rm) once the stack runs as
# it should.
resume=no
if [ "$resume" != yes ] && docker volume inspect "${vol}-previous" >/dev/null 2>&1; then
  echo "${vol}-previous is left from an earlier restore. If that restore stopped part way, set resume=yes and run this again. If it finished, check that the stack runs as it should, remove ${vol}-previous (docker volume rm) and run this again"
  exit 1
fi
docker compose down
if docker volume inspect "${vol}-restore" >/dev/null 2>&1; then docker volume rm "${vol}-restore"; fi
docker volume create "${vol}-restore"
docker run --rm -v "${vol}-restore:/data" -v /backup-keys:/backup alpine \
  tar xzpf /backup/ferrowarden-data.tar.gz --numeric-owner -C /data
docker volume create "$vol"
# The journal's newest segments may not be archived yet: moved apart first.
docker run --rm -e j="$journal" -v "$vol:/data" -v /backup-keys:/out alpine \
  sh -c 'if [ -d "/data/$j" ]; then mv "/data/$j" "/out/audit-current-$(date +%Y%m%d%H%M%S)"; fi'
# What the volume held, kept until the stack runs as it should (as on operations.md).
# With resume=yes a complete copy is kept as it is, and one cut off is made again.
docker volume create "${vol}-previous"
docker run --rm -v "$vol:/data:ro" -v "${vol}-previous:/keep" alpine \
  sh -c 'if [ -e /keep/complete ]; then echo "Keeping the copy of the restore before"; exit 0; fi
    rm -rf /keep/data && mkdir /keep/data && cp -a /data/. /keep/data/ && sync && touch /keep/complete'
docker run --rm -v "$vol:/data" -v "${vol}-restore:/from:ro" alpine \
  sh -c 'find /data -mindepth 1 -delete && cp -a /from/. /data/'
docker volume rm "${vol}-restore"
# The restored journal is kept apart; the next start makes a new one.
docker run --rm -e j="$journal" -v "$vol:/data" -v /backup-keys:/out alpine \
  sh -c 'if [ -d "/data/$j" ]; then mv "/data/$j" "/out/audit-restored-$(date +%Y%m%d%H%M%S)"; fi'
# Started only when every step above worked.
docker compose up -d
)
```

### Backups and the store

Ferrowarden keeps no copy of your credentials: they are in the store, which is where backups, audit logs and the storage's own protection belong. The store's audit device (`bao audit enable file ...`) records every read Ferrowarden makes, under the role's entity, which is a useful second record next to Ferrowarden's own events.

## Troubleshooting

`docker compose logs ferrowarden` has the error. Each line below is what the start says and what to do.

| What you see | What it means and what to do |
|---|---|
| `Vault backend is unreachable` | Ferrowarden could not complete a request to the store: the address is wrong or not reachable from the container, or **TLS verification failed** (the CA file is not the one that signed the server's certificate, the certificate does not name the host in `KV_ADDRESS`, or it has expired). Check from the host: `openssl s_client -connect openbao.example.com:8200 -CAfile ca/kv-ca.crt -verify_hostname openbao.example.com </dev/null` must say `Verify return code: 0 (ok)`. The address must be `https://` and the container must be able to resolve it. A load balancer must forward to the active node: a standby's redirect is not followed |
| ``vault.kv.address must be an https:// URL: a plain http:// address is refused...`` | The address is not an `https://` URL, or has a user name, a password, a query or a fragment. Use `https://host:8200` |
| ``Vault unlock failed: the KV store rejected the AppRole login: check the role ID and the secret ID (a secret ID may be single-use or expired)`` | The two files are not a pair the store accepts: the secret ID was destroyed or expired, the role has `secret_id_num_uses` set, the role ID is another role's, the role is in another namespace than `KV_NAMESPACE`, or the files hold something else (an empty file, a trailing newline is fine). Make a new secret ID ([above](#rotating-the-secret-id)) |
| `Configuration error: cannot read vault.kv.role_id_file (PermissionDenied)` (or `secret_id_file`; or `... is empty`) | The file is not readable by UID 999 in the container (Linux: `sudo chown 999:999` and `chmod 600`), or empty |
| ``vault.kv.mount "secret" is not a KV version 2 mount (it is type "kv", version "1")`` | The mount is KV version 1 or another engine. Only version 2 is supported: enable a version 2 mount (`bao secrets enable -path=secret -version=2 kv`) or point `KV_MOUNT` at one |
| ``vault.kv.mount "secret": the token cannot read sys/internal/ui/mounts/secret, which means the mount does not exist or the token has no access under it`` | A typo in `KV_MOUNT`, a mount in another namespace, or a policy written for a different mount name than the one in `.env` |
| ``the token has no `list` capability on `secret/metadata/agents/`, which Ferrowarden needs to read the secrets under vault.kv.prefix`` (or `read`, on another of its four paths) | The policy does not cover what `.env` says: the mount or prefix in the policy file and in `.env` differ, or the role has another policy. `bao read auth/approle/role/ferrowarden` shows `token_policies`; `bao policy read ferrowarden-read` shows what it allows |
| ``the token has no `create` capability on `secret/data/agents/managed/*`, which Ferrowarden needs to create and rotate credentials under vault.kv.managed_prefix`` | `KV_MANAGED_PREFIX` is set and the role still has the read-only policy (or a policy for another folder). Apply `ferrowarden-managed` to the role ([step 5](#5-turning-on-create-and-rotate)) |
| ``the token can do more than read and list under vault.kv.prefix: `delete` on `secret/data/agents/*`...`` | The token's policies together grant more than read and list on the prefix: another policy on the role, a broader path in one of them, the `default` policy without `token_no_default_policy=true` if you changed it, or an operator or root token used as Ferrowarden's. The error names the capability and the path. Narrow the role (`token_policies=ferrowarden-read token_no_default_policy=true`), or, if you accept it, set `vault.kv.allow_extra_privilege` ([kv-backend.md](kv-backend.md#a-token-that-can-do-more-is-refused)). A root token is always refused |
| ``the token cannot call sys/capabilities-self`` or ``the token cannot read auth/token/lookup-self`` | The role has `token_no_default_policy=true` and a policy that lacks the four self-service paths. Use the policy file as it is: it includes them |
| The container is healthy but `GET /v1/admin/status` says `"locked": true`, or requests answer `503 vault_locked` | The token ended or was revoked and Ferrowarden could not sign in again (the store was down, the secret ID was destroyed). The log has `vault_lock` with the cause. Fix the cause: the next request or refresh signs in again |
| A secret is not in the agent's listing | No `ferrowarden_uris` in its `custom_metadata` (never offered), or it is deleted, or outside the prefix. `GET /v1/admin/vault/excluded` (admin key) names what the last sync left out and why, and `docker compose logs` has the `vault_sync` event ([kv-backend.md](kv-backend.md#secrets-that-are-left-out)) |
| The admin UI sign-in says the account is not authorized | The user's token does not have the `ferrowarden-ui-admin` policy (`bao read auth/userpass/users/alice`), or the policy was written for another mount or prefix than `.env` says |
| The admin UI sign-in is refused for lack of a second factor (`second_factor_missing`) | The account has no login enforcement. Redo the enforcement of step 2 for it |
| An agent's request is refused with `409 credential_changed` | Someone changed the secret's binding or approval setting in the store after the last sync: the request was checked against the old one and nothing was sent. Repeat the request |
| `Error response from daemon: ... ./ca/kv-ca.crt ... is a directory` or the container cannot start with a mount error | `ca/kv-ca.crt`, `certs/server.crt` or `certs/server.key` did not exist when Compose started, and Docker made a directory in its place. Remove the directory, create the file, `docker compose up -d` |
