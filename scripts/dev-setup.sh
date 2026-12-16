#!/bin/sh
# scripts/dev-setup.sh
#
# Full automated dev/test environment setup.
# Run this once on a fresh checkout (or after wiping test data).
# After it completes, `docker compose -f docker-compose.test.yml up -d`
# will start the full test stack with no further manual steps.
#
# What this script does:
#   1. Generates secrets (master password, admin key) if they don't exist
#   2. Starts Vaultwarden with signups enabled
#   3. Runs vault-setup: registers the Vaultwarden account (and a second one
#      that owns the restricted organisation) and writes
#      bw_client_id + bw_client_secret to secrets-test/
#   4. Disables Vaultwarden signups
#   5. Runs vault-seeder: populates the vault with test credentials, among them
#      the two SSH keys (test_ssh_read_key, test_ssh_write_key) that step 1
#      generates for the SSH target
#   1b. Generates the audit archive's secrets (#35): the store's three
#      identities (admin, writer, reader) and their config, and a
#      post-quantum age identity with its recipients file, by stock age-keygen
#      in a container (docker/age-tools.Dockerfile)
#   6. Starts the full test stack: seaweedfs (the archive's store, bucket with
#      Object Lock), mock-api, ssh-target (a real sshd with the
#      real ferrowarden-exec, for tests/ssh.rs) and three Ferrowarden instances (the
#      native vault backend, docs/native-vault.md): the default one on port
#      3000, one with vault.allow_cards = true on port 3002 for the card
#      tests (docs/approvals.md, "Cards: every use"), and one with
#      vault.allow_hidden_passwords = true on port 3004 (docs/native-vault.md,
#      "Hidden passwords")
#   7. Creates a test agent key on each and writes them to secrets-test/
#   7b. Enrols a pool of test approvers on each, through `ferrowarden approver
#      add` inside the container, and writes their otpauth:// URIs to
#      secrets-test/ (an approval needs an approver's one-time code,
#      docs/read-write-credentials.md; the tests read the files, nothing prints
#      them)
#   7c. Adds one local account of the admin UI (ui.local_accounts, on this
#      instance only) to ferrowarden-hidden, through `ferrowarden ui-account
#      add` inside the container, with a generated password piped on stdin;
#      the name, password and otpauth:// URI go to
#      secrets-test/test_hidden_ui_accounts (mode 600, never printed)
#   8. Writes .env.test with ready-to-use environment variable exports
#
# Usage:
#   ./scripts/dev-setup.sh                                the native stack (above)
#   FERROWARDEN_TEST_KV=openbao ./scripts/dev-setup.sh    the KV stack, OpenBao
#   FERROWARDEN_TEST_KV=vault   ./scripts/dev-setup.sh    the KV stack, HashiCorp Vault
#
# Environment (all optional; they reach docker-compose.test.yml):
#   VAULTWARDEN_VERSION  Vaultwarden release to run (default: the one in the
#                        compose file, 1.37.5)
#   TEST_KDF             pbkdf2 (default) or argon2id: the KDF the test accounts
#                        are registered with (64 MiB, 3 iterations, parallelism 4)
#   FERROWARDEN_TEST_KV  openbao or vault: bring up the KV stack instead of the
#                        native one (docs/kv-backend.md, docs/cicd.md). Unset:
#                        the native stack, exactly as above.
#
# The KV stack (FERROWARDEN_TEST_KV set) needs no Vaultwarden. It:
#   1. generates the admin key, the notifier token and the metrics token if
#      they are missing
#   2. starts kv-server (OpenBao 2.7.3 or HashiCorp Vault 2.2.1: server mode,
#      raft storage, TLS from the internal CA)
#   3. runs kv-seed-prep and kv-setup: init and unseal, KV v2 at secret/, AppRole, userpass, the
#      documented policies (read-only, and with the write section for the managed
#      prefix agents/managed/), the Ferrowarden role, and the seed
#      credentials as KV secrets under agents/. It writes kv_root_token and
#      kv_unseal_key (mode 600), kv_role_id and kv_secret_id to secrets-test/
#   4. starts mock-api and ferrowarden-kv (vault.backend = "kv", AppRole), waits
#      for it, creates its agent key (secrets-test/test_kv_agent_key) and enrols
#      its test approvers (secrets-test/test_kv_approvers). kv-setup also made
#      the admin UI's test accounts (docs/admin-ui.md): their passwords and
#      TOTP links are in secrets-test/test_kv_ui_users (mode 600)
#   5. adds the FERROWARDEN_TEST_KV_* lines to .env.test (the native lines, if
#      the file has them, stay). Run the suites with FERROWARDEN_TEST_BACKEND=kv:
#        set -a; . ./.env.test; set +a
#        FERROWARDEN_TEST_BACKEND=kv cargo test --test integration --test mcp -- --test-threads=1
#        FERROWARDEN_TEST_BACKEND=kv scripts/check-no-secrets.sh
#
# The test stack is a Compose project of its own (`name: ferrowarden-test` in
# docker-compose.test.yml) with its own secrets directory, secrets-test/. It
# never touches the production stack's containers, volumes or secrets/.
#
# To reset and start over (`down -v` deletes the test stack's volumes):
#   docker compose -f docker-compose.test.yml down -v
#   rm -f secrets-test/bw_client_id secrets-test/bw_client_secret secrets-test/test_agent_key secrets-test/test_cards_agent_key secrets-test/test_hidden_agent_key
#   rm -f secrets-test/test_approvers secrets-test/test_cards_approvers secrets-test/test_hidden_approvers secrets-test/test_hidden_ui_accounts
#   rm -f secrets-test/test_ssh_read_key secrets-test/test_ssh_read_key.pub secrets-test/test_ssh_write_key secrets-test/test_ssh_write_key.pub secrets-test/test_install_key secrets-test/test_install_key.pub
#   rm -f secrets-test/archive_* (the audit archive's keys, identities and age identity)
#   rm -f secrets-test/kv_root_token secrets-test/kv_unseal_key secrets-test/kv_role_id secrets-test/kv_secret_id secrets-test/kv_ca.crt secrets-test/test_kv_agent_key secrets-test/test_kv_approvers secrets-test/test_kv_ui_users secrets-test/kv_ui_mfa_method
#   ./scripts/dev-setup.sh
# (A server that is reset has new keys, so the KV stack's files go with the
# same `down -v`. When the UID that runs the script differs from the one that
# wrote secrets-test/, remove those files first, as above.)

# Windows users: run scripts\dev-setup.ps1 instead (PowerShell 7+).
# This script requires python3 (secrets, agent-key parsing). openssl is optional:
# it only generates the dev TLS certificate.

set -e

COMPOSE="docker compose -f docker-compose.test.yml"
SECRETS_DIR="./secrets-test"

# The admin key goes to curl in a header file, never on the command line (where
# `ps` shows it to every local user). The file is made on demand, in a private
# directory (mode 700, the file mode 600) that is removed when the script ends.
HDR_DIR="$(mktemp -d)"
chmod 700 "$HDR_DIR"
trap 'rm -rf "$HDR_DIR"' EXIT

# Print the path of a file holding the `X-Admin-Key` header, for `curl -H @file`.
admin_header_file() {
    ( umask 077; printf 'X-Admin-Key: %s\n' "$(tr -d '\r\n' < "$SECRETS_DIR/ferrowarden_admin_key")" > "$HDR_DIR/admin-key" )
    if command -v cygpath > /dev/null 2>&1; then
        cygpath -m "$HDR_DIR/admin-key"
    else
        printf '%s\n' "$HDR_DIR/admin-key"
    fi
}

# vault-setup runs as this user so it can write into ./secrets-test (see
# docker-compose.test.yml). Ignored by Docker Desktop.
HOST_UID="$(id -u)"
HOST_GID="$(id -g)"
export HOST_UID HOST_GID
FERROWARDEN_URL="${FERROWARDEN_URL:-http://localhost:3000}"
FERROWARDEN_UI_URL="${FERROWARDEN_UI_URL:-http://localhost:3001}"
FERROWARDEN_METRICS_URL="${FERROWARDEN_METRICS_URL:-http://localhost:9095}"
# The second instance, with cards switched on.
FERROWARDEN_CARDS_URL="${FERROWARDEN_CARDS_URL:-http://localhost:3002}"
FERROWARDEN_CARDS_UI_URL="${FERROWARDEN_CARDS_UI_URL:-http://localhost:3003}"
FERROWARDEN_CARDS_METRICS_URL="${FERROWARDEN_CARDS_METRICS_URL:-http://localhost:9096}"
# The third instance, with hidden passwords allowed.
FERROWARDEN_HIDDEN_URL="${FERROWARDEN_HIDDEN_URL:-http://localhost:3004}"
FERROWARDEN_HIDDEN_UI_URL="${FERROWARDEN_HIDDEN_UI_URL:-http://localhost:3005}"
FERROWARDEN_HIDDEN_METRICS_URL="${FERROWARDEN_HIDDEN_METRICS_URL:-http://localhost:9097}"
# The fourth instance, with the KV backend (FERROWARDEN_TEST_KV), and the KV
# server's published address, which the tests call with the root token.
FERROWARDEN_KV_URL="${FERROWARDEN_KV_URL:-http://localhost:3006}"
FERROWARDEN_KV_UI_URL="${FERROWARDEN_KV_UI_URL:-http://localhost:3007}"
FERROWARDEN_KV_METRICS_URL="${FERROWARDEN_KV_METRICS_URL:-http://localhost:9098}"
FERROWARDEN_KV_SERVER_ADDR="${FERROWARDEN_KV_SERVER_ADDR:-127.0.0.1:8200}"
# The mock API, published on 7777. GitLab CI sets these to the dind service's
# host name (and FERROWARDEN_TEST_PUBLISH=0.0.0.0, read by the compose file).
MOCK_API_URL="${MOCK_API_URL:-http://localhost:7777}"

# ── The KV stack (FERROWARDEN_TEST_KV=openbao|vault) ──────────────────────────
# A second way to run the suites (docs/kv-backend.md, docs/cicd.md): the KV
# backend against a real OpenBao or HashiCorp Vault server. It needs no
# Vaultwarden. Defined here, run below once the prerequisites are checked.

# A random alphanumeric token of $2 characters in the file $1, unless it exists.
gen_token_file() {
    if [ -s "$1" ]; then
        echo "  Skipping: $(basename "$1") already exists"
        return
    fi
    if command -v openssl > /dev/null 2>&1; then
        openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c "$2" > "$1"
    else
        python3 -c "
import secrets, string
chars = string.ascii_letters + string.digits
print(''.join(secrets.choice(chars) for _ in range($2)), end='')
" > "$1"
    fi
    echo "  Generated: $(basename "$1")"
}

# Enrol a pool of test approvers on a running instance, through the CLI inside
# its container (`ferrowarden approver add NAME` prints the otpauth:// URI once,
# on stdout), and write the URIs to the file $2, one per line, mode 600. The
# URIs are secrets: they are held in a variable and in that file, and never
# printed. The pool is there because a code works once per approver in each
# 30-second step: a test takes an approver that has not been used in the
# current step (docs/read-write-credentials.md). A file that already holds the
# pool, for approvers that the container still has, is kept.
enrol_approvers() {
    local service="$1" file="$2" count="${FERROWARDEN_TEST_APPROVERS:-12}" i uri listed
    local cli="/app/ferrowarden"
    listed="$(MSYS_NO_PATHCONV=1 $COMPOSE exec -T "$service" $cli approver list 2>/dev/null | grep -c '^test-approver-' || true)"
    if [ -s "$file" ] && [ "$(grep -c '^otpauth://' "$file")" = "$count" ] && [ "$listed" = "$count" ]; then
        echo "  Skipping: $(basename "$file") already holds $count approvers"
        return
    fi
    # Invalidate the old file before the first change on the server: an
    # interrupted run must not leave URIs that the next run takes as current.
    rm -f "$file"
    ( umask 077; : > "$file.tmp" )
    chmod 600 "$file.tmp"
    i=1
    while [ "$i" -le "$count" ]; do
        # An approver of this name from an earlier setup has lost its URI with
        # the file: replace it.
        MSYS_NO_PATHCONV=1 $COMPOSE exec -T "$service" $cli approver remove "test-approver-$i" > /dev/null 2>&1 || true
        if ! uri="$(MSYS_NO_PATHCONV=1 $COMPOSE exec -T "$service" $cli approver add "test-approver-$i" 2> "$file.err")"; then
            echo "  ERROR: could not enrol test-approver-$i on $service:" >&2
            cat "$file.err" >&2
            rm -f "$file.tmp" "$file.err"
            exit 1
        fi
        uri="$(printf '%s' "$uri" | tr -d '\r')"
        case "$uri" in
            otpauth://totp/*) ;;
            *) echo "  ERROR: the approver CLI of $service printed no otpauth:// URI" >&2; rm -f "$file.tmp" "$file.err"; exit 1 ;;
        esac
        printf '%s\n' "$uri" >> "$file.tmp"
        i=$((i + 1))
    done
    rm -f "$file.err"
    mv -f "$file.tmp" "$file"
    chmod 600 "$file"
    echo "  Enrolled $count test approvers on $service (URIs in $(basename "$file"), not printed)"
}

# Add one local account of the admin UI to a running instance that has
# ui.local_accounts on, through the CLI inside its container: the password is
# generated here and piped on stdin (never an argument), `ui-account add` prints
# the otpauth:// URI once on stdout. The file $2 gets one line, mode 600:
# `name password otpauth-uri`. All of it is secret: held in variables and in
# that file, never printed. A file whose account the container still has is kept.
enrol_ui_account() {
    local service="$1" file="$2" name="test-ui-admin" pw uri listed
    local cli="/app/ferrowarden"
    listed="$(MSYS_NO_PATHCONV=1 $COMPOSE exec -T "$service" $cli ui-account list 2>/dev/null | cut -f1 | tr -d '\r' | grep -cx "$name" || true)"
    if [ -s "$file" ] && grep -q "^$name .* otpauth://" "$file" && [ "$listed" = "1" ]; then
        chmod 600 "$file" 2>/dev/null || true
        echo "  Skipping: $(basename "$file") already holds the account"
        return
    fi
    rm -f "$file"
    if command -v openssl > /dev/null 2>&1; then
        pw="$(openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 32)"
    else
        pw="$(python3 -c "
import secrets, string
chars = string.ascii_letters + string.digits
print(''.join(secrets.choice(chars) for _ in range(32)), end='')
")"
    fi
    # An account of this name from an earlier setup has lost its password and
    # URI with the file: replace it.
    MSYS_NO_PATHCONV=1 $COMPOSE exec -T "$service" $cli ui-account remove "$name" > /dev/null 2>&1 || true
    if ! uri="$(printf '%s\n' "$pw" | MSYS_NO_PATHCONV=1 $COMPOSE exec -T "$service" $cli ui-account add "$name" 2> "$file.err")"; then
        echo "  ERROR: could not add the local account on $service:" >&2
        cat "$file.err" >&2
        rm -f "$file.err"
        exit 1
    fi
    rm -f "$file.err"
    uri="$(printf '%s' "$uri" | tr -d '\r')"
    case "$uri" in
        otpauth://totp/*) ;;
        *) echo "  ERROR: the ui-account CLI of $service printed no otpauth:// URI" >&2; exit 1 ;;
    esac
    ( umask 077; printf '%s %s %s\n' "$name" "$pw" "$uri" > "$file.tmp" )
    chmod 600 "$file.tmp"
    mv -f "$file.tmp" "$file"
    echo "  Added the local account $name on $service (name, password and URI in $(basename "$file"), not printed)"
}

# Wait until an instance answers /v1/admin/status, for at most 90 s of wall
# clock. Each request is bounded too, so one that hangs cannot stall the wait.
wait_ready() {
    local name="$1" url="$2" deadline=$(( $(date +%s) + 90 ))
    until curl -sf --max-time 5 "$url/v1/admin/status" -H "@$(admin_header_file)" > /dev/null 2>&1; do
        if [ "$(date +%s)" -ge "$deadline" ]; then
            echo "  ERROR: $name did not become ready within 90s" >&2
            $COMPOSE logs "$name" >&2
            exit 1
        fi
        sleep 3
    done
}

# The SSH keys of the SSH target (docker/ssh-target.Dockerfile): an ed25519 key
# pair for the read user and one for the write user, made once so that no key
# is a literal anywhere in the repository. The private halves go into the
# vault as the items `test_ssh_read_key` and `test_ssh_write_key` (the native
# stack: tests/seed/credentials.json; the KV stack: tests/seed/kv.json, which
# kv-setup fills from these files), the second one marked as a write key; the
# public halves go to the ssh-target container. Test fixtures: the keys open a
# container of the test stack and nothing else.
gen_ssh_keys() {
    local kind key
    for kind in read write; do
        key="$SECRETS_DIR/test_ssh_${kind}_key"
        if [ ! -s "$key" ] || [ ! -s "$key.pub" ]; then
            rm -f "$key" "$key.pub"
            ssh-keygen -q -t ed25519 -N '' -C "ferrowarden-test-ssh-$kind" -f "$key"
            echo "  Generated: test_ssh_${kind}_key, test_ssh_${kind}_key.pub"
        else
            echo "  Skipping: test_ssh_${kind}_key already exists"
        fi
    done
    # The SSH target reads the public halves as docker secrets, as another
    # user. The private keys stay the invoking user's: this script reads them
    # for the native seeder, and kv-setup runs as the invoking user.
    chmod 644 "$SECRETS_DIR/test_ssh_read_key.pub" "$SECRETS_DIR/test_ssh_write_key.pub"
    chmod 600 "$SECRETS_DIR/test_ssh_read_key" "$SECRETS_DIR/test_ssh_write_key"
    gen_install_key
}

# The ML-DSA-87 key pair of the SSH target's installer (#18): Ferrowarden signs
# install tickets with the private key, `ferrowarden-install` on the target
# checks them with the public one. Made by a container of the setup image
# (docker/gen-install-key.js), because Node's crypto has ML-DSA-87 and the
# OpenSSL of the host may not; kept once made. A test fixture, like the SSH keys.
gen_install_key() {
    $COMPOSE --profile setup run --rm install-key-gen
    chmod 644 "$SECRETS_DIR/test_install_key.pub"
    # Readable by the container's user, as every secret of this stack is: Docker
    # mounts a file secret with the host's owner and mode, and Ferrowarden (uid
    # 999) signs install tickets with this one (`ssh.install_key_file`). A
    # disposable test key, like the SSH keys beside it.
    chmod 644 "$SECRETS_DIR/test_install_key"
}

# The secrets of the audit archive (#35, docs/audit-archive.md), made once: the
# three identities of the archive store (admin makes the bucket, writer is what
# Ferrowarden uploads with, reader is what the end-to-end test reads with: an
# access key id and a secret key each), the store's identity file
# (secrets-test/archive_s3.json, which seaweedfs reads), and the age identity
# (post-quantum, `age-keygen`) with its recipients file. Ferrowarden gets the
# writer's pair and the recipients; the age identity never leaves secrets-test/.
# Test fixtures; the secret gate checks for the writer's secret key and the
# age identity.
gen_archive_secrets() {
    local role out
    for role in admin reader; do
        gen_token_file "$SECRETS_DIR/archive_${role}_access_key_id" 20
        gen_token_file "$SECRETS_DIR/archive_${role}_secret_access_key" 40
    done
    gen_token_file "$SECRETS_DIR/archive_s3_access_key_id" 20
    gen_token_file "$SECRETS_DIR/archive_s3_secret_access_key" 40
    # Written in place (never replaced by a rename), so that a running
    # seaweedfs keeps its mount of the file.
    python3 -I - "$SECRETS_DIR" <<'PYEOF2'
import json, sys
d = sys.argv[1]
def read(name):
    with open(f"{d}/{name}", encoding="utf-8") as f:
        return f.read().strip()
bucket = "ferrowarden-audit"
def ident(name, id_file, key_file, actions):
    return {"name": name,
            "credentials": [{"accessKey": read(id_file), "secretKey": read(key_file)}],
            "actions": actions}
config = {"identities": [
    ident("admin", "archive_admin_access_key_id", "archive_admin_secret_access_key",
          ["Admin", "Read", "Write", "List", "Tagging"]),
    # The writer may add objects to the bucket, with a retention (seaweedfs
    # refuses an upload that carries Object Lock headers without
    # PutObjectRetention), and nothing else: no Read, no List, no Admin.
    ident("writer", "archive_s3_access_key_id", "archive_s3_secret_access_key",
          [f"Write:{bucket}", f"PutObjectRetention:{bucket}"]),
    ident("reader", "archive_reader_access_key_id", "archive_reader_secret_access_key",
          [f"Read:{bucket}", f"List:{bucket}", f"GetObjectRetention:{bucket}"]),
]}
with open(f"{d}/archive_s3.json", "w", encoding="utf-8", newline="\n") as f:
    json.dump(config, f, indent=2)
    f.write("\n")
PYEOF2
    # The identity is made only when there is none (an existing, non-empty one
    # is never touched, let alone deleted before a new one is written), and the
    # recipients file is derived from it (`-y`) when it is missing or empty.
    # Both by stock age-keygen in a container of the age tools image
    # (age-keygen prints the public key on stderr: shown only on a failure).
    if [ ! -s "$SECRETS_DIR/archive_age_identity" ]; then
        # Made in a file of its own and moved into place only once age-keygen
        # has succeeded, so that a failure leaves nothing half-written.
        rm -f "$SECRETS_DIR/archive_age_identity.new"
        if ! out="$(MSYS_NO_PATHCONV=1 $COMPOSE --profile setup run --rm archive-keygen -pq -o /secrets/archive_age_identity.new 2>&1)"; then
            printf '%s\n' "$out" >&2
            rm -f "$SECRETS_DIR/archive_age_identity.new"
            echo "  ERROR: age-keygen could not make the archive's age identity" >&2
            exit 1
        fi
        # A recipients file of an identity that is gone does not fit the new
        # one: invalidated before the new identity is installed, derived from
        # it below.
        rm -f "$SECRETS_DIR/archive_age_recipients" "$SECRETS_DIR/archive_age_identity"
        mv -f "$SECRETS_DIR/archive_age_identity.new" "$SECRETS_DIR/archive_age_identity"
        echo "  Generated: archive_age_identity"
    else
        echo "  Skipping: archive_age_identity already exists"
    fi
    if [ ! -s "$SECRETS_DIR/archive_age_recipients" ]; then
        # Derived into a file of its own, then moved into place.
        rm -f "$SECRETS_DIR/archive_age_recipients" "$SECRETS_DIR/archive_age_recipients.new"
        if ! MSYS_NO_PATHCONV=1 $COMPOSE --profile setup run --rm archive-keygen -y -o /secrets/archive_age_recipients.new /secrets/archive_age_identity; then
            rm -f "$SECRETS_DIR/archive_age_recipients.new"
            echo "  ERROR: age-keygen could not derive the archive's age recipients" >&2
            exit 1
        fi
        mv -f "$SECRETS_DIR/archive_age_recipients.new" "$SECRETS_DIR/archive_age_recipients"
        echo "  Generated: archive_age_recipients"
    else
        echo "  Skipping: archive_age_recipients already exists"
    fi
    # age-keygen wrote the recipients file with mode 600, which Docker Desktop
    # keeps for a bind-mounted file (chmod does not change it there): rewrite
    # it, as for kv_role_id, so that Ferrowarden's user can read what Docker
    # mounts. Public keys only.
    # The identity too: the age-tools container (no capabilities) reads it as
    # whichever user runs the test. A disposable test key, like the others.
    for f in archive_age_recipients archive_age_identity; do
        cat "$SECRETS_DIR/$f" > "$SECRETS_DIR/$f.tmp"
        mv -f "$SECRETS_DIR/$f.tmp" "$SECRETS_DIR/$f"
    done
    chmod 644 "$SECRETS_DIR/archive_s3_access_key_id" "$SECRETS_DIR/archive_s3_secret_access_key" "$SECRETS_DIR/archive_age_recipients"
    # The store's config stays private (seaweedfs runs as root); the key pairs
    # and the identity are readable to every UID like the other test fixtures,
    # so that the AWS CLI and age containers, which have no capabilities, can
    # read them as whichever user runs the test.
    chmod 644 "$SECRETS_DIR"/archive_admin_* "$SECRETS_DIR"/archive_reader_* "$SECRETS_DIR/archive_age_identity"
    chmod 600 "$SECRETS_DIR/archive_s3.json"
}

# The internal CA of an existing test stack was made with the names the stack
# had then, and keeps a name it does not permit out of the certificates until
# the next CA (docs/tls.md): the audit archive's store, `seaweedfs`, would never
# get a certificate that clients accept, and its healthcheck would fail without
# saying why. Say so here, before anything is started. Nothing is deleted.
check_pki_names() {
    local vol="ferrowarden-test_internal-pki" image sans
    docker volume inspect "$vol" > /dev/null 2>&1 || return 0
    image="$(sed -n 's/^ *image: *\(chrislusf\/seaweedfs[^ ]*\).*/\1/p' docker-compose.test.yml | head -n 1)"
    [ -n "$image" ] || return 0
    sans="$(MSYS_NO_PATHCONV=1 docker run --rm --network none --entrypoint cat -v "$vol:/pki:ro" "$image" /pki/vaultwarden.sans 2> /dev/null)" || return 0
    case "$sans" in
        "" | *DNS:seaweedfs*) return 0 ;;
    esac
    cat >&2 <<EOF
ERROR: this test stack's internal CA (volume $vol) was made before the audit
archive's store existed and does not permit the name seaweedfs, so the store
cannot get a certificate that its clients accept (the certificate's names are
${sans}).
Reset the test stack and run this script again (this deletes the stack's volumes):
  docker compose -f docker-compose.test.yml --profile setup down -v
EOF
    exit 1
}

setup_kv() {
    local flavour="$1"
    # The image is set for both flavours, so that a value left in the caller's
    # environment cannot pick the wrong server; the caller's own value (or its
    # absence) is put back when the script ends.
    if [ "${KV_SERVER_IMAGE+set}" = "set" ]; then
        KV_SERVER_IMAGE_CALLER="$KV_SERVER_IMAGE"
        trap 'KV_SERVER_IMAGE="$KV_SERVER_IMAGE_CALLER"; export KV_SERVER_IMAGE; rm -rf "$HDR_DIR"' EXIT
    else
        trap 'unset KV_SERVER_IMAGE; rm -rf "$HDR_DIR"' EXIT
    fi
    case "$flavour" in
        openbao) KV_SERVER_IMAGE="openbao/openbao:2.7.3"; export KV_SERVER_IMAGE ;;
        vault) KV_SERVER_IMAGE="hashicorp/vault:2.2.1"; export KV_SERVER_IMAGE ;;
        *)
            echo "ERROR: FERROWARDEN_TEST_KV must be openbao or vault, not '$flavour'" >&2
            exit 1
            ;;
    esac

    echo "[1/5] Generating secrets..."
    gen_token_file "$SECRETS_DIR/ferrowarden_admin_key" 48
    gen_token_file "$SECRETS_DIR/notify_webhook_token" 40
    gen_token_file "$SECRETS_DIR/metrics_token" 40
    # TEST FIXTURES ONLY: readable to every UID, as in the native stack (the
    # containers run as other UIDs). The KV root token and unseal key are not
    # touched: they stay mode 600.
    chmod 644 "$SECRETS_DIR/ferrowarden_admin_key" "$SECRETS_DIR/notify_webhook_token" "$SECRETS_DIR/metrics_token"
    gen_ssh_keys

    echo ""
    echo "[2/5] Building the images..."
    $COMPOSE --profile setup build kv-seed-prep ferrowarden-kv mock-api ssh-target

    echo ""
    echo "[3/5] Starting the KV server ($flavour) and configuring it..."
    $COMPOSE up -d kv-server
    $COMPOSE run --rm kv-setup
    # The ferrowarden-kv container (UID 999) reads these two as docker secrets;
    # the root token and the unseal key stay private. Rewritten by this script
    # (same bytes), so that Docker Desktop, which keeps the owner and mode a
    # container gave a bind-mounted file, makes them readable too.
    for f in kv_role_id kv_secret_id; do
        cat "$SECRETS_DIR/$f" > "$SECRETS_DIR/$f.tmp"
        mv -f "$SECRETS_DIR/$f.tmp" "$SECRETS_DIR/$f"
        chmod 644 "$SECRETS_DIR/$f"
    done

    echo ""
    echo "[4/5] Starting mock-api, ssh-target and ferrowarden-kv..."
    # The SSH target is recreated, so that it has the keys of this run; its
    # healthcheck waits for sshd.
    $COMPOSE up -d --force-recreate --wait ssh-target
    $COMPOSE up -d mock-api ferrowarden-kv
    echo "  Waiting for ferrowarden-kv to sign in and start accepting requests..."
    wait_ready ferrowarden-kv "$FERROWARDEN_KV_URL"
    echo "  Stack is healthy."

    echo ""
    echo "[5/5] Creating the KV test agent key and writing .env.test..."
    local admin_key response token
    admin_key="$(cat "$SECRETS_DIR/ferrowarden_admin_key")"
    if ! response=$(curl -sf --max-time 20 -X POST "$FERROWARDEN_KV_URL/v1/admin/keys" \
        -H "@$(admin_header_file)" \
        -H "Content-Type: application/json" \
        -d '{"name": "integration-test-kv-agent", "credentials": ["*"], "methods": ["*"]}'); then
        echo "  ERROR: the request to create the agent key at $FERROWARDEN_KV_URL failed - check the ferrowarden-kv logs" >&2
        $COMPOSE logs ferrowarden-kv >&2
        exit 1
    fi
    token=$(printf '%s' "$response" | python3 -c "
import sys, json
print(json.load(sys.stdin).get('token', ''), end='')
" 2>/dev/null)
    if [ -z "$token" ]; then
        echo "  ERROR: failed to create the agent key at $FERROWARDEN_KV_URL - check the ferrowarden-kv logs" >&2
        exit 1
    fi
    printf '%s' "$token" > "$SECRETS_DIR/test_kv_agent_key"
    chmod 600 "$SECRETS_DIR/test_kv_agent_key"
    echo "  Agent key written to $SECRETS_DIR/test_kv_agent_key"

    # The approvers come from the CLI: the tests approve with their codes (the
    # admin UI signs in through the store, with the accounts kv-setup made).
    enrol_approvers ferrowarden-kv "$SECRETS_DIR/test_kv_approvers"

    # .env.test: the KV lines sit between two markers. A file that is there
    # (the native stack's) keeps its other lines; one that is not gets the
    # lines every suite needs.
    local kv_block
    kv_block="# --- KV backend (FERROWARDEN_TEST_BACKEND=kv): written by scripts/dev-setup.sh, FERROWARDEN_TEST_KV=$flavour
FERROWARDEN_TEST_KV_URL=$FERROWARDEN_KV_URL
FERROWARDEN_TEST_KV_UI_URL=$FERROWARDEN_KV_UI_URL
FERROWARDEN_TEST_KV_AGENT_KEY=$token
FERROWARDEN_TEST_KV_METRICS_URL=$FERROWARDEN_KV_METRICS_URL
FERROWARDEN_TEST_KV_FLAVOUR=$flavour
FERROWARDEN_TEST_KV_SERVER_ADDR=$FERROWARDEN_KV_SERVER_ADDR
FERROWARDEN_TEST_KV_APPROVERS_FILE=secrets-test/test_kv_approvers
FERROWARDEN_TEST_KV_UI_USERS_FILE=secrets-test/test_kv_ui_users
# --- end KV backend"
    if [ -f .env.test ]; then
        # The file's other lines stay (the native stack's), but the lines the
        # two stacks share are set from this run's secrets, so that a stale
        # value cannot survive. The values go in through the environment.
        FW_ADMIN_KEY="$admin_key" \
        FW_NOTIFY_TOKEN="$(cat "$SECRETS_DIR/notify_webhook_token")" \
        FW_METRICS_TOKEN="$(cat "$SECRETS_DIR/metrics_token")" \
        FW_MOCK_URL="$MOCK_API_URL" \
        python3 -I -c '
import os, re
shared = {
    "FERROWARDEN_INTEGRATION": "1",
    "FERROWARDEN_TEST_ADMIN_KEY": os.environ["FW_ADMIN_KEY"],
    "FERROWARDEN_TEST_NOTIFY_TOKEN": os.environ["FW_NOTIFY_TOKEN"],
    "FERROWARDEN_TEST_METRICS_TOKEN": os.environ["FW_METRICS_TOKEN"],
    "MOCK_API_URL": os.environ["FW_MOCK_URL"],
}
out, skipping, seen = [], False, set()
with open(".env.test", encoding="utf-8") as f:
    for line in f.read().splitlines():
        if line.startswith("# --- KV backend"):
            skipping = True
        if skipping:
            skipping = not line.startswith("# --- end KV backend")
            continue
        m = re.match(r"([A-Za-z_][A-Za-z0-9_]*)=", line)
        if m and m.group(1) in shared:
            out.append(m.group(1) + "=" + shared[m.group(1)])
            seen.add(m.group(1))
        else:
            out.append(line)
for key, value in shared.items():
    if key not in seen:
        out.append(key + "=" + value)
with open(".env.test.new", "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(out) + "\n")
'
    else
        cat > .env.test.new <<EOF
# Auto-generated by scripts/dev-setup.sh (the KV stack)
# Source this file to configure the integration tests:
#   set -a; . ./.env.test; set +a
#   FERROWARDEN_TEST_BACKEND=kv cargo test --test integration --test mcp -- --test-threads=1
#
# These values are for the test environment only. Never use in production.

FERROWARDEN_INTEGRATION=1
FERROWARDEN_TEST_ADMIN_KEY=$admin_key
FERROWARDEN_TEST_NOTIFY_TOKEN=$(cat "$SECRETS_DIR/notify_webhook_token")
FERROWARDEN_TEST_METRICS_TOKEN=$(cat "$SECRETS_DIR/metrics_token")
MOCK_API_URL=$MOCK_API_URL
EOF
    fi
    printf '%s\n' "$kv_block" >> .env.test.new
    mv .env.test.new .env.test

    echo ""
    echo "=================================================="
    echo " KV stack ready ($flavour)."
    echo "=================================================="
    echo ""
    $COMPOSE ps
    echo ""
    echo "To run the suites against it:"
    echo "  set -a; . ./.env.test; set +a"
    echo "  FERROWARDEN_TEST_BACKEND=kv cargo test --test integration --test mcp -- --test-threads=1"
    echo "  FERROWARDEN_TEST_BACKEND=kv scripts/check-no-secrets.sh"
    echo ""
    echo "To reset the test stack (down -v deletes the test stack's volumes):"
    echo "  docker compose -f docker-compose.test.yml down -v"
    echo "  rm -f secrets-test/kv_root_token secrets-test/kv_unseal_key secrets-test/kv_role_id secrets-test/kv_secret_id secrets-test/kv_ca.crt secrets-test/test_kv_agent_key secrets-test/test_kv_approvers secrets-test/test_kv_ui_users secrets-test/kv_ui_mfa_method"
}

echo "=================================================="
echo " Ferrowarden Dev Environment Setup"
echo "=================================================="
echo ""

# ── Check prerequisites ───────────────────────────────────────────────────────

if ! command -v docker > /dev/null 2>&1; then
    echo "ERROR: docker is not installed or not on PATH" >&2
    exit 1
fi

if ! docker compose version > /dev/null 2>&1; then
    echo "ERROR: docker compose (v2) is required" >&2
    exit 1
fi

# python3 is needed unconditionally: the card fixtures and the agent-key
# parsing use it. openssl is optional (the dev TLS certificate; the random
# tokens fall back to python3 without it).
if ! command -v python3 > /dev/null 2>&1; then
    echo "ERROR: python3 is required (card fixtures, agent-key parsing)" >&2
    exit 1
fi

mkdir -p "$SECRETS_DIR"
mkdir -p ./certs

# The KV stack, when asked for: nothing of the native stack runs.
if [ -n "${FERROWARDEN_TEST_KV:-}" ]; then
    setup_kv "$FERROWARDEN_TEST_KV"
    exit 0
fi

# ── Generate secrets (if not already present) ────────────────────────────────

check_pki_names

echo "[1/7] Generating secrets..."

if [ ! -f "$SECRETS_DIR/bw_master_password" ]; then
    # For the test environment, we use a fixed well-known test password.
    # This is intentional: test fixtures need reproducibility.
    # This password protects only fake test credentials — never use it in production.
    printf 'ferrowarden-test-master-pw' > "$SECRETS_DIR/bw_master_password"
    echo "  Generated: bw_master_password (test fixture — intentionally simple)"
else
    echo "  Skipping: bw_master_password already exists"
fi

if [ ! -f "$SECRETS_DIR/ferrowarden_admin_key" ]; then
    if command -v openssl > /dev/null 2>&1; then
        openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 48 \
            > "$SECRETS_DIR/ferrowarden_admin_key"
    else
        python3 -c "
import secrets, string
chars = string.ascii_letters + string.digits
print(''.join(secrets.choice(chars) for _ in range(48)), end='')
" > "$SECRETS_DIR/ferrowarden_admin_key"
    fi
    echo "  Generated: ferrowarden_admin_key"
else
    echo "  Skipping: ferrowarden_admin_key already exists"
fi

# Bearer token for the notifier's webhook to the mock API's notification sink
# (docker-compose.test.yml). Test fixture; the secret gate checks for it.
if [ ! -f "$SECRETS_DIR/notify_webhook_token" ]; then
    if command -v openssl > /dev/null 2>&1; then
        openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 40 \
            > "$SECRETS_DIR/notify_webhook_token"
    else
        python3 -c "
import secrets, string
chars = string.ascii_letters + string.digits
print(''.join(secrets.choice(chars) for _ in range(40)), end='')
" > "$SECRETS_DIR/notify_webhook_token"
    fi
    echo "  Generated: notify_webhook_token"
else
    echo "  Skipping: notify_webhook_token already exists"
fi

# Bearer token for the Prometheus metrics listener of Ferrowarden
# (docs/metrics.md, docker-compose.test.yml). Test fixture; the
# secret gate checks for it, and it must never appear in a scrape.
if [ ! -f "$SECRETS_DIR/metrics_token" ]; then
    if command -v openssl > /dev/null 2>&1; then
        openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 40 \
            > "$SECRETS_DIR/metrics_token"
    else
        python3 -c "
import secrets, string
chars = string.ascii_letters + string.digits
print(''.join(secrets.choice(chars) for _ in range(40)), end='')
" > "$SECRETS_DIR/metrics_token"
    fi
    echo "  Generated: metrics_token"
else
    echo "  Skipping: metrics_token already exists"
fi

# The seeded card (tests/seed/credentials.json, `test_card`): a test card
# number that passes the Luhn check and a security code, made here at random
# so that no card value is a literal anywhere in the repository. Test
# fixtures; the secret gate checks for both.
if [ ! -s "$SECRETS_DIR/test_card_number" ] || [ ! -s "$SECRETS_DIR/test_card_code" ]; then
    python3 -c "
import secrets

def luhn_ok(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0

body = '4' + ''.join(str(secrets.randbelow(10)) for _ in range(14))
number = next(body + str(c) for c in range(10) if luhn_ok(body + str(c)))
code = ''.join(str(secrets.randbelow(10)) for _ in range(4))
open('$SECRETS_DIR/test_card_number', 'w').write(number)
open('$SECRETS_DIR/test_card_code', 'w').write(code)
"
    echo "  Generated: test_card_number, test_card_code"
else
    echo "  Skipping: test_card_number and test_card_code already exist"
fi

gen_ssh_keys
gen_archive_secrets

# TEST FIXTURES ONLY: the test stack's containers run as UID 999
# (ferrowarden) and 1000 (the setup containers), and Compose mounts file secrets with
# their host owner and mode, so make them readable to every UID. These
# protect only fake credentials. Production uses chown instead — see
# docs/setup.md.
# (The KV stack's root token and unseal key are the exception: they stay 600,
# and so do the SSH target's private keys.)
for f in "$SECRETS_DIR"/*; do
    case "$(basename "$f")" in
        kv_root_token|kv_unseal_key|test_kv_ui_users|test_hidden_ui_accounts|test_ssh_read_key|test_ssh_write_key) ;;
        archive_s3.json) ;;
        *) chmod 644 "$f" 2>/dev/null || true ;;
    esac
done

# ── Generate self-signed TLS certificate (if not already present) ────────────

echo ""
echo "[1b/7] Generating TLS certificate..."

if [ ! -f ./certs/server.crt ] || [ ! -f ./certs/server.key ]; then
    if command -v openssl > /dev/null 2>&1; then
        # EC P-256 (not Ed25519): Windows Schannel clients cannot validate
        # Ed25519 certificates. Most modern clients require the SAN.
        MSYS_NO_PATHCONV=1 openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
            -keyout ./certs/server.key \
            -out ./certs/server.crt \
            -days 365 -nodes \
            -subj "/CN=ferrowarden-test" \
            -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
            > /dev/null 2>&1
        # Dev-only throwaway key: world-readable so the container user (UID 999)
        # can read it through the bind mount (docker-compose.test-tls.yml).
        # Production keys must instead be chowned to 999 — see docs/setup.md.
        chmod 644 ./certs/server.key
        echo "  Generated: certs/server.crt + certs/server.key (self-signed, 1 year)"
        echo "  NOTE: This is a dev-only certificate. Import certs/server.crt into"
        echo "        your test HTTP client so that it trusts this certificate."
    else
        echo "  WARNING: openssl not found — skipping TLS cert generation."
        echo "  To use TLS, generate certs/server.crt and certs/server.key manually."
        echo "  See certs/README.md for instructions."
    fi
else
    echo "  Skipping: certs/server.crt and certs/server.key already exist"
fi

# ── Build the images ──────────────────────────────────────────────────────────
# Explicitly, so a stale image from an earlier run cannot be reused: Compose
# builds an image only when it is missing.

echo ""
echo "[1c/7] Building the images..."
$COMPOSE --profile setup build

# ── Start Vaultwarden (signups enabled for initial account creation) ──────────

echo ""
echo "[2/7] Starting Vaultwarden (signups enabled)..."
VAULTWARDEN_SIGNUPS_ALLOWED=true $COMPOSE up -d vaultwarden

# Give Vaultwarden a moment to initialize before the setup container connects
sleep 3

# ── Run vault-setup (register account + create API key) ───────────────────────

echo ""
echo "[3/7] Creating Vaultwarden account and API key..."

# VAULTWARDEN_SIGNUPS_ALLOWED must be set for compose itself (not just with -e):
# `run` re-applies the vaultwarden service config, and without it compose would
# recreate Vaultwarden with signups disabled before registration runs.
# The master password is passed by name (`-e NAME`, from the environment of this
# one command), not as `-e NAME=value`: that would put it in the argument list
# of docker, which `ps` shows to every local user.
SETUP_MASTER_PASSWORD="$(cat "$SECRETS_DIR/bw_master_password")" \
VAULTWARDEN_SIGNUPS_ALLOWED=true $COMPOSE run --rm \
    -e SETUP_EMAIL="${SETUP_EMAIL:-admin@ferrowarden.test}" \
    -e SETUP_MASTER_PASSWORD \
    vault-setup

chmod 644 "$SECRETS_DIR/bw_client_id" "$SECRETS_DIR/bw_client_secret"   # test fixtures; see above
echo "  API credentials written to secrets-test/"

# ── Disable signups ────────────────────────────────────────────────────────────

echo ""
echo "[4/7] Disabling Vaultwarden signups..."
$COMPOSE stop vaultwarden
VAULTWARDEN_SIGNUPS_ALLOWED=false $COMPOSE up -d vaultwarden
sleep 2
echo "  Signups disabled."

# ── Run vault-seeder ──────────────────────────────────────────────────────────

echo ""
echo "[5/7] Seeding test credentials..."
TEST_CARD_NUMBER="$(cat "$SECRETS_DIR/test_card_number")"
TEST_CARD_CODE="$(cat "$SECRETS_DIR/test_card_code")"
export TEST_CARD_NUMBER TEST_CARD_CODE
# The SSH keys, whole (a private key is a multi-line value; the seeder ends it
# with the line break a key file has).
TEST_SSH_READ_PRIVATE_KEY="$(tr -d '\r' < "$SECRETS_DIR/test_ssh_read_key")"
TEST_SSH_READ_PUBLIC_KEY="$(tr -d '\r\n' < "$SECRETS_DIR/test_ssh_read_key.pub")"
TEST_SSH_WRITE_PRIVATE_KEY="$(tr -d '\r' < "$SECRETS_DIR/test_ssh_write_key")"
TEST_SSH_WRITE_PUBLIC_KEY="$(tr -d '\r\n' < "$SECRETS_DIR/test_ssh_write_key.pub")"
export TEST_SSH_READ_PRIVATE_KEY TEST_SSH_READ_PUBLIC_KEY TEST_SSH_WRITE_PRIVATE_KEY TEST_SSH_WRITE_PUBLIC_KEY
$COMPOSE run --rm vault-seeder
unset TEST_SSH_READ_PRIVATE_KEY TEST_SSH_READ_PUBLIC_KEY TEST_SSH_WRITE_PRIVATE_KEY TEST_SSH_WRITE_PUBLIC_KEY

# ── Start the full test stack ─────────────────────────────────────────────────

echo ""
echo "[6/7] Starting full test stack (ferrowarden, ferrowarden-cards, ferrowarden-hidden, mock-api, ssh-target, seaweedfs)..."
# The secret files were written again above, some by rename (a new inode): a
# running container keeps its mount on the old file, so recreate the three
# Ferrowarden services to give them the files as they are now.
$COMPOSE up -d mock-api
# The SSH target gets the public keys (compose secrets) at its start, so it is
# recreated too; its healthcheck waits for sshd.
$COMPOSE up -d --force-recreate --wait ssh-target
# The audit archive's store comes with ferrowarden (it depends on archive-setup,
# which makes the bucket with Object Lock once seaweedfs answers). The store
# is recreated as well, to read the identities of this run.
$COMPOSE up -d --force-recreate seaweedfs
$COMPOSE up -d --force-recreate ferrowarden ferrowarden-cards ferrowarden-hidden

echo "  Waiting for ferrowarden to unlock and start accepting requests..."
wait_ready ferrowarden "$FERROWARDEN_URL"

echo "  Waiting for ferrowarden-cards (cards switched on)..."
wait_ready ferrowarden-cards "$FERROWARDEN_CARDS_URL"

echo "  Waiting for ferrowarden-hidden (hidden passwords allowed)..."
wait_ready ferrowarden-hidden "$FERROWARDEN_HIDDEN_URL"

echo "  Stack is healthy."

# ── Create test agent key ─────────────────────────────────────────────────────

echo ""
echo "[7/7] Creating the test agent key..."

response=$(curl -sf -X POST "$FERROWARDEN_URL/v1/admin/keys" \
    -H "@$(admin_header_file)" \
    -H "Content-Type: application/json" \
    -d '{"name": "integration-test-agent", "credentials": ["*"], "methods": ["*"], "create": ["agent_*"]}')
token=$(printf '%s' "$response" | python3 -c "
import sys, json
print(json.load(sys.stdin).get('token', ''), end='')
" 2>/dev/null)
if [ -z "$token" ]; then
    # An empty key would only fail later, in the tests and the secret gate.
    echo "  ERROR: failed to create the agent key at $FERROWARDEN_URL - check the ferrowarden logs" >&2
    exit 1
else
    printf '%s' "$token" > "$SECRETS_DIR/test_agent_key"
    chmod 600 "$SECRETS_DIR/test_agent_key"
    echo "  Agent key written to $SECRETS_DIR/test_agent_key"
fi

# The agent key of the instance with cards on (a key belongs to one instance).
cards_response=$(curl -sf -X POST "$FERROWARDEN_CARDS_URL/v1/admin/keys" \
    -H "@$(admin_header_file)" \
    -H "Content-Type: application/json" \
    -d '{"name": "integration-test-cards-agent", "credentials": ["*"], "methods": ["*"]}')
cards_token=$(printf '%s' "$cards_response" | python3 -c "
import sys, json
print(json.load(sys.stdin).get('token', ''), end='')
" 2>/dev/null)
if [ -z "$cards_token" ]; then
    # An empty key would only fail later, in the tests and the secret gate.
    echo "  ERROR: failed to create the agent key at $FERROWARDEN_CARDS_URL - check the ferrowarden-cards logs" >&2
    exit 1
else
    printf '%s' "$cards_token" > "$SECRETS_DIR/test_cards_agent_key"
    chmod 600 "$SECRETS_DIR/test_cards_agent_key"
    echo "  Cards agent key written to $SECRETS_DIR/test_cards_agent_key"
fi

# The agent key of the instance with hidden passwords allowed: the seeded
# hidden-password item only, to the mock API's host (its target is the
# instance's allowed_targets).
hidden_response=$(curl -sf -X POST "$FERROWARDEN_HIDDEN_URL/v1/admin/keys" \
    -H "@$(admin_header_file)" \
    -H "Content-Type: application/json" \
    -d '{"name": "integration-test-hidden-agent", "credentials": ["hidden_password_item"], "methods": ["*"]}')
hidden_token=$(printf '%s' "$hidden_response" | python3 -c "
import sys, json
print(json.load(sys.stdin).get('token', ''), end='')
" 2>/dev/null)
if [ -z "$hidden_token" ]; then
    # An empty key would only fail later, in the tests and the secret gate.
    echo "  ERROR: failed to create the agent key at $FERROWARDEN_HIDDEN_URL - check the ferrowarden-hidden logs" >&2
    exit 1
else
    printf '%s' "$hidden_token" > "$SECRETS_DIR/test_hidden_agent_key"
    chmod 600 "$SECRETS_DIR/test_hidden_agent_key"
    echo "  Hidden agent key written to $SECRETS_DIR/test_hidden_agent_key"
fi

# ── Enrol the test approvers ──────────────────────────────────────────────────
# An approval through the admin API or a notification link needs an approver's
# one-time code (docs/read-write-credentials.md), so every instance gets a
# pool of approvers. The tests read their URIs from these files.

echo ""
echo "[7b/7] Enrolling the test approvers..."
enrol_approvers ferrowarden "$SECRETS_DIR/test_approvers"
enrol_approvers ferrowarden-cards "$SECRETS_DIR/test_cards_approvers"
enrol_approvers ferrowarden-hidden "$SECRETS_DIR/test_hidden_approvers"

# ── Add the local account of the admin UI ─────────────────────────────────────
# ferrowarden-hidden runs with ui.local_accounts on (docs/admin-ui.md); the
# test_local_ui_* tests sign in with this account.

echo ""
echo "[7c/7] Adding the local UI account on ferrowarden-hidden..."
enrol_ui_account ferrowarden-hidden "$SECRETS_DIR/test_hidden_ui_accounts"

# ── Write .env.test ───────────────────────────────────────────────────────────

# The KV stack's lines (scripts/dev-setup.sh with FERROWARDEN_TEST_KV), when
# the file has them, are kept.
kv_lines=""
if [ -f .env.test ]; then
    kv_lines="$(sed -n '/^# --- KV backend/,/^# --- end KV backend/p' .env.test)"
fi

cat > .env.test <<EOF
# Auto-generated by scripts/dev-setup.sh
# Source this file to configure integration tests:
#   set -a; . ./.env.test; set +a; cargo test --test integration
#
# These values are for the test environment only. Never use in production.

FERROWARDEN_INTEGRATION=1
FERROWARDEN_TEST_URL=$FERROWARDEN_URL
FERROWARDEN_TEST_UI_URL=$FERROWARDEN_UI_URL
FERROWARDEN_TEST_ADMIN_KEY=$(cat "$SECRETS_DIR/ferrowarden_admin_key")
FERROWARDEN_TEST_AGENT_KEY=$(cat "$SECRETS_DIR/test_agent_key" 2>/dev/null || echo "")
FERROWARDEN_TEST_NOTIFY_TOKEN=$(cat "$SECRETS_DIR/notify_webhook_token")
FERROWARDEN_TEST_METRICS_URL=$FERROWARDEN_METRICS_URL
FERROWARDEN_TEST_METRICS_TOKEN=$(cat "$SECRETS_DIR/metrics_token")
MOCK_API_URL=$MOCK_API_URL
# The second instance (vault.allow_cards = true), its agent key (the admin key
# and the metrics token are the same) and the seeded card.
FERROWARDEN_TEST_CARDS_URL=$FERROWARDEN_CARDS_URL
FERROWARDEN_TEST_CARDS_UI_URL=$FERROWARDEN_CARDS_UI_URL
FERROWARDEN_TEST_CARDS_AGENT_KEY=$(cat "$SECRETS_DIR/test_cards_agent_key" 2>/dev/null || echo "")
FERROWARDEN_TEST_CARDS_METRICS_URL=$FERROWARDEN_CARDS_METRICS_URL
# The third instance (vault.allow_hidden_passwords = true) and its agent key
# (the admin key and the metrics token are the same).
FERROWARDEN_TEST_HIDDEN_URL=$FERROWARDEN_HIDDEN_URL
FERROWARDEN_TEST_HIDDEN_UI_URL=$FERROWARDEN_HIDDEN_UI_URL
FERROWARDEN_TEST_HIDDEN_AGENT_KEY=$(cat "$SECRETS_DIR/test_hidden_agent_key" 2>/dev/null || echo "")
FERROWARDEN_TEST_HIDDEN_METRICS_URL=$FERROWARDEN_HIDDEN_METRICS_URL
FERROWARDEN_TEST_CARD_NUMBER=$(cat "$SECRETS_DIR/test_card_number")
FERROWARDEN_TEST_CARD_CODE=$(cat "$SECRETS_DIR/test_card_code")
# The test approvers of each instance: files of otpauth:// URIs, one per line
# (secrets: never printed).
FERROWARDEN_TEST_APPROVERS_FILE=secrets-test/test_approvers
FERROWARDEN_TEST_CARDS_APPROVERS_FILE=secrets-test/test_cards_approvers
FERROWARDEN_TEST_HIDDEN_APPROVERS_FILE=secrets-test/test_hidden_approvers
# The local account of the admin UI on the third instance: one line of the
# name, the password and the otpauth:// URI, space separated (secrets: never
# printed).
FERROWARDEN_TEST_HIDDEN_UI_ACCOUNTS_FILE=secrets-test/test_hidden_ui_accounts
EOF
if [ -n "$kv_lines" ]; then
    printf '%s\n' "$kv_lines" >> .env.test
fi

echo ""
echo "=================================================="
echo " Setup complete."
echo "=================================================="
echo ""
echo "Services running:"
$COMPOSE ps
echo ""
echo "To run the integration tests (including the seed-data checks) and the MCP suite:"
echo "  set -a; . ./.env.test; set +a; cargo test --test integration --test mcp -- --test-threads=1"
echo ""
echo "To stop the stack:"
echo "  docker compose -f docker-compose.test.yml down"
echo ""
echo "To reset everything (down -v deletes the test stack's volumes):"
echo "  docker compose -f docker-compose.test.yml down -v"
echo "  rm -f secrets-test/bw_client_id secrets-test/bw_client_secret secrets-test/test_agent_key secrets-test/test_cards_agent_key secrets-test/test_hidden_agent_key"
echo "  rm -f secrets-test/test_approvers secrets-test/test_cards_approvers secrets-test/test_hidden_approvers secrets-test/test_hidden_ui_accounts"
echo "  rm -f secrets-test/test_ssh_read_key secrets-test/test_ssh_read_key.pub secrets-test/test_ssh_write_key secrets-test/test_ssh_write_key.pub secrets-test/test_install_key secrets-test/test_install_key.pub"
echo "  rm -f secrets-test/archive_*"
echo "  ./scripts/dev-setup.sh"
