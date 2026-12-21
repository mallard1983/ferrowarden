#!/bin/sh
# docker/kv-setup.sh
#
# One-shot setup of the test stack's KV server (docker-compose.test.yml,
# `kv-setup`; docs/kv-backend.md): OpenBao or HashiCorp Vault, in server mode.
# It runs in a container of the server's own image, and does everything with
# the server's own CLI (`bao` or `vault`, picked as docker/kv-server-entrypoint.sh
# picks it), so that the same commands work against both servers and no
# program of ours speaks HTTP to the server or handles a credential.
#
# The seed data is not read from the seed files here: the step before it
# (`kv-seed-prep`, docker/kv-seed-prep.js, no network) turns them and the
# documentation into the files that are found in $KV_SEED_DIR.
#
# What it does, in order, and what it leaves alone when it is run again:
#   1. Waits for the server, and initialises it (one key share) if it is not
#      yet. The root token and the unseal key go to $SECRETS_DIR at once, in
#      files of mode 600 (kv_root_token, kv_unseal_key), and are never printed.
#      Initialised but without those files: stops and says how to start over.
#   2. Unseals it when it is sealed.
#   3. Enables KV version 2 at `secret/`, the AppRole auth method and
#      `userpass` (the admin UI signs in through it), when they are not.
#   4. Writes the policy `ferrowarden-read`, taken from the first ```hcl block
#      of docs/kv-backend.md: the documented minimal read-only policy, and
#      `ferrowarden-managed`, that block with the second one added (the write
#      section for creating and rotating under agents/managed/), so that the
#      documentation is what is tested.
#   5. Writes the AppRole role `ferrowarden` (the documented settings, with
#      `ferrowarden-managed`: the test instance creates and rotates), and the
#      role ID and a secret ID to $SECRETS_DIR (kv_role_id, kv_secret_id, mode
#      600). An existing secret ID that still signs in is kept.
#   6. Seeds the credentials of tests/seed/credentials.json and the KV-only
#      cases of tests/seed/kv.json as KV secrets under `agents/` (the mapping
#      is in docker/kv-seed-prep.js). A secret that already holds what it
#      should is not written again. The two SSH keys of the SSH target are
#      made here from the key files in $SECRETS_DIR (test_ssh_read_key,
#      test_ssh_write_key and their .pub), which scripts/dev-setup.* made: the
#      data is built in the scratch space and given to the CLI as a file.
#   7. Sets up the admin UI's sign-in (docs/admin-ui.md): the policy
#      `ferrowarden-ui-admin` (`update` on the sentinel secret, nothing else),
#      a TOTP login-MFA method with its enforcement, and three userpass
#      accounts with random passwords: `fw-ui-admin` (the policy, MFA),
#      `fw-ui-nomfa` (the policy, no MFA) and `fw-ui-reader` (no policy, MFA).
#      The passwords and the TOTP links go to $SECRETS_DIR/test_kv_ui_users
#      (mode 600, one `name password otpauth-link-or-dash` line per account;
#      kept as they are on a rerun while the server still has them) and the
#      method ID to kv_ui_mfa_method. Never printed.
#   8. Copies the published CA bundle to $SECRETS_DIR/kv_ca.crt, for the
#      tests that call the server from the host.
#
# How a credential is handled: the CLI reads the root token from the
# environment (set from its file inside this process, never in an argument),
# and is given the unseal key, the role ID and the secret ID as `key=@file`
# (a file it reads itself). A value that the CLI prints (the init output, the
# new secret ID) goes to a file or a variable here, never to the log; the files
# are made with umask 077. Nothing secret is on a command line, in `ps` or in
# the log: only fixed text and counts are printed.
#
# Environment:
#   KV_ADDR      the server (default https://kv-server:8200)
#   KV_CA_FILE   the CA bundle its certificate is signed by (default
#                /ca-public/ca.crt, the internal-ca-public volume)
#   SECRETS_DIR  where the files go (default /secrets)
#   KV_SEED_DIR  the output of kv-seed-prep (default /kvseed)
#   KV_MAX_WAIT  seconds to wait for the server (default 90)
set -eu

addr=${KV_ADDR:-https://kv-server:8200}
ca_file=${KV_CA_FILE:-/ca-public/ca.crt}
secrets=${SECRETS_DIR:-/secrets}
seed=${KV_SEED_DIR:-/kvseed}
max_wait=${KV_MAX_WAIT:-90}

mount=secret
prefix=agents
policy=ferrowarden-read
managed_policy=ferrowarden-managed
role=ferrowarden

log() {
    echo "[kv-setup] $*"
}

fail() {
    echo "[kv-setup] ERROR: $*" >&2
    exit 1
}

case $max_wait in
    '' | *[!0-9]*) fail "KV_MAX_WAIT is not a number of seconds" ;;
esac

if command -v bao > /dev/null 2>&1; then
    bin=bao
elif command -v vault > /dev/null 2>&1; then
    bin=vault
else
    fail "neither bao nor vault is in this image"
fi

# Both binaries read their own prefix (OpenBao's BAO_*, Vault's VAULT_*); the
# one the image does not use is ignored.
export BAO_ADDR="$addr" VAULT_ADDR="$addr"
export BAO_CACERT="$ca_file" VAULT_CACERT="$ca_file"
export HOME=/tmp
unset BAO_TOKEN VAULT_TOKEN

# Private scratch space for the init output and the compared answers. It is in
# the container, not on a mount, and goes with it.
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"; rm -f "$secrets"/.kv-setup.tmp.* 2> /dev/null || true' EXIT

# ── Files ────────────────────────────────────────────────────────────────────

# A private file (mode 600), without a trailing newline: the value is read
# back as it is. Written as a new file and moved into place, so that it is
# ours and its mode is 600: one an earlier run wrote (for another UID) belongs
# to someone else and cannot be chmod-ed.
put_private() {
    tmp="$secrets/.kv-setup.tmp.$$"
    rm -f "$tmp"
    printf '%s' "$2" > "$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" "$secrets/$1"
}

# The contents of a file in $secrets, or nothing when there is no such file.
read_secret() {
    if [ ! -e "$secrets/$1" ]; then
        return 0
    fi
    if [ ! -r "$secrets/$1" ]; then
        fail "cannot read $1 in the secrets directory. It was probably written by another user: remove the kv_* files in secrets-test/ that this script owns, and reset the stack with \`docker compose -f docker-compose.test.yml down -v\`, then run the setup again."
    fi
    cat "$secrets/$1"
}

# ── Server ───────────────────────────────────────────────────────────────────

# `status` exits 0 when the server is unsealed, 2 when it is sealed (or not
# yet initialised) and 1 when it cannot be reached.
status_rc() {
    rc=0
    "$bin" status > /dev/null 2>&1 || rc=$?
}

wait_for_server() {
    waited=0
    while :; do
        status_rc
        if [ "$rc" -ne 1 ]; then
            return 0
        fi
        if [ "$waited" -ge "$max_wait" ]; then
            fail "the KV server did not become ready within ${max_wait}s"
        fi
        sleep 2
        waited=$((waited + 2))
    done
}

ensure_initialised() {
    init_rc=0
    "$bin" operator init -status > /dev/null 2>&1 || init_rc=$?
    case $init_rc in
        0)
            if [ ! -e "$secrets/kv_root_token" ] || [ ! -e "$secrets/kv_unseal_key" ]; then
                fail "the server is initialised, but secrets-test/ has no kv_root_token and kv_unseal_key to go with it. Reset the KV stack: \`docker compose -f docker-compose.test.yml down -v\` (the test project only), then run the setup again."
            fi
            return 0
            ;;
        2) ;;
        *) fail "the server did not say whether it is initialised" ;;
    esac
    # The init prints the only copy of the unseal key and the root token. It
    # goes to a private file in the scratch space, from which both are taken at
    # once, before anything can go wrong.
    "$bin" operator init -key-shares=1 -key-threshold=1 > "$work/init" 2> /dev/null ||
        fail "the server's init failed"
    key=$(sed -n 's/^Unseal Key 1: //p' "$work/init")
    token=$(sed -n 's/^Initial Root Token: //p' "$work/init")
    if [ -z "$key" ] || [ -z "$token" ]; then
        fail "the server answered the init without a root token and a key"
    fi
    put_private kv_unseal_key "$key"
    put_private kv_root_token "$token"
    rm -f "$work/init"
    key=
    token=
    log "initialised the server (one key share); the root token and the unseal key are in secrets-test/"
}

ensure_unsealed() {
    status_rc
    if [ "$rc" -eq 2 ]; then
        if [ ! -s "$secrets/kv_unseal_key" ]; then
            fail "the server is sealed and there is no kv_unseal_key"
        fi
        # `operator unseal` takes the key as an argument or from a terminal;
        # the same API call, with the key read from its file, takes neither.
        "$bin" write sys/unseal key=@"$secrets/kv_unseal_key" > /dev/null 2>&1 ||
            fail "the server did not accept the unseal key"
        log "unsealed the server"
    fi
    # Active: the server answers requests that need a token once it has taken
    # the lock.
    waited=0
    until "$bin" secrets list > /dev/null 2>&1; do
        if [ "$waited" -ge "$max_wait" ]; then
            fail "the server did not become active within ${max_wait}s, or it does not accept the root token in secrets-test/"
        fi
        sleep 2
        waited=$((waited + 2))
    done
}

ensure_mounts() {
    mounts=$("$bin" secrets list)
    if printf '%s\n' "$mounts" | grep -q "^$mount/ "; then
        mount_type=$("$bin" read -field=type "sys/mounts/$mount")
        mount_options=$("$bin" read -field=options "sys/mounts/$mount")
        if [ "$mount_type" != kv ] || [ "$mount_options" != "map[version:2]" ]; then
            fail "$mount/ exists but is not a KV version 2 mount"
        fi
    else
        "$bin" secrets enable -path="$mount" -version=2 kv > /dev/null
        log "enabled KV version 2 at $mount/"
    fi
    auths=$("$bin" auth list)
    for method in approle userpass; do
        if ! printf '%s\n' "$auths" | grep -q "^$method/ "; then
            "$bin" auth enable "$method" > /dev/null
            log "enabled the $method auth method"
        fi
    done
}

ensure_policy_and_role() {
    "$bin" policy write "$policy" "$seed/policy.hcl" > /dev/null
    "$bin" policy write "$managed_policy" "$seed/policy-managed.hcl" > /dev/null
    # The documented role: the policy only (no default policy), a service
    # token that lives an hour and can be renewed for a day. The test
    # instance has a managed prefix, so its policy is the one with the write
    # section.
    "$bin" write "auth/approle/role/$role" \
        token_policies="$managed_policy" token_no_default_policy=true \
        token_ttl=1h token_max_ttl=24h token_type=service > /dev/null
    role_id=$("$bin" read -field=role_id "auth/approle/role/$role/role-id")
    keep=0
    if [ -s "$secrets/kv_role_id" ] && [ -s "$secrets/kv_secret_id" ] &&
        [ "$(read_secret kv_role_id)" = "$role_id" ]; then
        # Keep a secret ID that still signs in (and drop the token that proved
        # it). Both IDs are given as files.
        if login_token=$("$bin" write -field=token auth/approle/login \
            role_id=@"$secrets/kv_role_id" secret_id=@"$secrets/kv_secret_id" 2> /dev/null); then
            keep=1
            # The read-only token cannot revoke itself (no default policy):
            # the root token does it. The token to revoke is read from stdin.
            printf '%s' "$login_token" | "$bin" write auth/token/revoke token=- > /dev/null
            login_token=
        fi
    fi
    if [ "$keep" -eq 0 ]; then
        secret_id=$("$bin" write -f -field=secret_id "auth/approle/role/$role/secret-id")
        put_private kv_role_id "$role_id"
        put_private kv_secret_id "$secret_id"
        secret_id=
        log "wrote the AppRole role ID and a new secret ID to secrets-test/"
    else
        log "kept the AppRole secret ID: it still signs in"
    fi
}

# ── Seed ─────────────────────────────────────────────────────────────────────

# A file's text as the inside of a JSON string: line breaks as \n, quotes and
# backslashes escaped, carriage returns dropped (a key file made on Windows may
# have them). The file ends with a line break, so the text does too.
json_text() {
    tr -d '\r' < "$1" | awk 'BEGIN { ORS = "" } { gsub(/\\/, "\\\\"); gsub(/"/, "\\\""); print $0 "\\n" }'
}

# The data of an SSH key secret, from the key files $1 and $1.pub in $secrets:
# the private key (as the file has it) and the public key (one line, no line
# break). Writes $work/ssh.data.json, for the CLI, and $work/ssh.data.want, the
# same as `kv get -field=data -format=json` prints it, to tell a secret that
# is already as wanted. Neither goes anywhere but the scratch space.
ssh_data() {
    for f in "$1" "$1.pub"; do
        if [ ! -s "$secrets/$f" ]; then
            fail "there is no key file $f in the secrets directory: run scripts/dev-setup.sh (or .ps1), which makes it"
        fi
    done
    priv=$(json_text "$secrets/$1")
    pub=$(tr -d '\r\n' < "$secrets/$1.pub" | awk 'BEGIN { ORS = "" } { gsub(/\\/, "\\\\"); gsub(/"/, "\\\""); print }')
    printf '{"private_key":"%s","public_key":"%s"}' "$priv" "$pub" > "$work/ssh.data.json"
    printf '{\n  "private_key": "%s",\n  "public_key": "%s"\n}' "$priv" "$pub" > "$work/ssh.data.want"
    priv=
    pub=
}

# One secret, from a directory of kv-seed-prep's output, changing only what
# differs. Sets $outcome to `written` or `kept`.
seed_one() {
    dir=$1
    data_json=$dir/data.json
    data_want=$dir/data.want
    if [ -e "$dir/ssh-files" ]; then
        ssh_data "$(cat "$dir/ssh-files")"
        data_json=$work/ssh.data.json
        data_want=$work/ssh.data.want
    fi
    name=$(cat "$dir/name")
    kv_path="$prefix/$name"
    meta_path="$mount/metadata/$kv_path"

    # missing, deleted (its current version is soft-deleted or destroyed) or
    # live. `read` and `kv get` exit 2 when there is nothing to show.
    state=live
    rc=0
    "$bin" read "$meta_path" > /dev/null 2>&1 || rc=$?
    if [ "$rc" -eq 2 ]; then
        state=missing
    elif [ "$rc" -ne 0 ]; then
        fail "cannot read the metadata of a seeded secret"
    else
        rc=0
        "$bin" kv get -mount="$mount" -field=data -format=json "$kv_path" > "$work/have.data" 2> /dev/null || rc=$?
        if [ "$rc" -eq 2 ]; then
            state=deleted
        elif [ "$rc" -ne 0 ]; then
            fail "cannot read a seeded secret"
        fi
    fi

    if [ -e "$dir/deleted" ]; then
        if [ "$state" = deleted ]; then
            outcome=kept
            return 0
        fi
    elif [ "$state" = live ] && cmp -s "$work/have.data" "$data_want"; then
        # The same data. The custom metadata: a secret without any prints no
        # such field (exit 1).
        rc=0
        "$bin" read -field=custom_metadata -format=json "$meta_path" > "$work/have.meta" 2> /dev/null || rc=$?
        if [ -e "$dir/meta.want" ]; then
            if [ "$rc" -eq 0 ] && cmp -s "$work/have.meta" "$dir/meta.want"; then
                outcome=kept
                return 0
            fi
        elif [ "$rc" -eq 1 ]; then
            outcome=kept
            return 0
        fi
    fi

    "$bin" kv put -mount="$mount" "$kv_path" @"$data_json" > /dev/null
    "$bin" write "$meta_path" @"$dir/meta.json" > /dev/null
    if [ -e "$dir/deleted" ]; then
        "$bin" kv delete -mount="$mount" "$kv_path" > /dev/null
    fi
    outcome=written
}

seed_secrets() {
    total=0
    written=0
    kept=0
    for dir in "$seed"/secrets/*/; do
        if [ ! -d "$dir" ]; then
            continue
        fi
        seed_one "${dir%/}"
        total=$((total + 1))
        if [ "$outcome" = written ]; then
            written=$((written + 1))
        else
            kept=$((kept + 1))
        fi
    done
    if [ "$total" -eq 0 ]; then
        fail "there is no seed to write: did kv-seed-prep run?"
    fi
    log "seeded $total secrets under $mount/$prefix/ ($written written, $kept already as wanted)"
}

# ── Admin UI sign-in (docs/admin-ui.md) ───────────────────────────────────────

ui_policy=ferrowarden-ui-admin
ui_users_file=test_kv_ui_users
ui_method_file=kv_ui_mfa_method
ui_enforcement=ferrowarden-ui-test

# A random password: letters and digits, never printed.
random_password() {
    tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 32
}

# The policy that lets an account administer Ferrowarden: `update` on the
# sentinel secret and nothing else (the token's own `default` policy is what
# lets it ask `sys/capabilities-self` and revoke itself).
ensure_ui_policy() {
    printf 'path "%s/data/%s/.ferrowarden-admin" {\n  capabilities = ["update"]\n}\n' "$mount" "$prefix" > "$work/ui-policy.hcl"
    "$bin" policy write "$ui_policy" "$work/ui-policy.hcl" > /dev/null
}

# The TOTP login-MFA method (issuer ferrowarden-test, 30 s, 6 digits, SHA1).
# Its ID is kept in a file of secrets-test/ (it is not a secret): a method that
# the server still has is kept, any other is made again. Sets $method_id and
# $method_new (1 when it was made now, and so every TOTP secret is stale).
ensure_ui_mfa_method() {
    method_new=0
    method_id=$(read_secret "$ui_method_file")
    if [ -n "$method_id" ] && "$bin" read "identity/mfa/method/totp/$method_id" > /dev/null 2>&1; then
        return 0
    fi
    method_id=$("$bin" write -field=method_id identity/mfa/method/totp \
        issuer=ferrowarden-test period=30 key_size=20 algorithm=SHA1 digits=6 skew=1 qr_size=0) ||
        fail "could not make the TOTP login MFA method"
    if [ -z "$method_id" ]; then
        fail "the server made no login MFA method"
    fi
    # The saved enrolment links belong to the method that is gone. Drop them
    # durably BEFORE the new id is saved: a run that stops between the two
    # writes then finds no stale link, and makes the secrets again.
    stale_users=$(read_secret "$ui_users_file")
    if [ -n "$stale_users" ]; then
        stale_users=$(printf '%s\n' "$stale_users" | awk 'NF >= 2 { print $1, $2, "-" }')
        put_private "$ui_users_file" "$stale_users
"
    fi
    stale_users=
    put_private "$ui_method_file" "$method_id"
    method_new=1
    log "made the TOTP login MFA method"
}

# One account: name, whether it may administer Ferrowarden (1/0) and whether
# login MFA applies to it (1/0). Adds its line to $new_users and, for an MFA
# account, its entity ID to $mfa_entities. A password and an otpauth link that
# a run before wrote (and the server still has) are kept.
ensure_ui_user() {
    u=$1
    admin=$2
    mfa=$3
    line=$(printf '%s\n' "$old_users" | awk -v n="$u" '$1 == n { print; exit }')
    pw=$(printf '%s' "$line" | awk '{ print $2 }')
    url=$(printf '%s' "$line" | awk '{ print $3 }')
    if [ -z "$pw" ]; then
        pw=$(random_password)
        url=-
    fi
    if ! "$bin" read "auth/userpass/users/$u" > /dev/null 2>&1; then
        # A server that was made again has no secret of this account.
        url=-
    fi
    if [ "$method_new" -eq 1 ]; then
        url=-
    fi
    policies=default
    if [ "$admin" -eq 1 ]; then
        policies=$ui_policy
    fi
    printf '%s' "$pw" > "$work/ui-pw"
    "$bin" write "auth/userpass/users/$u" password=@"$work/ui-pw" token_policies="$policies" > /dev/null
    rm -f "$work/ui-pw"

    if [ "$mfa" -eq 1 ]; then
        # The entity and its alias on the userpass mount are made here, not by
        # a first login: the enforcement names the entity.
        eid=$("$bin" read -field=id "identity/entity/name/$u" 2> /dev/null || true)
        if [ -z "$eid" ]; then
            eid=$("$bin" write -field=id identity/entity name="$u") ||
                fail "could not make the entity of an admin UI account"
        fi
        # An alias that is there already is not an error (the server says so
        # in words that carry no secret).
        if ! alias_out=$("$bin" write identity/entity-alias name="$u" canonical_id="$eid" mount_accessor="$ui_accessor" 2>&1); then
            case $alias_out in
                *"already in use"* | *"already exists"* | *"same mount"*) ;;
                *) fail "could not make the alias of an admin UI account" ;;
            esac
        fi
        if [ -z "$url" ] || [ "$url" = "-" ]; then
            # A secret is made once per entity: an earlier one goes first.
            "$bin" write identity/mfa/method/totp/admin-destroy method_id="$method_id" entity_id="$eid" > /dev/null 2>&1 || true
            url=$("$bin" write -field=url identity/mfa/method/totp/admin-generate method_id="$method_id" entity_id="$eid") ||
                fail "could not make the TOTP secret of an admin UI account"
            if [ -z "$url" ]; then
                fail "the server made no TOTP secret"
            fi
        fi
        # Kept as the inside of a JSON list: the CLI sends `key=a,b` as one
        # string, and the enforcement takes lists.
        mfa_entities="${mfa_entities}${mfa_entities:+,}\"$eid\""
    else
        url=-
    fi
    new_users="${new_users}${u} ${pw} ${url}
"
    pw=
    url=
    line=
}

ensure_ui_users() {
    ensure_ui_policy
    ensure_ui_mfa_method
    ui_accessor=$("$bin" read -field=accessor sys/auth/userpass) ||
        fail "could not read the userpass mount"
    old_users=$(read_secret "$ui_users_file")
    new_users=
    mfa_entities=
    # fw-ui-admin: may administer, with login MFA. fw-ui-nomfa: may
    # administer, no MFA (the `ui.kv_require_mfa` refusal). fw-ui-reader: no
    # admin policy, with login MFA (the `not_authorized` refusal).
    ensure_ui_user fw-ui-admin 1 1
    ensure_ui_user fw-ui-nomfa 1 0
    ensure_ui_user fw-ui-reader 0 1
    # The enforcement names the two MFA accounts' entities and nobody else.
    printf '{"mfa_method_ids": ["%s"], "identity_entity_ids": [%s]}' "$method_id" "$mfa_entities" |
        "$bin" write "identity/mfa/login-enforcement/$ui_enforcement" - > /dev/null ||
        fail "could not write the login MFA enforcement"
    # One line per account: `name password otpauth-link-or-dash`. Written
    # last, so that a run that stopped half way makes the missing secrets again.
    put_private "$ui_users_file" "$new_users"
    old_users=
    new_users=
    log "configured the admin UI test accounts (3 users, login MFA on 2)"
}

# ── Main ─────────────────────────────────────────────────────────────────────

log "waiting for the KV server"
wait_for_server
ensure_initialised
token_value=$(read_secret kv_root_token)
if [ -z "$token_value" ]; then
    fail "there is no kv_root_token"
fi
# In this process only: the CLI reads it from the environment.
export BAO_TOKEN="$token_value" VAULT_TOKEN="$token_value"
token_value=
ensure_unsealed
ensure_mounts
ensure_policy_and_role
seed_secrets
ensure_ui_users
# Public: the CA the server's certificate is signed by.
tmp="$secrets/.kv-setup.tmp.$$"
rm -f "$tmp"
cp "$ca_file" "$tmp"
chmod 644 "$tmp"
mv -f "$tmp" "$secrets/kv_ca.crt"
log "done: the server is initialised, unsealed and configured"
