#!/usr/bin/env bash
# scripts/check-no-secrets.sh
#
# Secret gate for the test stack: proves that no secret value reached
# Ferrowarden's log output or its security event file.
#
# It collects every secret the test stack knows about:
#   - passwords, notes, custom field values and TOTP seeds from
#     tests/seed/credentials.json, and the password, username and note of the
#     item whose collection hides passwords (tests/seed/hidden.json)
#   - the seeded card (`test_card`): its number and its security code, which
#     scripts/dev-setup.* generates at random (.env.test), and the other card
#     values of the seed file that are literals. The number is searched as an
#     ordinary secret. The code is only three or four digits, which would match
#     ordinary numbers in a log, so it is searched where it would be a leak:
#     next to a name that says it is a security code (cvv, cvc, security_code,
#     card_code, code)
#   - the test agent key, admin key and notifier webhook token from .env.test,
#     and the agent key of the second instance (cards switched on)
#   - the vault master password from secrets-test/bw_master_password (if present)
#   - the Vaultwarden API key (secrets-test/bw_client_id, secrets-test/bw_client_secret):
#     Ferrowarden holds it, so it must never reach a log or an event
#   - the metrics bearer token (secrets-test/metrics_token)
#   - the private keys of the SSH target (secrets-test/test_ssh_read_key and
#     test_ssh_write_key, both stacks), line by line: Ferrowarden reads
#     them for a run, so no part of one may reach a log, an event or a metric
#   - the audit archive's writer secret key (secrets-test/archive_s3_secret_access_key,
#     which Ferrowarden holds) and the age identity of the archive
#     (secrets-test/archive_age_identity, which Ferrowarden must never have):
#     native stack only
#   - the TOTP secret of every test approver (the otpauth:// links that
#     scripts/dev-setup.* write to secrets-test/*approvers, named by the
#     FERROWARDEN_TEST_*APPROVERS_FILE variables of .env.test): Ferrowarden holds
#     them, so they must never reach a log, an event or a metric. The six-digit
#     one-time codes are NOT searched for: a code is short enough to match
#     ordinary numbers (ports, durations in nanoseconds, timestamps), so a plain
#     search would fail on chance and a bounded one would still guess; a code is
#     dead after 90 seconds and works once. The unit and integration tests check
#     the codes where it is meaningful (as a value of its own, in events)
#   - the password and the TOTP secret of the local UI account of the third
#     instance (secrets-test/test_hidden_ui_accounts, named by
#     FERROWARDEN_TEST_HIDDEN_UI_ACCOUNTS_FILE; native stack only), which
#     Ferrowarden holds as a hash and a seed
#   - agent tokens the integration tests created during the run, from
#     target/integration-secrets.txt (or $FERROWARDEN_GATE_EXTRA_SECRETS_FILE)
#   - every session token the mock API's login services issued during the run
#     (captured sessions, docs/sessions.md): Ferrowarden must have kept them
#     from the agent, so they must not be in its logs, events or metrics either.
#     Read from the mock's GET /__issued__, with the URL-encoded form of each.
#   - every password Ferrowarden generated for a credential created by an agent
#     (docs/managed-credentials.md) and then sent to the mock's setup API
#     (kind `created_password` in /__issued__): generated inside Ferrowarden,
#     it must never have reached a log, an event, a metric or any response
#   - every password the mock's rotating service was given: the one it was set
#     up with (kind `rotating_password`) and each replacement a rotation
#     generated and the agent set (kind `rotated_password`): the same promise
#     for rotated credentials
# then greps (fixed-string) for each of them in
#   - `docker compose -f docker-compose.test.yml logs <service>`
#   - the event file(s) copied out of the container with `docker compose cp`
#     (docker-compose.test.yml enables the file sink at
#     /data/events/events.jsonl)
#   - a scrape of the Prometheus `/metrics` endpoint (docs/metrics.md),
#     fetched with the metrics token from the host port the compose file
#     publishes (9095)
#   - any extra files given as arguments
# and exits non-zero if any value appears. Secret values are never printed:
# a hit is reported by its label (e.g. "test_api_token: value") only.
#
# Run it after the integration tests, while the stack is still up:
#   cargo test --test integration -- --test-threads=1
#   scripts/check-no-secrets.sh
#
# With FERROWARDEN_TEST_BACKEND=kv it checks the KV stack instead
# (docs/kv-backend.md, docs/cicd.md): the service `ferrowarden-kv` (its log,
# its event file and its metrics on port 9098), and as secrets
#   - every seeded KV value: the data of the seed items that the KV stack holds
#     (tests/seed/credentials.json, mapped as docker/kv-seed-prep.js maps them) and
#     of the KV-only secrets (tests/seed/kv.json)
#   - the KV server's root token and unseal key, the AppRole role ID and secret
#     ID (secrets-test/kv_root_token, kv_unseal_key, kv_role_id, kv_secret_id)
#   - the KV instance's agent key, the admin key, the notifier token and the
#     metrics token, the run-generated secrets and the issued session tokens
# The Ferrowarden token the AppRole login returned is held in memory only and
# the tests never learn it, so it cannot be searched for. Cards, the
# hidden-password item, the Vaultwarden credentials and the credentials that
# agents create and rotate are the native stack's and are not looked for.
#
# Usage: scripts/check-no-secrets.sh [extra-file ...]
#   FERROWARDEN_TEST_BACKEND=kv     check the KV stack (default: native)
#   FERROWARDEN_GATE_SKIP_DOCKER=1  scan only the extra files (self-test)
#   FERROWARDEN_GATE_SERVICES="a b" the compose services to scan (default:
#                                   "ferrowarden ferrowarden-cards ferrowarden-hidden",
#                                   or "ferrowarden-kv" with the KV backend)
#   FERROWARDEN_GATE_METRICS_HOST   host the metrics port is published on
#                                   (default: localhost)
#   FERROWARDEN_GATE_MOCK_URL       where the mock API is published, for the
#                                   issued session tokens (default:
#                                   http://localhost:7777)

set -euo pipefail
# Git Bash on Windows would otherwise rewrite the container path below.
export MSYS_NO_PATHCONV=1

cd "$(dirname "$0")/.."

COMPOSE_FILE="docker-compose.test.yml"
SEED_FILE="tests/seed/credentials.json"
HIDDEN_FILE="tests/seed/hidden.json"
ENV_FILE=".env.test"
MASTER_PW_FILE="secrets-test/bw_master_password"
BACKEND="${FERROWARDEN_TEST_BACKEND:-native}"
case "$BACKEND" in
    native) DEFAULT_SERVICES="ferrowarden ferrowarden-cards ferrowarden-hidden" ;;
    kv) DEFAULT_SERVICES="ferrowarden-kv" ;;
    *) echo "check-no-secrets: FERROWARDEN_TEST_BACKEND must be native or kv, not '$BACKEND'" >&2; exit 2 ;;
esac
SERVICES="${FERROWARDEN_GATE_SERVICES:-$DEFAULT_SERVICES}"
KV_ONLY_FILE="tests/seed/kv.json"
CONTAINER_EVENTS_DIR="/data/events"
METRICS_TOKEN_FILE="secrets-test/metrics_token"
METRICS_HOST="${FERROWARDEN_GATE_METRICS_HOST:-localhost}"
MOCK_URL="${FERROWARDEN_GATE_MOCK_URL:-http://localhost:7777}"

# The published metrics port of a compose service (empty: not scraped).
metrics_port_for() {
    case "$1" in
        ferrowarden) echo 9095 ;;
        ferrowarden-cards) echo 9096 ;;
        ferrowarden-hidden) echo 9097 ;;
        ferrowarden-kv) echo 9098 ;;
        *) echo "" ;;
    esac
}

work="$(mktemp -d)"
chmod 700 "$work"
trap 'rm -rf "$work"' EXIT

fail() { echo "check-no-secrets: $*" >&2; exit 2; }

# docker.exe on Windows does not understand Git Bash paths such as /tmp/x.
native_path() {
    if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi
}

[ -f "$SEED_FILE" ] || fail "$SEED_FILE not found"
[ -f "$HIDDEN_FILE" ] || fail "$HIDDEN_FILE not found"
[ -f "$KV_ONLY_FILE" ] || fail "$KV_ONLY_FILE not found"
[ -f "$ENV_FILE" ] || fail "$ENV_FILE not found (run scripts/dev-setup.sh first)"

PYTHON="$(command -v python3 || command -v python || true)"
[ -n "$PYTHON" ] || fail "python3 is required to read the seed file"

# ── Encodings ────────────────────────────────────────────────────────────────
# The proxy's scrubber (src/proxy/scrub.rs, `variants`) removes a credential in
# eight forms: raw, JSON-escaped (the inside of a JSON string: a seed such as
# one with `"` or `\` is written differently in events.jsonl), URL-encoded in
# upper- and lower-case hex, and base64 (standard and URL-safe, padded and
# unpadded). A leak in any of them is a leak, so each secret is searched in all
# of them. Values shorter than the scrubber's MIN_SCRUB_LEN are skipped, as the
# scrubber skips them.
# BEGIN-ENCODING-FUNCTIONS (the self-test of this script, and tests of it, extract this block)

# expand_secrets IN OUT: IN holds "label<TAB>value" lines; OUT gets one line
# per distinct form of each value, "label (<encoding> form)<TAB>encoded"; the
# raw form keeps the plain label.
expand_secrets() {
    "$PYTHON" -I - "$(native_path "$1")" <<'PY' | tr -d '\r' > "$2"
import base64, json, sys, urllib.parse

sys.stdout.reconfigure(newline="\n", encoding="utf-8")

MIN_SCRUB_LEN = 4  # src/proxy/scrub.rs

def lower_percent_hex(text):
    out, i = [], 0
    while i < len(text):
        if text[i] == "%" and i + 2 < len(text):
            out.append("%" + text[i + 1 : i + 3].lower())
            i += 3
        else:
            out.append(text[i])
            i += 1
    return "".join(out)

def forms(value):
    raw = value.encode("utf-8")
    quoted = urllib.parse.quote(value, safe="", encoding="utf-8")
    return [
        ("raw", value),
        ("JSON-escaped", json.dumps(value, ensure_ascii=False)[1:-1]),
        ("URL-encoded", quoted),
        ("URL-encoded lower-case", lower_percent_hex(quoted)),
        ("base64", base64.b64encode(raw).decode("ascii")),
        ("base64 unpadded", base64.b64encode(raw).decode("ascii").rstrip("=")),
        ("base64 URL-safe", base64.urlsafe_b64encode(raw).decode("ascii")),
        ("base64 URL-safe unpadded", base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")),
    ]

with open(sys.argv[1], encoding="utf-8", newline="") as f:
    for line in f:
        label, sep, value = line.rstrip("\n").partition("\t")
        if not sep or len(value) < MIN_SCRUB_LEN or "\t" in value or "\n" in value:
            continue
        seen = set()
        for name, form in forms(value):
            if form in seen or "\t" in form or not form:
                continue
            seen.add(form)
            print(f"{label}\t{form}" if name == "raw" else f"{label} ({name} form)\t{form}")
PY
}

# scan_file SECRETS_TSV FILE: print "LEAK: ..." (never the value) for every
# line of SECRETS_TSV found in FILE; sets `scan_hits` to their number. Status 0
# of grep is a match, 1 is no match, anything else (an unreadable input) is an
# error: never a silent pass.
scan_hits=0
scan_file() {
    local tsv="$1" file="$2" shown="$3" label value rc kind
    scan_hits=0
    while IFS=$'\t' read -r label value; do
        [ -n "$value" ] || continue
        rc=0
        grep -qF -e "$value" -- "$file" || rc=$?
        case "$rc" in
            0)
                # Its length and whether it is all digits say what kind of
                # value it was; the value itself is never printed.
                kind="${#value} chars"
                case "$value" in *[!0-9]*) ;; *) kind="$kind, digits only" ;; esac
                echo "LEAK: secret '$label' ($kind) appears in $shown" >&2
                scan_hits=$((scan_hits + 1))
                ;;
            1) ;;
            *) fail "cannot search $shown (grep exit status $rc)" ;;
        esac
    done < "$tsv"
}
# END-ENCODING-FUNCTIONS

# ── 1. Collect secrets: one "label<TAB>value" per line ───────────────────────
secrets="$work/secrets.tsv"
"$PYTHON" -I - "$SEED_FILE" "$HIDDEN_FILE" "$KV_ONLY_FILE" "$BACKEND" <<'PY' | tr -d '\r' > "$secrets"
import json, sys

sys.stdout.reconfigure(newline="\n", encoding="utf-8")  # no CRLF on Windows: it would break the match

MIN_LEN = 6  # shorter fragments would match ordinary text

def emit(label, value):
    if not isinstance(value, str):
        return
    # Multi-line values (notes): each line is searched on its own, so a
    # log line that carries only part of a value is still caught.
    candidates = {value} | set(value.splitlines())
    for c in sorted(candidates):
        c = c.strip()
        if len(c) >= MIN_LEN and "\t" not in c:
            print(f"{label}\t{c}")

with open(sys.argv[1], encoding="utf-8") as f:
    items = json.load(f)
with open(sys.argv[2], encoding="utf-8") as f:
    hidden = json.load(f)  # the item whose collection hides passwords
with open(sys.argv[3], encoding="utf-8") as f:
    kv_only = json.load(f)  # the secrets only the KV stack holds
kv = sys.argv[4] == "kv"
if not kv:
    items.append(hidden)
else:
    # The KV stack holds the data of the seed items it was given (cards,
    # identities and SSH keys are Vaultwarden's: their values are not there,
    # and the card values are not even in .env.test), and the KV-only secrets.
    items = [i for i in items if i.get("type", "login") in ("login", "secure_note")]
    for entry in kv_only:
        for key, value in sorted(entry.get("data", {}).items()):
            emit(f"{entry['name']}: data {key}", value)
for item in items:
    name = item.get("name", "?")
    emit(f"{name}: value", item.get("value"))
    emit(f"{name}: note", item.get("note"))
    emit(f"{name}: totp", item.get("totp"))
    # A card's values. A value written as ${NAME} is generated at setup time
    # and comes from .env.test below, not from this file.
    card = item.get("card") or {}
    for prop, label in (("number", "card number"), ("cardholderName", "cardholder")):
        v = card.get(prop)
        if isinstance(v, str) and not v.startswith("${"):
            emit(f"{name}: {label}", v)
    for field in item.get("fields") or []:
        # Metadata (the item's allowed hosts), not a secret: a URL that
        # legitimately appears in events.
        if field.get("name") == "ferrowarden_uris":
            continue
        # A switch (`required`), not a secret: the word is ordinary text that
        # events and logs use.
        if field.get("name") == "ferrowarden_approval":
            continue
        emit(f"{name}: field {field.get('name', '?')}", field.get("value"))
# Its username is kept out of logs and events like a secret (the other
# items' usernames are deliberately not treated as secret).
if not kv:
    emit(f"{hidden.get('name', '?')}: username", hidden.get("username"))
PY

env_value() { sed -n "s/^$1=//p" "$ENV_FILE" | head -n 1 | tr -d '\r'; }
code_patterns="$work/code-patterns.tsv"
: > "$code_patterns"
if [ "$BACKEND" = "kv" ]; then
    for var in FERROWARDEN_TEST_KV_AGENT_KEY FERROWARDEN_TEST_ADMIN_KEY FERROWARDEN_TEST_NOTIFY_TOKEN; do
        v="$(env_value "$var")"
        [ -n "$v" ] || fail "$var is not set in $ENV_FILE"
        printf '%s\t%s\n' "$var" "$v" >> "$secrets"
    done
    # The KV server's and the AppRole's secrets, and the metrics token. All
    # are required: the gate must not pass because a file is missing.
    for f in kv_root_token kv_unseal_key kv_role_id kv_secret_id metrics_token; do
        [ -s "secrets-test/$f" ] || fail "secrets-test/$f not found (run FERROWARDEN_TEST_KV=openbao scripts/dev-setup.sh first)"
        v="$(tr -d '\r\n' < "secrets-test/$f")"
        printf '%s\t%s\n' "$f" "$v" >> "$secrets"
    done
else
    for var in FERROWARDEN_TEST_AGENT_KEY FERROWARDEN_TEST_CARDS_AGENT_KEY FERROWARDEN_TEST_HIDDEN_AGENT_KEY FERROWARDEN_TEST_ADMIN_KEY FERROWARDEN_TEST_NOTIFY_TOKEN FERROWARDEN_TEST_CARD_NUMBER; do
        v="$(env_value "$var")"
        [ -n "$v" ] || fail "$var is not set in $ENV_FILE"
        printf '%s\t%s\n' "$var" "$v" >> "$secrets"
    done
    # The seeded card's security code: searched next to a name that says it is one
    # (see the header). The code is digits; anything else is searched as it is.
    card_code="$(env_value FERROWARDEN_TEST_CARD_CODE)"
    [ -n "$card_code" ] || fail "FERROWARDEN_TEST_CARD_CODE is not set in $ENV_FILE"
    case "$card_code" in
        *[!0-9]*) printf 'FERROWARDEN_TEST_CARD_CODE\t%s\n' "$card_code" >> "$secrets" ;;
        *) printf 'FERROWARDEN_TEST_CARD_CODE\t(cvv|cvc|security[_-]?code|card[_-]?code|code)[^0-9A-Za-z]{0,8}%s([^0-9]|$)\n' "$card_code" >> "$code_patterns" ;;
    esac
    if [ -f "$MASTER_PW_FILE" ]; then
        v="$(tr -d '\r\n' < "$MASTER_PW_FILE")"
        [ -z "$v" ] || printf 'bw_master_password\t%s\n' "$v" >> "$secrets"
    fi
    # The Vaultwarden API key Ferrowarden holds, and the metrics token.
    for f in bw_client_id bw_client_secret metrics_token; do
        if [ -f "secrets-test/$f" ]; then
            v="$(tr -d '\r\n' < "secrets-test/$f")"
            [ -z "$v" ] || printf '%s\t%s\n' "$f" "$v" >> "$secrets"
        fi
    done
fi

# The private keys of the SSH target (scripts/dev-setup.*, seeded as the SSH key
# items test_ssh_read_key and test_ssh_write_key on both backends): each line
# of the key, so that a log line that holds a part of one is caught. Required:
# the gate must not pass because a file is missing.
for f in test_ssh_read_key test_ssh_write_key; do
    [ -s "secrets-test/$f" ] || fail "secrets-test/$f not found (run scripts/dev-setup.sh first)"
    while IFS= read -r line || [ -n "$line" ]; do
        line="$(printf '%s' "$line" | tr -d '\r')"
        case "$line" in -----*|"") continue ;; esac
        printf '%s\t%s\n' "$f" "$line" >> "$secrets"
    done < "secrets-test/$f"
done

# The audit archive (docs/audit-archive.md; native stack: the KV stack has no
# archive). Ferrowarden holds the writer's S3 secret key (a docker secret), so
# it must never reach a log, an event or a metric. It never holds the age
# identity at all (only the recipients, which are public): the identity's secret
# line must not appear anywhere Ferrowarden writes. Required: the gate must not
# pass because a file is missing.
if [ "$BACKEND" = "native" ]; then
    for f in archive_s3_secret_access_key archive_age_identity; do
        [ -s "secrets-test/$f" ] || fail "secrets-test/$f not found (run scripts/dev-setup.sh first)"
    done
    printf 'archive_s3_secret_access_key\t%s\n' "$(tr -d '\r\n' < secrets-test/archive_s3_secret_access_key)" >> "$secrets"
    while IFS= read -r line || [ -n "$line" ]; do
        line="$(printf '%s' "$line" | tr -d '\r')"
        case "$line" in AGE-SECRET-KEY-*) printf 'archive_age_identity\t%s\n' "$line" >> "$secrets" ;; esac
    done < secrets-test/archive_age_identity
    grep -q '^archive_age_identity	' "$secrets" || fail "secrets-test/archive_age_identity holds no age secret key"
fi

# The test approvers' TOTP secrets. The files are the ones scripts/dev-setup.*
# wrote (one otpauth:// link per line, the secret after `secret=`), named in
# .env.test. All are required: the gate must not pass because they are missing.
if [ "$BACKEND" = "kv" ]; then
    approver_vars="FERROWARDEN_TEST_KV_APPROVERS_FILE"
else
    approver_vars="FERROWARDEN_TEST_APPROVERS_FILE FERROWARDEN_TEST_CARDS_APPROVERS_FILE FERROWARDEN_TEST_HIDDEN_APPROVERS_FILE"
fi
approver_n=0
for var in $approver_vars; do
    approvers_file="$(env_value "$var")"
    [ -n "$approvers_file" ] || fail "$var is not set in $ENV_FILE (run scripts/dev-setup.sh again)"
    [ -s "$approvers_file" ] || fail "the approvers file named by $var is missing or empty (run scripts/dev-setup.sh again)"
    while IFS= read -r line || [ -n "$line" ]; do
        line="$(printf '%s' "$line" | tr -d '\r')"
        [ -n "$line" ] || continue
        secret="${line#*secret=}"
        secret="${secret%%&*}"
        [ "${#secret}" -ge 16 ] || fail "a line of the file named by $var has no approver secret"
        approver_n=$((approver_n + 1))
        printf 'approver_secret_%s\t%s\n' "$approver_n" "$secret" >> "$secrets"
    done < "$approvers_file"
done
[ "$approver_n" -ge 1 ] || fail "no approver secret was collected"
echo "Including $approver_n test approver secret(s)."

# The KV stack's admin UI test accounts (docker/kv-setup.sh): a line per
# account, `name password otpauth-link-or-dash`. The passwords and the TOTP
# secrets must not appear in any log, event or metric. Required: the gate must
# not pass because the file is missing.
if [ "$BACKEND" = "kv" ]; then
    ui_users_file="$(env_value FERROWARDEN_TEST_KV_UI_USERS_FILE)"
    [ -n "$ui_users_file" ] || fail "FERROWARDEN_TEST_KV_UI_USERS_FILE is not set in $ENV_FILE (run scripts/dev-setup.sh again)"
    [ -s "$ui_users_file" ] || fail "the admin UI accounts file named by FERROWARDEN_TEST_KV_UI_USERS_FILE is missing or empty (run scripts/dev-setup.sh again)"
    ui_user_n=0
    while IFS= read -r line || [ -n "$line" ]; do
        line="$(printf '%s' "$line" | tr -d '\r')"
        [ -n "$line" ] || continue
        read -r ui_name ui_pw ui_link ui_extra <<< "$line"
        [ -n "$ui_link" ] && [ -z "$ui_extra" ] || fail "a line of the admin UI accounts file is not 'name password link'"
        [ "${#ui_pw}" -ge 16 ] || fail "an account of the admin UI accounts file has a short password"
        ui_user_n=$((ui_user_n + 1))
        printf 'kv_ui_password_%s\t%s\n' "$ui_user_n" "$ui_pw" >> "$secrets"
        if [ "$ui_link" != "-" ]; then
            ui_totp="${ui_link#*secret=}"
            ui_totp="${ui_totp%%&*}"
            [ "${#ui_totp}" -ge 16 ] || fail "an account of the admin UI accounts file has no TOTP secret in its link"
            printf 'kv_ui_totp_%s\t%s\n' "$ui_user_n" "$ui_totp" >> "$secrets"
        fi
    done < "$ui_users_file"
    [ "$ui_user_n" -ge 1 ] || fail "no admin UI account was collected"
    echo "Including $ui_user_n admin UI test account(s)."
fi

# The native stack's local UI account (ferrowarden-hidden runs with
# ui.local_accounts on; scripts/dev-setup.*): one line, `name password link`.
# The password and the TOTP secret must not appear in any log, event or metric.
# Required: the gate must not pass because the file is missing.
if [ "$BACKEND" != "kv" ]; then
    local_file="$(env_value FERROWARDEN_TEST_HIDDEN_UI_ACCOUNTS_FILE)"
    [ -n "$local_file" ] || fail "FERROWARDEN_TEST_HIDDEN_UI_ACCOUNTS_FILE is not set in $ENV_FILE (run scripts/dev-setup.sh again)"
    [ -s "$local_file" ] || fail "the local UI account file named by FERROWARDEN_TEST_HIDDEN_UI_ACCOUNTS_FILE is missing or empty (run scripts/dev-setup.sh again)"
    local_n=0
    while IFS= read -r line || [ -n "$line" ]; do
        line="$(printf '%s' "$line" | tr -d '\r')"
        [ -n "$line" ] || continue
        read -r local_name local_pw local_link local_extra <<< "$line"
        [ -n "$local_link" ] && [ -z "$local_extra" ] || fail "a line of the local UI account file is not 'name password link'"
        [ "${#local_pw}" -ge 16 ] || fail "an account of the local UI account file has a short password"
        local_totp="${local_link#*secret=}"
        local_totp="${local_totp%%&*}"
        [ "${#local_totp}" -ge 16 ] || fail "an account of the local UI account file has no TOTP secret in its link"
        local_n=$((local_n + 1))
        printf 'local_ui_password_%s\t%s\n' "$local_n" "$local_pw" >> "$secrets"
        printf 'local_ui_totp_%s\t%s\n' "$local_n" "$local_totp" >> "$secrets"
    done < "$local_file"
    [ "$local_n" -ge 1 ] || fail "no local UI account was collected"
    echo "Including $local_n local UI test account(s)."
fi

# Secrets generated during the run (agent tokens created through the UI by the
# integration tests): one value per line, in a file the tests write. Set
# FERROWARDEN_GATE_EXTRA_SECRETS_FILE to read another file.
EXTRA_SECRETS_FILE="${FERROWARDEN_GATE_EXTRA_SECRETS_FILE:-target/integration-secrets.txt}"
if [ -f "$EXTRA_SECRETS_FILE" ]; then
    n=0
    while IFS= read -r v || [ -n "$v" ]; do
        v="$(printf '%s' "$v" | tr -d '\r')"
        [ "${#v}" -ge 6 ] || continue
        n=$((n + 1))
        printf 'run_secret_%s\t%s\n' "$n" "$v" >> "$secrets"
    done < "$EXTRA_SECRETS_FILE"
    echo "Including $n run-generated secret(s) from $EXTRA_SECRETS_FILE."
fi

# Session tokens issued by the mock API's login services. The mock lists them
# at /__issued__ (JSON, kind -> [tokens]); each goes in raw and URL-encoded, the
# two forms that can reach a log or an event unchanged. Never printed.
if [ "${FERROWARDEN_GATE_SKIP_DOCKER:-}" != "1" ]; then
    curl -sf --max-time 20 "$MOCK_URL/__issued__" > "$work/issued.json" \
        || fail "could not read the issued session tokens from $MOCK_URL/__issued__ (is the test stack up and the mock API image rebuilt?)"
    "$PYTHON" -I - "$(native_path "$work/issued.json")" <<'PY' | tr -d '\r' >> "$secrets"
import json, sys, urllib.parse

sys.stdout.reconfigure(newline="\n", encoding="utf-8")  # no CRLF on Windows

with open(sys.argv[1], encoding="utf-8") as f:
    issued = json.load(f)
n = 0
for kind, tokens in sorted(issued.items()):
    for token in tokens:
        forms = {token, urllib.parse.quote(token, safe="")}
        for form in sorted(forms):
            if len(form) >= 6 and "\t" not in form and "\n" not in form:
                n += 1
                print(f"issued_{kind}_{n}\t{form}")
PY
    # Session tokens only: a generated or rotated password in the list must not
    # satisfy this (those kinds are counted on their own below).
    issued_n="$(grep -v -e '^issued_created_password_' -e '^issued_rotating_password_' -e '^issued_rotated_password_' "$secrets" | grep -c '^issued_' || true)"
    [ "$issued_n" -ge 1 ] || fail "the mock API has issued no session tokens; run the integration tests first (nothing meaningful to check)"
    echo "Including $issued_n issued session token form(s) from the mock API."
    # The credential-create tests deliver each generated password to the mock's
    # setup API; without at least one the check below would prove nothing about
    # generated values. (On both backends: the KV backend creates and rotates
    # under its managed prefix, #75 part 3.)
    created_n="$(grep -c '^issued_created_password' "$secrets" || true)"
    [ "$created_n" -ge 1 ] || fail "the mock API received no generated password; run the credential-create integration tests first (nothing meaningful to check)"
    echo "Including $created_n generated-password form(s) from the mock API."
    rotating_n="$(grep -c '^issued_rotating_password' "$secrets" || true)"
    [ "$rotating_n" -ge 1 ] || fail "the mock API received no rotating-service setup password; run the credential-rotation integration tests first (nothing meaningful to check)"
    echo "Including $rotating_n rotating-service setup password form(s) from the mock API."
    rotated_n="$(grep -c '^issued_rotated_password' "$secrets" || true)"
    [ "$rotated_n" -ge 1 ] || fail "the mock API received no replacement password from a rotation; run the credential-rotation integration tests first (nothing meaningful to check)"
    echo "Including $rotated_n replacement password form(s) a rotation generated, from the mock API."
fi

count="$(wc -l < "$secrets" | tr -d ' ')"
[ "$count" -ge 20 ] || fail "only $count secrets collected; the seed file looks wrong"
echo "Checking for $count secret values (never printed)."

# Every secret in every encoding the scrubber removes (see expand_secrets).
searched="$work/secrets-all-encodings.tsv"
expand_secrets "$secrets" "$searched"
searched_count="$(wc -l < "$searched" | tr -d ' ')"
[ "$searched_count" -ge "$count" ] || fail "the encoded forms of the secrets could not be built"
echo "Searching $searched_count forms of them (raw, JSON-escaped, URL-encoded, base64)."

# Self-test of the encodings: a dummy value with a quote and a backslash must be
# found in the form a JSON log writes it, and in each of the others.
printf 'selftest\ta"b\\c d+e/f~g\n' > "$work/enc-secret.tsv"
expand_secrets "$work/enc-secret.tsv" "$work/enc-forms.tsv"
[ "$(wc -l < "$work/enc-forms.tsv" | tr -d ' ')" -ge 7 ] \
    || fail "self-test failed: the encoded forms were not built"
while IFS=$'\t' read -r _ form; do
    printf 'x %s y\n' "$form" > "$work/enc-canary.txt"
    scan_file "$work/enc-forms.tsv" "$work/enc-canary.txt" "the encoding self-test" 2>/dev/null
    [ "$scan_hits" -ge 1 ] || fail "self-test failed: an encoded form was not detected"
done < "$work/enc-forms.tsv"
printf 'nothing to see here\n' > "$work/enc-clean.txt"
scan_file "$work/enc-forms.tsv" "$work/enc-clean.txt" "the encoding self-test"
[ "$scan_hits" -eq 0 ] || fail "self-test failed: a clean file was reported as a leak"

# Self-test: the search must find a secret that is really there, otherwise a
# parsing or line-ending problem would make the gate pass vacuously.
IFS=$'\t' read -r _ canary < "$secrets"
printf 'prefix %s suffix\n' "$canary" > "$work/canary.txt"
grep -qF -e "$canary" -- "$work/canary.txt" || fail "self-test failed: a known secret was not detected"

# The pattern search must find the code where it is a leak (and not elsewhere),
# or a pattern that never matches would make the gate pass vacuously.
if [ -s "$code_patterns" ]; then
    IFS=$'\t' read -r _ code_pattern < "$code_patterns"
    # Labels in any case: a target may write CVV or securityCode.
    printf '{"cvv":"%s"}\ncode=%s&x=1\n{"CVV":"%s"}\n{"securityCode":"%s"}\n' \
        "$card_code" "$card_code" "$card_code" "$card_code" > "$work/code-canary.txt"
    [ "$(grep -ciE -e "$code_pattern" -- "$work/code-canary.txt")" = "4" ] \
        || fail "self-test failed: a security code next to its name was not detected"
    printf 'port 3000 build %s id %s0\n' "$card_code" "$card_code" > "$work/code-calm.txt"
    ! grep -qiE -e "$code_pattern" -- "$work/code-calm.txt" \
        || fail "self-test failed: the code pattern matches ordinary text"
fi

# ── 2. Collect the output to scan ────────────────────────────────────────────
scan_files=()
if [ "${FERROWARDEN_GATE_SKIP_DOCKER:-}" != "1" ]; then
    for service in $SERVICES; do
        docker compose -f "$COMPOSE_FILE" logs --no-color "$service" > "$work/$service.log" 2>&1 \
            || fail "could not read the $service container logs (is the test stack up?)"
        # The gate must not pass vacuously: the log has to contain events.
        grep -qF 'ferrowarden.security' "$work/$service.log" \
            || fail "$service log contains no security events; nothing meaningful to scan"
        scan_files+=("$work/$service.log")

        mkdir "$work/events-$service"
        docker compose -f "$COMPOSE_FILE" cp "$service:$CONTAINER_EVENTS_DIR/." "$(native_path "$work/events-$service")" >/dev/null 2>&1 \
            || fail "could not copy $CONTAINER_EVENTS_DIR out of the $service container (file sink not enabled?)"
        [ -s "$work/events-$service/events.jsonl" ] \
            || fail "$service: events.jsonl is missing or empty; nothing meaningful to scan"
        grep -qF 'ferrowarden.security' "$work/events-$service/events.jsonl" \
            || fail "$service: events.jsonl contains no security events"
        for f in "$work/events-$service"/*; do scan_files+=("$f"); done

        # A scrape of the Prometheus endpoint. The token goes to curl in a
        # header file (never on the command line, where `ps` would show it).
        port="$(metrics_port_for "$service")"
        if [ -n "$port" ]; then
            [ -s "$METRICS_TOKEN_FILE" ] || fail "$METRICS_TOKEN_FILE not found (run scripts/dev-setup.sh first)"
            ( umask 077; printf 'Authorization: Bearer %s\n' "$(tr -d '\r\n' < "$METRICS_TOKEN_FILE")" > "$work/metrics-header" )
            curl -sf --max-time 20 -H "@$(native_path "$work/metrics-header")" \
                "http://$METRICS_HOST:$port/metrics" > "$work/metrics-$service.txt" \
                || fail "could not scrape the $service metrics endpoint on port $port (is the test stack up?)"
            # The gate must not pass vacuously: this must be a real scrape.
            grep -qF 'ferrowarden_build_info' "$work/metrics-$service.txt" \
                || fail "the $service scrape contains no ferrowarden metrics; nothing meaningful to scan"
            grep -qF 'ferrowarden_forward_requests_total{' "$work/metrics-$service.txt" \
                || fail "the $service scrape has no forward requests; run the integration tests first"
            scan_files+=("$work/metrics-$service.txt")
        fi
    done
fi
for f in "$@"; do
    [ -f "$f" ] || fail "extra file not found: $f"
    scan_files+=("$f")
done
[ "${#scan_files[@]}" -gt 0 ] || fail "nothing to scan"

# ── 3. Search ────────────────────────────────────────────────────────────────
hits=0
for file in "${scan_files[@]}"; do
    shown="${file#"$work"/}"
    scan_file "$searched" "$file" "$shown"
    hits=$((hits + scan_hits))
    while IFS=$'\t' read -r label pattern; do
        [ -n "$pattern" ] || continue
        # Status 0 is a match, 1 is no match, anything else (an unreadable
        # input) is an error: never a silent pass.
        rc=0
        grep -qiE -e "$pattern" -- "$file" || rc=$?
        case "$rc" in
            0)
                echo "LEAK: secret '$label' appears in $shown" >&2
                hits=$((hits + 1))
                ;;
            1) ;;
            *) fail "cannot search $shown (grep exit status $rc)" ;;
        esac
    done < "$code_patterns"
    echo "scanned $shown ($(wc -l < "$file" | tr -d ' ') lines)"
done

if [ "$hits" -gt 0 ]; then
    echo "check-no-secrets: FAILED, $hits secret occurrence(s) found." >&2
    exit 1
fi
echo "check-no-secrets: OK, no secret value found in any scanned output."
