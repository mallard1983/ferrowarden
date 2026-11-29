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
#   5. Runs vault-seeder: populates the vault with test credentials
#   6. Starts the full test stack: mock-api and three Ferrowarden instances (the
#      native vault backend, docs/native-vault.md): the default one on port
#      3000, one with vault.allow_cards = true on port 3002 for the card
#      tests (docs/approvals.md, "Cards: every use"), and one with
#      vault.allow_hidden_passwords = true on port 3004 (docs/native-vault.md,
#      "Hidden passwords")
#   7. Creates a test agent key on each and writes them to secrets-test/
#   8. Writes .env.test with ready-to-use environment variable exports
#
# Usage:
#   ./scripts/dev-setup.sh
#
# Environment (all optional; they reach docker-compose.test.yml):
#   VAULTWARDEN_VERSION  Vaultwarden release to run (default: the one in the
#                        compose file, 1.37.5)
#   TEST_KDF             pbkdf2 (default) or argon2id: the KDF the test accounts
#                        are registered with (64 MiB, 3 iterations, parallelism 4)
#
# The test stack is a Compose project of its own (`name: ferrowarden-test` in
# docker-compose.test.yml) with its own secrets directory, secrets-test/. It
# never touches the production stack's containers, volumes or secrets/.
#
# To reset and start over (`down -v` deletes the test stack's volumes):
#   docker compose -f docker-compose.test.yml down -v
#   rm -f secrets-test/bw_client_id secrets-test/bw_client_secret secrets-test/test_agent_key secrets-test/test_cards_agent_key secrets-test/test_hidden_agent_key
#   ./scripts/dev-setup.sh

# Windows users: run scripts\dev-setup.ps1 instead (PowerShell 7+).
# This script requires python3 (secrets, agent-key parsing). openssl is optional:
# it only generates the dev TLS certificate.

set -e

COMPOSE="docker compose -f docker-compose.test.yml"
SECRETS_DIR="./secrets-test"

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
# The mock API, published on 7777. GitLab CI sets these to the dind service's
# host name (and FERROWARDEN_TEST_PUBLISH=0.0.0.0, read by the compose file).
MOCK_API_URL="${MOCK_API_URL:-http://localhost:7777}"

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

# ── Generate secrets (if not already present) ────────────────────────────────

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

# TEST FIXTURES ONLY: the test stack's containers run as UID 999
# (ferrowarden) and 1000 (the setup containers), and Compose mounts file secrets with
# their host owner and mode, so make them readable to every UID. These
# protect only fake credentials. Production uses chown instead — see
# docs/setup.md.
chmod 644 "$SECRETS_DIR"/* 2>/dev/null || true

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
        echo "        your test HTTP client to skip certificate verification, or use"
        echo "        FERROWARDEN_TLS_ACCEPT_INVALID_CERTS=1 in test environments."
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
VAULTWARDEN_SIGNUPS_ALLOWED=true $COMPOSE run --rm \
    -e SETUP_EMAIL="${SETUP_EMAIL:-admin@ferrowarden.test}" \
    -e SETUP_MASTER_PASSWORD="$(cat "$SECRETS_DIR/bw_master_password")" \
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
$COMPOSE run --rm vault-seeder

# ── Start the full test stack ─────────────────────────────────────────────────

echo ""
echo "[6/7] Starting full test stack (ferrowarden, ferrowarden-cards, ferrowarden-hidden, mock-api)..."
$COMPOSE up -d mock-api ferrowarden ferrowarden-cards ferrowarden-hidden

echo "  Waiting for ferrowarden to unlock and start accepting requests..."
elapsed=0
until curl -sf "$FERROWARDEN_URL/v1/admin/status"         -H "X-Admin-Key: $(cat "$SECRETS_DIR/ferrowarden_admin_key")" > /dev/null 2>&1; do
    if [ "$elapsed" -ge 90 ]; then
        echo "  ERROR: ferrowarden did not become ready within 90s" >&2
        $COMPOSE logs ferrowarden >&2
        exit 1
    fi
    sleep 3
    elapsed=$((elapsed + 3))
done

echo "  Waiting for ferrowarden-cards (cards switched on)..."
elapsed=0
until curl -sf "$FERROWARDEN_CARDS_URL/v1/admin/status"         -H "X-Admin-Key: $(cat "$SECRETS_DIR/ferrowarden_admin_key")" > /dev/null 2>&1; do
    if [ "$elapsed" -ge 90 ]; then
        echo "  ERROR: ferrowarden-cards did not become ready within 90s" >&2
        $COMPOSE logs ferrowarden-cards >&2
        exit 1
    fi
    sleep 3
    elapsed=$((elapsed + 3))
done

echo "  Waiting for ferrowarden-hidden (hidden passwords allowed)..."
elapsed=0
until curl -sf "$FERROWARDEN_HIDDEN_URL/v1/admin/status"         -H "X-Admin-Key: $(cat "$SECRETS_DIR/ferrowarden_admin_key")" > /dev/null 2>&1; do
    if [ "$elapsed" -ge 90 ]; then
        echo "  ERROR: ferrowarden-hidden did not become ready within 90s" >&2
        $COMPOSE logs ferrowarden-hidden >&2
        exit 1
    fi
    sleep 3
    elapsed=$((elapsed + 3))
done

echo "  Stack is healthy."

# ── Create test agent key ─────────────────────────────────────────────────────

echo ""
echo "[7/7] Creating the test agent key..."

ADMIN_KEY="$(cat "$SECRETS_DIR/ferrowarden_admin_key")"

response=$(curl -sf -X POST "$FERROWARDEN_URL/v1/admin/keys"     -H "X-Admin-Key: $ADMIN_KEY"     -H "Content-Type: application/json"     -d '{"name": "integration-test-agent", "credentials": ["*"], "methods": ["*"], "create": ["agent_*"]}')
token=$(printf '%s' "$response" | python3 -c "
import sys, json
print(json.load(sys.stdin).get('token', ''), end='')
" 2>/dev/null)
if [ -z "$token" ]; then
    echo "  WARNING: failed to create the agent key at $FERROWARDEN_URL - check the ferrowarden logs" >&2
else
    printf '%s' "$token" > "$SECRETS_DIR/test_agent_key"
    chmod 600 "$SECRETS_DIR/test_agent_key"
    echo "  Agent key written to $SECRETS_DIR/test_agent_key"
fi

# The agent key of the instance with cards on (a key belongs to one instance).
cards_response=$(curl -sf -X POST "$FERROWARDEN_CARDS_URL/v1/admin/keys"     -H "X-Admin-Key: $ADMIN_KEY"     -H "Content-Type: application/json"     -d '{"name": "integration-test-cards-agent", "credentials": ["*"], "methods": ["*"]}')
cards_token=$(printf '%s' "$cards_response" | python3 -c "
import sys, json
print(json.load(sys.stdin).get('token', ''), end='')
" 2>/dev/null)
if [ -z "$cards_token" ]; then
    echo "  WARNING: failed to create the agent key at $FERROWARDEN_CARDS_URL - check the ferrowarden-cards logs" >&2
else
    printf '%s' "$cards_token" > "$SECRETS_DIR/test_cards_agent_key"
    chmod 600 "$SECRETS_DIR/test_cards_agent_key"
    echo "  Cards agent key written to $SECRETS_DIR/test_cards_agent_key"
fi

# The agent key of the instance with hidden passwords allowed: the seeded
# hidden-password item only, to the mock API's host (its target is the
# instance's allowed_targets).
hidden_response=$(curl -sf -X POST "$FERROWARDEN_HIDDEN_URL/v1/admin/keys"     -H "X-Admin-Key: $ADMIN_KEY"     -H "Content-Type: application/json"     -d '{"name": "integration-test-hidden-agent", "credentials": ["hidden_password_item"], "methods": ["*"]}')
hidden_token=$(printf '%s' "$hidden_response" | python3 -c "
import sys, json
print(json.load(sys.stdin).get('token', ''), end='')
" 2>/dev/null)
if [ -z "$hidden_token" ]; then
    echo "  WARNING: failed to create the agent key at $FERROWARDEN_HIDDEN_URL - check the ferrowarden-hidden logs" >&2
else
    printf '%s' "$hidden_token" > "$SECRETS_DIR/test_hidden_agent_key"
    chmod 600 "$SECRETS_DIR/test_hidden_agent_key"
    echo "  Hidden agent key written to $SECRETS_DIR/test_hidden_agent_key"
fi

# ── Write .env.test ───────────────────────────────────────────────────────────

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
EOF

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
echo "  ./scripts/dev-setup.sh"
