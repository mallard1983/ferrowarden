# The image of the test stack's one-shot setup and seed containers
# (docker-compose.test.yml: vault-setup, vault-seeder and kv-seed-prep). It is
# only a Node.js runtime for the scripts below, which use Node's built-in crypto
# and HTTP client and nothing else: no npm packages and no Bitwarden CLI. Nothing in
# the default deployment runs Node; the internal CA is made by
# `ferrowarden internal-certs`.
FROM node:26-slim

# The entrypoint scripts use wget for Vaultwarden health checks; the slim
# image ships without it (nor curl).
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        wget \
    && rm -rf /var/lib/apt/lists/*

# Trust the internal CA for all Node.js HTTPS calls: bw-register.js,
# bw-apikey.js and the seeders. The default is for scripts/ci-deploy-check.sh,
# which mounts the internal-pki volume at /pki; docker-compose.test.yml mounts
# the published bundle (internal-ca-public) at /ca-public and points
# NODE_EXTRA_CA_CERTS there. If the file is absent Node logs a warning and
# continues with the system CAs.
ENV NODE_EXTRA_CA_CERTS=/pki/ca.crt

# Helper scripts live in /usr/local/share/ferrowarden (world-readable), not in
# /home/node: setup containers may run as the invoking user's UID (see
# docker-compose.test.yml), and newer node images make /home/node private.
#
# bw-lib.js: the client cryptography (PBKDF2 and Argon2id key derivation,
# EncStrings, RSA) and HTTP helpers the scripts below share.
COPY bw-lib.js /usr/local/share/ferrowarden/bw-lib.js

# bw-register.js: performs Bitwarden-compatible account registration using
# only Node.js built-in crypto (no npm deps). TEST_KDF selects PBKDF2
# (default) or Argon2id.
COPY bw-register.js /usr/local/share/ferrowarden/bw-register.js

# bw-apikey.js: logs in (with the account's own KDF) and creates its API key.
COPY bw-apikey.js /usr/local/share/ferrowarden/bw-apikey.js

# bw-seed.js: seeds vault items via direct Vaultwarden API calls.
COPY bw-seed.js /usr/local/share/ferrowarden/bw-seed.js

# bw-seed-hidden.js: an item whose collection hides passwords from the test
# account (viewPassword = false), owned by a second account.
COPY bw-seed-hidden.js /usr/local/share/ferrowarden/bw-seed-hidden.js

# bw-read-item.js: the independent reader of the credential-create and
# rotation tests: it finds an item in the test account's sync and decrypts it
# with Node's crypto, saying only whether the stored passwords are the ones the
# test expects, never printing one (docs/native-vault.md). In its editor mode
# it also edits an item's notes as a person would, for the conflict test.
COPY bw-read-item.js /usr/local/share/ferrowarden/bw-read-item.js

# kv-seed-prep.js: turns the seed files and the KV documentation's policy into
# plain files for the KV test stack's setup (docker-compose.test.yml,
# kv-seed-prep; docs/kv-backend.md). It has no network and no environment; the
# server itself is set up by docker/kv-setup.sh, in the server's own image.
COPY kv-seed-prep.js /usr/local/share/ferrowarden/kv-seed-prep.js

# gen-install-key.js: makes the ML-DSA-87 key pair of the SSH target's installer
# (the `install-key-gen` service), with Node's built-in crypto.
COPY gen-install-key.js /usr/local/share/ferrowarden/gen-install-key.js

# node:*-slim images ship with a non-root "node" user (UID 1000).
USER node
WORKDIR /home/node

ENTRYPOINT ["/bin/sh"]
