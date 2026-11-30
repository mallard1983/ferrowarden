#!/bin/sh
# docker/kv-server-entrypoint.sh
#
# Starts the KV server of the test stack with the binary its image has:
# OpenBao's is `bao`, HashiCorp Vault's is `vault`. One compose service runs
# either image (docker-compose.test.yml, kv-server), so the only difference
# between them is found here, not in two copies of the service.
set -eu

if command -v bao > /dev/null 2>&1; then
    bin=bao
elif command -v vault > /dev/null 2>&1; then
    bin=vault
else
    echo "kv-server: neither bao nor vault is in this image" >&2
    exit 1
fi

echo "kv-server: starting $bin"
exec "$bin" server -config=/kv/config.hcl
