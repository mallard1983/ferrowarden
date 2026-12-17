#!/bin/bash
# The end-to-end test of `ferrowarden-compose` (src/compose/run/e2e.rs): the whole
# helper, as root, with the real Docker Compose and a real Docker daemon, on
# a throwaway host.
#
#   bash scripts/compose-helper-test.sh
#
# The host is a container with a Docker daemon of its own
# (docker/compose-helper-test.Dockerfile). It is privileged, because a daemon
# inside a container needs that; it has no access to the daemon of this
# machine. Everything the test makes is in the container and goes with it.
# The build needs the network, and the test pulls one image by digest.
set -euo pipefail

if [ "${1:-}" != --inside ]; then
  # Git Bash would rewrite the container's paths.
  export MSYS_NO_PATHCONV=1
  root=$(cd "$(dirname "$0")/.." && { pwd -W 2>/dev/null || pwd; })
  docker build -q -t ferrowarden-compose-helper-test \
    -f "$root/docker/compose-helper-test.Dockerfile" "$root/docker" >/dev/null
  exec docker run --rm --init --privileged \
    -v "$root:/src" \
    -v /var/lib/docker \
    -v "${FW_CARGO_REGISTRY:-fw-compose-test-registry}:/usr/local/cargo/registry" \
    -v "${FW_COMPOSE_TEST_TARGET:-fw-compose-test-target}:/tmp/t" \
    -e CARGO_TARGET_DIR=/tmp/t -e FW_COMPOSE_TEST_LAB=1 \
    ferrowarden-compose-helper-test bash /src/scripts/compose-helper-test.sh --inside
fi

# This empties /srv and the daemon it talks to. A container alone does not say
# that it is the throwaway one, so the part above says so, and no daemon may
# be there before ours.
socket=/run/docker.sock
if [ ! -f /.dockerenv ] || [ "${FW_COMPOSE_TEST_LAB:-}" != 1 ] || [ -e "$socket" ]; then
  echo "run it without --inside: it makes a host of its own" >&2
  exit 1
fi
export DOCKER_HOST=unix://$socket

cd /src
cargo test --locked --no-run --bin ferrowarden-compose

dind dockerd --host="unix://$socket" >/tmp/dockerd.log 2>&1 &
for _ in $(seq 60); do
  docker version >/dev/null 2>&1 && break
  sleep 1
done
docker version >/dev/null 2>&1 || { tail -50 /tmp/dockerd.log >&2; exit 1; }

# Not in parallel: every test uses the one host.
cargo test --locked --bin ferrowarden-compose -- --ignored --test-threads=1 e2e
