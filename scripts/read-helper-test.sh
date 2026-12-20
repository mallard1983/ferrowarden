#!/bin/bash
# The end-to-end test of `ferrowarden-read` (src/read/e2e.rs): the whole
# helper, as root, on a throwaway host, against a program that attacks it
# (tests/read-helper/attack.c).
#
#   bash scripts/read-helper-test.sh [filter...]
#
# The host is a container (docker/read-helper-test.Dockerfile). It is
# privileged, because the helper makes mounts and namespaces, and because the
# attacks must be able to work when the helper's protections are off. It has
# no access to the Docker daemon of this machine, and starts one of its own for
# the tests named `docker_`. Everything the test makes is in the container and
# goes with it. /tmp is a file system of its own, or `dind` would mount one over
# the build in it. The build needs the network. The kernel must
# have Landlock (version 6, Linux 6.12).
set -euo pipefail

if [ "${1:-}" != --inside ]; then
  # Git Bash would rewrite the container's paths.
  export MSYS_NO_PATHCONV=1
  root=$(cd "$(dirname "$0")/.." && { pwd -W 2>/dev/null || pwd; })
  docker build -q -t ferrowarden-read-helper-test \
    -f "$root/docker/read-helper-test.Dockerfile" "$root/docker" >/dev/null
  exec docker run --rm --init --privileged --network bridge \
    -v "$root:/src:ro" \
    -v /var/lib/docker \
    --tmpfs /tmp:exec,mode=1777 \
    -v "${FW_CARGO_REGISTRY:-fw-read-test-registry}:/usr/local/cargo/registry" \
    -v "${FW_READ_TEST_TARGET:-fw-read-test-target}:/tmp/t" \
    -e CARGO_TARGET_DIR=/tmp/t -e FW_READ_TEST_LAB=1 \
    ferrowarden-read-helper-test bash /src/scripts/read-helper-test.sh --inside "$@"
fi
shift

# This changes accounts, /srv and /etc. A container alone does not say that it
# is the throwaway one, so the part above says so.
if [ ! -f /.dockerenv ] || [ "${FW_READ_TEST_LAB:-}" != 1 ]; then
  echo "run it without --inside: it makes a host of its own" >&2
  exit 1
fi

cd /src
cargo build --locked --bin ferrowarden-read
cargo test --locked --no-run --bin ferrowarden-read
install -m 0755 "$CARGO_TARGET_DIR/debug/ferrowarden-read" /usr/local/sbin/

# The attacker, and once more with a library that is found through a link.
source=tests/read-helper/attack.c
gcc -O1 -Wall -Wextra -Werror -o /usr/local/bin/attack "$source"
echo 'const char *from_the_library(void) { return "from the library"; }' >/tmp/library.c
gcc -shared -fPIC -Wl,-soname,libattack.so.1 -o /usr/local/lib/libattack.so.1.0 /tmp/library.c
ln -s libattack.so.1.0 /usr/local/lib/libattack.so.1
ln -s libattack.so.1 /usr/local/lib/libattack.so
gcc -O1 -Wall -Wextra -Werror -DWITH_LIBRARY -o /usr/local/bin/attack-with-library \
  "$source" -L/usr/local/lib -lattack
ldconfig

echo 'ALL ALL=(root) NOPASSWD: /usr/local/sbin/ferrowarden-read' >/etc/sudoers.d/read
chmod 0440 /etc/sudoers.d/read

# Not in parallel: every test uses the one host. The output says what this
# kernel does not have, and so was not tested ("NOT TESTED").
run() {
  cargo test --locked --bin ferrowarden-read -- --ignored --test-threads=1 --show-output "$@"
}
tests=$(cargo test --locked -q --bin ferrowarden-read -- --ignored --list "${@:-e2e}" | sed -n 's/: test$//p')
mapfile -t plain < <(grep -v '::docker_' <<<"$tests")
mapfile -t with_docker < <(grep '::docker_' <<<"$tests")
if [ -z "$tests" ]; then
  echo "no test has such a name" >&2
  exit 1
fi
[ ${#plain[@]} -eq 0 ] || run --exact "${plain[@]}"
[ ${#with_docker[@]} -gt 0 ] || exit 0

# Last, because a daemon changes the host's firewall and network.
socket=/run/docker.sock
export DOCKER_HOST=unix://$socket
dind dockerd --host="unix://$socket" >/tmp/dockerd.log 2>&1 &
for _ in $(seq 60); do
  docker version >/dev/null 2>&1 && break
  sleep 1
done
docker version >/dev/null 2>&1 || { tail -50 /tmp/dockerd.log >&2; exit 1; }
# One program under two names, in an image of each name: nothing is pulled.
image=$(mktemp -d)
gcc -static -O1 -o "$image/program" "$source"
cp "$image/program" "$image/vault"
for name in vaultwarden/server:test lab/app:test; do
  tar -C "$image" -c . | docker import - "$name" >/dev/null
done
run --exact "${with_docker[@]}"
