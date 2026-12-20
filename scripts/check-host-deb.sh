#!/usr/bin/env bash
# Install the ferrowarden-host .deb in a throwaway Debian container and check
# what it put in place: every path with its owner and mode, the dpkg file
# list, the tmpfiles.d entry, removal, and a second install.
#
#   scripts/check-host-deb.sh path/to/ferrowarden-host_VERSION_ARCH.deb
#
# Needs docker. The image is pinned by digest (the multi-arch index, so the
# arm runner pulls its own); update it on purpose, not by accident.
set -euo pipefail

if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
  echo "usage: $0 DEB" >&2
  exit 2
fi
deb="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"

image="debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"

# The checks run inside the container, as root, as plain POSIX sh. Nothing in
# them is meant to expand here.
# shellcheck disable=SC2016
inner='
set -eu
fail=0
bad() { echo "MISMATCH: $*" >&2; fail=1; }

# Debian and Ubuntu make /usr/local/bin and /usr/local/sbin root:staff 2775;
# the image does not. Make them so, as a host has them: the package, which
# ships those directories, must leave them as they are.
chgrp staff /usr/local/bin /usr/local/sbin
chmod 2775 /usr/local/bin /usr/local/sbin

dpkg -i /pkg.deb

expect() { # path, "owner:group mode"
  if [ ! -e "$1" ]; then bad "$1 is missing"; return; fi
  got="$(stat -c "%U:%G %a" "$1")"
  [ "$got" = "$2" ] || bad "$1 is $got, expected $2"
}
expect_listed() {
  dpkg -L ferrowarden-host | grep -qx "$1" || bad "dpkg -L does not list $1"
}

check_all() {
  expect /usr/local/bin/ferrowarden-exec "root:root 711"
  expect /usr/local/sbin/ferrowarden-install "root:root 755"
  expect /usr/local/sbin/ferrowarden-compose "root:root 755"
  expect /usr/local/sbin/ferrowarden-read "root:root 755"
  expect /etc/ferrowarden-exec "root:root 755"
  expect /etc/ferrowarden-exec/compose "root:root 755"
  expect /etc/ferrowarden-exec/reads "root:root 755"
  expect /var/lib/ferrowarden-install "root:root 755"
  expect /var/lib/ferrowarden-install/spent "root:root 700"
  expect /var/lib/ferrowarden-compose "root:root 700"
  expect /var/lib/ferrowarden-read "root:root 700"
  expect /usr/lib/tmpfiles.d/ferrowarden-exec.conf "root:root 644"
  expect /usr/share/doc/ferrowarden-host/copyright "root:root 644"
  grep -q "under their own licences" /usr/share/doc/ferrowarden-host/copyright || bad "copyright has no third-party notices"
  for p in /usr/local/bin/ferrowarden-exec /usr/local/sbin/ferrowarden-install \
    /usr/local/sbin/ferrowarden-compose /usr/local/sbin/ferrowarden-read \
    /etc/ferrowarden-exec /etc/ferrowarden-exec/compose \
    /etc/ferrowarden-exec/reads /var/lib/ferrowarden-install \
    /var/lib/ferrowarden-install/spent /var/lib/ferrowarden-compose \
    /var/lib/ferrowarden-read \
    /usr/lib/tmpfiles.d/ferrowarden-exec.conf \
    /usr/share/doc/ferrowarden-host/copyright; do
    expect_listed "$p"
  done
  # The entries, every field: exactly these two lines and no other.
  entries="$(grep -v -e "^#" -e "^[[:space:]]*$" /usr/lib/tmpfiles.d/ferrowarden-exec.conf | tr -s " ")"
  want="$(printf "%s\n" "d /run/ferrowarden-exec 0755 root root -" "d /run/ferrowarden-exec/locks 0755 root root -")"
  [ "$entries" = "$want" ] || bad "the tmpfiles.d entries are not the two expected lines: $entries"
  # No conffile, no user, no sudoers entry, and no definition.
  if dpkg -L ferrowarden-host | grep -q sudoers; then bad "a sudoers entry was shipped"; fi
  # One that a maintainer script wrote would not be in that list.
  if ls /etc/sudoers.d 2>/dev/null | grep -q ferrowarden; then bad "a sudoers entry was written"; fi
  for dir in /etc/ferrowarden-exec/compose /etc/ferrowarden-exec/reads; do
    [ -z "$(ls -A "$dir")" ] || bad "$dir is not empty"
  done
  if dpkg-query -W -f="\${Conffiles}" ferrowarden-host | grep -q .; then
    bad "the package has conffiles"
  fi
}

check_all
expect /usr/local/bin "root:staff 2775"
expect /usr/local/sbin "root:staff 2775"
[ "$fail" -eq 0 ] || { echo "check failed after install" >&2; exit 1; }

# State must survive removal: put something in each state directory.
echo x > /var/lib/ferrowarden-install/spent/keep
echo x > /var/lib/ferrowarden-read/keep
dpkg -r ferrowarden-host
for bin in bin/ferrowarden-exec sbin/ferrowarden-install sbin/ferrowarden-compose sbin/ferrowarden-read; do
  [ ! -e "/usr/local/$bin" ] || bad "$bin is left after removal"
done
for keep in ferrowarden-install/spent/keep ferrowarden-read/keep; do
  [ -e "/var/lib/$keep" ] || bad "removal deleted state: $keep"
done
[ "$fail" -eq 0 ] || { echo "check failed after removal" >&2; exit 1; }

dpkg -i /pkg.deb
check_all
[ "$fail" -eq 0 ] || { echo "check failed after reinstall" >&2; exit 1; }
echo "ferrowarden-host: install, removal and reinstall are as expected"
'

# dpkg writes widely under /var, /usr and /etc: a plain container, thrown away.
docker run --rm -v "${deb}:/pkg.deb:ro" "$image" sh -c "$inner"
