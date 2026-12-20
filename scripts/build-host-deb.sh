#!/usr/bin/env bash
# Build the ferrowarden-host .deb: the four host programs and the directories
# they keep their state in (docs/ferrowarden-exec.md, docs/cicd.md).
#
#   [THIRD_PARTY_LICENSES=FILE] scripts/build-host-deb.sh VERSION TARGET BINDIR OUTDIR
#
#   VERSION  the Cargo.toml version, for example 0.5.0
#   TARGET   x86_64-unknown-linux-musl or aarch64-unknown-linux-musl
#   BINDIR   the directory holding ferrowarden-exec, ferrowarden-install,
#            ferrowarden-compose and ferrowarden-read (target/<target>/release)
#   OUTDIR   where ferrowarden-host_VERSION_ARCH.deb is written
#   THIRD_PARTY_LICENSES  the notices of the crates the programs are built
#            from, written by cargo-about for this target (the release workflow
#            does); THIRD-PARTY-LICENSES at the top of the repository when not
#            set. The package is not built without it.
#
# Needs dpkg-deb, which the release runners have. It makes no user and writes
# no sudoers entry, and it ships no file under /etc: those stay the operator's
# steps. The package is checked by scripts/check-host-deb.sh.
#
# SOURCE_DATE_EPOCH (the time of the last commit when it is not set) is the
# modification time of every file in the package, and dpkg-deb clamps its own
# to it, so the same inputs give the same file.
set -euo pipefail

if [ "$#" -ne 4 ]; then
  echo "usage: $0 VERSION TARGET BINDIR OUTDIR" >&2
  exit 2
fi
version="$1"
target="$2"
bindir="$3"
outdir="$4"

case "$target" in
  x86_64-unknown-linux-musl) arch=amd64 ;;
  aarch64-unknown-linux-musl) arch=arm64 ;;
  *) echo "unsupported target: ${target}" >&2; exit 2 ;;
esac
case "$version" in
  [0-9]*) ;;
  *) echo "the version must start with a digit: ${version}" >&2; exit 2 ;;
esac

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
static="${root}/packaging/deb"

for bin in ferrowarden-exec ferrowarden-install ferrowarden-compose ferrowarden-read; do
  [ -f "${bindir}/${bin}" ] || { echo "missing ${bindir}/${bin}" >&2; exit 1; }
done
command -v dpkg-deb >/dev/null || { echo "dpkg-deb is needed" >&2; exit 1; }
notices="${THIRD_PARTY_LICENSES:-${root}/THIRD-PARTY-LICENSES}"
[ -s "$notices" ] || { echo "missing or empty ${notices} (cargo about generate, see docs/verifying-releases.md)" >&2; exit 1; }

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
  SOURCE_DATE_EPOCH="$(git -C "$root" log -1 --format=%ct 2>/dev/null || true)"
fi
if [ -n "${SOURCE_DATE_EPOCH}" ]; then
  export SOURCE_DATE_EPOCH
fi

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
pkg="${stage}/pkg"
umask 022

# Ownership is root:root by --root-owner-group; modes are set here.
#
# The programs are under /usr/local because the binaries name each other by
# these fixed paths: the wrapper starts the three helpers by them
# (src/exec_wrapper/install.rs INSTALLER, compose.rs and root_read.rs HELPER),
# the installer checks that a run user's login shell is the wrapper's
# (src/install/mod.rs RUN_SHELL), and the sudoers entries name them. They
# cannot move without a change to the programs.
install -d -m 0755 "${pkg}/usr/local/bin" "${pkg}/usr/local/sbin"
# Execute-only: the run user must not be able to read the wrapper, so that
# the kernel makes it non-dumpable (docs/ferrowarden-exec.md, "The wrapper is
# installed execute-only").
install -m 0711 "${bindir}/ferrowarden-exec" "${pkg}/usr/local/bin/ferrowarden-exec"
install -m 0755 "${bindir}/ferrowarden-install" "${pkg}/usr/local/sbin/ferrowarden-install"
install -m 0755 "${bindir}/ferrowarden-compose" "${pkg}/usr/local/sbin/ferrowarden-compose"
install -m 0755 "${bindir}/ferrowarden-read" "${pkg}/usr/local/sbin/ferrowarden-read"

# The directories the programs expect to find.
install -d -m 0755 "${pkg}/etc/ferrowarden-exec" "${pkg}/etc/ferrowarden-exec/compose" "${pkg}/etc/ferrowarden-exec/reads"
install -d -m 0755 "${pkg}/var/lib/ferrowarden-install"
install -d -m 0700 "${pkg}/var/lib/ferrowarden-install/spent"
install -d -m 0700 "${pkg}/var/lib/ferrowarden-compose"
install -d -m 0700 "${pkg}/var/lib/ferrowarden-read"

# /run is empty at every boot: tmpfiles.d makes the directories there.
install -d -m 0755 "${pkg}/usr/lib/tmpfiles.d"
install -m 0644 "${static}/ferrowarden-exec.tmpfiles" "${pkg}/usr/lib/tmpfiles.d/ferrowarden-exec.conf"

install -d -m 0755 "${pkg}/usr/share/doc/ferrowarden-host"
{
  echo "Ferrowarden is source-available under the Functional Source License,"
  echo "Version 1.1, Apache 2.0 Future License (FSL-1.1-ALv2). The licence text:"
  echo
  cat "${root}/LICENSE"
  echo
  echo "The programs are statically linked and include the crates and"
  echo "libraries below, under their own licences:"
  echo
  cat "$notices"
} > "${pkg}/usr/share/doc/ferrowarden-host/copyright"
chmod 0644 "${pkg}/usr/share/doc/ferrowarden-host/copyright"
# The notices go in copyright, not a file of their own: that is the file
# Debian keeps where an image excludes /usr/share/doc (path-include
# /usr/share/doc/*/copyright in the slim images).

install -d -m 0755 "${pkg}/DEBIAN"
install -m 0755 "${static}/postinst" "${pkg}/DEBIAN/postinst"
size="$(du -sk --exclude=DEBIAN "$pkg" | cut -f1)"
sed -e "s/@VERSION@/${version}/" -e "s/@ARCH@/${arch}/" -e "s/@SIZE@/${size}/" \
  "${static}/control.in" > "${pkg}/DEBIAN/control"
chmod 0644 "${pkg}/DEBIAN/control"

if [ -n "${SOURCE_DATE_EPOCH}" ]; then
  find "$pkg" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +
fi

mkdir -p "$outdir"
deb="${outdir}/ferrowarden-host_${version}_${arch}.deb"
# xz, not dpkg's newer default: any dpkg reads it.
dpkg-deb --root-owner-group -Zxz --build "$pkg" "$deb" >/dev/null
echo "$deb"
