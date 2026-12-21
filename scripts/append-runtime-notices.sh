#!/usr/bin/env bash
# Add the notices of what a release program contains besides its crates to
# THIRD-PARTY-LICENSES. cargo-about writes that file from Cargo.lock, which
# doesn't name the Rust standard library, and for the musl targets musl: both
# are linked into every program.
#
#   scripts/append-runtime-notices.sh TARGET FILE
#
#   TARGET  the Rust target the programs are built for
#   FILE    the file cargo-about wrote; the notices are added at its end
#
# The texts are the ones the toolchain in use comes with, so they match what
# is linked: COPYRIGHT-library.html of the Rust toolchain (the standard
# library and the crates it is built from), and for musl the copyright file of
# the Debian or Ubuntu package `musl`, which the release job installs with
# musl-tools. A text that isn't there, or that isn't the one expected, stops
# the build: a release without its notices is not made.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 TARGET FILE" >&2
  exit 2
fi
target="$1"
file="$2"
[ -s "$file" ] || { echo "missing or empty ${file}: run cargo about first" >&2; exit 1; }

heading() {
  printf '\n%s\n%s\n%s\n\n' \
    "================================================================================" \
    "$1" \
    "================================================================================"
}

sysroot="$(rustc --print sysroot)"
std="${sysroot}/share/doc/rust/COPYRIGHT-library.html"
[ -s "$std" ] || { echo "the Rust toolchain has no ${std}" >&2; exit 1; }
grep -q "Copyright notices for The Rust Standard Library" "$std" \
  || { echo "${std} is not the notices of the standard library" >&2; exit 1; }

{
  heading "The Rust standard library ($(rustc --version))"
  # The page as text: the tags out, the entities back to characters (&amp;
  # last, so that an escaped entity stays what it was), no runs of empty lines.
  LC_ALL=C sed -E -e 's/<[^>]*>//g' -e 's/[[:space:]]+$//' \
    -e 's/&(lt|#60|#x3[cC]);/</g' -e 's/&(gt|#62|#x3[eE]);/>/g' \
    -e 's/&(quot|#34|#x22);/"/g' -e "s/&(apos|#39|#x27);/'/g" \
    -e 's/&#(47|x2[fF]);/\//g' -e 's/&(amp|#38|#x26);/\&/g' "$std" \
    | cat -s
} >> "$file"

case "$target" in
  *-musl)
    musl="${MUSL_COPYRIGHT:-/usr/share/doc/musl/copyright}"
    [ -s "$musl" ] || { echo "missing ${musl} (the package musl, installed with musl-tools)" >&2; exit 1; }
    grep -q "Rich Felker" "$musl" || { echo "${musl} is not musl's notice" >&2; exit 1; }
    {
      heading "musl libc (linked statically into the programs)"
      cat "$musl"
    } >> "$file"
    ;;
esac

echo "added the runtime notices for ${target} to ${file}"
