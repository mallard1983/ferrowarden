# Verifying a release

Ferrowarden sits between your agents and your credentials, so you should not have to take a release on trust. This page is for anyone who installs it. It shows how to check, with public tools, that a release is what it says it is: the source was tagged by the maintainer, and the binaries were built from that tag by this repository's release workflow, from the dependencies the SBOM lists.

The checks show different things, and one doesn't stand in for another: the tag's signature shows that the maintainer released this source, the provenance shows that an archive was built from a tag. Do the ones that match how you install:

| You install by | Check |
|---|---|
| Docker Compose from the repository (the usual way) | [1. The tag](#1-the-tag-is-signed-by-the-maintainer), then build from it |
| A release archive (`ferrowarden`, `ferrowarden-mcp`, or the host programs `ferrowarden-exec`, `ferrowarden-install`, `ferrowarden-compose` and, from v0.6.0, `ferrowarden-read`) or the host `.deb` | [2. The archive](#2-the-archive-matches-the-release-and-was-built-by-the-workflow), and [1](#1-the-tag-is-signed-by-the-maintainer) for the source it came from |
| Reviewing the dependencies | [3. The SBOM](#3-the-sbom-lists-what-the-release-is-built-from) |

What these checks prove, and what they do not, is at the [end of the page](#what-this-proves-and-what-it-does-not).

## What a release is

A release `vX.Y.Z` is:

- **A signed, annotated git tag** `vX.Y.Z` on the commit it was built from. The release workflow refuses to build from a tag that is not signed by one of the maintainer's signing keys on GitHub (`verify-tag` in `.github/workflows/release.yml`), or whose commit isn't the one the run was started for.
- **Archives** `ferrowarden-X.Y.Z-<target>.tar.gz` (`.zip` on Windows) for Linux x86_64 and aarch64, macOS on Apple silicon and Windows x86_64. Each holds `ferrowarden`, `ferrowarden-mcp`, `LICENSE`, `THIRD-PARTY-LICENSES` and `README.md`. `LICENSE` is Ferrowarden's own; `THIRD-PARTY-LICENSES` is the notice of every crate the programs are built from (their MIT, Apache-2.0, BSD and other permissive licences ask for it to travel with the binaries), written for that archive's target by [`cargo about`](https://github.com/EmbarkStudios/cargo-about) from `Cargo.lock` with the accepted list of `about.toml`, which is the list of `deny.toml`. It ends with the notices of what the compiler links in besides the crates: Rust's standard library and, in the Linux host programs, the musl C library.
- **Host archives** `ferrowarden-host-X.Y.Z-<target>.tar.gz` for Linux x86_64 and aarch64 (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`): the programs an SSH target runs, `ferrowarden-exec`, `ferrowarden-install`, `ferrowarden-compose` and, from v0.6.0, `ferrowarden-read`, statically linked, with `LICENSE`, `THIRD-PARTY-LICENSES` (for the host target) and `README.md` (the host requirements, Linux 6.12 or later with Landlock, are in [ferrowarden-exec.md](ferrowarden-exec.md)). They are checked exactly as the other archives are.
- **Host packages** `ferrowarden-host_X.Y.Z_<arch>.deb` for `amd64` and `arm64`: the same programs as the host archive, in the places and with the modes [ferrowarden-exec.md](ferrowarden-exec.md#installing-the-host-programs-the-deb) lists, and the directories they keep their state in, and the third-party notices at the end of the package's `copyright` file, `/usr/share/doc/ferrowarden-host/copyright` (the one file of `/usr/share/doc` that minimal images keep). The package makes no user and writes no sudoers entry. They are checked exactly as the archives are.
- **`SHA256SUMS`**: the SHA-256 of each archive and package.
- **`ferrowarden-X.Y.Z.cdx.json`**: the SBOM, a [CycloneDX](https://cyclonedx.org/) list of every crate the release is built from, with its version, licence and checksum.
- **Attestations** on each archive and package, signed by GitHub Actions through [Sigstore](https://www.sigstore.dev/): a [SLSA](https://slsa.dev/) build provenance (which workflow, from which commit and tag, built it) and the SBOM.

There is no published Docker image: the Compose deployment builds the image on your machine from the source you checked out ([setup.md](setup.md)).

## 1. The tag is signed by the maintainer

The maintainer signs every release tag with an SSH key that is registered on their GitHub profile as a **signing key**. You can see the key in three places, which should agree:

- GitHub's API: `https://api.github.com/users/mallard1983/ssh_signing_keys`;
- the tag on GitHub shows **Verified** next to it;
- its fingerprint, as of v0.3.0:

  ```text
  SHA256:Nagtn8rLSDY+5JDWdE6rP3U4yqfoRE5qePo/aV0LtZM (ED25519)
  ```

  If the maintainer changes the key, the release notes of the first release signed with the new one say so.

To check a tag yourself, make an allowed-signers file from the keys on GitHub and ask git:

```sh
git clone https://github.com/mallard1983/ferrowarden.git
cd ferrowarden
curl -s https://api.github.com/users/mallard1983/ssh_signing_keys \
  | jq -r '.[].key | "* " + .' > /tmp/ferrowarden_signers
git -c gpg.ssh.allowedSignersFile=/tmp/ferrowarden_signers verify-tag vX.Y.Z
```

A good tag prints `Good "git" signature for ... with ED25519 key SHA256:...`, with the fingerprint above; an unsigned tag, or one signed by any other key, fails. To compare the fingerprint of the key on GitHub with the one printed here:

```sh
curl -s https://api.github.com/users/mallard1983/ssh_signing_keys \
  | jq -r '.[].key' | ssh-keygen -lf -
```

Then build from exactly that tag:

```sh
git checkout vX.Y.Z
docker compose build
```

`git checkout` of a tag puts you on the tagged commit, and the commit's hash pins every file in it: if the tag verifies, so does every file you build from.

## 2. The archive matches the release and was built by the workflow

Download the archive (or the `.deb`) for your platform and `SHA256SUMS` from the release page, then:

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

(macOS: `shasum -a 256 --check --ignore-missing SHA256SUMS`.)

That shows the file arrived as published. To check **who built it, and from what**, verify its provenance with the [GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify ferrowarden-X.Y.Z-<target>.tar.gz \
  --repo mallard1983/ferrowarden \
  --signer-workflow mallard1983/ferrowarden/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z
```

This checks a Sigstore signature that GitHub Actions made when the release workflow ran: the archive was built by `release.yml` in this repository, from the tag `vX.Y.Z`. An archive built anywhere else, or by another workflow, or from another ref, fails. The output names the commit; it should be the one the tag points at (`git rev-parse vX.Y.Z^{commit}`).

**This alone does not show that the maintainer signed the release.** The workflow checks the tag's signature before it builds, but the workflow is itself a file in the tagged commit. Somebody who can push a tag to the repository could push one whose `release.yml` leaves that check out, and the provenance of what it builds would verify. So check [the tag's signature](#1-the-tag-is-signed-by-the-maintainer) too, against the fingerprint on this page, and that the commit in the provenance is the one that tag points at.

A `.deb` is checked the same way: `sha256sum --check` as above, and `gh attestation verify ferrowarden-host_X.Y.Z_<arch>.deb` with the same options. To look inside a package before you install it, `dpkg-deb -I ferrowarden-host_X.Y.Z_<arch>.deb` shows its control data (and the `postinst` script is listed there), and `dpkg-deb -c` lists every file with its owner and mode.

## 3. The SBOM lists what the release is built from

The SBOM (`ferrowarden-X.Y.Z.cdx.json`) is generated by the release workflow from the crates the six builds use (four of the server archives, two of the host archives) ([cicd.md](cicd.md#release-workflow) says how), and attested on each archive, so it is bound to the binaries you have. It is one list for all six archives: a crate in it may be in another platform's archive and not in yours (a Windows-only crate in the Linux archive's SBOM, for example). To see which crates one platform's build uses, run `cargo tree --locked --target <target> -e normal,build` at the tag. The v0.4.0 SBOM is an exception: it also lists crates that no archive contains, among them `ring`, the test-only dependencies, optional dependencies nothing turns on, and crates for platforms no archive is built for (WebAssembly among them). A scanner finding in one of those does not apply to v0.4.0. Take the SBOM **from the verified attestation**, so that what you scan is the one bound to your archive (not a file that could belong to another release):

```sh
gh attestation verify ferrowarden-X.Y.Z-<target>.tar.gz \
  --repo mallard1983/ferrowarden \
  --signer-workflow mallard1983/ferrowarden/.github/workflows/release.yml \
  --predicate-type https://cyclonedx.org/bom \
  --format json --jq '.[0].verificationResult.statement.predicate' > verified-sbom.cdx.json
```

The command fails, and writes nothing useful, unless the attestation verifies. The SBOM attached to the release page should be the same document (`jq -S . verified-sbom.cdx.json` and `jq -S . ferrowarden-X.Y.Z.cdx.json` compare equal).

Feed it to the scanner you use (for example `grype sbom:verified-sbom.cdx.json`, or OSV-Scanner) to check the dependencies for known vulnerabilities, or read the licences: Ferrowarden depends on **no copyleft** crates, and every licence in the SBOM is a permissive one: MIT, MIT-0, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0, CC0-1.0, BSL-1.0 or CDLA-Permissive-2.0. `cargo deny check licenses` enforces this with the list in [`deny.toml`](../deny.toml): it runs in CI on every push and before every release build, and a crate under another licence fails it. A crate that offers a choice (one dependency is `MIT OR Apache-2.0 OR LGPL-2.1-or-later`) passes by one of its permissive options, and Ferrowarden uses it under that one.

## What this proves, and what it does not

**It proves:**

- The source you build from is the source the maintainer tagged (the tag signature), down to every file (the commit hash).
- A release archive was built by this repository's release workflow, from that tag, on GitHub's runners, and was not changed afterwards (provenance and checksum).
- The SBOM is the one the workflow made for that build.

**It does not prove:**

- **That the maintainer signed the release, if you checked only the provenance.** See [above](#2-the-archive-matches-the-release-and-was-built-by-the-workflow): only the tag's signature shows that.
- **That the code is free of bugs or safe.** The checks show where the code came from, not what it does. That is what the source, the tests, the reviews and the [security documentation](security.md) are for.
- **That GitHub is honest.** The provenance is signed by GitHub Actions' identity; you trust GitHub's runners and its Sigstore signing as you trust any CI. The tag signature does not depend on GitHub: it is checked against the maintainer's key, and GitHub only publishes that key.
- **That the build is reproducible.** Rebuilding the same tag yourself gives working binaries, but not yet byte-for-byte the same ones (timestamps and paths differ). A reproducible build is a goal, not a feature.
- **Anything about a Docker image you did not build from a verified tag.** The project does not publish images.
- **That the signatures will hold against a quantum computer.** The tag is signed with Ed25519, the sums are SHA-256, and the attestations are signed with ECDSA: none is a CNSA 2.0 algorithm. A signature can only be forged once such a computer exists, so a check made today is sound; why they are not ML-DSA or LMS yet, and what would change that, is in [cryptography.md](cryptography.md#release-signing).

## For maintainers: cutting a release

Signing setup, once per machine: an SSH key added to GitHub as a **Signing Key** (Settings → SSH and GPG keys → New SSH key → Key type: Signing Key), and in git:

```sh
git config gpg.format ssh
git config user.signingkey ~/.ssh/<key>.pub
git config tag.gpgSign true
```

To cut `vX.Y.Z`:

1. Update the version in `Cargo.toml` (and `Cargo.lock`), turn the changelog's `Unreleased` section into `X.Y.Z`, write `docs/release-notes/vX.Y.Z.md`, and merge.
2. On the merge commit: `git tag -s vX.Y.Z -m "Ferrowarden X.Y.Z"`, check it against the keys on GitHub exactly as a user would ([step 1](#1-the-tag-is-signed-by-the-maintainer): the allowed-signers file from the API, then `git -c gpg.ssh.allowedSignersFile=... verify-tag vX.Y.Z`), and `git push origin vX.Y.Z`. (A plain `git verify-tag` needs `gpg.ssh.allowedSignersFile` set in your git config.)
3. The release workflow verifies the tag's signature, builds, writes `SHA256SUMS` and the SBOM, attests the archives and uploads everything to a **draft** release.
4. Check the draft (the files, and one archive with the commands above), set its text from the release notes, read it on the draft's page, and publish it. The notes link to other files by relative path, which breaks on a release page, so do not paste them: [`scripts/release-notes.py`](../scripts/release-notes.py) writes a copy with full URLs at the tag, has GitHub render it (so it needs `gh`, signed in), and stops if a link in the rendered page is still relative or names a file the tag does not hold.

   ```sh
   python3 scripts/release-notes.py vX.Y.Z notes.md &&
   gh release edit vX.Y.Z --notes-file notes.md
   ```

5. In the next change, set `UPGRADE_FROM_TAG` in `scripts/ci-deploy-check.sh` to `vX.Y.Z`, so the deploy check upgrades from the release just made.

If the signing key changes, say so in the release notes, with the new fingerprint, and update the fingerprint on this page.
