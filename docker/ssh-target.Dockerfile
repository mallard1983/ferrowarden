# The SSH target of the test stack (docker-compose.test.yml, `ssh-target`): a
# real OpenSSH server whose run users have the real `ferrowarden-exec` as their
# login shell, set up the way docs/ferrowarden-exec.md requires and
# scripts/wrapper-ssh-test.sh does it. tests/ssh.rs drives it end to end
# through a real Ferrowarden. Test fixture only: never deploy it.
#
# Build context: the repository root. docker/ssh-target.Dockerfile.dockerignore
# lets in the manifest, the files of the wrapper and the files of this image.
#
# Base images are pinned by digest (the multi-arch index), as in the main
# Dockerfile. Dependabot's docker ecosystem proposes updates.

# ── Build stage ──────────────────────────────────────────────────────────────
# The wrapper is a glibc binary here (the runtime image is Debian), built from
# this repository's own source: src/bin/ferrowarden-exec.rs includes
# src/ssh/frame.rs and src/exec_wrapper/ by path.
FROM rust:1.100-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS builder

WORKDIR /build

# Cache the compilation of the dependencies apart from the wrapper's source:
# the manifest declares three binaries, so each gets a stub for this layer.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src/bin \
    && echo "fn main() {}" > src/main.rs \
    && echo "fn main() {}" > src/bin/ferrowarden-mcp.rs \
    && echo "fn main() {}" > src/bin/ferrowarden-exec.rs
# The crate downloads are kept in a BuildKit cache (the registry only; the
# compiled output stays in the image layer), so that a build that fails on the
# network starts again from what it already has.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --release --bin ferrowarden-exec

# The wrapper's own source, and nothing else of the server.
COPY src/bin/ferrowarden-exec.rs ./src/bin/ferrowarden-exec.rs
COPY src/ssh/frame.rs ./src/ssh/frame.rs
COPY src/exec_wrapper ./src/exec_wrapper
# The stub above has a newer mtime than the copy: touch so Cargo rebuilds.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    touch src/bin/ferrowarden-exec.rs \
    && cargo build --release --bin ferrowarden-exec

# ── Runtime stage ────────────────────────────────────────────────────────────
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

# openssh-client: the wrapper's git key uses `ssh-agent` and `ssh-add`.
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        openssh-server openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    # The package's post-install made host keys: removed in the same layer, so
    # that no image carries a host private key and each container makes its
    # own at first start (docker/ssh-target-entrypoint.sh).
    && rm -f /etc/ssh/ssh_host_*

# Execute-only for everyone but root: the kernel makes a process non-dumpable
# at `execve` of a file its user cannot read (docs/ferrowarden-exec.md).
COPY --from=builder --chown=root:root --chmod=0711 \
    /build/target/release/ferrowarden-exec /usr/local/bin/ferrowarden-exec

# Two run users, as two targets of Ferrowarden have them: `fwread` for the read
# key and `fwwrite` for the write key, so the split of reads and writes is real.
# Both have the wrapper as their login shell and share the group `fwshare`,
# which is what lets a plan made by a read run reach the write user
# (the set-group-ID directory /srv/plans, set up by the entrypoint). `*` (not
# `!`) so that sshd does not treat the accounts as locked: there is no
# password to log in with either way.
RUN groupadd --system fwshare \
    && useradd --create-home --shell /usr/local/bin/ferrowarden-exec --groups fwshare fwread \
    && useradd --create-home --shell /usr/local/bin/ferrowarden-exec --groups fwshare fwwrite \
    && usermod -p '*' fwread \
    && usermod -p '*' fwwrite

# Small programs for the commands the tests run (root's, mode 0755: a read
# run's program may not be changeable by its user).
COPY --chown=root:root --chmod=0755 docker/ssh-target/fw-mark docker/ssh-target/fw-plan docker/ssh-target/fw-apply docker/ssh-target/fw-signal /usr/local/bin/
COPY --chown=root:root --chmod=0755 docker/ssh-target-entrypoint.sh /usr/local/sbin/ssh-target-entrypoint.sh

EXPOSE 22
ENTRYPOINT ["/usr/local/sbin/ssh-target-entrypoint.sh"]
