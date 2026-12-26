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
# The wrapper and the installer are glibc binaries here (the runtime image is
# Debian), built from this repository's own source: src/bin/ferrowarden-exec.rs
# includes src/ssh/frame.rs and src/exec_wrapper/ by path, and
# src/bin/ferrowarden-install.rs includes src/ssh/ticket.rs, src/install/ and
# src/exec_wrapper/unix_http.rs and src/exec_wrapper/sockets.rs, and
# src/bin/ferrowarden-compose.rs those, src/ssh/compose_ticket.rs and
# src/compose/, and src/bin/ferrowarden-read.rs those, src/ssh/read_ticket.rs
# and src/read/.
FROM rust:1.100-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS builder

WORKDIR /build

# Cache the compilation of the dependencies apart from the wrapper's source:
# the manifest declares six binaries, so each gets a stub for this layer.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src/bin \
    && echo "fn main() {}" > src/main.rs \
    && echo "fn main() {}" > src/bin/ferrowarden-mcp.rs \
    && echo "fn main() {}" > src/bin/ferrowarden-exec.rs \
    && echo "fn main() {}" > src/bin/ferrowarden-install.rs \
    && echo "fn main() {}" > src/bin/ferrowarden-compose.rs \
    && echo "fn main() {}" > src/bin/ferrowarden-read.rs
# The crate downloads are kept in a BuildKit cache (the registry only; the
# compiled output stays in the image layer), so that a build that fails on the
# network starts again from what it already has.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --release --locked --bin ferrowarden-exec --bin ferrowarden-install --bin ferrowarden-compose \
        --bin ferrowarden-read

# The wrapper's and the three helpers' own source, and nothing else of the server.
COPY src/bin/ferrowarden-exec.rs ./src/bin/ferrowarden-exec.rs
COPY src/bin/ferrowarden-install.rs ./src/bin/ferrowarden-install.rs
COPY src/bin/ferrowarden-compose.rs ./src/bin/ferrowarden-compose.rs
COPY src/bin/ferrowarden-read.rs ./src/bin/ferrowarden-read.rs
COPY src/ssh/frame.rs src/ssh/ticket.rs src/ssh/compose_ticket.rs src/ssh/read_ticket.rs ./src/ssh/
COPY src/exec_wrapper ./src/exec_wrapper
COPY src/install ./src/install
COPY src/compose ./src/compose
COPY src/read ./src/read
# The stubs above have a newer mtime than the copy: touch so Cargo rebuilds.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    touch src/bin/ferrowarden-exec.rs src/bin/ferrowarden-install.rs src/bin/ferrowarden-compose.rs \
        src/bin/ferrowarden-read.rs \
    && cargo build --release --locked --bin ferrowarden-exec --bin ferrowarden-install --bin ferrowarden-compose \
        --bin ferrowarden-read

# ── Runtime stage ────────────────────────────────────────────────────────────
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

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

# The installer `write-file` calls (#18): root's, mode 0755, started through
# sudo by the wrapper. The run user `fwwrite` may run it, with no arguments and
# nothing else (a sudoers file of its own, mode 0440).
COPY --from=builder --chown=root:root --chmod=0755 \
    /build/target/release/ferrowarden-install /usr/local/sbin/ferrowarden-install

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

# The rest of the installer's host setup (docs/design/ssh-v0.5.0.md, "Protected
# paths"): `sudo`, the one rule that lets `fwwrite` run it (`""` allows no
# argument), its configuration, its store of spent tickets, and the directories
# it may write under: `/srv/fw-write` (root:root 0600 files) and
# `/srv/fw-write-group` (root:fwsvc 0640 files; `fwsvc` has no run user in it).
# The public key it checks tickets with is put at /etc/ferrowarden-exec/install.pub
# by the entrypoint. The target name is the host's name in the test stack.
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends sudo \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system fwsvc \
    && printf '%s\n' 'fwwrite ALL=(root) NOPASSWD: /usr/local/sbin/ferrowarden-install ""' \
        > /etc/sudoers.d/ferrowarden-install \
    && chown root:root /etc/sudoers.d/ferrowarden-install \
    && chmod 0440 /etc/sudoers.d/ferrowarden-install \
    && visudo -c \
    && install -d -o root -g root -m 0755 /etc/ferrowarden-exec /var/lib/ferrowarden-install \
    && install -d -o root -g root -m 0700 /var/lib/ferrowarden-install/spent \
    && printf '%s\n' \
        '# Written by docker/ssh-target.Dockerfile: the test stack'"'"'s installer configuration.' \
        'target ssh-target 22' \
        'allow /srv/fw-write' \
        'allow /srv/fw-write-group group fwsvc' \
        > /etc/ferrowarden-exec/install.conf \
    && chown root:root /etc/ferrowarden-exec/install.conf \
    && chmod 0644 /etc/ferrowarden-exec/install.conf \
    && install -d -o root -g root -m 0755 /srv/fw-write /srv/fw-write-group

# `ferrowarden-compose` (#98), as docs/ferrowarden-compose.md sets it up, with one
# registration. This host has no Docker, so no project can come up: what the
# suite proves here is everything before that, from the rule to the helper's
# answer (scripts/compose-helper-test.sh has the projects, with a daemon of its
# own). The Compose plugin is a stand-in that only fails.
COPY --from=builder --chown=root:root --chmod=0755 \
    /build/target/release/ferrowarden-compose /usr/local/sbin/ferrowarden-compose
RUN printf '%s\n' 'fwwrite ALL=(root) NOPASSWD: /usr/local/sbin/ferrowarden-compose' \
        > /etc/sudoers.d/ferrowarden-compose \
    && chmod 0440 /etc/sudoers.d/ferrowarden-compose \
    && visudo -c \
    && install -d -o root -g root -m 0700 /var/lib/ferrowarden-compose \
    && install -d -o root -g root -m 0755 /etc/ferrowarden-exec/compose /srv/app \
        /usr/local/libexec/docker/cli-plugins \
    && printf '%s\n' '#!/bin/sh' 'exit 1' \
        > /usr/local/libexec/docker/cli-plugins/docker-compose \
    && chmod 0755 /usr/local/libexec/docker/cli-plugins/docker-compose \
    && printf '%s\n' 'services: {}' > /srv/app/compose.yml \
    && printf '%s\n' 'target e2e-compose' 'write-user fwwrite' 'directory /srv/app' \
        'compose /srv/app/compose.yml' \
        > /etc/ferrowarden-exec/compose/app.conf \
    && printf '%s\n' 'target e2e-elsewhere' 'directory /srv/app' \
        'compose /srv/app/compose.yml' \
        > /etc/ferrowarden-exec/compose/elsewhere.conf

# `ferrowarden-read` (#106, docs/design/root-reads-v0.6.0.md), which both run
# users may start, with no argument, and the reads the tests use: a log only
# root can read, one whose file a target protects, and one that takes a while.
COPY --from=builder --chown=root:root --chmod=0755 \
    /build/target/release/ferrowarden-read /usr/local/sbin/ferrowarden-read
RUN printf '%s\n' 'fwread,fwwrite ALL=(root) NOPASSWD: /usr/local/sbin/ferrowarden-read ""' \
        > /etc/sudoers.d/ferrowarden-read \
    && chmod 0440 /etc/sudoers.d/ferrowarden-read \
    && visudo -c \
    && install -d -o root -g root -m 0700 /var/lib/ferrowarden-read /var/log/fw-root-read \
    && install -d -o root -g root -m 0755 /etc/ferrowarden-exec/reads \
    && printf 'root-log-line-%s\n' 1 2 3 > /var/log/fw-root-read/app.log \
    && printf 'root-kept-line\n' > /var/log/fw-root-read/kept.log \
    && chmod 0600 /var/log/fw-root-read/*.log \
    && printf '%s\n' 'target e2e-root-read' \
        'run /usr/bin/tail -n {lines} /var/log/fw-root-read/app.log' \
        'choice lines 1 2' \
        'allow /var/log/fw-root-read/app.log' \
        > /etc/ferrowarden-exec/reads/app-log.conf \
    && printf '%s\n' 'target e2e-root-read' \
        'run /usr/bin/tail -n 1 /var/log/fw-root-read/kept.log' \
        'allow /var/log/fw-root-read/kept.log' \
        > /etc/ferrowarden-exec/reads/kept-log.conf \
    && printf '%s\n' 'target e2e-root-read' 'run /usr/bin/sleep 20' \
        > /etc/ferrowarden-exec/reads/slow.conf

# Small programs for the commands the tests run (root's, mode 0755: a read
# run's program may not be changeable by its user).
COPY --chown=root:root --chmod=0755 docker/ssh-target/fw-mark docker/ssh-target/fw-plan docker/ssh-target/fw-apply docker/ssh-target/fw-signal docker/ssh-target/fw-limits /usr/local/bin/
COPY --chown=root:root --chmod=0755 docker/ssh-target-entrypoint.sh /usr/local/sbin/ssh-target-entrypoint.sh

EXPOSE 22
ENTRYPOINT ["/usr/local/sbin/ssh-target-entrypoint.sh"]
