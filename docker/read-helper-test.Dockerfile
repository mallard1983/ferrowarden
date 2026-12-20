# A throwaway host for the end-to-end test of `ferrowarden-read`
# (scripts/read-helper-test.sh): Debian with the Rust toolchain, sudo and ACLs.
# Never shipped.
FROM rust:1-bookworm
RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends acl procps sudo >/dev/null \
    && rm -rf /var/lib/apt/lists/*
