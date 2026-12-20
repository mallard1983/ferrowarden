# A throwaway host for the end-to-end test of `ferrowarden-read`
# (scripts/read-helper-test.sh): Debian with the Rust toolchain, sudo, ACLs, and
# the programs that the powers are for.
# Never shipped.
FROM rust:1-bookworm
RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends acl iproute2 ipset iptables nftables procps sudo \
       >/dev/null \
    && rm -rf /var/lib/apt/lists/*
