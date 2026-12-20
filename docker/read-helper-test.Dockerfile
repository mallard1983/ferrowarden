# A throwaway host for the end-to-end test of `ferrowarden-read`
# (scripts/read-helper-test.sh): Debian with the Rust toolchain, sudo, ACLs,
# the programs that the powers are for, and a Docker daemon of its own.
# Never shipped.
FROM docker:29.10.2-dind@sha256:13e787938caa6db4659ffe840640dddf1c406e2cff139d315df75c3407345ca5 AS docker

FROM rust:1-bookworm
RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends acl iproute2 ipset iptables nftables procps sudo \
       >/dev/null \
    && rm -rf /var/lib/apt/lists/*
COPY --from=docker /usr/local/bin/ /usr/local/docker/
ENV PATH=/usr/local/cargo/bin:/usr/local/docker:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
