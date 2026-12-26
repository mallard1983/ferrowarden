# A throwaway host for the end-to-end test of `ferrowarden-read`
# (scripts/read-helper-test.sh): Debian with the Rust toolchain, sudo, ACLs,
# the programs that the powers are for, and a Docker daemon of its own.
# Never shipped.
FROM docker:29.10.2-dind@sha256:2e5afaf0dca61bfd7da2939d4d446772b9fdcd2f9da0d18a4613d4a454dfb30c AS docker

FROM rust:1-bookworm
RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends acl iproute2 ipset iptables nftables procps sudo \
       >/dev/null \
    && rm -rf /var/lib/apt/lists/*
COPY --from=docker /usr/local/bin/ /usr/local/docker/
ENV PATH=/usr/local/cargo/bin:/usr/local/docker:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
