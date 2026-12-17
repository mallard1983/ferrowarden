# A throwaway host for the end-to-end test of `ferrowarden-compose`
# (scripts/compose-helper-test.sh): Debian with the Rust toolchain, a Docker
# daemon of its own, and Docker Compose. Never shipped.
FROM docker:29.10.2-dind@sha256:13e787938caa6db4659ffe840640dddf1c406e2cff139d315df75c3407345ca5 AS docker

FROM rust:1-bookworm
RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends iptables >/dev/null \
    && rm -rf /var/lib/apt/lists/*
COPY --from=docker /usr/local/bin/ /usr/local/docker/
# The plugin is where the helper looks for it; `docker-compose` in
# /usr/local/bin of the image is a link to it.
COPY --from=docker /usr/local/libexec/docker/cli-plugins/docker-compose \
    /usr/local/libexec/docker/cli-plugins/docker-compose
ENV PATH=/usr/local/cargo/bin:/usr/local/docker:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
