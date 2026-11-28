# SPDX-License-Identifier: MIT OR Apache-2.0
# Image de distribution de RMountShield (ghcr.io). La sandbox a besoin d'une
# session systemd --user et des user namespaces de l'hôte : l'image sert
# surtout à récupérer un binaire vérifié (docker cp), ou à lancer --check.

FROM rust:1.100.0-slim-trixie@sha256:3b199fd6db7d709274df56565b8f4003f9e30d7bfcff9d53148c86053b7855e2 AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends libseccomp-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked \
    && strip target/release/RMountShield

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \
    && apt-get install -y --no-install-recommends libseccomp2 openssh-client openssh-sftp-server systemd \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home rms
COPY --from=build /src/target/release/RMountShield /usr/local/bin/RMountShield
COPY LICENSE-MIT LICENSE-APACHE README.md /usr/share/doc/rmountshield/
USER rms
ENTRYPOINT ["/usr/local/bin/RMountShield"]
CMD ["--check"]
