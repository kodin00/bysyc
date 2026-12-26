# Build context must be the workspace root (docker-compose.yml sets this).
FROM rust:1.100.1-trixie AS build
WORKDIR /build
# Dependencies first, against stub sources, so only a manifest or lockfile
# change rebuilds them. Cargo has to load every workspace member, client
# included, but the server never depends on it: the stub is all it ever gets.
COPY Cargo.toml Cargo.lock ./
COPY common/Cargo.toml ./common/
COPY client/Cargo.toml ./client/
COPY server/Cargo.toml ./server/
RUN mkdir common/src client/src server/src \
    && touch common/src/lib.rs client/src/lib.rs server/src/lib.rs \
    && echo 'fn main() {}' > server/src/main.rs \
    && cargo build --release --locked -p bysyc-server
COPY common/src ./common/src
COPY server/src ./server/src
# The copied files keep their older mtimes; touch them so cargo sees a change.
RUN touch common/src/lib.rs server/src/lib.rs server/src/main.rs \
    && cargo build --release --locked -p bysyc-server

# Same Debian release as the builder: the binary needs its glibc or newer.
FROM debian:trixie-20261218-slim
# ca-certificates: any outbound TLS the server makes. tini: PID 1 that reaps
# zombies and forwards SIGTERM for clean shutdown. wget: the healthcheck
# probe (usable by the non-root bysyc user — apt installs it 0755).
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tini wget \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/target/release/bysyc-server /usr/local/bin/bysyc-server
# Drop root at runtime — state lives in Postgres/Redis/S3, never the fs.
RUN useradd -r -u 1000 -M -s /usr/sbin/nologin bysyc
USER bysyc
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 \
    CMD ["wget", "-qO-", "http://127.0.0.1:8080/healthz"]
ENTRYPOINT ["tini", "--", "bysyc-server"]
