# Multi-stage build for DB2WORM independent NAS watcher (`db2worm-watch`).
# Designed to run in Synology Container Manager or any Linux host with read-only access to the WORM folder.

FROM rust:1-slim-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --bin db2worm-watch

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/db2worm-watch /usr/local/bin/db2worm-watch

ENV DB2WORM_BACKUP_ROOT=/backups/DB2WORM
ENV DB2WORM_STATE_DIR=/state
# Set DB2WORM_WATCH_INTERVAL_SECS=300 for continuous container execution (0 = one-shot).
ENV DB2WORM_WATCH_INTERVAL_SECS=0
VOLUME ["/backups", "/state"]

ENTRYPOINT ["/usr/local/bin/db2worm-watch"]
