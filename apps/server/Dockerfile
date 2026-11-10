# syntax=docker/dockerfile:1

# cargo-chef stages (plan -> cook) keep the compiled dependency tree in a
# cached Docker layer that only invalidates when Cargo.toml/Cargo.lock change.
# The toolchain is musl-native (rust:alpine), matching the musl runtime below.
FROM rust:1.99-alpine AS chef
WORKDIR /app
# Pin cargo-chef: an unpinned install floats to new releases, silently
# rebuilding this layer and potentially changing cook behavior mid-project.
RUN cargo install cargo-chef --locked --version ^0.1

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
# Build dependencies only - the Docker caching layer.
RUN cargo chef cook --release --recipe-path recipe.json
# Build the crate itself; all dependencies are already in target/.
COPY . .
RUN cargo build --release --bin selective-sync-server

FROM alpine:3.24 AS runtime
COPY --from=builder /app/target/release/selective-sync-server /usr/local/bin/selective-sync-server

ENV DATA_DIR=/data HOST=0.0.0.0 PORT=8420
RUN addgroup -S app \
    && adduser -S -G app -u 10001 -H app \
    && mkdir -p /data \
    && chown -R app:app /data

USER app
EXPOSE 8420
ENTRYPOINT ["selective-sync-server"]
