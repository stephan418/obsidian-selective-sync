# selective-sync-server

Single-user sync server for the Selective Obsidian Sync project. This is the
M0 skeleton plus the storage layer: Rocket is wired up, config comes from the
environment, the `object_store`-backed storage layer (local data dir or any
S3-compatible endpoint) is initialized at boot, and one placeholder route
answers at `GET /` (reporting the active storage backend). See
[`plan.md`](./plan.md) for the full design; endpoint implementation follows
its milestones (M1+).

## Development

```sh
mise install   # once: rust 1.99.1, node 26 (interop harness later)
mise run test  # cargo test
mise run lint  # clippy (pedantic, enforced via [lints.clippy] in Cargo.toml)
mise run run   # start the server on 0.0.0.0:8420
```

Configuration (plan.md §7 subset wired so far — `HOST`, `PORT`, both
defaulted; invalid values abort startup):

| Var | Default |
|---|---|
| `HOST` | `0.0.0.0` |
| `PORT` | `8420` |
| `STORAGE_BACKEND` | `local` (`local` \| `s3`) |
| `DATA_DIR` | `./data` (local backend; created at boot) |
| `S3_ENDPOINT` | — (required when `STORAGE_BACKEND=s3`) |
| `S3_BUCKET` | — (required when `STORAGE_BACKEND=s3`) |
| `S3_ACCESS_KEY_ID` | — (required when `STORAGE_BACKEND=s3`) |
| `S3_SECRET_ACCESS_KEY` | — (required when `STORAGE_BACKEND=s3`) |
| `S3_REGION` | — (optional; S3 request signing) |

Placeholder route: `GET /` returns `{"service": "selective-sync-server", "version": ...}`.
It is not part of the API contract and will be folded into the real routes or
removed at M1.

## Docker

```sh
docker build -t selective-sync-server .
docker run --rm -p 8420:8420 selective-sync-server
curl http://localhost:8420/
```

The image is a multi-stage build using cargo-chef (installed via
`cargo install cargo-chef --locked --version ^0.1` in the build stage, since
the prebuilt chef images are Debian/glibc-based): the planner stage computes a recipe from
the manifests, the builder stage (`rust:1.99-alpine`, musl) "cooks" the
dependency tree into a cached Docker layer (so source edits never recompile
dependencies), and the runtime stage (`alpine:3.24`) runs as a non-root user,
defaulting `DATA_DIR=/data` (the persistence target once the store lands;
create a volume there when it starts writing). When the S3 backend arrives at
M5, the runtime stage will need `apk add ca-certificates` for outbound TLS.
