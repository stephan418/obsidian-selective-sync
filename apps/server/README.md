# selective-sync-server

Single-user sync server for the Selective Obsidian Sync project. Rocket serves
OPAQUE registration/login, persistent bearer sessions, encrypted manifest and
blob routes, and a `GET /` identity probe. Configuration comes from the
environment; the `object_store`-backed storage layer (local data dir or any
S3-compatible endpoint) is initialized at boot. See [`plan.md`](./plan.md)
for the full design.

## Development

```sh
mise install   # once: rust 1.99.1
mise run test  # cargo test
mise run lint  # clippy (pedantic, enforced via [lints.clippy] in Cargo.toml)
mise run run   # start the server on 0.0.0.0:8420
mise run test-s3  # store-semantics suite vs a throwaway SeaweedFS (docker; see "S3 test suite" below)
```

Configuration (plan.md §7 subset wired so far; invalid values abort
startup, and `SYNC_USERNAME` is required):

| Var | Default |
|---|---|
| `SYNC_USERNAME` | — (required; the single allowed username) |
| `SYNC_REGISTRATION_TOKEN` | — (required; constant-time bootstrap secret for the two registration routes, sent as the `X-Registration-Token` header — used only until the credential record exists, rotatable freely) |
| `SYNC_SERVER_ID` | `http://{HOST}:{PORT}` (changing it forces re-registration) |
| `SYNC_OPAQUE_SERVER_SETUP` | generated once into the data dir (base64 override for managed setups — preferred: feed this from a secret manager rather than co-locating the OPRF seed with the credential in one bucket; both together allow offline password guessing — see "Backups") |
| `SESSION_TTL_DAYS` | `30` (must be positive and small enough that second conversion and expiry arithmetic cannot overflow) |
| `MAX_FILE_BYTES` | `26214400` (25 MB; raw-body cap on every authenticated-body PUT - register/finish, manifest, files - and Rocket's data limit, set to `MAX_FILE_BYTES` + 8 KiB slack) |
| `QUOTA_BYTES` | `1073741824` (1 GiB; fleet total of `blobs/` + manifest an accepted write must not push over) |
| `HOST` | `0.0.0.0` |
| `PORT` | `8420` |
| `STORAGE_BACKEND` | `local` (`local` \| `s3`) |
| `DATA_DIR` | `./data` (local backend; created at boot) |
| `S3_ENDPOINT` | — (required when `STORAGE_BACKEND=s3`) |
| `S3_BUCKET` | — (required when `STORAGE_BACKEND=s3`) |
| `S3_ACCESS_KEY_ID` | — (required when `STORAGE_BACKEND=s3`) |
| `S3_SECRET_ACCESS_KEY` | — (required when `STORAGE_BACKEND=s3`) |
| `S3_REGION` | — (optional; S3 request signing) |
| `S3_ALLOW_HTTP` | `false` (plain-HTTP endpoints are refused unless this is `true` — the escape for the S3 test suite and trusted-LAN self-hosts, never for public endpoints) |

## Authentication (M1, rev. 2)

OPAQUE (RFC 9807) via the audited `opaque-ke` 4.0.1 crate, ristretto255-SHA-512
suite, server side only - the server never executes Argon2 and never sees the
password in any form. Endpoints (plan.md §3):

- `POST /api/auth/register` -> `200 {"response"}` while no credential exists;
  requires the `X-Registration-Token` header matching `SYNC_REGISTRATION_TOKEN`
  (constant-time) - registration is never first-come-first-served
- `POST /api/auth/register/finish` -> `204`; one-shot lock wins registration
  races, later attempts get `403 {"error":"registered"}`
- `POST /api/auth/login` -> `200 {"response", "handle"}` (`403 not-registered`
  before enrollment; **`429 throttled` + `Retry-After` when the budget is
  spent**). Every call reserves a token from one global GCRA bucket
  (burst 5, then a sustained one token per 30s) *before any work happens* -
  the reserve model. The bucket is persisted as `login-limiter.json` and
  updated with conditional-write retries, so a cold start or overlapping
  replacement does not reset the budget. In OPAQUE the client checks each
  guess locally after unblinding, so every KE1/KE2 exchange is one online
  guess, charged up front; failed or abandoned handshakes need no
  bookkeeping, and there is nothing to reset. The quota is an app constant
    (`src/throttle.rs`), not env-tunable. Corrupt limiter state fails closed
  rather than silently granting a fresh burst. The global durable bucket is a
  deliberate defense against distributed password guessing, but sustained
  unauthorized traffic can also keep the owner throttled across restarts. An
  operator can stop the server and remove only `login-limiter.json` to reset
  the budget deliberately; on untrusted networks, prefer VPN/IP allowlisting
  or reverse-proxy rate limits to reduce this availability tradeoff.
- `POST /api/auth/login/finish` -> `200 {"token"}` on KE3 verification,
  `401 {"error":"forbidden"}` on failure
- `GET /api/whoami` -> `200 {"username"}` while the bearer token is valid
  (`401 {"error":"unauthorized"}` otherwise; every data route uses the
  same `Authorization: Bearer <token>` guard)
- `POST /api/auth/logout` -> `204`; revokes the presented token

Sessions are hashed at rest (`SHA-256(token)` hex keys, expiry), persisted
in `sessions.json` in the data directory, reloaded at boot (expired entries
dropped), slid on use when less than half the `SESSION_TTL_DAYS` remains,
and revocable per token. Every mutation re-reads the latest object and uses
an ETag conditional write with bounded retries, so a stale replacement
cannot overwrite a newer mint or resurrect a revoked token. A corrupt
`sessions.json` starts empty with a warning (derived state; only the
credential record is irreplaceable). Storage failures are reported separately
from an invalid token rather than being treated as a logout. Verification
still fresh-reads the object so revocation remains immediate across
replacements. Storage calls run concurrently up to a bounded limit of 32;
saturation answers `429 throttled` with `Retry-After: 1` instead of queueing
an unbounded backlog. Tokens must decode to exactly 32 bytes before any
storage call. Sustained hostile traffic still warrants edge rate limiting.

The single username is bound into the protocol, not carried on the wire: it
serves as the OPAQUE credential identifier at registration and as the client
identity in every login handshake, so an envelope enrolled under any other
name cannot pass KE3. Deleting the stored credential records forces
re-registration.

At boot the server also runs a conditional-create self-test against the
configured storage backend (a second `PutMode::Create` on the same key must
be refused) and aborts otherwise - a backend that silently overwrites would
void the registration and setup locks.

The raw bodies of the authenticated PUT routes are capped by
`MAX_FILE_BYTES` (the uniform rule of plan.md §3), answered with each
route's coded 413 (`too-large` here); oversized-but-shapeless bodies past
Rocket's limit (cap + 8 KiB slack) get the same coded 413 from the route.

## Files (M3 + M4.5: immutable revisions)

Revisions are dumb opaque bytes with a name that is their own checksum:
`rev = sha256(raw envelope bytes)` — content addressing of ciphertext only
(hash-wrapping plaintext would leak; the plaintext hash the client tracks
lives inside the encrypted manifest). Uploads are create-only; equal `rev`
means equal bytes; concurrent editors' revisions coexist instead of
overwriting, so a manifest that wins any commit race describes bytes that
still exist, by construction. Endpoints (plan.md §3; all bearer-guarded):

- `GET /api/files/:id/:rev` -> `200` with the exact stored bytes — content
  type `application/json`, never parsed or re-serialized, so the download's
  sha256 is the rev it was requested by (the client verifies exactly that);
  `404 {"error":"not-found"}` — for a reader holding an older snapshot
  this means "re-fetch the manifest and restart the read"
- `PUT /api/files/:id/:rev` -> `204` — create-only, immutable: a `rev`
  that does not match the body's sha256 is `400 {"error":"bad-rev"}`; an
  identical already-stored revision is a free idempotent `204` (no quota
  charge, even at a full fleet). Errors: `400 bad-id` / `400 bad-request`
  (envelope shape: exactly `{"iv": <b64 12 bytes>, "ct": <b64>}`, unknown
  fields refused), `413 {"error":"file-too-large"}` (raw body over
  `MAX_FILE_BYTES`), `413 {"error":"quota-exceeded"}` (the fleet would go
  over `QUOTA_BYTES`)
- `DELETE /api/files/:id/:rev` -> `204` always (idempotent; the local
  backend's `NotFound` on missing objects is normalized) — the
  normal-sync cleanup for revisions superseded by a winning commit
- `DELETE /api/files/:id` -> `204` always — the administrative wildcard,
  every stored revision of the id; not part of the sync flow
- `GET /api/files` -> `200` reconciliation inventory:
  `[{"id","rev","size","modified"}, ...]` — the basis for the engine's
  orphan reclamation

`id` and `rev` validation is purely lexical: exactly 64 lowercase hex
chars (`sha256` hex per root §6), else `400 {"error":"bad-id"}` /
`400 {"error":"bad-rev"}`. As the only checks upstream of the object key,
they are also the path-traversal defense.

The quota check lists `blobs/` (plus the manifest object size) per
accepted write — revisions never replace bytes, so every accepted
revision charges in full and identical existing ones are free. Every
mutating route to quota-accounted objects — revision PUT, either DELETE,
manifest PUT — holds one fleet epoch (`Store::fleet_guard`) across its
whole size-read -> quota-check -> write sequence, so concurrent accepted
writes are serialized and cannot each pass the check against the same
pre-write fleet. The epoch is per-process, like the rest of this
server's single-writer-process design.

Loose ends this model hands to the engine (root §8 "revision hygiene"):
verify downloaded bytes against the requested `rev` before decrypting;
delete superseded revisions after a winning commit; reconcile the
inventory against the manifest with a reclaim window (e.g. 24h) so a
crashed uploader's orphan is reclaimed while in-flight uploads stay safe
(re-upload is free idempotency); keep the high-water manifest version for
rollback detection — the server does not claim to prevent manifest
replay.

## Manifest (M4)

One distinguished record: the client's encrypted manifest, committed under
optimistic concurrency with exactly one number. The server authors the
stored document - `{"version": <int>, "envelope": {...}}` as
`manifest.json` - and never looks inside the envelope. Endpoints (plan.md
§3, §6; all bearer-guarded):

- `GET /api/manifest` -> `200 {"version": <int>, "envelope": <obj or null>}`;
  before the first commit the answer is `{"version": 0, "envelope": null}` -
  the "empty server" shape the client bootstraps from with `base_version: 0`
- `PUT /api/manifest` (body `{"base_version": <int>, "envelope": {...}}`) ->
  `200 {"version": <int>}` with new version = base + 1. Errors:
  `409 {"error":"stale-base"}`, `400 {"error":"bad-request"}` (shape),
  `413 {"error":"file-too-large"}` (raw body over `MAX_FILE_BYTES`),
  `413 {"error":"quota-exceeded"}` (fleet incl. the manifest document)

The commit order: raw-body cap and envelope shape, then - under the fleet
epoch shared with the blob writes - the cheap version pre-check
(`base_version` must equal the current version), the quota (the manifest
being replaced is excluded), and the conditional write that decides every
race - `PutMode::Create` for the bootstrap commit (valid only at
`base_version` 0), `PutMode::Update(ETag)` for every later one (S3
`If-Match`; lock-guarded compare-and-swap in the server's `Store` on the
local backend). A bootstrap race loser sees `AlreadyExists`, a commit race
loser sees `Precondition` - both mapped explicitly to the same
`409 stale-base`. The loser's recovery - re-pull, merge again, retry - is
client-side. Two same-base PUTs racing: exactly one `200`.

Placeholder route: `GET /` returns `{"service": "selective-sync-server", "version": ...}`.
It is not part of the API contract and will be folded into the real routes or
removed at M1.

## S3 test suite (M5)

`mise run test-s3` brings up a throwaway SeaweedFS container (random
port, `weed shell` creates the bucket, container deleted on exit —
SeaweedFS because MinIO died entirely with its Feb-2026 archive:
docker hub pull denied, quay 401, dl.min.io 410; root plan.md §12 had
already marked SeaweedFS as the verified conditional-semantics
candidate) and runs the store-level semantics tests against it via the
production env config (`STORAGE_BACKEND=s3`, `S3_ALLOW_HTTP=true` —
the HTTPS-only default is relaxed explicitly for the loopback
endpoint): the conditional-create
lock including an 8-way create race (`If-None-Match`), the manifest CAS
(`If-Match`, stale ETag rejected), a byte-exact roundtrip, the
conditional-create boot probe, and cross-page listing (1005 keys > one
ListObjectsV2 page). A default `mise run test` skips these with a
printed note unless the env selects the s3 backend, so the ambient suite
never touches the network. The suite also runs against any real endpoint
you point `STORAGE_BACKEND=s3` + the `S3_*` quartet at.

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
defaulting `DATA_DIR=/data` (mount a volume there for the local backend) and
installs `ca-certificates` for the S3 backend's outbound TLS.

`.dockerignore` trims the build context: `data/` (credentials at rest)
and `terraform/` — `terraform.tfstate` and `*.tfvars` hold storage
credentials and the registration token, so they never reach the daemon,
the layer cache, or an image.

## Runbook (M6)

Operations manual; the API contract lives in the sections above. The
env tables: "Development" above — `SYNC_USERNAME` and
`SYNC_REGISTRATION_TOKEN` are required, everything else has a working
default. First boot: the server generates the OPAQUE key material,
self-tests conditional creates on the backend (an S3 implementation
that ignores them aborts startup by design), and serves registration
until a credential record exists. Register from the device holding the
full vault while the server is still unexposed — registration is
token-gated, but there is exactly one seat.

### Run modes

- **Binary** (self-host): `mise x -- cargo build --release`, then run
  `target/release/selective-sync-server` with env (the release profile
  strips symbols; a static-ish native artifact).
- **Docker** (any host): image above — musl release build, non-root
  user, `DATA_DIR=/data`. With `STORAGE_BACKEND=s3` the container
  filesystem stays ephemeral and the bucket holds everything; with
  `local`, mount a volume at `/data`.

### Cold starts and restarts

The Scaleway deployment defaults to `container_min_scale = 0` while keeping
`max_scale = 1`. The first request after an idle period therefore pays image
pull and initialization latency. Startup retries transient internal failures
up to seven attempts with exponential backoff (1, 2, 4, 8, 16, then 30
seconds, capped), and Rocket allows 30 seconds of shutdown grace plus 5
seconds of mercy for in-flight writes. Startup as a whole
gives up after four minutes, inside the startup probe's six, and errors that
need an operator (rejected credentials, missing bucket, invalid server setup)
fail at once. The liveness probe declares a hung server failed after about 90 seconds.

`sessions.json` and `login-limiter.json` survive restarts in the configured
store. Their transactions use native S3 conditionals; the local backend uses
reusable OS file locks under `.cas-locks` (operational files, not backup
data). This does **not** make fleet-quota accounting multi-writer safe, so
`max_scale = 1` remains a correctness constraint. The persistent GCRA limiter
also assumes synchronized wall clocks; keep login traffic on one instance
during replacement rather than relying on clock skew between hosts.

OPAQUE login handles remain intentionally ephemeral: if a replacement lands
between KE1 and KE3, the server returns `bad-handle` and the plugin restarts
the whole handshake a bounded number of times. Do not run old and new server
versions together during a rolling upgrade: older versions still use
in-memory throttling and unconditional session writes. Use a maintenance
window, or keep one warm instance until every old instance is gone.

### Architectures

- This machine (arm64) builds arm64 images by default — the
  `selective-sync-server:latest` produced here is arm64.
- For amd64 hosts (x86 VPS, container platforms):
  ```sh
  docker buildx build --platform linux/amd64 --load \
    -t selective-sync-server:amd64 .
  ```
  Both routes compile the same musl-static crate in their respective
  toolchain stages; there is no arch-conditional code.

### TLS

OPAQUE protects the password, nothing else. Loopback or a trusted LAN
for plain HTTP; anything beyond that terminates TLS in a reverse proxy
(Caddy/nginx). HTTP outside a trusted LAN is out of posture.

### Backups

The pair that *is* the server: `server_setup.bin` + `credential.bin`
(files in `DATA_DIR`, objects in the bucket). Losing the pair after a
data wipe means no device can ever log in again — OPAQUE leaves the
server nothing to reset; that is the design. Keeping
`SYNC_OPAQUE_SERVER_SETUP` in a secret manager splits half the pair out
of the bucket (recommended for managed setups; `terraform/` wires it as
`-var opaque_server_setup=…`, with the adoption steps in its README).
Why the split matters: both objects together allow OFFLINE password
guessing — a guessed password yields the same export key a real login
would, and the keys derived from it open every blob and the manifest.
The password is strong only against a credential-only leak, so pick a
long one, guard the bucket's IAM and backups like key material, and
delete `server_setup.bin` from storage after adopting the split (the
env override never reads it back). The data objects
(`manifest.json` + `blobs/`) are end-to-end-encrypted payload — back
them up as ordinary files/object replication; the server cannot read
them and cannot regenerate them. Also back up `sessions.json` if old
login tokens should survive a restore, and `login-limiter.json` so a
restore does not reset the online-guess budget. Both are derived
operational state, not replacements for the credential pair.

### Wipe / password reset

There is deliberately no env hatch (plan.md §11.6) — no API or config
path touches the credential. The recipe, requiring deliberate backend
access:

1. stop the server;
2. delete on the backend (files in `DATA_DIR`, objects in the bucket —
   console/CLI, not the API): `credential.bin`, `sessions.json`,
   `login-limiter.json`, and the encrypted payload — `manifest.json`
   and `blobs/`. The old
   manifest and blobs are sealed under the PREVIOUS registration's
   export key: the fresh registration derives new keys (OPAQUE binds
   the export key to the new registration record, not to the
   password), so nothing can ever open them again — leaving them in
   place only pins storage a fresh fleet can never reclaim. Keep
   `server_setup.bin`: the new registration seals against the same
   setup, and regenerating it is a different operation (the setup is
   half of what a backup must restore — see Backups above);
3. on **every device** first: disable the plugin and delete its
   `.obsidian/plugins/selective-sync/data.json` (the plugin README's
   rebuild recipe — the old recorded state would refuse the fresh
   fleet at its version numbering); then register again from the first
   device holding a full copy of the vault: it re-uploads the vault's
   current contents as a fresh fleet at v1; other devices follow by
   logging in with the new password.

