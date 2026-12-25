# Deploying the server on Scaleway

Terraform creates a dedicated Scaleway project named after `name_prefix` and
deploys the server into it as a Serverless Container backed by an Object Storage
bucket (the `STORAGE_BACKEND=s3` mode - the container filesystem is ephemeral,
so the bucket holds everything: the OPAQUE
`server_setup.bin` + `credential.bin` pair, `sessions.json`,
`login-limiter.json`, `manifest.json` and `blobs/`).

Provisioned resources:

- `scaleway_account_project` - a new project for this deployment
- `scaleway_object_bucket` - the S3 backend
- IAM application + API key + policy - the server's own bucket credentials
  (objects read/write/delete + bucket listing, project-scoped)
- `scaleway_registry_namespace` + `docker_image` / `docker_registry_image` -
  the image, built locally as `linux/amd64` (Scaleway runs amd64 only) and pushed
- `scaleway_container_namespace` + `scaleway_container` - a single-writer
  container (`max_scale = 1`). `container_min_scale` defaults to `0` for
  scale-to-zero; set it to `1` to keep one warm instance. `PORT` is injected
  by Scaleway and TLS terminates at the public endpoint
- `scaleway_cockpit_alert_manager` + `scaleway_cockpit_token` - Cockpit
  observability for the project (see "Observability (Cockpit)" below)

Bucket names are shared across accounts. The generated name is
`<prefix up to 25 characters>-<project UUID without hyphens>-data`, so deployments
in different projects get distinct names while staying within the 63-character
limit. Use `terraform output -raw bucket_name` to get the actual name.

## Prerequisites

```sh
scw init
# The Docker provider needs a separate input; it does not read the scw profile.
export TF_VAR_docker_registry_password="$(scw config get secret-key)"

# If using environment credentials instead of a CLI profile, export
# SCW_ACCESS_KEY / SCW_SECRET_KEY / SCW_DEFAULT_ORGANIZATION_ID /
# SCW_DEFAULT_PROJECT_ID, then use:
# export TF_VAR_docker_registry_password="$SCW_SECRET_KEY"
```

The key supplied to the Docker provider needs registry push rights (username:
`nologin`). `scw init` saves credentials to the CLI profile; it does not export
`SCW_SECRET_KEY` into your shell. Use the same profile for Terraform and the
`scw config get` command if you have multiple profiles configured.

The provisioning credentials must be allowed to create projects and manage the
stack's resources and IAM. The bucket, registry namespace, container namespace,
and storage API key explicitly use the newly created project, regardless of the
CLI profile's default project. The runtime identity's storage policy grants
access only within that new project. IAM applications and policies are
organization-level resources; organization-wide permissions held by other
identities can still grant access across projects.

The old `scw_project_id` input has been removed. Remove it from any variable files
or command-line arguments, and run `unset TF_VAR_scw_project_id` if you exported
it previously. Terraform explicitly selects `scw_region` (default `fr-par`),
which takes precedence over the CLI-profile region.

Docker Desktop running locally (the `/apps/server` image is built through the
daemon). On Apple Silicon the amd64 build runs under Rosetta/QEMU emulation:
Docker Desktop's amd64 emulation makes a musl `cargo build --release` slow but
workable; for routine builds from an arm64 machine prefer pushing a CI-built
image and deploying with `build_and_push = false -var image=...`. If building
fails with "image not found" style errors, disable Docker Desktop's
"Use containerd for pulling and storing images" option (known provider issue).

## Apply

Generic phase 0, then the server-id dance the app imposes: `SYNC_SERVER_ID`
is bound into the OPAQUE registration envelope (changing it later forces
re-registration), and Scaleway only assigns the public endpoint during the
first apply - so apply twice, and register only after the second.

```sh
cd apps/server/terraform
terraform init

# Phase 1: creates everything, builds+pushes the image, deploys the container.
terraform apply \
  -var sync_username='YOUR_USERNAME' \
  -var registration_token='a-long-random-string'

# Phase 2: pin the server identity to the public endpoint and redeploy.
terraform apply \
  -var sync_username='YOUR_USERNAME' \
  -var registration_token='a-long-random-string' \
  -var sync_server_id="$(terraform output -raw public_endpoint)"

curl "$(terraform output -raw public_endpoint)/"   # {"service":...,"storage":"s3"}
```

(The credentials also persist across applies via a `*.tfvars` file -
`terraform apply -var-file=prod.tfvars`.)

Then register from the device holding the full vault
(`apps/server/README.md` runbook): registration is token-gated and there is
exactly one seat; do it while `credential.bin` does not exist yet.

## Existing deployments in the old project

This configuration changes the target project; it does not copy stored data or
move an existing deployment automatically. Run `terraform plan` with your usual
inputs and review replacements before applying. If state still tracks the old
bucket, its project change can require replacement. A non-empty bucket blocks
deletion (`force_destroy` stays false). New buckets receive a project-specific
name, but preserving a bucket still tracked at the old resource address requires
a separate migration. Preserve the OPAQUE setup, credential record, and encrypted
payload together if you need to retain an existing vault.

A replacement container gets a new endpoint. Clear any old `sync_server_id`
input for the first deployment into the new project, then complete the second
apply with the new endpoint before registration. Moving an enrolled vault also
requires addressing its bound server identity; changing resource project
assignments is not a data migration.

## Production posture: split the OPAQUE pair out of the bucket

The default deployment writes `server_setup.bin` into the bucket — next to
`credential.bin`. Both objects together are a guessing gadget: an attacker
who steals the bucket (or its backup) can try passwords OFFLINE, and a
guessed password yields the keys that open every blob and the manifest.
The app has always supported the split (`SYNC_OPAQUE_SERVER_SETUP`, see
`apps/server/README.md` "Backups"); Terraform wires it through one variable:

```sh
base64 server_setup.bin              # or: download the bucket object and base64 it
terraform apply \
  -var sync_username='YOUR_USERNAME' \
  -var registration_token='a-long-random-string' \
  -var sync_server_id="$(terraform output -raw public_endpoint)" \
  -var opaque_server_setup="$(cat server_setup.bin.b64)"
```

- Feed the **already-generated** setup — a fresh value invalidates every
  existing registration (the record is sealed against this setup) and
  forces re-registering from a full vault. To split from scratch, use
  the local-backend runbook instead.
- After the re-deploy boots and logins still work, **delete the bucket's
  `server_setup.bin`**: with the env var set the server never reads it,
  and leaving it behind keeps the pair co-located — the split then
  protects nothing. Keep the value in the secret manager and back it up
  like the credential record: the pair remains irreplaceable.
- The value rides the container's secret env vars and any `-var` lands in
  `terraform.tfstate` — one more reason for the encrypted remote backend
  below.

## Sanity checks before trusting the deployment

- The boot conditional-create self-test already guards the critical
  dependency: if Scaleway's Object Storage ever ignored `If-None-Match` /
  `If-Match` conditionals, the container would crash-loop by design. Confirmed
  supported today: https://www.scaleway.com/en/docs/object-storage/api-cli/using-conditional-writes/
- The store-semantics suite can also run against the real bucket
  (`apps/server/README.md`, "S3 test suite"):

  ```sh
  STORAGE_BACKEND=s3 S3_ENDPOINT=https://s3.fr-par.scw.cloud \
  S3_BUCKET=$(terraform output -raw bucket_name) \
  S3_ACCESS_KEY_ID=$(terraform output -raw storage_access_key) \
  S3_SECRET_ACCESS_KEY=$(terraform output -raw storage_secret_key) \
  S3_REGION=fr-par S3_ALLOW_HTTP=false \
  cargo test s3_suite -- --nocapture
  ```

## Observability (Cockpit)

Cockpit is activated by default in every Scaleway project, and data natively
collected from integrated products - which includes this Serverless Container
- is ingested and stored **free of charge** (free plan: 31-day metric
retention, 7-day log retention; `scw cockpit plan list` shows the free plan at
EUR 0/month). So the container's request counts, network, CPU and memory are
already on the project's Grafana dashboards; no resource has to "enable" them.

Terraform adds three things on top: the project's Grafana URL
(`terraform output -raw cockpit_grafana_url`), managed alerts for the
container product (`scaleway_cockpit_alert_manager`, with an optional
`alert_email` contact point), and a read-only token for querying metrics/logs
through the Cockpit API (`terraform output -raw cockpit_reader_token`,
sensitive). Charges only
start with *custom* pushed data (a `scaleway_cockpit_source` push URL, billed
EUR 0.35/GB logs / EUR 0.15 per M metric samples) or extended retention - this
stack deliberately creates neither.

## Caveats

- **State holds secrets.** `terraform.tfstate` — and any `*.tfvars` you
  feed it — contains the registration token, the server's S3 secret key,
  and (production posture) the OPAQUE setup split. Treat both files as
  secrets wherever they sit; use a remote, encrypted backend for anything
  serious. The Docker build context excludes `terraform/` (via
  `../.dockerignore`), so state, tfvars, and plans never travel to the
  daemon or into an image layer.
- **The bucket is the secret.** Everything a stolen copy needs to work
  offline lives in it: the OPAQUE pair (guessable together — see the
  production posture above), the session store, the manifest. Choose a
  long password (it anchors the keys under a pair leak), scope the
  bucket's IAM to the container, and treat bucket backups/replicas as
  key material, not as ordinary file data.
- **Scale-to-zero and cold starts.** `container_min_scale` defaults to `0`;
  set it to `1` to keep a warm instance. The first request after idle pays
  image-pull and S3 initialization latency. Startup retries transient
  failures up to seven times with exponential backoff capped at 30 seconds,
  shutdown has 30 seconds of grace plus 5 seconds of mercy, and the startup
  probe allows six minutes; the liveness probe then declares a hung
  server failed after about 90 seconds. Sessions and the login limiter persist with
  conditional writes; OPAQUE handles remain ephemeral and the plugin restarts
  a lost handshake a bounded number of times.
- **Rollout requires version consistency.** Do not run old and new server
  versions together: older versions use in-memory throttling and
  unconditional session writes. Use a maintenance window, or temporarily set
  `container_min_scale = 1` until every old instance is gone, then apply `0`.
  Rollback is the same variable change; no data migration is required.
- **No horizontal scaling.** `max_scale = 1` is a correctness constraint of the
  app (the fleet-quota lock is per-process), not a cost choice. Redeploys may
  briefly overlap instances - S3 conditionals keep individual session/limiter
  CAS transactions correct, but the quota check can race across writers and
  the absolute-time GCRA limiter assumes synchronized clocks. Avoid all login
  and sync traffic during a redeploy; use the maintenance window above and
  monitor bucket size.
- **Login-throttle availability.** The login budget is deliberately global
  and durable to resist distributed password guessing. Sustained unauthorized
  traffic can therefore keep the owner throttled across restarts. Operator
  recovery is to stop the server and remove only `login-limiter.json`; on
  untrusted networks, prefer VPN/IP allowlisting or reverse-proxy rate limits.
- **Idle polls affect savings.** An open plugin with a live session and
  auto-sync enabled polls about every five minutes, which can keep the
  container warm. The configured 30-second liveness probe is another possible
  source of activity; verify Scaleway's current probe/scale-to-zero semantics
  before assuming idle savings. Scale-to-zero saves the most when all devices
  are quiet beyond Scaleway's idle window.
- **Request bodies through the edge.** Scaleway documents no request-body cap
  for containers; the app defaults to `MAX_FILE_BYTES` = 25 MiB. If large
  file PUTs fail before reaching the app, lower `max_file_bytes`.
- **Backups are the bucket.** `server_setup.bin` + `credential.bin` are
  irreplaceable (OPAQUE leaves no reset path) - see the server README's
  "Backups" section; consider object replication.
- **Destroy** fails while the bucket is non-empty (by design): empty it first
  (console/CLI, not the API), and note that deleting `credential.bin` means
  re-registering and re-uploading the whole vault from a full copy.
  The project's `delete_with_resources` is false, so project deletion also
  refuses to cascade-delete resources left in it.

Rough cost: the default 500 mvCPU / 512 MiB container is billed for active
instance time when `container_min_scale = 0`, plus Object Storage and
Registry usage. Setting `container_min_scale = 1` bills one instance
continuously, including idle time. Request volume, cold starts, and the
plugin's five-minute polls determine the actual total; check the current
billing consumption rather than relying on a fixed monthly estimate.
