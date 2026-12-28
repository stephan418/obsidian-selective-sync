# ----------------------------------------------------------------------------
# Shared locals + dedicated project
# ----------------------------------------------------------------------------

locals {
  # Bucket names are shared across accounts. Use the full compact project UUID
  # and cap the prefix at 25 characters to stay within S3's 63-character limit.
  server_dir   = "${path.module}/.."
  bucket_name  = "${substr(var.name_prefix, 0, 25)}-${replace(scaleway_account_project.main.id, "-", "")}-data"
  image_name   = "selective-sync-server"
  registry_ref = "${scaleway_registry_namespace.main.endpoint}/${local.image_name}:${var.image_tag}"
  s3_endpoint  = "https://s3.${var.scw_region}.scw.cloud"

  # Hash of every image build input so `docker_image` rebuilds (and
  # `docker_registry_image` re-pushes) exactly when the server sources change -
  # even with the mutable "latest" tag.
  image_trigger = sha1(join("", [
    for f in sort(concat(
      tolist(fileset(local.server_dir, "src/**")),
      ["Cargo.toml", "Cargo.lock", "Dockerfile", "rustfmt.toml"],
    )) : filesha1("${local.server_dir}/${f}")
  ]))
}

resource "scaleway_account_project" "main" {
  name                  = var.name_prefix
  description           = "Isolated resources for the selective-sync-server"
  delete_with_resources = false
}

check "image_provided_when_not_building" {
  assert {
    condition     = var.build_and_push || var.image != null
    error_message = "build_and_push = false requires var.image (an already-pushed registry image reference)."
  }
}

check "registry_password_when_building" {
  assert {
    condition     = !var.build_and_push || var.docker_registry_password != null
    error_message = "build_and_push = true requires TF_VAR_docker_registry_password (a Scaleway secret key with registry push rights)."
  }
}

# ----------------------------------------------------------------------------
# Object Storage: the server's S3 backend. With STORAGE_BACKEND=s3 the
# container filesystem stays ephemeral - the bucket holds the OPAQUE
# credential pair, sessions.json, login-limiter.json, manifest.json and blobs/.
# ----------------------------------------------------------------------------

resource "scaleway_object_bucket" "data" {
  name          = local.bucket_name
  project_id    = scaleway_account_project.main.id
  region        = var.scw_region
  force_destroy = false
  tags          = { managed-by = "terraform" }
}

# Dedicated IAM identity for the server itself: object read/write/delete plus
# the bucket listing the quota check performs on every accepted write.
resource "scaleway_iam_application" "storage" {
  name        = "${var.name_prefix}-storage"
  description = "selective-sync-server S3 backend access"
}

resource "scaleway_iam_api_key" "storage" {
  application_id     = scaleway_iam_application.storage.id
  default_project_id = scaleway_account_project.main.id
  description        = "S3 credentials for the ${var.name_prefix} server"
  # Pin the current key's expiry: Scaleway's one-year default otherwise
  # forces a replacement on every plan. Renew by changing this date before
  # expiry, in a quiet window; an expired key cuts off server bucket access.
  expires_at = "2027-12-28T22:34:26Z"
}

resource "scaleway_iam_policy" "storage" {
  name           = "${var.name_prefix}-storage"
  description    = "Object read/write/delete and bucket listing for the sync server"
  application_id = scaleway_iam_application.storage.id

  rule {
    # The runtime identity has no storage permissions in the profile's project.
    project_ids = [scaleway_account_project.main.id]
    permission_set_names = [
      "ObjectStorageObjectsRead",
      "ObjectStorageObjectsWrite",
      "ObjectStorageObjectsDelete",
      "ObjectStorageBucketsRead",
    ]
  }
}

# ----------------------------------------------------------------------------
# Container Registry namespace + build/push (linux/amd64 - Scaleway runs
# amd64 images only). Serverless Containers in the same project pull private
# registry images without extra credentials.
# ----------------------------------------------------------------------------

resource "scaleway_registry_namespace" "main" {
  name        = var.name_prefix
  description = "Images for the selective-sync-server"
  project_id  = scaleway_account_project.main.id
  is_public   = false
}

resource "docker_image" "server" {
  count = var.build_and_push ? 1 : 0
  name  = local.registry_ref

  build {
    context  = local.server_dir
    platform = "linux/amd64"
  }

  triggers = { sources = local.image_trigger }
}

resource "docker_registry_image" "server" {
  count         = var.build_and_push ? 1 : 0
  name          = docker_image.server[0].name
  keep_remotely = true # terraform destroy must not delete the image
  triggers      = { sources = local.image_trigger }
}

# ----------------------------------------------------------------------------
# The container. Scaleway terminates TLS at the public endpoint and injects
# PORT (the app binds it); Rocket serves plain HTTP inside.
# ----------------------------------------------------------------------------

resource "scaleway_container_namespace" "main" {
  name       = "${var.name_prefix}-ns"
  project_id = scaleway_account_project.main.id
}

resource "scaleway_container" "server" {
  name         = "${var.name_prefix}-server"
  namespace_id = scaleway_container_namespace.main.id
  description  = "Selective Obsidian Sync server"

  # Boot immediately exercises S3; the API key alone does not grant access.
  depends_on = [scaleway_iam_policy.storage]

  image           = var.build_and_push ? docker_registry_image.server[0].name : var.image
  registry_sha256 = var.build_and_push ? docker_registry_image.server[0].sha256_digest : null

  port                   = var.container_port
  privacy                = "public" # auth is application-level: OPAQUE login + bearer tokens
  protocol               = "http1"
  https_connections_only = true

  # The server is a single-writer process by design: the fleet-quota epoch
  # and manifest CAS lock are per-process state (apps/server/src/store.rs).
  # Sessions and the login throttle use persistent CAS state. Never run more
  # than one instance. The default min_scale=0 permits cold starts; set
  # container_min_scale=1 for a warm instance.
  min_scale = var.container_min_scale
  max_scale = 1

  cpu_limit          = var.container_cpu_milli
  memory_limit_bytes = var.container_memory_mib * 1024 * 1024
  timeout            = 300

  environment_variables = merge(
    {
      STORAGE_BACKEND  = "s3"
      S3_ENDPOINT      = local.s3_endpoint
      S3_BUCKET        = scaleway_object_bucket.data.name
      S3_REGION        = var.scw_region
      SYNC_USERNAME    = var.sync_username
      MAX_FILE_BYTES   = tostring(var.max_file_bytes)
      QUOTA_BYTES      = tostring(var.quota_bytes)
      SESSION_TTL_DAYS = tostring(var.session_ttl_days)
    },
    var.sync_server_id == null ? {} : { SYNC_SERVER_ID = var.sync_server_id },
  )

  secret_environment_variables = merge(
    {
      S3_ACCESS_KEY_ID        = scaleway_iam_api_key.storage.access_key
      S3_SECRET_ACCESS_KEY    = scaleway_iam_api_key.storage.secret_key
      SYNC_REGISTRATION_TOKEN = var.registration_token
    },
    # The pair split (§13.44's threat): by default the OPAQUE setup
    # generates into the bucket next to the credential record — one leak
    # hands an attacker both objects, and both together allow OFFLINE
    # password guessing. var.opaque_server_setup moves the setup half
    # into the container from a secret manager; the server then never
    # reads or regenerates it in storage (apps/server/README.md
    # 'Backups', SYNC_OPAQUE_SERVER_SETUP).
    var.opaque_server_setup == null ? {} : { SYNC_OPAQUE_SERVER_SETUP = var.opaque_server_setup },
  )

  # GET / answers 200 with a JSON identity document - the app's placeholder route.
  # Startup gets six minutes for S3 initialization during a cold start: the
  # app only answers after AppState::init succeeds, which gives up by itself
  # after four (STARTUP_DEADLINE in src/state.rs).
  startup_probe {
    http {
      path = "/"
    }
    failure_threshold = 36
    interval          = "10s"
    timeout           = "5s"
  }

  # Once started, a hung server is declared failed after about 90 seconds.
  liveness_probe {
    http {
      path = "/"
    }
    failure_threshold = 3
    interval          = "30s"
    timeout           = "5s"
  }
}

# ----------------------------------------------------------------------------
# Cockpit (observability). Cockpit is activated by default in every Scaleway
# project and natively collects the container's metrics and logs free of
# charge (free plan: 31-day metric retention, 7-day log retention), so there
# is no cockpit instance resource to create and no per-request billing to
# configure. Managed here: managed alerts plus a read-only token for querying
# the container's request metrics via the Cockpit API. Deliberately NOT
# created: a scaleway_cockpit_source push source - self-pushed custom data is
# billed (EUR 0.35/GB logs, EUR 0.15/M metric samples) while the container's
# native telemetry is free.
# ----------------------------------------------------------------------------

data "scaleway_cockpit_preconfigured_alert" "containers" {
  project_id = scaleway_account_project.main.id
}

data "scaleway_cockpit_grafana" "main" {
  project_id = scaleway_account_project.main.id
}

resource "scaleway_cockpit_alert_manager" "main" {
  project_id = scaleway_account_project.main.id

  # enable_managed_alerts is deprecated in favor of explicit rule IDs: enable
  # every preconfigured alert the container product offers.
  preconfigured_alert_ids = [
    for a in data.scaleway_cockpit_preconfigured_alert.containers.alerts :
    a.preconfigured_rule_id
    if strcontains(lower(a.product_name), "container") || strcontains(lower(a.product_family), "container")
  ]

  dynamic "contact_points" {
    for_each = var.alert_email == null ? [] : [var.alert_email]
    content {
      email = contact_points.value
    }
  }
}

resource "scaleway_cockpit_token" "reader" {
  name       = "${var.name_prefix}-metrics-reader"
  project_id = scaleway_account_project.main.id

  scopes {
    query_metrics = true
    query_logs    = true
    query_traces  = false
    # Keep the token read-only (README: "a read-only token for querying
    # metrics/logs"). The plan showed write_logs/write_metrics defaulting
    # to true although unset here - pin every scope explicitly.
    write_logs           = false
    write_metrics        = false
    write_traces         = false
    setup_alerts         = false
    setup_logs_rules     = false
    setup_metrics_rules  = false
  }
}
