# --- Scaleway account --------------------------------------------------------

variable "scw_region" {
  description = "Scaleway region for every resource (Object Storage bucket, Container Registry namespace, Serverless Containers)."
  type        = string
  default     = "fr-par"

  validation {
    condition     = contains(["fr-par", "nl-ams", "pl-waw"], var.scw_region)
    error_message = "scw_region must be one of fr-par, nl-ams, pl-waw (regions where Object Storage, Container Registry and Serverless Containers overlap)."
  }
}

variable "scw_organization_id" {
  description = "Scaleway Organization ID. Defaults to SCW_DEFAULT_ORGANIZATION_ID / the scw CLI profile."
  type        = string
  default     = null
}

variable "docker_registry_username" {
  description = "Username for the Scaleway Container Registry login (Scaleway convention: 'nologin')."
  type        = string
  default     = "nologin"
}

variable "docker_registry_password" {
  description = "Scaleway secret key used to push images to the registry (TF_VAR_docker_registry_password or -var). Unused when build_and_push = false."
  type        = string
  sensitive   = true
  default     = null
}

# --- Naming -------------------------------------------------------------------

variable "name_prefix" {
  description = "Name of the new dedicated project and prefix shared by its resources. The bucket uses the first 25 prefix characters plus the project's full UUID without hyphens and '-data' to avoid name collisions across accounts. Registry namespace '<prefix>', container namespace '<prefix>-ns', container '<prefix>-server'."
  type        = string
  default     = "selective-sync"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{2,28}[a-z0-9]$", var.name_prefix))
    error_message = "name_prefix must be 4-30 characters of lowercase alphanumeric and hyphen, starting and ending with an alphanumeric."
  }
}

# --- Image --------------------------------------------------------------------

variable "build_and_push" {
  description = "Build the image with the local Docker daemon (linux/amd64) and push it to the registry namespace. false = deploy var.image (you pushed it yourself, e.g. built on CI)."
  type        = bool
  default     = true
}

variable "image" {
  description = "Full image reference to deploy when build_and_push = false, e.g. rg.fr-par.scw.cloud/selective-sync/selective-sync-server:latest."
  type        = string
  default     = null
}

variable "image_tag" {
  description = "Tag pushed (and deployed) when build_and_push = true."
  type        = string
  default     = "latest"

  validation {
    condition     = can(regex("^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$", var.image_tag))
    error_message = "image_tag must be a valid Docker tag."
  }
}

# --- Server configuration (apps/server/README.md, plan.md §7) ------------------

variable "sync_username" {
  description = "SYNC_USERNAME: the single allowed username the server registers and logs in (the OPAQUE credential identifier)."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", var.sync_username))
    error_message = "sync_username must be 1-64 characters of alphanumeric / dot / underscore / hyphen, starting alphanumeric."
  }
}

variable "registration_token" {
  description = "SYNC_REGISTRATION_TOKEN: the bootstrap secret both registration routes require (X-Registration-Token header). Needed only until the credential record exists; rotatable freely."
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.registration_token) >= 8
    error_message = "registration_token must be at least 8 characters (a shared secret; make it long)."
  }
}

variable "opaque_server_setup" {
  description = "SYNC_OPAQUE_SERVER_SETUP (base64): the OPAQUE server setup delivered from a secret manager, split out of the bucket. Unset (the default) keeps the boot path: the setup generates once into the bucket, NEXT TO the credential record - which means an attacker holding both objects can mount OFFLINE password guessing (the secret manager split exists for exactly this threat; see apps/server/README.md 'Backups'). To adopt the split on an existing deployment, feed the ALREADY-GENERATED setup object's base64 here - not a fresh value: a different setup invalidates every existing registration and forces re-registering from a full vault. Sensitive, and it lands in the state - remote encrypted backend."
  type        = string
  sensitive   = true
  default     = null
}

variable "sync_server_id" {
  description = "SYNC_SERVER_ID: the public HTTPS endpoint of the container, e.g. https://...functions.fnc.fr-par.scw.cloud. Leave unset on the FIRST apply, then re-apply with -var sync_server_id=$(terraform output -raw public_endpoint) BEFORE registering the vault - the identity is bound into the registration; changing it later forces re-registration."
  type        = string
  default     = null
}

variable "max_file_bytes" {
  description = "MAX_FILE_BYTES: raw-body cap on authenticated body PUTs (server default 25 MiB). Scaleway's fronting proxy has an undocumented request-body cap - if large uploads fail at the edge, lower this."
  type        = number
  default     = 26214400

  validation {
    condition     = var.max_file_bytes > 1024
    error_message = "max_file_bytes must exceed 1024 bytes."
  }
}

variable "quota_bytes" {
  description = "QUOTA_BYTES: fleet total (blobs/ + manifest) accepted writes must not push over (server default 1 GiB)."
  type        = number
  default     = 1073741824

  validation {
    condition     = var.quota_bytes > 0
    error_message = "quota_bytes must be positive."
  }
}

variable "session_ttl_days" {
  description = "SESSION_TTL_DAYS: bearer token lifetime (server default 30). Must be positive and within the server's checked expiry-arithmetic range."
  type        = number
  default     = 30

  validation {
    condition     = var.session_ttl_days > 0
    error_message = "session_ttl_days must be positive."
  }
}

# --- Observability (Cockpit) ------------------------------------------------------

variable "alert_email" {
  description = "Optional email contact point for Cockpit managed alerts on the deployment's project. Unset = managed alerts enabled without an email route."
  type        = string
  default     = null

  validation {
    condition     = var.alert_email == null || can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "alert_email must be a valid email address or null."
  }
}

# --- Container sizing ------------------------------------------------------------

variable "container_min_scale" {
  description = "Minimum number of container instances. 0 (the default) allows scale-to-zero and cold starts; 1 keeps one warm instance. max_scale is always 1 to preserve the single-writer model."
  type        = number
  default     = 0

  validation {
    condition     = contains([0, 1], var.container_min_scale)
    error_message = "container_min_scale must be 0 (scale-to-zero) or 1 (one warm instance); max_scale is fixed at 1."
  }
}

variable "container_cpu_milli" {
  description = "mCPU per container instance (Scaleway range 70-6000; default offering is 1000)."
  type        = number
  default     = 500

  validation {
    condition     = var.container_cpu_milli >= 70 && var.container_cpu_milli <= 6000
    error_message = "container_cpu_milli must be within Scaleway's 70-6000 mvCPU range."
  }
}

variable "container_memory_mib" {
  description = "Memory per container instance in MiB (Scaleway range 128-12288; default offering is 2048)."
  type        = number
  default     = 512

  validation {
    condition     = var.container_memory_mib >= 128 && var.container_memory_mib <= 12288
    error_message = "container_memory_mib must be within Scaleway's 128-12288 MB range."
  }
}

variable "container_port" {
  description = "Port the container listens on. Scaleway injects it as the PORT env var, which the server binds; PORT must not be set manually (reserved)."
  type        = number
  default     = 8080

  validation {
    condition = (
      var.container_port > 0 &&
      var.container_port < 65536 &&
      !contains([8008, 8012, 8013, 8022, 8112, 9090, 9091], var.container_port)
    )
    error_message = "container_port must be a valid port and not one of Scaleway's reserved ports (8008, 8012, 8013, 8022, 8112, 9090, 9091)."
  }
}
