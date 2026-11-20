output "public_endpoint" {
  description = "Public HTTPS endpoint of the server. Phase 2: re-apply with -var sync_server_id=$(terraform output -raw public_endpoint), then register the vault against this URL."
  value       = scaleway_container.server.public_endpoint
}

output "bucket_name" {
  description = "Object Storage bucket backing the server (blobs/, manifest.json, sessions.json, OPAQUE keys)."
  value       = scaleway_object_bucket.data.name
}

output "image_reference" {
  description = "Image the container deploys."
  value       = var.build_and_push ? docker_registry_image.server[0].name : var.image
}

output "storage_access_key" {
  description = "S3 access key ID of the server's IAM key (already wired into the container as a secret env var; shown for runbook/debugging)."
  sensitive   = true
  value       = scaleway_iam_api_key.storage.access_key
}

output "storage_secret_key" {
  description = "S3 secret key of the server's IAM key (already wired into the container as a secret env var; shown for running the S3 semantics suite against the bucket by hand)."
  sensitive   = true
  value       = scaleway_iam_api_key.storage.secret_key
}
output "project_id" {
  description = "ID of the dedicated Scaleway project created for this deployment."
  value       = scaleway_account_project.main.id
}

output "cockpit_reader_token" {
  description = "Secret key of the Cockpit read-only token (query metrics/logs) for the deployment project. Use it to query the container's request metrics via the Cockpit API; the container's native telemetry is collected free of charge."
  sensitive   = true
  value       = scaleway_cockpit_token.reader.secret_key
}

output "cockpit_grafana_url" {
  description = "Grafana URL of the project's Cockpit instance - the container's request/network/CPU dashboards land here, free of charge."
  value       = data.scaleway_cockpit_grafana.main.grafana_url
}

