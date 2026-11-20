terraform {
  required_version = ">= 1.5.0"

  required_providers {
    scaleway = {
      source  = "scaleway/scaleway"
      version = "~> 2.0"
    }

    # kreuzwerker/docker is the provider that talks to a local Docker daemon
    # (build + push). The "docker/docker" official provider only manages
    # Docker Hub resources, not local engines.
    docker = {
      source  = "kreuzwerker/docker"
      version = "~> 3.0"
    }
  }
}

# Scaleway credentials and organization come from the environment / scw CLI
# profile. Every project-scoped resource explicitly references the project
# created in main.tf, so the profile's default project is not a deployment target.
provider "scaleway" {
  region          = var.scw_region
  organization_id = var.scw_organization_id
}

# Builds ../ (the server's musl multi-stage Dockerfile) as a linux/amd64
# image - Scaleway Containers run amd64 only - and pushes it to the Scaleway
# Container Registry. The credentials mirror `docker login rg.<region>.scw.cloud
# -u nologin -p $SCW_SECRET_KEY`: pass the secret key of the IAM key Terraform
# itself runs with (or any key with registry push rights) as
# TF_VAR_docker_registry_password.
provider "docker" {
  registry_auth {
    address  = "rg.${var.scw_region}.scw.cloud"
    username = var.docker_registry_username
    password = var.docker_registry_password
  }
}
