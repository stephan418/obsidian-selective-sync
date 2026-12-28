# Offline plans only: no cloud API calls, Docker builds, or real resources.
# Run with Terraform >= 1.9: terraform test
mock_provider "scaleway" {
  override_during = plan

  mock_resource "scaleway_account_project" {
    defaults = {
      id = "11111111-1111-4111-8111-111111111111"
    }
  }

  # Simulate a different provider-default project. Omitting an explicit
  # project assignment must fail the isolation assertions below.
  mock_resource "scaleway_object_bucket" {
    defaults = {
      project_id = "22222222-2222-4222-8222-222222222222"
    }
  }

  mock_resource "scaleway_registry_namespace" {
    defaults = {
      project_id = "22222222-2222-4222-8222-222222222222"
      endpoint   = "rg.fr-par.scw.cloud/selective-sync-test"
    }
  }

  mock_resource "scaleway_container_namespace" {
    defaults = {
      project_id = "22222222-2222-4222-8222-222222222222"
    }
  }

  mock_resource "scaleway_iam_api_key" {
    defaults = {
      default_project_id = "22222222-2222-4222-8222-222222222222"
    }
  }
}

mock_provider "docker" {
  override_during = plan
}

variables {
  sync_username            = "isolation-test"
  registration_token       = "test-only-registration-token"
  docker_registry_password = "test-only-registry-password"
}

run "local_build_uses_dedicated_project" {
  command = plan

  assert {
    condition = alltrue([
      scaleway_object_bucket.data.project_id == scaleway_account_project.main.id,
      scaleway_registry_namespace.main.project_id == scaleway_account_project.main.id,
      scaleway_container_namespace.main.project_id == scaleway_account_project.main.id,
      scaleway_iam_api_key.storage.default_project_id == scaleway_account_project.main.id,
      toset(scaleway_iam_policy.storage.rule[0].project_ids) == toset([scaleway_account_project.main.id]),
      output.project_id == scaleway_account_project.main.id,
    ])
    error_message = "Storage, registry, containers, and runtime credentials must use only the dedicated project."
  }

  assert {
    condition     = !scaleway_account_project.main.delete_with_resources && !scaleway_object_bucket.data.force_destroy
    error_message = "Destroy must not cascade through leftover project resources or purge bucket objects."
  }
}

run "prebuilt_image_uses_dedicated_project" {
  command = plan

  override_resource {
    target          = scaleway_account_project.main
    override_during = plan
    values = {
      # Same initial UUID groups: bucket uniqueness must not rely on those alone.
      id = "11111111-1111-4111-8111-222222222222"
    }
  }

  variables {
    build_and_push           = false
    image                    = "rg.fr-par.scw.cloud/selective-sync-test/server:v1"
    docker_registry_password = null
  }

  assert {
    condition = alltrue([
      scaleway_object_bucket.data.project_id == scaleway_account_project.main.id,
      scaleway_registry_namespace.main.project_id == scaleway_account_project.main.id,
      scaleway_container_namespace.main.project_id == scaleway_account_project.main.id,
      scaleway_iam_api_key.storage.default_project_id == scaleway_account_project.main.id,
      toset(scaleway_iam_policy.storage.rule[0].project_ids) == toset([scaleway_account_project.main.id]),
    ])
    error_message = "Using a prebuilt image must preserve the dedicated-project boundary."
  }

  assert {
    condition     = output.bucket_name != run.local_build_uses_dedicated_project.bucket_name
    error_message = "Different projects with the same prefix must receive distinct bucket names."
  }
}

run "maximum_prefix_produces_valid_bucket_name" {
  command = plan

  variables {
    name_prefix = "abcdefghijklmnopqrstuvwxyz1234"
  }

  assert {
    condition = (
      length(output.bucket_name) <= 63 &&
      can(regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", output.bucket_name))
    )
    error_message = "A maximum-length prefix must produce a valid S3 bucket name of at most 63 characters."
  }
}

run "scale_to_zero_is_default_and_single_writer" {
  command = plan

  assert {
    condition = alltrue([
      scaleway_container.server.min_scale == 0,
      scaleway_container.server.max_scale == 1,
    ])
    error_message = "The default must permit scale-to-zero while retaining exactly one maximum writer."
  }
}

run "warm_instance_remains_available_as_an_opt_in" {
  command = plan

  variables {
    container_min_scale = 1
  }

  assert {
    condition = alltrue([
      scaleway_container.server.min_scale == 1,
      scaleway_container.server.max_scale == 1,
    ])
    error_message = "A warm instance must be opt-in and must never increase max_scale."
  }
}

run "invalid_min_scale_is_rejected" {
  command = plan

  variables {
    container_min_scale = 2
  }

  expect_failures = [var.container_min_scale]
}

run "startup_budget_does_not_slow_hang_detection" {
  command = plan

  assert {
    condition = alltrue([
      scaleway_container.server.startup_probe[0].failure_threshold == 36,
      scaleway_container.server.startup_probe[0].interval == "10s",
      scaleway_container.server.liveness_probe[0].failure_threshold == 3,
    ])
    error_message = "The cold-start budget belongs to the startup probe; liveness must stay tight."
  }
}
