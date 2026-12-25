# Credentials come from AWS_PROFILE (SSO) locally; nothing is configured here.
provider "aws" {
  region = "us-east-1"

  # Refuse to run against any account but the sandbox, e.g. if the wrong profile is active.
  allowed_account_ids = [var.sandbox_account_id]

  default_tags {
    tags = {
      Project   = "rulewright"
      Stack     = "bootstrap"
      ManagedBy = "terraform"
    }
  }
}

