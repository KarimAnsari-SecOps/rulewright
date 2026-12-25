provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = [var.sandbox_account_id]

  default_tags {
    tags = {
      Project   = "rulewright"
      Stack     = "sandbox"
      ManagedBy = "terraform"
    }
  }
}