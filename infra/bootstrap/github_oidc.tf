locals {
  # GitHub's OIDC subject carries immutable owner and repo IDs as well as the names, so a
  # deleted-and-recreated repo with the same name can't inherit this trust. IDs are public.
  github_repo_sub = "repo:KarimAnsari-SecOps@337925769/rulewright@1445139441"
}

# Lets GitHub Actions exchange its per-run OIDC token for AWS credentials. No stored keys.
resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

# Only pull-request runs in this repo can assume the plan role. Fork PRs never get a token.
data "aws_iam_policy_document" "plan_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["${local.github_repo_sub}:pull_request"]
    }
  }
}

resource "aws_iam_role" "gha_plan" {
  name                 = "rulewright-gha-plan"
  description          = "GitHub Actions terraform plan on pull requests. Read-only."
  assume_role_policy   = data.aws_iam_policy_document.plan_trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "gha_plan_readonly" {
  role       = aws_iam_role.gha_plan.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

# The only write the plan role has: Terraform's lock files next to the state.
data "aws_iam_policy_document" "plan_state_lock" {
  statement {
    sid       = "StateLockFilesOnly"
    actions   = ["s3:PutObject", "s3:DeleteObject"]
    resources = ["${aws_s3_bucket.tfstate.arn}/*.tflock"]
  }
}

resource "aws_iam_role_policy" "gha_plan_state_lock" {
  name   = "terraform-state-lock"
  role   = aws_iam_role.gha_plan.id
  policy = data.aws_iam_policy_document.plan_state_lock.json
}

output "gha_plan_role_arn" {
  value = aws_iam_role.gha_plan.arn
}