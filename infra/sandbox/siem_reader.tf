# Read-only role the SIEM's Elastic Agent assumes from the main account. No stored keys.
data "aws_iam_policy_document" "siem_reader_trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [var.siem_role_arn]
    }
  }
}

resource "aws_iam_role" "siem_reader" {
  name                 = "rulewright-siem-reader"
  description          = "Elastic Agent on the SIEM host reads CloudTrail logs through SQS and S3."
  assume_role_policy   = data.aws_iam_policy_document.siem_reader_trust.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "siem_reader" {
  statement {
    sid = "ConsumeQueue"
    actions = [
      "sqs:ReceiveMessage",
      "sqs:DeleteMessage",
      "sqs:ChangeMessageVisibility",
      "sqs:GetQueueAttributes",
    ]
    resources = [aws_sqs_queue.cloudtrail.arn]
  }

  statement {
    sid       = "ReadLogFiles"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.cloudtrail.arn}/AWSLogs/${local.account_id}/CloudTrail/*"]
  }
}

resource "aws_iam_role_policy" "siem_reader" {
  name   = "read-cloudtrail"
  role   = aws_iam_role.siem_reader.id
  policy = data.aws_iam_policy_document.siem_reader.json
}

output "siem_reader_role_arn" {
  value = aws_iam_role.siem_reader.arn
}