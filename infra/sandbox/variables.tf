variable "sandbox_account_id" {
  description = "12-digit ID of the rulewright-sandbox account. Set with TF_VAR_sandbox_account_id; never committed."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.sandbox_account_id))
    error_message = "sandbox_account_id must be 12 digits."


  }
}

variable "siem_role_arn" {
  description = "ARN of the SIEM host's role in the main account. Set with TF_VAR_siem_role_arn; never committed."
  type        = string

  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_-]+$", var.siem_role_arn))
    error_message = "siem_role_arn must look like arn:aws:iam::<12 digits>:role/<name>."
  }
}