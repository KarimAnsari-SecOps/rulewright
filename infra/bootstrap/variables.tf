variable "sandbox_account_id" {
  description = "12-digit ID of the rulewright-sandbox account. Set with TF_VAR_sandbox_account_id; never committed."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.sandbox_account_id))
    error_message = "sandbox_account_id must be 12 digits."
  }
}

variable "budget_email" {
  description = "Where budget alerts go. Set with TF_VAR_budget_email; never committed."
  type        = string
  sensitive   = true
}

variable "monthly_budget_usd" {
  description = "Monthly cost budget for the sandbox account, in USD."
  type        = number
  default     = 5
}