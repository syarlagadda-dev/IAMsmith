variable "region" {
  type    = string
  default = "us-east-1"
}

variable "operator_arn" {
  type        = string
  description = "ARN of your own IAM user or role. Only it may start the agent's role."
}

variable "approver_public_key" {
  type        = string
  description = "Printed by `secagent keygen`."
  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.approver_public_key))
    error_message = "Expected 64 hex characters."
  }
}

variable "alert_email" {
  type        = string
  description = "Gets a message if this account's monthly cost passes one cent."
}
