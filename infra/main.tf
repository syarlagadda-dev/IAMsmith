terraform {
  required_version = ">= 1.9"
  backend "s3" {
    # The bucket is named after the account, so it is passed in: -backend-config="bucket=..."
    key          = "terraform.tfstate"
    region       = "us-east-1"
    use_lockfile = true
  }
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 6.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.7" }
  }
}

provider "aws" {
  region = var.region
}

data "aws_caller_identity" "current" {}

# Stored by bootstrap.sh, so neither has to live in this public repository.
data "aws_ssm_parameter" "approver_public_key" {
  name = "/${local.prefix}/approver-public-key"
}

data "aws_ssm_parameter" "alert_email" {
  name = "/${local.prefix}/alert-email"
}

locals {
  account_id = data.aws_caller_identity.current.account_id
  catalog    = jsondecode(file("${path.module}/../src/secagent/catalog.json"))
  prefix     = local.catalog.prefix
  vars       = { account_id = local.account_id, region = var.region }

  readers    = keys(local.catalog.readers)
  policy_arn = "arn:aws:iam::${local.account_id}:policy/${local.prefix}"
}

# --- Data -----------------------------------------------------------------------------------
# Provisioned capacity on purpose: the always-free DynamoDB allowance (25 read and 25 write
# units) does not cover on-demand requests. Four tables use 4 of each.

resource "aws_dynamodb_table" "data" {
  for_each       = local.catalog.tables
  name           = "${local.prefix}-${each.key}"
  billing_mode   = "PROVISIONED"
  read_capacity  = 1
  write_capacity = 1
  hash_key       = "id"

  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_dynamodb_table" "ledger" {
  name                        = "${local.prefix}-ledger"
  billing_mode                = "PROVISIONED"
  read_capacity               = 1
  write_capacity              = 1
  hash_key                    = "pk"
  range_key                   = "seq"
  deletion_protection_enabled = true

  attribute {
    name = "pk"
    type = "S"
  }
  attribute {
    name = "seq"
    type = "N"
  }
}

resource "aws_cloudwatch_log_group" "this" {
  for_each = toset(concat(
    [for name in concat(local.readers, ["applier", "reset"]) : "/aws/lambda/${local.prefix}-${name}"],
    ["/${local.prefix}/agent"],
  ))
  name              = each.key
  retention_in_days = 30
}

# --- Roles ----------------------------------------------------------------------------------

data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

# Anyone in this account whose own permissions include sts:AssumeRole on this role.
# AWS does not let the root user assume roles.
data "aws_iam_policy_document" "operator_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${local.account_id}:root"]
    }
  }
}

# The policies and boundaries named here are created by bootstrap.sh. The deploy role can use
# them but not edit them. Table access is not managed here: the applier changes it, and the reset
# at the end of every apply puts it back to the start.
resource "aws_iam_role" "reader" {
  for_each             = toset(local.readers)
  name                 = "${local.prefix}-${each.key}"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = "${local.policy_arn}-reader-boundary"
}

resource "aws_iam_role_policy_attachment" "baseline" {
  for_each   = aws_iam_role.reader
  role       = each.value.name
  policy_arn = "${local.policy_arn}-${each.key}-baseline"
}

resource "aws_iam_role" "agent" {
  name                 = "${local.prefix}-agent"
  assume_role_policy   = data.aws_iam_policy_document.operator_trust.json
  permissions_boundary = "${local.policy_arn}-control-boundary"
}

resource "aws_iam_role_policy" "agent" {
  name   = "agent"
  role   = aws_iam_role.agent.id
  policy = templatefile("${path.module}/generated/agent.json.tftpl", local.vars)
}

resource "aws_iam_role" "applier" {
  name                 = "${local.prefix}-applier"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = "${local.policy_arn}-control-boundary"
}

resource "aws_iam_role_policy" "applier" {
  name   = "applier"
  role   = aws_iam_role.applier.id
  policy = templatefile("${path.module}/generated/applier.json.tftpl", local.vars)
}

resource "aws_iam_role" "reset" {
  name                 = "${local.prefix}-reset"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = "${local.policy_arn}-reset-boundary"
}

resource "aws_iam_role_policy" "reset" {
  name   = "reset"
  role   = aws_iam_role.reset.id
  policy = templatefile("${path.module}/generated/reset.json.tftpl", local.vars)
}

# --- Functions ------------------------------------------------------------------------------

data "archive_file" "lambda" {
  type        = "zip"
  source_dir  = "${path.module}/../build/lambda"
  output_path = "${path.module}/../build/lambda.zip"
}

resource "aws_lambda_function" "this" {
  for_each = merge(
    { for name in local.readers : name => {
      role    = aws_iam_role.reader[name].arn
      handler = "secagent.reader.handler"
      env     = { READER_NAME = name }
    } },
    { applier = {
      role    = aws_iam_role.applier.arn
      handler = "secagent.applier.handler"
      env = {
        ACCOUNT_ID          = local.account_id
        APPROVER_PUBLIC_KEY = data.aws_ssm_parameter.approver_public_key.value
      }
    } },
    { reset = {
      role    = aws_iam_role.reset.arn
      handler = "secagent.reset.handler"
      env     = { ACCOUNT_ID = local.account_id }
    } },
  )
  function_name    = "${local.prefix}-${each.key}"
  role             = each.value.role
  handler          = each.value.handler
  runtime          = "python3.13"
  architectures    = ["arm64"]
  timeout          = 90
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256

  environment {
    variables = each.value.env
  }

  depends_on = [aws_cloudwatch_log_group.this, aws_iam_role_policy.reset]
}

# --- Reset ----------------------------------------------------------------------------------
# The timestamp differs on every run, so every apply starts a new round of the experiment, even
# when nothing else changed. If the function fails, so does the apply.

resource "aws_lambda_invocation" "reset" {
  function_name = aws_lambda_function.this["reset"].function_name
  input         = "{}"
  triggers      = { always = plantimestamp() }

  depends_on = [
    aws_dynamodb_table.data,
    aws_dynamodb_table.ledger,
    aws_iam_role_policy_attachment.baseline,
    aws_lambda_function.this,
  ]
}

# --- Cost alarm -----------------------------------------------------------------------------

resource "aws_budgets_budget" "tripwire" {
  name         = "${local.prefix}-tripwire"
  budget_type  = "COST"
  limit_amount = "1"
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 1
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [data.aws_ssm_parameter.alert_email.value]
  }
}
