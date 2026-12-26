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

  # Created by bootstrap.sh. The deploy role can use these but not edit them.
  boundary = {
    for b in ["fetcher", "control"] :
    b => "arn:aws:iam::${local.account_id}:policy/${local.prefix}-${b}-boundary"
  }

  # Rendered by `secagent render` from the same code the proofs run on.
  policy = {
    for f in fileset("${path.module}/generated", "*.json.tftpl") :
    trimsuffix(f, ".json.tftpl") => templatefile("${path.module}/generated/${f}", local.vars)
  }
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

resource "aws_dynamodb_resource_policy" "backstop" {
  for_each     = { for t, _ in local.catalog.tables : t => local.policy["table_${t}"] if contains(keys(local.policy), "table_${t}") }
  resource_arn = aws_dynamodb_table.data[each.key].arn
  policy       = each.value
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
    [for t, _ in local.catalog.tables : "/${local.prefix}/table/${t}"],
    ["/${local.prefix}/agent", "/aws/lambda/${local.prefix}-fetcher", "/aws/lambda/${local.prefix}-applier"],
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

resource "aws_iam_policy" "fetcher_baseline" {
  name   = "${local.prefix}-fetcher-baseline"
  policy = local.policy["fetcher_baseline"]
}

# The applier manages one inline policy on this role, which Terraform deliberately ignores.
resource "aws_iam_role" "fetcher" {
  name                 = "${local.prefix}-fetcher"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = local.boundary.fetcher
}

resource "aws_iam_role_policy_attachment" "fetcher_baseline" {
  role       = aws_iam_role.fetcher.name
  policy_arn = aws_iam_policy.fetcher_baseline.arn
}

resource "aws_iam_role" "agent" {
  name                 = "${local.prefix}-agent"
  assume_role_policy   = data.aws_iam_policy_document.operator_trust.json
  permissions_boundary = local.boundary.control
}

resource "aws_iam_role_policy" "agent" {
  name   = "agent"
  role   = aws_iam_role.agent.id
  policy = local.policy["agent"]
}

resource "aws_iam_role" "applier" {
  name                 = "${local.prefix}-applier"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = local.boundary.control
}

resource "aws_iam_role_policy" "applier" {
  name   = "applier"
  role   = aws_iam_role.applier.id
  policy = local.policy["applier"]
}

# --- Functions ------------------------------------------------------------------------------

data "archive_file" "lambda" {
  type        = "zip"
  source_dir  = "${path.module}/../build/lambda"
  output_path = "${path.module}/../build/lambda.zip"
}

resource "aws_lambda_function" "this" {
  for_each = {
    fetcher = { role = aws_iam_role.fetcher.arn, env = {} }
    applier = {
      role = aws_iam_role.applier.arn
      env  = { ACCOUNT_ID = local.account_id, APPROVER_PUBLIC_KEY = data.aws_ssm_parameter.approver_public_key.value }
    }
  }
  function_name    = "${local.prefix}-${each.key}"
  role             = each.value.role
  handler          = "secagent.${each.key}.handler"
  runtime          = "python3.13"
  architectures    = ["arm64"]
  timeout          = 30
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256

  dynamic "environment" {
    for_each = length(each.value.env) > 0 ? [each.value.env] : []
    content {
      variables = environment.value
    }
  }

  depends_on = [aws_cloudwatch_log_group.this]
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
