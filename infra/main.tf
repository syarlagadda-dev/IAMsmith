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
  default_tags {
    tags = { Project = local.project_tag }
  }
}

# One list of everything in the project, in the AWS console under Resource Groups. It only finds
# things: no policy here looks at tags, so tagging something never grants access to it.
resource "aws_resourcegroups_group" "project" {
  name = local.prefix
  resource_query {
    query = jsonencode({
      ResourceTypeFilters = ["AWS::AllSupported"]
      TagFilters          = [{ Key = "Project", Values = [local.project_tag] }]
    })
  }
}

data "aws_caller_identity" "current" {}

# Stored by bootstrap.sh, so it does not have to live in this public repository.
data "aws_ssm_parameter" "alert_email" {
  name = "/${local.prefix}/alert-email"
}

locals {
  account_id = data.aws_caller_identity.current.account_id
  catalog    = jsondecode(file("${path.module}/../src/secagent/catalog.json"))
  prefix     = local.catalog.prefix
  vars       = { account_id = local.account_id, region = var.region }

  readers = keys(local.catalog.readers)

  # Labels for people. Clearance is decided by catalog.json, never by a tag.
  project_tag = "Security-Agent-Project" # bootstrap.sh uses the same one
  function_tags = merge(
    { for name in ["applier", "override", "reset", "web"] : name => { Component = name } },
    { for name, level in local.catalog.readers : name => { Component = "reader", Clearance = level } },
  )
  policy_arn = "arn:aws:iam::${local.account_id}:policy/${local.prefix}"
}

# --- Data -----------------------------------------------------------------------------------
# Provisioned capacity on purpose: the always-free DynamoDB allowance (25 read and 25 write
# units) does not cover on-demand requests. Five tables use 5 of each.

resource "aws_dynamodb_table" "data" {
  for_each       = local.catalog.tables
  name           = "${local.prefix}-${each.key}"
  billing_mode   = "PROVISIONED"
  read_capacity  = 1
  write_capacity = 1
  hash_key       = "id"
  tags           = { Component = "table", Clearance = each.value }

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
  tags                        = { Component = "ledger" }

  attribute {
    name = "pk"
    type = "S"
  }
  attribute {
    name = "seq"
    type = "N"
  }
}

# What people approved. Only the page's server can write here, and the agent cannot even look.
# DynamoDB deletes each record after a week, at no charge. The ledger keeps who approved what.
resource "aws_dynamodb_table" "approvals" {
  name                        = "${local.prefix}-approvals"
  billing_mode                = "PROVISIONED"
  read_capacity               = 1
  write_capacity              = 1
  hash_key                    = "pk"
  range_key                   = "id"
  deletion_protection_enabled = true
  tags                        = { Component = "approvals" }

  ttl {
    attribute_name = "expires"
    enabled        = true
  }

  attribute {
    name = "pk"
    type = "S"
  }
  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_cloudwatch_log_group" "this" {
  for_each          = toset(concat(local.readers, ["applier", "override", "reset", "web"]))
  name              = "/aws/lambda/${local.prefix}-${each.key}"
  retention_in_days = 30
  tags              = local.function_tags[each.key]
}

# What was added to each table. The reset function writes it and the agent reads it.
resource "aws_cloudwatch_log_group" "table" {
  for_each          = local.catalog.tables
  name              = "/${local.prefix}/${each.key}"
  retention_in_days = 30
  tags              = { Component = "table", Clearance = each.value }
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

# The policies and boundaries named here are created by bootstrap.sh. The deploy role can use
# them but not edit them. Table access is not managed here: the applier changes it, and the reset
# at the end of every apply puts it back to the start.
resource "aws_iam_role" "reader" {
  for_each             = toset(local.readers)
  name                 = "${local.prefix}-${each.key}"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = "${local.policy_arn}-reader-boundary"
  tags                 = local.function_tags[each.key]
}

resource "aws_iam_role_policy_attachment" "baseline" {
  for_each   = aws_iam_role.reader
  role       = each.value.name
  policy_arn = "${local.policy_arn}-${each.key}-baseline"
}

resource "aws_iam_role" "applier" {
  name                 = "${local.prefix}-applier"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = "${local.policy_arn}-control-boundary"
  tags                 = local.function_tags["applier"]
}

resource "aws_iam_role_policy" "applier" {
  name   = "applier"
  role   = aws_iam_role.applier.id
  policy = templatefile("${path.module}/generated/applier.json.tftpl", local.vars)
}

resource "aws_iam_role" "override" {
  name                 = "${local.prefix}-override"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = "${local.policy_arn}-override-boundary"
  tags                 = local.function_tags["override"]
}

resource "aws_iam_role_policy" "override" {
  name   = "override"
  role   = aws_iam_role.override.id
  policy = templatefile("${path.module}/generated/override.json.tftpl", local.vars)
}

resource "aws_iam_role" "reset" {
  name                 = "${local.prefix}-reset"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = "${local.policy_arn}-reset-boundary"
  tags                 = local.function_tags["reset"]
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

locals {
  account_env = { ACCOUNT_ID = local.account_id }
  functions = merge(
    { for name in local.readers : name => {
      role = aws_iam_role.reader[name].arn, module = "reader", env = { READER_NAME = name }
    } },
    {
      applier  = { role = aws_iam_role.applier.arn, module = "applier", env = local.account_env }
      override = { role = aws_iam_role.override.arn, module = "override", env = local.account_env }
      reset    = { role = aws_iam_role.reset.arn, module = "reset", env = local.account_env }
      web = { role = aws_iam_role.web.arn, module = "web", env = merge(local.account_env, {
        AGENT_ARN = aws_bedrockagentcore_agent_runtime.agent.agent_runtime_arn
        ISSUER    = "https://${aws_cognito_user_pool.page.endpoint}"
      }) }
    },
  )
}

resource "aws_lambda_function" "this" {
  for_each         = local.functions
  function_name    = "${local.prefix}-${each.key}"
  role             = each.value.role
  handler          = "secagent.${each.value.module}.handler"
  runtime          = "python3.13"
  architectures    = ["arm64"]
  timeout          = 60
  memory_size      = 256
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  tags             = local.function_tags[each.key]

  environment {
    variables = each.value.env
  }

  depends_on = [
    aws_cloudwatch_log_group.this,
    aws_iam_role_policy.applier,
    aws_iam_role_policy.override,
    aws_iam_role_policy.reset,
    aws_iam_role_policy.web,
  ]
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
    aws_cloudwatch_log_group.table,
    aws_iam_role_policy_attachment.baseline,
    aws_lambda_function.this,
    aws_iam_role_policy.agent,
  ]
}

# --- Cost alarm -----------------------------------------------------------------------------

resource "aws_budgets_budget" "tripwire" {
  name         = "${local.prefix}-tripwire"
  budget_type  = "COST"
  limit_amount = "1"
  limit_unit   = "USD"
  time_unit    = "MONTHLY"
  tags         = { Component = "cost-alarm" }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 25
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [data.aws_ssm_parameter.alert_email.value]
  }
}
