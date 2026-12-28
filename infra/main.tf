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

  # Who can read what. Pull requests from the page change this file and nothing else.
  access = jsondecode(file("${path.module}/access.json"))

  # Labels for people. Clearance is decided by catalog.json, never by a tag.
  project_tag = "Security-Agent-Project" # bootstrap.sh uses the same one
  function_tags = merge(
    { for name in ["reset", "web"] : name => { Component = name } },
    { for name, level in local.catalog.readers : name => { Component = "reader", Clearance = level } },
  )
  policy_arn = "arn:aws:iam::${local.account_id}:policy/${local.prefix}"
}

# --- Data -----------------------------------------------------------------------------------
# Provisioned capacity on purpose: the always-free DynamoDB allowance (25 read and 25 write
# units) does not cover on-demand requests. Three tables use 3 of each.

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

resource "aws_cloudwatch_log_group" "this" {
  for_each          = toset(concat(local.readers, ["reset", "web"]))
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
# them but not edit them.
resource "aws_iam_role" "reader" {
  for_each             = toset(local.readers)
  name                 = "${local.prefix}-${each.key}"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = "${local.policy_arn}-reader-boundary"
  tags                 = local.function_tags[each.key]
}

# What each Lambda can read. This owns the whole list, so a policy that somebody attaches by hand
# shows up in the next plan, and goes away with the next deployment.
resource "aws_iam_role_policy_attachments_exclusive" "reader" {
  for_each  = aws_iam_role.reader
  role_name = each.value.name
  policy_arns = concat(
    ["${local.policy_arn}-${each.key}-baseline"],
    [for table in local.access[each.key] : "${local.policy_arn}-read-${table}"],
  )

  lifecycle {
    precondition {
      condition = (
        toset(keys(local.access)) == toset(local.readers) &&
        length(setsubtract(flatten(values(local.access)), keys(local.catalog.tables))) == 0
      )
      error_message = "access.json must list every Lambda once, and only tables from catalog.json."
    }
  }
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
  functions = merge(
    { for name in local.readers : name => {
      role = aws_iam_role.reader[name].arn, module = "reader", env = { READER_NAME = name }
    } },
    {
      reset = { role = aws_iam_role.reset.arn, module = "reset", env = {} }
      web = { role = aws_iam_role.web.arn, module = "web", env = {
        ACCOUNT_ID = local.account_id
        AGENT_ARN  = aws_bedrockagentcore_agent_runtime.agent.agent_runtime_arn
        ISSUER     = "https://${aws_cognito_user_pool.page.endpoint}"
      } }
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

  dynamic "environment" {
    for_each = length(each.value.env) > 0 ? [each.value.env] : []
    content {
      variables = environment.value
    }
  }

  depends_on = [
    aws_cloudwatch_log_group.this,
    aws_iam_role_policy.reset,
    aws_iam_role_policy.web,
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
