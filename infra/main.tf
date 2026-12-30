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
  catalog    = jsondecode(file("${path.module}/../src/iamsmith/catalog.json"))
  prefix     = local.catalog.prefix
  vars       = { account_id = local.account_id, region = var.region }

  readers = toset(local.catalog.readers)
  tables  = toset(local.catalog.tables)

  # Labels for people. Nothing looks at them to decide about access.
  project_tag = "Security-Agent-Project" # bootstrap.sh uses the same one
  policy_arn  = "arn:aws:iam::${local.account_id}:policy/${local.prefix}"
}

# --- Data -----------------------------------------------------------------------------------
# Provisioned capacity on purpose: the always-free DynamoDB allowance (25 read and 25 write
# units) does not cover on-demand requests. Four tables use 4 of each.

resource "aws_dynamodb_table" "data" {
  for_each       = setunion(local.tables, ["state"]) # the last one has the collector's notes
  name           = "${local.prefix}-${each.key}"
  billing_mode   = "PROVISIONED"
  read_capacity  = 1
  write_capacity = 1
  hash_key       = "id"
  tags           = { Component = each.key == "state" ? "collector" : "table" }

  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_cloudwatch_log_group" "this" {
  for_each          = setunion(local.readers, ["collector", "repo-finder", "reset", "web"], local.agent_on == "lambda" ? ["agent"] : [])
  name              = "/aws/lambda/${local.prefix}-${each.key}"
  retention_in_days = 30
  tags              = { Component = contains(local.readers, each.key) ? "reader" : each.key }
}

# Every attempt to read a table, written by the Lambda that tried. The collector reads all three.
resource "aws_cloudwatch_log_group" "table" {
  for_each          = local.tables
  name              = "/${local.prefix}/${each.key}"
  retention_in_days = 30
  tags              = { Component = "table" }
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
  for_each             = local.readers
  name                 = "${local.prefix}-${each.key}"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = "${local.policy_arn}-reader-boundary"
  tags                 = { Component = "reader" }
}

resource "aws_iam_role" "reset" {
  name                 = "${local.prefix}-reset"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = "${local.policy_arn}-reset-boundary"
  tags                 = { Component = "reset" }
}

resource "aws_iam_role_policy" "reset" {
  name   = "reset"
  role   = aws_iam_role.reset.id
  policy = templatefile("${path.module}/generated/reset.json.tftpl", local.vars)
}

# Reads Terraform code from public repositories, and nothing in AWS.
resource "aws_iam_role" "repo_finder" {
  name                 = "${local.prefix}-repo-finder"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = "${local.policy_arn}-repo-finder-boundary"
  tags                 = { Component = "repo-finder" }
}

resource "aws_iam_role_policy" "repo_finder" {
  name   = "repo-finder"
  role   = aws_iam_role.repo_finder.id
  policy = templatefile("${path.module}/generated/repo-finder.json.tftpl", local.vars)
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
      role = aws_iam_role.reader[name].arn, module = "reader", env = { READER_NAME = name }, timeout = 60
    } },
    { for name in local.agent_on == "lambda" ? ["agent"] : [] : name => {
      role = aws_iam_role.agent.arn, module = "runtime", env = {}, timeout = 900 # see agent.tf
    } },
    {
      repo-finder = { role = aws_iam_role.repo_finder.arn, module = "finder", env = {}, timeout = 60 }
      reset       = { role = aws_iam_role.reset.arn, module = "reset", env = {}, timeout = 300 }
      web = { role = aws_iam_role.web.arn, module = "web", env = {
        ACCOUNT_ID = local.account_id
        AGENT_ARN  = join("", aws_bedrockagentcore_agent_runtime.agent[*].agent_runtime_arn) # empty in a Lambda
        CONFIRMED  = jsonencode(local.confirmed)
        ISSUER     = "https://${aws_cognito_user_pool.page.endpoint}"
      }, timeout = 60 }
    },
  )
}

resource "aws_lambda_function" "this" {
  for_each         = local.functions
  function_name    = "${local.prefix}-${each.key}"
  role             = each.value.role
  handler          = "iamsmith.${each.value.module}.handler"
  runtime          = "python3.13"
  architectures    = ["arm64"]
  timeout          = each.value.timeout
  memory_size      = 1024 # more memory also means a faster processor
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  tags             = { Component = contains(local.readers, each.key) ? "reader" : each.key }

  dynamic "environment" {
    for_each = length(each.value.env) > 0 ? [each.value.env] : []
    content {
      variables = environment.value
    }
  }

  depends_on = [
    aws_cloudwatch_log_group.this,
    aws_cloudwatch_log_group.table,
    aws_cloudwatch_log_group.agent,
    aws_iam_role_policy.agent,
    aws_iam_role_policy.repo_finder,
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
