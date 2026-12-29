# The agent. It runs in one of two places, and is the same in both:
#
#   agentcore  Bedrock AgentCore, AWS's service for agents. It starts a small machine for each conversation.
#   lambda     A Lambda, started for each message. For accounts whose AgentCore limits are 0, as new ones have.
#
# Changing this word is the whole switch. Neither place costs anything between conversations.
locals {
  agent_on = "agentcore"
}

data "aws_iam_policy_document" "agent_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["bedrock-agentcore.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:aws:bedrock-agentcore:${var.region}:${local.account_id}:*"]
    }
  }
}

resource "aws_iam_role" "agent" {
  name                 = "${local.prefix}-agent"
  assume_role_policy   = (local.agent_on == "agentcore" ? data.aws_iam_policy_document.agent_trust : data.aws_iam_policy_document.lambda_trust).json
  permissions_boundary = "${local.policy_arn}-agent-boundary"
  tags                 = { Component = "agent" }
}

resource "aws_iam_role_policy" "agent" {
  name   = "agent"
  role   = aws_iam_role.agent.id
  policy = templatefile("${path.module}/generated/agent.json.tftpl", local.vars)
}

# Every step the agent takes. The page and the agent's memory read this.
resource "aws_cloudwatch_log_group" "agent" {
  name              = "/${local.prefix}/agent"
  retention_in_days = 30
  tags              = { Component = "agent" }
}

# --- Code -----------------------------------------------------------------------------------

data "archive_file" "agent" {
  type             = "zip"
  source_dir       = "${path.module}/../build/agent"
  output_path      = "${path.module}/../build/agent.zip"
  output_file_mode = "0755"
}

resource "aws_s3_bucket" "code" {
  bucket        = "${local.prefix}-code-${local.account_id}"
  force_destroy = true
  tags          = { Component = "agent" }
}

resource "aws_s3_bucket_public_access_block" "code" {
  bucket                  = aws_s3_bucket.code.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_object" "agent" {
  bucket = aws_s3_bucket.code.id
  key    = "agent-${data.archive_file.agent.output_md5}.zip" # a new name makes AgentCore update
  source = data.archive_file.agent.output_path

  override_provider {
    default_tags {
      tags = {} # the bucket's tag is enough
    }
  }
  lifecycle {
    create_before_destroy = true
  }
}

# --- On AgentCore --------------------------------------------------------------------------------

resource "aws_bedrockagentcore_agent_runtime" "agent" {
  count              = local.agent_on == "agentcore" ? 1 : 0
  agent_runtime_name = "${replace(local.prefix, "-", "_")}_agent"
  description        = "Reviews who can read what and writes plans to fix it"
  role_arn           = aws_iam_role.agent.arn
  tags               = { Component = "agent" }

  agent_runtime_artifact {
    code_configuration {
      entry_point = ["main.py"]
      runtime     = "PYTHON_3_13"
      code {
        s3 {
          bucket = aws_s3_bucket.code.id
          prefix = aws_s3_object.agent.key
        }
      }
    }
  }

  network_configuration {
    network_mode = "PUBLIC" # which way out it has. Only this account's page server may call in.
  }

  lifecycle_configuration = [{
    idle_runtime_session_timeout = 60    # the shortest allowed, because idle time costs money
    max_lifetime                 = 28800 # the longest, so that a long chat never cuts off an answer
  }]

  environment_variables = { AWS_DEFAULT_REGION = var.region }

  depends_on = [
    aws_iam_role_policy.agent,
    aws_cloudwatch_log_group.agent,
    aws_s3_bucket_public_access_block.code,
  ]
}

# Whatever the process prints, such as a crash. AgentCore picks the name.
resource "aws_cloudwatch_log_group" "runtime" {
  count             = local.agent_on == "agentcore" ? 1 : 0
  name              = "/aws/bedrock-agentcore/runtimes/${aws_bedrockagentcore_agent_runtime.agent[count.index].agent_runtime_id}-DEFAULT"
  retention_in_days = 30
  tags              = { Component = "agent" }
}
