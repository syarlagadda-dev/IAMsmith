# The collector: goes through the Lambdas' logs and permissions by fixed rules, once a day and
# whenever the page or the agent asks. It has no AI and can change no access. It emails what is new.

resource "aws_iam_role" "collector" {
  name                 = "${local.prefix}-collector"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = "${local.policy_arn}-collector-boundary"
  tags                 = { Component = "collector" }
}

resource "aws_iam_role_policy" "collector" {
  name   = "collector"
  role   = aws_iam_role.collector.id
  policy = templatefile("${path.module}/generated/collector.json.tftpl", local.vars)
}

# Not with the other functions in main.tf, because it needs the page's address, and the page needs them.
resource "aws_lambda_function" "collector" {
  function_name    = "${local.prefix}-collector"
  role             = aws_iam_role.collector.arn
  handler          = "iamsmith.collector.handler"
  runtime          = "python3.13"
  architectures    = ["arm64"]
  timeout          = 90
  memory_size      = 1024 # more memory also means a faster processor
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  tags             = { Component = "collector" }

  environment {
    variables = {
      ACCOUNT_ID = local.account_id
      CONFIRMED  = jsonencode(local.confirmed)
      PAGE       = local.page_url
      TOPIC      = aws_sns_topic.alerts.arn
    }
  }

  depends_on = [aws_cloudwatch_log_group.this, aws_iam_role_policy.collector]
}

# --- Every day ------------------------------------------------------------------------------

resource "aws_cloudwatch_event_rule" "daily" {
  name                = "${local.prefix}-daily"
  description         = "Checks who tried to read what"
  schedule_expression = "rate(1 day)"
  tags                = { Component = "collector" }
}

resource "aws_cloudwatch_event_target" "daily" {
  rule  = aws_cloudwatch_event_rule.daily.name
  arn   = aws_lambda_function.collector.arn
  input = jsonencode({ ask = "check" })
}

resource "aws_lambda_permission" "daily" {
  statement_id  = "daily"
  function_name = aws_lambda_function.collector.function_name
  action        = "lambda:InvokeFunction"
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.daily.arn
}

# --- Alerts ---------------------------------------------------------------------------------

resource "aws_sns_topic" "alerts" {
  name = "${local.prefix}-alerts"
  tags = { Component = "collector" }
}

# AWS first sends an email with a link to confirm. Nothing arrives until you click it.
resource "aws_sns_topic_subscription" "alerts" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = data.aws_ssm_parameter.alert_email.value
}
