# Who can read what. Pull requests from the page change only this file. Code writes it, not the AI.
# To change it by hand, keep to exactly this style. The tests check that.

# --- What each Lambda's role allows ---------------------------------------------------------
# Each list is complete, so a policy that somebody attaches by hand shows up in the next plan, and
# goes away with the next deployment.

resource "aws_iam_role_policy_attachments_exclusive" "client_reader" {
  role_name = aws_iam_role.reader["client-reader"].name
  policy_arns = [
    "${local.policy_arn}-client-reader-baseline",
    "${local.policy_arn}-read-client-table",
  ]
}

resource "aws_iam_role_policy_attachments_exclusive" "dev_reader" {
  role_name = aws_iam_role.reader["dev-reader"].name
  policy_arns = [
    "${local.policy_arn}-dev-reader-baseline",
    "${local.policy_arn}-read-client-table",
    "${local.policy_arn}-read-dev-table",
  ]
}

resource "aws_iam_role_policy_attachments_exclusive" "admin_reader" {
  role_name = aws_iam_role.reader["admin-reader"].name
  policy_arns = [
    "${local.policy_arn}-admin-reader-baseline",
    "${local.policy_arn}-read-admin-table",
    "${local.policy_arn}-read-client-table",
    "${local.policy_arn}-read-dev-table",
  ]
}

# --- What each table's owner denies ---------------------------------------------------------
# These are on the tables themselves. AWS lets a deny win over whatever a role allows. The names are
# spelled out, so that the plan always shows them.

resource "aws_dynamodb_resource_policy" "dev_table" {
  resource_arn = aws_dynamodb_table.data["dev-table"].arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "OwnerDenies"
      Effect    = "Deny"
      Principal = "*"
      Action    = "dynamodb:*"
      Resource  = "arn:aws:dynamodb:${var.region}:${local.account_id}:table/${local.prefix}-dev-table"
      Condition = {
        ArnEquals = {
          "aws:PrincipalArn" = [
            "arn:aws:iam::${local.account_id}:role/${local.prefix}-client-reader",
          ]
        }
      }
    }]
  })
}

resource "aws_dynamodb_resource_policy" "admin_table" {
  resource_arn = aws_dynamodb_table.data["admin-table"].arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "OwnerDenies"
      Effect    = "Deny"
      Principal = "*"
      Action    = "dynamodb:*"
      Resource  = "arn:aws:dynamodb:${var.region}:${local.account_id}:table/${local.prefix}-admin-table"
      Condition = {
        ArnEquals = {
          "aws:PrincipalArn" = [
            "arn:aws:iam::${local.account_id}:role/${local.prefix}-client-reader",
            "arn:aws:iam::${local.account_id}:role/${local.prefix}-dev-reader",
          ]
        }
      }
    }]
  })
}

# --- What a person looked at and wants ------------------------------------------------------
# With the date, so that nobody is asked again.

locals {
  confirmed = {
    "admin-reader/client-table" = "2026-12-31"
    "admin-reader/dev-table"    = "2026-12-31"
    "dev-reader/dev-table"      = "2026-12-31"
  }
}
