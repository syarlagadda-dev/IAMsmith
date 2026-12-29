# Signing in to the page: an Amazon Cognito user pool, used through OpenID Connect.
#
# Invite only. Nobody can register themselves, and Terraform adds nobody either: you add people from
# your terminal with add-user.sh, so no email address appears in this public repository or its logs.
# Whoever signs in is trusted to open pull requests, so this is the front door to everything.

resource "aws_cognito_user_pool" "page" {
  name                = local.prefix
  user_pool_tier      = "ESSENTIALS" # free for the first 10,000 people a month
  username_attributes = ["email"]
  deletion_protection = "ACTIVE" # replacing the pool would lose its users
  tags                = { Component = "sign-in" }

  # A six-digit code from an authenticator app, after the password. Required for everyone, because
  # whoever signs in can open pull requests. No text messages, which cost money.
  mfa_configuration = "ON"
  software_token_mfa_configuration {
    enabled = true
  }

  admin_create_user_config {
    allow_admin_create_user_only = true
  }

  password_policy {
    minimum_length                   = 12
    require_lowercase                = true
    require_uppercase                = true
    require_numbers                  = true
    require_symbols                  = false
    temporary_password_validity_days = 7
  }

  account_recovery_setting {
    recovery_mechanism {
      name     = "verified_email"
      priority = 1
    }
  }
}

# A token carries this scope only if it was issued to the one client below. The server insists on it.
resource "aws_cognito_resource_server" "page" {
  user_pool_id = aws_cognito_user_pool.page.id
  identifier   = local.prefix
  name         = "IAMsmith page"

  scope {
    scope_name        = "page"
    scope_description = "Use the page and open pull requests"
  }
}

# The page runs in a browser and cannot keep a secret, so it has none. PKCE takes its place, and
# Cognito sends people back only to the page's own address.
resource "aws_cognito_user_pool_client" "page" {
  name                                 = "page"
  user_pool_id                         = aws_cognito_user_pool.page.id
  generate_secret                      = false
  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_scopes                 = concat(["openid"], aws_cognito_resource_server.page.scope_identifiers)
  supported_identity_providers         = ["COGNITO"]
  callback_urls                        = [local.page_url]
  logout_urls                          = [local.page_url]
  explicit_auth_flows                  = ["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
  prevent_user_existence_errors        = "ENABLED"
  access_token_validity                = 1
  id_token_validity                    = 1
  refresh_token_validity               = 1 # the page never uses these, so keep them short

  token_validity_units {
    access_token  = "hours"
    id_token      = "hours"
    refresh_token = "hours"
  }
}

# The address must be unique across all of AWS, so it uses the pool's own random id.
resource "aws_cognito_user_pool_domain" "page" {
  user_pool_id          = aws_cognito_user_pool.page.id
  domain                = lower(replace(aws_cognito_user_pool.page.id, "_", "-"))
  managed_login_version = 2
}

resource "aws_cognito_managed_login_branding" "page" {
  user_pool_id                = aws_cognito_user_pool.page.id
  client_id                   = aws_cognito_user_pool_client.page.id
  use_cognito_provided_values = true
}

locals {
  page_url    = "https://${local.page_on == "cloudfront" ? aws_cloudfront_distribution.site[0].domain_name : local.server_host}/"
  sign_in_url = "https://${aws_cognito_user_pool_domain.page.domain}.auth.${var.region}.amazoncognito.com"
}
