# The web page: files in a private bucket, and a small server in Lambda. The server shows nothing but those
# files without a sign-in (signin.tf). People reach both in one of two ways:
#
#   cloudfront  CloudFront stands in front of both, and neither can be reached in another way.
#   lambda      The server's own address, open to everyone, where it hands out the files as well. For accounts that AWS
#               has not verified for CloudFront yet.
#
# Changing this word is the whole switch. It also changes the page's address.
# Only AWS-managed CloudFront policies are used, because the $0 flat-rate plan refuses custom ones.
locals {
  page_on     = "lambda"
  server_host = "${aws_lambda_function_url.web.url_id}.lambda-url.${var.region}.on.aws"
}

locals {
  site_bucket = "${local.prefix}-site-${local.account_id}"
  site_files = {
    "app.js"       = { source = "${path.module}/../site/app.js", type = "text/javascript" }
    "style.css"    = { source = "${path.module}/../site/style.css", type = "text/css" }
    "catalog.json" = { source = "${path.module}/../src/iamsmith/catalog.json", type = "application/json" }
  }
  cloudfront_managed = {
    no_caching       = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad" # CachingDisabled
    all_but_host     = "b689b0a8-53d0-40ab-baf2-68738e2966ac" # AllViewerExceptHostHeader
    security_headers = "67f7725c-6f97-4210-82d7-5512b31e9d03" # SecurityHeadersPolicy
  }
}

# --- Server ---------------------------------------------------------------------------------

resource "aws_iam_role" "web" {
  name                 = "${local.prefix}-web"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = "${local.policy_arn}-web-boundary"
  tags                 = { Component = "web" }
}

resource "aws_iam_role_policy" "web" {
  name   = "web"
  role   = aws_iam_role.web.id
  policy = templatefile("${path.module}/generated/web.json.tftpl", local.vars)
}

resource "aws_lambda_function_url" "web" {
  function_name      = aws_lambda_function.this["web"].function_name
  authorization_type = local.page_on == "cloudfront" ? "AWS_IAM" : "NONE"
}

# Whoever may call needs both. The second counts only for calls that come through the function's URL.
resource "aws_lambda_permission" "page_url" {
  statement_id           = "page-url"
  function_name          = aws_lambda_function.this["web"].function_name
  action                 = "lambda:InvokeFunctionUrl"
  principal              = local.page_on == "cloudfront" ? "cloudfront.amazonaws.com" : "*"
  source_arn             = one(aws_cloudfront_distribution.site[*].arn)
  function_url_auth_type = aws_lambda_function_url.web.authorization_type
}

resource "aws_lambda_permission" "page_invoke" {
  statement_id             = "page-invoke"
  function_name            = aws_lambda_function.this["web"].function_name
  action                   = "lambda:InvokeFunction"
  principal                = local.page_on == "cloudfront" ? "cloudfront.amazonaws.com" : "*"
  source_arn               = one(aws_cloudfront_distribution.site[*].arn)
  invoked_via_function_url = true
}

# --- Files ----------------------------------------------------------------------------------

resource "aws_s3_bucket" "site" {
  bucket        = local.site_bucket
  force_destroy = true
  tags          = { Component = "web" }
}

resource "aws_s3_bucket_public_access_block" "site" {
  bucket                  = aws_s3_bucket.site.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "site" {
  count = local.page_on == "cloudfront" ? 1 : 0
  statement {
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.site.arn}/*"]
    principals {
      type        = "Service"
      identifiers = ["cloudfront.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "AWS:SourceArn"
      values   = [aws_cloudfront_distribution.site[count.index].arn]
    }
  }
}

resource "aws_s3_bucket_policy" "site" {
  count      = local.page_on == "cloudfront" ? 1 : 0
  bucket     = aws_s3_bucket.site.id
  policy     = data.aws_iam_policy_document.site[count.index].json
  depends_on = [aws_s3_bucket_public_access_block.site]
}

resource "aws_s3_object" "site" {
  for_each     = local.site_files
  bucket       = aws_s3_bucket.site.id
  key          = each.key
  source       = each.value.source
  source_hash  = filemd5(each.value.source)
  content_type = "${each.value.type}; charset=utf-8"

  override_provider {
    default_tags {
      tags = {} # the bucket's tag is enough
    }
  }
}

# The page needs to know where to sign in, and allows its scripts to reach only that address.
resource "aws_s3_object" "index" {
  bucket       = aws_s3_bucket.site.id
  key          = "index.html"
  content_type = "text/html; charset=utf-8"
  content = templatefile("${path.module}/../site/index.html", {
    sign_in   = local.sign_in_url
    client_id = aws_cognito_user_pool_client.page.id
  })

  override_provider {
    default_tags {
      tags = {}
    }
  }
}

# --- CloudFront -----------------------------------------------------------------------------

resource "aws_cloudfront_origin_access_control" "this" {
  for_each                          = toset(["s3", "lambda"])
  name                              = "${local.prefix}-${each.key}"
  origin_access_control_origin_type = each.key
  signing_behavior                  = "always"
  signing_protocol                  = "sigv4"
}

resource "aws_cloudfront_distribution" "site" {
  count               = local.page_on == "cloudfront" ? 1 : 0
  comment             = local.prefix
  enabled             = true
  is_ipv6_enabled     = true
  http_version        = "http2and3"
  default_root_object = "index.html"
  tags                = { Component = "web" }

  origin {
    origin_id                = "files"
    domain_name              = aws_s3_bucket.site.bucket_regional_domain_name
    origin_access_control_id = aws_cloudfront_origin_access_control.this["s3"].id
  }

  origin {
    origin_id                = "server"
    domain_name              = local.server_host
    origin_access_control_id = aws_cloudfront_origin_access_control.this["lambda"].id
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
      origin_ssl_protocols   = ["TLSv1.2"]
      origin_read_timeout    = 60 # the agent's machine can take a while to start
    }
  }

  default_cache_behavior {
    target_origin_id           = "files"
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["GET", "HEAD"]
    cached_methods             = ["GET", "HEAD"]
    cache_policy_id            = local.cloudfront_managed.no_caching
    response_headers_policy_id = local.cloudfront_managed.security_headers
  }

  ordered_cache_behavior {
    path_pattern               = "/api/*"
    target_origin_id           = "server"
    viewer_protocol_policy     = "https-only"
    allowed_methods            = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
    cached_methods             = ["GET", "HEAD"]
    cache_policy_id            = local.cloudfront_managed.no_caching
    origin_request_policy_id   = local.cloudfront_managed.all_but_host
    response_headers_policy_id = local.cloudfront_managed.security_headers
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    cloudfront_default_certificate = true
  }

  lifecycle {
    ignore_changes = [web_acl_id] # the flat-rate plan attaches its own firewall
  }
}

output "page" {
  value = local.page_url
}
