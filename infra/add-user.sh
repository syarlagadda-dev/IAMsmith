#!/usr/bin/env bash
# Invite someone to the page, run by you in a terminal that is signed in to AWS, after the
# first deployment.
#
#   bash IAMsmith/infra/add-user.sh
#
# Cognito emails them a temporary password, and has them choose their own when they first sign in.
# It then shows a QR code to scan with an authenticator app, which every sign-in asks for from then on.
# Whoever you add can open pull requests from the page. Merging takes a GitHub account. Nothing in the project can run this, and
# the address is stored only in your AWS account.
#
# To remove someone: AWS console > Cognito > User pools > iamsmith > Users.
set -euo pipefail

export AWS_DEFAULT_REGION=us-east-1 AWS_PAGER=""
POOL=$(aws cognito-idp list-user-pools --max-results 60 \
  --query "UserPools[?Name=='iamsmith'].Id" --output text)
if [[ -z $POOL ]]; then
  echo "There is no user pool yet. Run the deploy workflow first." >&2
  exit 1
fi

read -rp "Email of the person to invite: " EMAIL
aws cognito-idp admin-create-user --user-pool-id "$POOL" --username "$EMAIL" \
  --user-attributes "Name=email,Value=$EMAIL" Name=email_verified,Value=true \
  --desired-delivery-mediums EMAIL >/dev/null

echo "Invited. The email has a temporary password that works for 7 days."
echo "They sign in at the address the deploy log ends with, with an authenticator app at hand."
