#!/usr/bin/env bash
# For a lost or replaced phone, run by you in a terminal that is signed in to AWS.
#
#   bash IAMsmith/infra/reset-code.sh
#
# Forgets someone's authenticator app. They set up a new one the next time they sign in, right after
# their password. If the old phone may be in the wrong hands, have them change that password too.
set -euo pipefail

export AWS_DEFAULT_REGION=us-east-1 AWS_PAGER=""
POOL=$(aws cognito-idp list-user-pools --max-results 60 \
  --query "UserPools[?Name=='iamsmith'].Id" --output text)
if [[ -z $POOL ]]; then
  echo "There is no user pool yet. Run the deploy workflow first." >&2
  exit 1
fi

read -rp "Email of the person: " EMAIL
aws cognito-idp admin-delete-software-token --user-pool-id "$POOL" --username "$EMAIL" >/dev/null || {
  echo "That did not work. If aws does not know the command, delete the user in the Cognito console and" >&2
  echo "invite them again with add-user.sh." >&2
  exit 1
}
echo "Done. The page will show a new QR code at the next sign-in."
