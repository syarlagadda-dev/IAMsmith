#!/usr/bin/env bash
# One-time setup, run by you in AWS CloudShell (us-east-1). Safe to run again.
#
#   git clone https://github.com/syarlagadda-dev/Security-Agent.git
#   bash Security-Agent/infra/bootstrap.sh
#
# It creates, all named secagent-*:
#   - trust between AWS and GitHub Actions, so no access key is ever stored
#   - a read-only "plan" role for pull requests, and a "deploy" role for approved runs on main,
#     both usable only by this one repository
#   - two permissions boundaries that cap everything the deploy role can build
#   - a private bucket for Terraform's state
#   - your approval key, kept in your CloudShell home and locked with your passphrase
#
# Re-run it after changing a clearance in catalog.json: the boundaries change only here.
set -euo pipefail

REGION=us-east-1
# GitHub puts the owner and repository ids in the token for repositories created after
# 15 July 2026. A deleted and re-created repository of the same name would not match.
REPO="repo:syarlagadda-dev@226735324/Security-Agent@1512779418"
ISSUER=token.actions.githubusercontent.com

cd "$(dirname "$0")/bootstrap"
export AWS_DEFAULT_REGION=$REGION AWS_PAGER=""
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
BUCKET="secagent-tfstate-$ACCOUNT"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "This will set up account $ACCOUNT in $REGION."
read -rp "Continue? [y/N] " answer
[[ $answer == y ]] || exit 1

fill() { # Put the real account and region into a policy file.
  sed -e "s/\${account_id}/$ACCOUNT/g" -e "s/\${region}/$REGION/g" "$1.json" |
    python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin), separators=(",", ":")))' \
      >"$WORK/$1.json"
  echo "file://$WORK/$1.json"
}

put_policy() { # name, document: create the managed policy or publish a new default version.
  local arn="arn:aws:iam::$ACCOUNT:policy/$1" old
  if ! aws iam get-policy --policy-arn "$arn" >/dev/null 2>&1; then
    aws iam create-policy --policy-name "$1" --policy-document "$2" >/dev/null
    return
  fi
  # IAM keeps at most five versions, so drop the ones not in use.
  for old in $(aws iam list-policy-versions --policy-arn "$arn" \
    --query 'Versions[?!IsDefaultVersion].VersionId' --output text); do
    aws iam delete-policy-version --policy-arn "$arn" --version-id "$old"
  done
  aws iam create-policy-version --policy-arn "$arn" --policy-document "$2" --set-as-default >/dev/null
}

put_role() { # name, who may use it, extra conditions, policies
  local name=$1 policy
  cat >"$WORK/trust.json" <<JSON
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRoleWithWebIdentity",
"Principal":{"Federated":"arn:aws:iam::$ACCOUNT:oidc-provider/$ISSUER"},
"Condition":{"StringEquals":{"$ISSUER:aud":"sts.amazonaws.com","$ISSUER:sub":"$REPO:$2"$3}}}]}
JSON
  if aws iam get-role --role-name "$1" >/dev/null 2>&1; then
    aws iam update-assume-role-policy --role-name "$1" --policy-document "file://$WORK/trust.json"
  else
    aws iam create-role --role-name "$1" --assume-role-policy-document "file://$WORK/trust.json" >/dev/null
  fi
  for policy in "${@:4}"; do
    aws iam attach-role-policy --role-name "$name" --policy-arn "arn:aws:iam::$ACCOUNT:policy/$policy"
  done
}

echo "1/5 Trusting GitHub Actions"
aws iam get-open-id-connect-provider \
  --open-id-connect-provider-arn "arn:aws:iam::$ACCOUNT:oidc-provider/$ISSUER" >/dev/null 2>&1 ||
  aws iam create-open-id-connect-provider --url "https://$ISSUER" \
    --client-id-list sts.amazonaws.com >/dev/null

echo "2/5 Permissions boundaries"
put_policy secagent-fetcher-boundary "$(fill fetcher-boundary)"
put_policy secagent-control-boundary "$(fill control-boundary)"

echo "3/5 Deployment roles"
put_policy secagent-plan "$(fill plan)"
put_policy secagent-deploy "$(fill deploy)"
put_role secagent-plan pull_request "" secagent-plan
# Both must hold: the job runs in the "production" environment, where GitHub waits for your
# approval, and it runs on main. A pull request or another branch fails the second test even
# if it edits the workflow.
put_role secagent-deploy environment:production \
  ",\"$ISSUER:ref\":\"refs/heads/main\"" secagent-plan secagent-deploy

echo "4/5 State bucket"
aws s3api head-bucket --bucket "$BUCKET" >/dev/null 2>&1 ||
  aws s3api create-bucket --bucket "$BUCKET" >/dev/null
aws s3api put-public-access-block --bucket "$BUCKET" --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-versioning --bucket "$BUCKET" --versioning-configuration Status=Enabled
aws s3api put-bucket-lifecycle-configuration --bucket "$BUCKET" --lifecycle-configuration \
  '{"Rules":[{"ID":"trim-old-state","Status":"Enabled","Filter":{},"NoncurrentVersionExpiration":{"NoncurrentDays":30}}]}' >/dev/null

echo "5/5 Your approval key and alert address"
KEY="$HOME/.secagent/approver.pem"
if [[ ! -f $KEY ]]; then
  mkdir -p "$HOME/.secagent" && chmod 700 "$HOME/.secagent"
  echo "Choose a passphrase. You will type it each time you approve a change."
  (umask 077 && openssl genpkey -algorithm ed25519 -aes-256-cbc -out "$KEY.new")
  mv "$KEY.new" "$KEY"
fi
echo "Enter the passphrase to read the public half of the key."
PUBLIC=$(openssl pkey -in "$KEY" -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n')
[[ $PUBLIC =~ ^[0-9a-f]{64}$ ]] || { echo "Could not read the approval key."; exit 1; }
aws ssm put-parameter --overwrite --type String --name /secagent/approver-public-key \
  --value "$PUBLIC" >/dev/null
if ! aws ssm get-parameter --name /secagent/alert-email >/dev/null 2>&1; then
  read -rp "Email for the one-cent cost alert: " EMAIL
  aws ssm put-parameter --type String --name /secagent/alert-email --value "$EMAIL" >/dev/null
fi

cat <<TEXT

Done. Two things left, both in GitHub under
https://github.com/syarlagadda-dev/Security-Agent/settings

  1. Environments > New environment > "production"
       Required reviewers: you. Untick "Allow administrators to bypass".
       Deployment branches: selected branches, "main".
  2. Secrets and variables > Actions > Variables > New repository variable
       AWS_ACCOUNT_ID = $ACCOUNT      (this switches deployments on, so do it second)

CloudShell deletes its home folder after 120 days without use. Download a backup of
  $KEY
from the Actions menu, or run this script again later to make a new key.
TEXT
