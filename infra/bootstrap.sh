#!/usr/bin/env bash
# One-time setup, run by you in a terminal that is signed in to AWS. Safe to
# run again. The README says how to sign in.
#
#   git clone https://github.com/syarlagadda-dev/IAMsmith.git
#   bash IAMsmith/infra/bootstrap.sh
#
# It creates, all named iamsmith-*:
#   - trust between AWS and GitHub Actions, so no access key is ever stored
#   - a read-only "plan" role for pull requests, and a "deploy" role for main,
#     both usable only by this one repository
#   - one "may read this table" policy per table, and permissions boundaries that cap everything
#     the deploy role can build. Nothing in the project can edit these.
#   - a private bucket for Terraform's state
# Everything is tagged Project=Security-Agent-Project.
#
# Your account on the page comes later, with add-user.sh. Nothing in the project can create one.
#
# Re-run it after changing catalog.json: the limits change only here.
set -euo pipefail

REGION=us-east-1
# GitHub puts the owner and repository ids in the token for repositories created after
# 15 July 2026. A deleted and re-created repository of the same name would not match.
REPO="repo:syarlagadda-dev@226735324/IAMsmith@1512779418"
ISSUER=token.actions.githubusercontent.com

cd "$(dirname "$0")/bootstrap"
HERE=$(dirname "$PWD")
export AWS_DEFAULT_REGION=$REGION AWS_PAGER=""
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
BUCKET="iamsmith-tfstate-$ACCOUNT"
TAG=(Key=Project,Value=Security-Agent-Project Key=Component,Value=setup) # the same tag as in main.tf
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
    aws iam create-policy --policy-name "$1" --policy-document "$2" --tags "${TAG[@]}" >/dev/null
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
    aws iam create-role --role-name "$1" --assume-role-policy-document "file://$WORK/trust.json" \
      --tags "${TAG[@]}" >/dev/null
  fi
  for policy in "${@:4}"; do
    aws iam attach-role-policy --role-name "$name" --policy-arn "arn:aws:iam::$ACCOUNT:policy/$policy"
  done
}

echo "1/5 Trusting GitHub Actions"
aws iam get-open-id-connect-provider \
  --open-id-connect-provider-arn "arn:aws:iam::$ACCOUNT:oidc-provider/$ISSUER" >/dev/null 2>&1 ||
  aws iam create-open-id-connect-provider --url "https://$ISSUER" \
    --client-id-list sts.amazonaws.com --tags "${TAG[@]}" >/dev/null

echo "2/5 Policies and permissions boundaries"
for file in *.json; do
  put_policy "${file%.json}" "$(fill "${file%.json}")"
done

echo "3/5 Deployment roles"
put_role iamsmith-plan pull_request "" iamsmith-plan
# Both must hold: the job runs in the "production" environment, and it runs on main. Nothing reaches
# main without a merged pull request. A pull request or another branch fails the second test even
# if it edits the workflow.
put_role iamsmith-deploy environment:production \
  ",\"$ISSUER:ref\":\"refs/heads/main\"" iamsmith-plan iamsmith-deploy iamsmith-deploy-page

# AgentCore keeps its agents' identities under this role of its own. Made here, once per account, so
# that the pipeline needs no right to create roles outside the project.
aws iam get-role --role-name AWSServiceRoleForBedrockAgentCoreRuntimeIdentity >/dev/null 2>&1 ||
  aws iam create-service-linked-role \
    --aws-service-name runtime-identity.bedrock-agentcore.amazonaws.com >/dev/null

echo "4/5 State bucket"
aws s3api head-bucket --bucket "$BUCKET" >/dev/null 2>&1 ||
  aws s3api create-bucket --bucket "$BUCKET" >/dev/null
aws s3api put-public-access-block --bucket "$BUCKET" --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-versioning --bucket "$BUCKET" --versioning-configuration Status=Enabled
aws s3api put-bucket-tagging --bucket "$BUCKET" --tagging "TagSet=[{Key=Project,Value=Security-Agent-Project},{Key=Component,Value=setup}]"
aws s3api put-bucket-lifecycle-configuration --bucket "$BUCKET" --lifecycle-configuration \
  '{"Rules":[{"ID":"trim-old-state","Status":"Enabled","Filter":{},"NoncurrentVersionExpiration":{"NoncurrentDays":30}}]}' >/dev/null

echo "5/5 Alert address"
if ! aws ssm get-parameter --name /iamsmith/alert-email >/dev/null 2>&1; then
  read -rp "Email for alerts (new findings, and costs over 25 cents): " EMAIL
  aws ssm put-parameter --type String --name /iamsmith/alert-email --value "$EMAIL" \
    --tags "${TAG[@]}" >/dev/null
fi

cat <<TEXT

Done. Next, three settings in GitHub under
https://github.com/syarlagadda-dev/IAMsmith/settings

  1. Environments > "production" (create it if it is not there)
       Required reviewers: none, because merging a pull request is the approval.
       Deployment branches: selected branches, "main".
  2. Secrets and variables > Actions > Secrets > New repository secret
       AWS_ACCOUNT_ID = $ACCOUNT      (hides the number in the public logs)
  3. The same place > Variables > New repository variable
       AWS_ACCOUNT_ID = $ACCOUNT      (this switches deployments on, so do it last)

The next pull request then shows a real plan, and merging it deploys. After that, come back here:

  bash $HERE/add-user.sh         invites you to the page
  bash $HERE/connect-github.sh   lets the page open pull requests
TEXT
