#!/usr/bin/env bash
# Store the key of the page's GitHub App, run by you in AWS CloudShell (us-east-1).
#
#   bash Security-Agent/infra/connect-github.sh
#
# First upload the .pem file you got from GitHub: Actions > Upload file, at the top right of
# CloudShell. This puts it in Parameter Store, encrypted, and deletes the file. Only the page's
# server can read it there. To replace the key, make a new one on GitHub and run this again.
set -euo pipefail

export AWS_DEFAULT_REGION=us-east-1 AWS_PAGER=""
REPO=syarlagadda-dev/Security-Agent

# The App may push, so it could merge if main did not ask for an approval.
APPROVALS=$(curl -fsS "https://api.github.com/repos/$REPO/rules/branches/main" |
  python3 -c 'import json, sys
rules = [r["parameters"] for r in json.load(sys.stdin) if r["type"] == "pull_request"]
print(max((r["required_approving_review_count"] for r in rules), default=0))')
if [[ $APPROVALS -lt 1 ]]; then
  echo "The rule on main does not ask for an approval yet. Import infra/main-rule.json first." >&2
  exit 1
fi

read -rp "The App's client ID (starts with Iv): " CLIENT_ID
read -rp "Name of the .pem file you uploaded: " FILE
[[ -f $FILE ]] || FILE=$HOME/$FILE

VALUE=$(mktemp)
trap 'rm -f "$VALUE"' EXIT
CLIENT_ID=$CLIENT_ID python3 - "$FILE" >"$VALUE" <<'PY'
import json, os, sys

key = open(sys.argv[1]).read()
if "PRIVATE KEY" not in key:
    sys.exit("That file does not hold a private key.")
print(json.dumps({"client_id": os.environ["CLIENT_ID"].strip(), "private_key": key}))
PY
aws ssm put-parameter --name /secagent-github/app --type SecureString --overwrite \
  --value "file://$VALUE" >/dev/null
aws ssm add-tags-to-resource --resource-type Parameter --resource-id /secagent-github/app \
  --tags Key=Project,Value=Security-Agent-Project Key=Component,Value=setup
rm -f "$FILE"
echo "Stored, and the file is deleted. Build on the page now opens pull requests."
