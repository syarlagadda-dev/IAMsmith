#!/usr/bin/env bash
# Make a Terraform plan, a summary of it for people, and its fingerprint. See src/iamsmith/review.py.
set -euo pipefail
cd "$(dirname "$0")/.."

terraform -chdir=infra init -input=false "$STATE"
terraform -chdir=infra plan -input=false -out=../build/plan.tfplan "$@"
terraform -chdir=infra show -json ../build/plan.tfplan >build/plan.json
uv run --locked iamsmith review build/plan.json
cat build/review.md >>"$GITHUB_STEP_SUMMARY"
rm build/plan.json # has the account number and the alert address in it
