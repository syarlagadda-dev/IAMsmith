#!/usr/bin/env bash
# Build the Lambda bundle: our package plus the arm64 cryptography wheel. boto3 is in the runtime.
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf build/lambda
mkdir -p build/lambda
uv pip install --quiet --target build/lambda --python-version 3.13 \
  --python-platform aarch64-manylinux_2_28 --only-binary :all: "cryptography>=45"
cp -R src/secagent build/lambda/
rm -rf build/lambda/bin build/lambda/secagent/__pycache__
# Not needed in Lambda, and they import development-only packages.
rm -f build/lambda/secagent/{sim,evals,demo,prove,cli,scenario}.py
