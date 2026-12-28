#!/usr/bin/env bash
# Build two bundles for arm64: one for the Lambdas, where boto3 is built in, and one for the agent
# on AgentCore, where it is not.
set -euo pipefail
cd "$(dirname "$0")/.."

# The versions in uv.lock, so that the same commit always gives the same bundles. Otherwise the plan
# after a merge could differ from the one that was reviewed.
mkdir -p build
uv export --quiet --locked --all-groups --all-extras --no-hashes --no-emit-project >build/versions.txt

bundle() { # folder, packages
  rm -rf "build/$1"
  mkdir -p "build/$1"
  uv pip install --quiet --target "build/$1" --python-version 3.13 \
    --python-platform aarch64-manylinux2014 --only-binary :all: \
    --constraint build/versions.txt "${@:2}"
  cp -R src/iamsmith "build/$1/"
  rm -rf "build/$1/bin" "build/$1/.lock"
  find "build/$1" -name __pycache__ -prune -exec rm -rf {} +
  # Not needed in AWS, and they import development-only packages.
  rm -f "build/$1"/iamsmith/{sim,evals,demo,prove,cli,local}.py
}

bundle lambda "cryptography>=45"
bundle agent "cryptography>=45" "boto3>=1.45"
printf 'from iamsmith.runtime import main\n\nmain()\n' >build/agent/main.py
