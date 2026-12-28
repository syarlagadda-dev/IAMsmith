#!/usr/bin/env bash
# Stop the deployment unless its plan is the one that was reviewed before the merge.
set -euo pipefail
cd "$(dirname "$0")/.."

NOW=$(cat build/fingerprint.txt)
if [[ $NOW == nothing ]]; then
  echo "There is nothing to change."
  exit 0
fi

REPO=repos/$GITHUB_REPOSITORY
if [[ $GITHUB_EVENT_NAME == workflow_dispatch ]]; then
  REVIEWED=$TYPED
else
  HEAD=$(gh api "$REPO/commits/$GITHUB_SHA/pulls" --jq 'map(select(.merged_at))[0].head.sha // empty')
  RUN=$([[ -z $HEAD ]] || gh api \
    "$REPO/actions/workflows/deploy.yml/runs?head_sha=$HEAD&event=pull_request&status=success" \
    --jq '.workflow_runs[0].id // empty')
  if [[ -n $RUN ]] && gh run download "$RUN" --repo "$GITHUB_REPOSITORY" --name reviewed --dir build/reviewed; then
    REVIEWED=$(cat build/reviewed/fingerprint.txt)
  else
    REVIEWED=""
  fi
fi

if [[ $NOW == "$REVIEWED" ]]; then
  echo "This is the plan that was reviewed."
  exit 0
fi
{
  echo "**Stopped, and nothing was changed.** This is not the plan that was reviewed before the merge."
  echo "Something changed in between, or there was no plan to review. Read the new one above. If it is"
  echo "right, choose Run workflow and enter its fingerprint: \`$NOW\`"
} >>"$GITHUB_STEP_SUMMARY"
echo "::error::This is not the plan that was reviewed. See the summary of this run."
exit 1
