#!/usr/bin/env bash
# Remove the lab. The evidence bucket is retained unless --purge-evidence is given.
# Usage: scripts/cleanup.sh [stack-name] [--purge-evidence]
set -euo pipefail

STACK="${1:-cloud-ir-runbook}"
PURGE="${2:-}"
output() {
  aws cloudformation describe-stacks --stack-name "$STACK" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text
}

empty_versioned_bucket() {
  local bucket="$1" kind key version
  for kind in Versions DeleteMarkers; do
    aws s3api list-object-versions --bucket "$bucket" \
      --query "${kind}[].[Key,VersionId]" --output text |
    while read -r key version; do
      [[ -z "$key" || "$key" == "None" ]] && continue
      aws s3api delete-object --bucket "$bucket" --key "$key" \
        --version-id "$version" > /dev/null
    done
  done
}

EVIDENCE="$(output EvidenceBucketName)"
LAB="$(output LabBucketName 2>/dev/null || true)"
[[ -n "$LAB" && "$LAB" != "None" ]] && empty_versioned_bucket "$LAB"

aws cloudformation delete-stack --stack-name "$STACK"
aws cloudformation wait stack-delete-complete --stack-name "$STACK"

if [[ "$PURGE" == "--purge-evidence" ]]; then
  empty_versioned_bucket "$EVIDENCE"
  aws s3api delete-bucket --bucket "$EVIDENCE"
else
  echo "Evidence bucket retained: $EVIDENCE (re-run with --purge-evidence to delete)"
fi
