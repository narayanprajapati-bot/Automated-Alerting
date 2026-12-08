#!/usr/bin/env bash
# Package the Lambda code and deploy the stack.
# Usage: scripts/deploy.sh <artifact-bucket> <alert-email> [vpc-id] [stack-name]
set -euo pipefail

ARTIFACT_BUCKET="${1:?Usage: $0 <artifact-bucket> <alert-email> [vpc-id] [stack]}"
ALERT_EMAIL="${2:?Usage: $0 <artifact-bucket> <alert-email> [vpc-id] [stack]}"
VPC_ID="${3:-}"
STACK="${4:-cloud-ir-runbook}"

python3 -m unittest discover -s tests            # never deploy failing code
python3 scripts/check_template.py template.yaml

aws cloudformation package \
  --template-file template.yaml \
  --s3-bucket "$ARTIFACT_BUCKET" \
  --output-template-file packaged.yaml

aws cloudformation deploy \
  --template-file packaged.yaml \
  --stack-name "$STACK" \
  --capabilities CAPABILITY_IAM \
  --parameter-overrides "AlertEmail=$ALERT_EMAIL" "VpcId=$VPC_ID"

echo "Deployed. Confirm the SNS subscription e-mail sent to $ALERT_EMAIL."
