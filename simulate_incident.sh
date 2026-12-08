#!/usr/bin/env bash
# Simulate the data-leak incident against the lab resources (sandbox accounts only).
# Usage: scripts/simulate_incident.sh [stack-name]
set -euo pipefail

STACK="${1:-cloud-ir-runbook}"
output() {
  aws cloudformation describe-stacks --stack-name "$STACK" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text
}
BUCKET="$(output LabBucketName)"
SG_ID="$(output LabSecurityGroupId)"
url="https://${BUCKET}.s3.amazonaws.com/customers.csv"
http_code() { curl -s -o /dev/null -w '%{http_code}' "$url"; }

echo "[1/4] Uploading a fake 'customer' file to $BUCKET"
printf 'id,name,email\n1,Test User,test@example.com\n' |
  aws s3 cp - "s3://${BUCKET}/customers.csv"

echo "[2/4] Simulating the leak: attaching a public-read bucket policy"
aws s3api put-bucket-policy --bucket "$BUCKET" --policy "{
  \"Version\": \"2012-10-17\",
  \"Statement\": [{\"Sid\": \"OopsPublicRead\", \"Effect\": \"Allow\",
    \"Principal\": \"*\", \"Action\": \"s3:GetObject\",
    \"Resource\": \"arn:aws:s3:::${BUCKET}/*\"}]}"
echo "      anonymous HTTP status right after the leak: $(http_code)  (expect 200)"

echo "[3/4] Re-opening SSH to the world on $SG_ID"
aws ec2 authorize-security-group-ingress --group-id "$SG_ID" \
  --protocol tcp --port 22 --cidr 0.0.0.0/0 || echo "      (rule already present)"

echo "[4/4] Waiting 60 s for detection and containment..."
sleep 60
echo "      anonymous HTTP status after containment:   $(http_code)  (expect 403)"
aws s3api get-public-access-block --bucket "$BUCKET"
aws ec2 describe-security-groups --group-ids "$SG_ID" \
  --query 'SecurityGroups[0].IpPermissions[].IpRanges[].CidrIp'
echo "Check your inbox: expect alert + 'contained' e-mails for the bucket and the group."
