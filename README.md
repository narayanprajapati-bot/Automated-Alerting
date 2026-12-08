# Cloud Security Incident Response Runbook with Automated Alerting

AWS CloudFormation + Lambda lab: detects suspicious API calls, alerts through an
encrypted SNS topic, and automatically contains public S3 buckets and world-open
security groups. Full documentation: the project report (PDF / Word).

## Quick start (sandbox AWS account only - the lab resources are vulnerable on purpose)
    python3 -m unittest discover -s tests          # 35 offline tests
    python3 scripts/check_template.py              # static template check
    scripts/deploy.sh <artifact-bucket> <alert-email> <vpc-id>
    scripts/simulate_incident.sh                   # leak simulation
    scripts/cleanup.sh [stack] [--purge-evidence]

Layout: template.yaml, src/ (Lambda code), tests/, scripts/, diagrams/.
