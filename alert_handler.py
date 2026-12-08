"""Alert handler: turns suspicious CloudTrail API calls into SNS notifications.

Triggered by EventBridge. The list of API names matched by the rule in
template.yaml must equal SEVERITY_BY_EVENT (enforced by tests/test_playbooks.py).
"""

import common

logger = common.logger

SEVERITY_BY_EVENT = {
    # Defence evasion: someone is blinding the audit trail.
    "StopLogging": "CRITICAL",
    "DeleteTrail": "CRITICAL",
    "UpdateTrail": "HIGH",
    "PutEventSelectors": "HIGH",
    # Data exposure.
    "PutBucketPolicy": "HIGH",
    "PutBucketAcl": "HIGH",
    "DeleteBucketPublicAccessBlock": "HIGH",
    "PutBucketPublicAccessBlock": "MEDIUM",
    "DeleteBucketPolicy": "MEDIUM",
    # Network exposure.
    "AuthorizeSecurityGroupIngress": "HIGH",
    "ModifySecurityGroupRules": "MEDIUM",
    # Identity abuse / persistence.
    "AttachUserPolicy": "HIGH",
    "PutUserPolicy": "HIGH",
    "CreateAccessKey": "MEDIUM",
    "CreateUser": "MEDIUM",
}

TARGET_KEYS = ("bucketName", "groupId", "userName", "trailName", "name")


def classify(detail):
    """Root-account activity is always critical; otherwise use the lookup table."""
    if detail.get("userIdentity", {}).get("type") == "Root":
        return "CRITICAL"
    return SEVERITY_BY_EVENT.get(detail.get("eventName"), "LOW")


def target_of(detail):
    """Best-effort description of the resource the API call acted on."""
    params = detail.get("requestParameters") or {}
    for key in TARGET_KEYS:
        if params.get(key):
            return f"{key}={params[key]}"
    return "not available"


def lambda_handler(event, _context):
    if common.is_self_event(event):
        logger.info("Ignoring event produced by a playbook role")
        return {"status": "skipped"}

    detail = event["detail"]
    severity = classify(detail)
    error = detail.get("errorCode")
    outcome = f"FAILED ({error})" if error else "SUCCEEDED"

    fields = [
        ("Severity", severity),
        ("API call", f"{detail.get('eventSource')} / {detail.get('eventName')}"),
        ("Outcome", outcome),
        ("Target", target_of(detail)),
        ("Region", detail.get("awsRegion", "unknown")),
        *common.actor_fields(detail),
        ("Next step", "Open runbook RB-S3-001 / RB-SG-001 and acknowledge."),
    ]
    common.notify(
        f"[{severity}] Suspicious AWS API call: {detail.get('eventName')}",
        fields,
        severity,
    )
    return {"status": "alerted", "severity": severity}
