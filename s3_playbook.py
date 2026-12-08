"""Playbook 1 - contain a publicly exposed S3 bucket.

Containment is deliberately non-destructive: instead of deleting the offending
policy or ACL (which would destroy evidence) the playbook switches on all four
S3 Block Public Access settings, which neutralise public policies and ACLs
immediately and can be reverted by an authorised human if it was a false positive.
"""

from botocore.exceptions import ClientError

import common

logger = common.logger

BLOCK_ALL = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}
PUBLIC_GROUPS = (
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
)


def _get_or_none(call, missing_codes, **kwargs):
    """Call an S3 API; return None when it fails with an expected 'not set' code."""
    try:
        return call(**kwargs)
    except ClientError as err:
        if err.response["Error"]["Code"] in missing_codes:
            return None
        raise


def assess_bucket(bucket):
    """Collect everything needed to decide whether (and why) a bucket is exposed."""
    s3 = common.aws("s3")
    status = _get_or_none(
        s3.get_bucket_policy_status, {"NoSuchBucketPolicy"}, Bucket=bucket
    )
    policy = _get_or_none(s3.get_bucket_policy, {"NoSuchBucketPolicy"}, Bucket=bucket)
    block = _get_or_none(
        s3.get_public_access_block,
        {"NoSuchPublicAccessBlockConfiguration"},
        Bucket=bucket,
    )
    tags = _get_or_none(s3.get_bucket_tagging, {"NoSuchTagSet"}, Bucket=bucket)
    grants = s3.get_bucket_acl(Bucket=bucket)["Grants"]

    policy_public = bool(status and status["PolicyStatus"]["IsPublic"])
    acl_public = any(g.get("Grantee", {}).get("URI") in PUBLIC_GROUPS for g in grants)
    settings = block["PublicAccessBlockConfiguration"] if block else {}
    fully_blocked = all(settings.get(name) for name in BLOCK_ALL)

    return {
        "bucket": bucket,
        "policy_public": policy_public,
        "acl_public": acl_public,
        "public_access_block": settings,
        "fully_blocked": fully_blocked,
        "exposed": (policy_public or acl_public) and not fully_blocked,
        "tags": tags["TagSet"] if tags else [],
        "policy_document": policy["Policy"] if policy else None,
        "acl_grants": grants,
    }


def lambda_handler(event, _context):
    if common.is_self_event(event):
        return {"status": "skipped"}

    detail = event["detail"]
    bucket = (detail.get("requestParameters") or {}).get("bucketName")
    if not bucket:
        logger.warning("No bucket name in event %s", detail.get("eventID"))
        return {"status": "ignored"}

    try:
        state = assess_bucket(bucket)
    except ClientError as err:
        if err.response["Error"]["Code"] == "NoSuchBucket":
            return {"status": "bucket_not_found", "bucket": bucket}
        raise

    if not state["exposed"]:
        logger.info("Bucket %s is not publicly exposed - no action", bucket)
        return {"status": "no_action", "bucket": bucket}

    reasons = [
        name
        for name, flag in (("public policy", state["policy_public"]),
                           ("public ACL", state["acl_public"]))
        if flag
    ]
    header = [
        ("Playbook", "PB-1 S3 public exposure"),
        ("Bucket", bucket),
        ("Exposed via", ", ".join(reasons)),
        *common.actor_fields(detail),
    ]

    if common.has_exempt_tag(state["tags"]):
        common.notify(f"[LOW] Exempt bucket left public: {bucket}",
                      [*header, ("Action", "none - bucket tagged ir-exempt=true")],
                      "LOW")
        return {"status": "exempt", "bucket": bucket}

    evidence = common.save_evidence("s3", bucket, {"event": detail, "before": state})
    evidence_note = evidence or "NOT SAVED - collect manually (runbook step A9)"

    if not common.remediation_enabled():
        common.notify(f"[HIGH] ALERT_ONLY: public bucket {bucket}",
                      [*header, ("Action", "none - RemediationMode=ALERT_ONLY"),
                       ("Evidence", evidence_note)],
                      "HIGH")
        return {"status": "alert_only", "bucket": bucket}

    common.aws("s3").put_public_access_block(
        Bucket=bucket, PublicAccessBlockConfiguration=BLOCK_ALL
    )
    verified = assess_bucket(bucket)["fully_blocked"]
    severity = "HIGH" if verified else "CRITICAL"
    outcome = ("Block Public Access enabled and verified" if verified
               else "Block Public Access NOT confirmed - act manually (runbook C2)")
    common.notify(f"[{severity}] Public bucket contained: {bucket}",
                  [*header, ("Action", outcome), ("Evidence", evidence_note),
                   ("Next step", "Run analysis steps A4-A7 in RB-S3-001.")],
                  severity)
    return {"status": "remediated" if verified else "unverified", "bucket": bucket}
