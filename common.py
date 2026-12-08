"""Shared helpers for the incident-response Lambda functions.

Every function in this project (alert handler and both remediation playbooks)
imports this module so that notification, evidence handling and exemption logic
exist in exactly one place.
"""

import json
import logging
import os
from datetime import datetime, timezone
from functools import lru_cache

import boto3

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

EXEMPT_TAG_KEY = "ir-exempt"
EXEMPT_TAG_VALUE = "true"


@lru_cache(maxsize=None)
def aws(service):
    """Return a boto3 client, cached so warm invocations reuse the connection."""
    return boto3.client(service)


def remediation_enabled():
    """True when the stack is deployed with RemediationMode=AUTO_REMEDIATE."""
    return os.environ.get("REMEDIATION_MODE", "AUTO_REMEDIATE") == "AUTO_REMEDIATE"


def is_self_event(event):
    """Return True if a playbook role caused this event (prevents feedback loops)."""
    own_roles = {r for r in os.environ.get("PLAYBOOK_ROLE_NAMES", "").split(",") if r}
    identity = event.get("detail", {}).get("userIdentity", {})
    issuer = identity.get("sessionContext", {}).get("sessionIssuer", {})
    return issuer.get("userName") in own_roles


def describe_actor(detail):
    """Extract the 'who / where / when' of a CloudTrail record for reports."""
    identity = detail.get("userIdentity", {})
    return {
        "principal": identity.get("arn") or identity.get("principalId", "unknown"),
        "identity_type": identity.get("type", "unknown"),
        "source_ip": detail.get("sourceIPAddress", "unknown"),
        "user_agent": detail.get("userAgent", "unknown"),
        "region": detail.get("awsRegion", "unknown"),
        "event_name": detail.get("eventName", "unknown"),
        "event_id": detail.get("eventID", "unknown"),
        "event_time": detail.get("eventTime", "unknown"),
    }


def has_exempt_tag(tags):
    """True if a resource carries the approved exemption tag (ir-exempt=true)."""
    return any(
        tag.get("Key") == EXEMPT_TAG_KEY
        and str(tag.get("Value", "")).lower() == EXEMPT_TAG_VALUE
        for tag in tags or []
    )


def save_evidence(category, resource_id, payload):
    """Write a JSON snapshot to the evidence bucket; return its S3 URI or None.

    A failed snapshot is logged but never blocks containment: stopping a leak
    always has priority over preserving the 'before' state.
    """
    bucket = os.environ["EVIDENCE_BUCKET"]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    key = f"evidence/{category}/{resource_id}/{stamp}.json"
    try:
        aws("s3").put_object(
            Bucket=bucket,
            Key=key,
            Body=json.dumps(payload, indent=2, default=str).encode("utf-8"),
            ServerSideEncryption="AES256",
            ContentType="application/json",
        )
    except Exception:  # noqa: BLE001 - see docstring; must not block containment
        logger.exception("Could not write evidence snapshot")
        return None
    return f"s3://{bucket}/{key}"


def notify(subject, fields, severity):
    """Publish a plain-text report to the incident SNS topic.

    `fields` is an ordered list of (label, value) pairs rendered one per line.
    """
    body = "\n".join(f"{label:<14}: {value}" for label, value in fields)
    aws("sns").publish(
        TopicArn=os.environ["TOPIC_ARN"],
        Subject=subject[:100],
        Message=body,
        MessageAttributes={
            "severity": {"DataType": "String", "StringValue": severity}
        },
    )
    logger.info("Notification sent: %s", subject)


def actor_fields(detail):
    """Standard (label, value) rows describing who triggered an event."""
    actor = describe_actor(detail)
    return [
        ("Actor", actor["principal"]),
        ("Identity type", actor["identity_type"]),
        ("Source IP", actor["source_ip"]),
        ("User agent", actor["user_agent"]),
        ("Event time", actor["event_time"]),
        ("CloudTrail ID", actor["event_id"]),
    ]
