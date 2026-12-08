"""Playbook 2 - revoke world-open security-group rules on sensitive ports.

Only the offending 0.0.0.0/0 and ::/0 ranges are revoked; every other rule in the
group (including public HTTP/HTTPS) is left untouched to limit business impact.
"""

from botocore.exceptions import ClientError

import common

logger = common.logger

SENSITIVE_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 445: "SMB", 1433: "MSSQL",
    1521: "Oracle", 2049: "NFS", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB",
}
WORLD_V4 = "0.0.0.0/0"
WORLD_V6 = "::/0"


def exposed_services(permission):
    """Names of sensitive services a rule covers; {'ALL TRAFFIC'} for protocol -1."""
    protocol = permission.get("IpProtocol")
    if protocol == "-1":
        return {"ALL TRAFFIC"}
    if protocol not in ("tcp", "udp"):
        return set()
    low, high = permission["FromPort"], permission["ToPort"]
    return {name for port, name in SENSITIVE_PORTS.items() if low <= port <= high}


def find_risky_permissions(permissions):
    """Return (rules_to_revoke, human_readable_findings) for ingress rules."""
    to_revoke, findings = [], []
    for permission in permissions:
        services = exposed_services(permission)
        v4 = [r for r in permission.get("IpRanges", []) if r.get("CidrIp") == WORLD_V4]
        v6 = [r for r in permission.get("Ipv6Ranges", [])
              if r.get("CidrIpv6") == WORLD_V6]
        if not services or not (v4 or v6):
            continue

        rule = {"IpProtocol": permission["IpProtocol"]}
        if permission["IpProtocol"] != "-1":
            rule["FromPort"] = permission["FromPort"]
            rule["ToPort"] = permission["ToPort"]
        if v4:
            rule["IpRanges"] = [{"CidrIp": WORLD_V4}]
        if v6:
            rule["Ipv6Ranges"] = [{"CidrIpv6": WORLD_V6}]
        to_revoke.append(rule)
        findings.append(
            f"{permission['IpProtocol']} {permission.get('FromPort', 'all')}-"
            f"{permission.get('ToPort', 'all')} open to the internet "
            f"({', '.join(sorted(services))})"
        )
    return to_revoke, findings


def _describe(group_id):
    groups = common.aws("ec2").describe_security_groups(GroupIds=[group_id])
    return groups["SecurityGroups"][0]


def lambda_handler(event, _context):
    if common.is_self_event(event):
        return {"status": "skipped"}

    detail = event["detail"]
    group_id = (detail.get("requestParameters") or {}).get("groupId")
    if not group_id:
        logger.warning("No groupId in event %s", detail.get("eventID"))
        return {"status": "ignored"}

    try:
        group = _describe(group_id)
    except ClientError as err:
        if err.response["Error"]["Code"] == "InvalidGroup.NotFound":
            return {"status": "group_not_found", "group": group_id}
        raise

    to_revoke, findings = find_risky_permissions(group["IpPermissions"])
    if not to_revoke:
        logger.info("Security group %s has no world-open sensitive rules", group_id)
        return {"status": "no_action", "group": group_id}

    header = [
        ("Playbook", "PB-2 open security group"),
        ("Security group", f"{group_id} ({group.get('GroupName')})"),
        ("VPC", group.get("VpcId")),
        ("Findings", "; ".join(findings)),
        *common.actor_fields(detail),
    ]

    if common.has_exempt_tag(group.get("Tags")):
        common.notify(f"[LOW] Exempt security group open: {group_id}",
                      [*header, ("Action", "none - group tagged ir-exempt=true")],
                      "LOW")
        return {"status": "exempt", "group": group_id}

    evidence = common.save_evidence("sg", group_id, {"event": detail, "before": group})
    evidence_note = evidence or "NOT SAVED - collect manually (runbook step A9)"

    if not common.remediation_enabled():
        common.notify(f"[HIGH] ALERT_ONLY: open security group {group_id}",
                      [*header, ("Action", "none - RemediationMode=ALERT_ONLY"),
                       ("Evidence", evidence_note)],
                      "HIGH")
        return {"status": "alert_only", "group": group_id}

    try:
        common.aws("ec2").revoke_security_group_ingress(
            GroupId=group_id, IpPermissions=to_revoke
        )
    except ClientError as err:
        if err.response["Error"]["Code"] != "InvalidPermission.NotFound":
            raise  # already revoked by someone else is fine; anything else is not
    remaining, _ = find_risky_permissions(_describe(group_id)["IpPermissions"])
    severity = "HIGH" if not remaining else "CRITICAL"
    outcome = ("Risky rules revoked and verified" if not remaining
               else "Risky rules STILL PRESENT - act manually (runbook RB-SG-001)")
    common.notify(f"[{severity}] Open security group contained: {group_id}",
                  [*header, ("Action", outcome), ("Evidence", evidence_note)],
                  severity)
    return {"status": "remediated" if not remaining else "unverified",
            "group": group_id}
