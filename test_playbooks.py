"""Offline unit tests for the incident-response Lambda functions.

Run with:  python -m unittest discover -s tests -v
boto3 is replaced by in-memory fakes, so no AWS account or network is needed.
"""

import os
import sys
import types
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

# --------------------------------------------------------------- test doubles
try:
    from botocore.exceptions import ClientError
except ImportError:  # botocore is only present in the Lambda runtime / dev installs
    class ClientError(Exception):
        def __init__(self, response, operation_name):
            super().__init__(f"{operation_name}: {response['Error']['Code']}")
            self.response = response

    botocore = types.ModuleType("botocore")
    exceptions = types.ModuleType("botocore.exceptions")
    exceptions.ClientError = ClientError
    sys.modules.update({"botocore": botocore, "botocore.exceptions": exceptions})

FAKES = {}
boto3_stub = types.ModuleType("boto3")
boto3_stub.client = lambda service, **_: FAKES[service]
sys.modules.setdefault("boto3", boto3_stub)

import alert_handler  # noqa: E402
import common  # noqa: E402
import s3_playbook  # noqa: E402
import sg_playbook  # noqa: E402


def error(code, operation="Op"):
    return ClientError({"Error": {"Code": code, "Message": code}}, operation)


class FakeSNS:
    def __init__(self):
        self.published = []

    def publish(self, **kwargs):
        self.published.append(kwargs)


class FakeS3:
    def __init__(self, bucket="demo", policy_public=False, acl_public=False,
                 block=None, tags=None, exists=True):
        self.bucket, self.exists = bucket, exists
        self.policy_public, self.acl_public = policy_public, acl_public
        self.block, self.tags = block, tags
        self.objects, self.put_block_calls = [], []

    def _check(self):
        if not self.exists:
            raise error("NoSuchBucket")

    def get_bucket_policy_status(self, Bucket):
        self._check()
        if not self.policy_public:
            raise error("NoSuchBucketPolicy")
        return {"PolicyStatus": {"IsPublic": True}}

    def get_bucket_policy(self, Bucket):
        if not self.policy_public:
            raise error("NoSuchBucketPolicy")
        return {"Policy": '{"Statement": []}'}

    def get_public_access_block(self, Bucket):
        if self.block is None:
            raise error("NoSuchPublicAccessBlockConfiguration")
        return {"PublicAccessBlockConfiguration": self.block}

    def get_bucket_tagging(self, Bucket):
        if self.tags is None:
            raise error("NoSuchTagSet")
        return {"TagSet": self.tags}

    def get_bucket_acl(self, Bucket):
        grants = []
        if self.acl_public:
            grants.append({"Grantee": {"URI": s3_playbook.PUBLIC_GROUPS[0]}})
        return {"Grants": grants}

    def put_public_access_block(self, Bucket, PublicAccessBlockConfiguration):
        self.put_block_calls.append(PublicAccessBlockConfiguration)
        self.block = dict(PublicAccessBlockConfiguration)

    def put_object(self, **kwargs):
        self.objects.append(kwargs)


class FakeEC2:
    def __init__(self, permissions, tags=None, exists=True):
        self.permissions, self.tags, self.exists = permissions, tags, exists
        self.revoked = []

    def describe_security_groups(self, GroupIds):
        if not self.exists:
            raise error("InvalidGroup.NotFound")
        return {"SecurityGroups": [{"GroupId": GroupIds[0], "GroupName": "lab",
                                    "VpcId": "vpc-1", "Tags": self.tags or [],
                                    "IpPermissions": self.permissions}]}

    def revoke_security_group_ingress(self, GroupId, IpPermissions):
        self.revoked.extend(IpPermissions)
        self.permissions = [p for p in self.permissions
                            if not any(p.get("FromPort") == r.get("FromPort")
                                       and p["IpProtocol"] == r["IpProtocol"]
                                       for r in IpPermissions)]


def tcp(port, cidr="0.0.0.0/0", v6=None, high=None):
    rule = {"IpProtocol": "tcp", "FromPort": port, "ToPort": high or port,
            "IpRanges": [{"CidrIp": cidr}], "Ipv6Ranges": []}
    if v6:
        rule["Ipv6Ranges"] = [{"CidrIpv6": v6}]
    return rule


def api_event(name, params, source="s3.amazonaws.com", issuer=None):
    identity = {"type": "IAMUser", "arn": "arn:aws:iam::123456789012:user/dev"}
    if issuer:
        identity["sessionContext"] = {"sessionIssuer": {"userName": issuer}}
    return {"detail": {"eventName": name, "eventSource": source, "eventID": "e-1",
                       "eventTime": "2026-12-04T10:00:00Z", "awsRegion": "us-east-1",
                       "sourceIPAddress": "203.0.113.9", "userAgent": "aws-cli/2",
                       "userIdentity": identity, "requestParameters": params}}


class BaseCase(unittest.TestCase):
    def setUp(self):
        common.aws.cache_clear()
        FAKES.clear()
        FAKES["sns"] = self.sns = FakeSNS()
        self.s3 = FAKES["s3"] = FakeS3()
        os.environ.update({"TOPIC_ARN": "arn:aws:sns:us-east-1:1:t",
                           "EVIDENCE_BUCKET": "evidence-bucket",
                           "REMEDIATION_MODE": "AUTO_REMEDIATE",
                           "PLAYBOOK_ROLE_NAMES": "s3-role,sg-role"})

    def subjects(self):
        return [m["Subject"] for m in self.sns.published]


class SecurityGroupLogic(unittest.TestCase):
    def risky(self, perms):
        return sg_playbook.find_risky_permissions(perms)[0]

    def test_world_open_ssh_is_flagged(self):
        self.assertEqual(len(self.risky([tcp(22)])), 1)

    def test_public_https_is_allowed(self):
        self.assertEqual(self.risky([tcp(443), tcp(80)]), [])

    def test_private_cidr_on_ssh_is_allowed(self):
        self.assertEqual(self.risky([tcp(22, cidr="10.0.0.0/8")]), [])

    def test_full_port_range_is_flagged(self):
        self.assertEqual(len(self.risky([tcp(0, high=65535)])), 1)

    def test_all_traffic_rule_is_flagged_without_ports(self):
        rule = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        revoke = self.risky([rule])
        self.assertEqual(revoke, [{"IpProtocol": "-1",
                                   "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])

    def test_ipv6_world_range_is_flagged(self):
        self.assertEqual(len(self.risky([tcp(3389, cidr="10.0.0.0/8", v6="::/0")])), 1)

    def test_only_offending_ranges_are_revoked(self):
        rule = tcp(22)
        rule["IpRanges"].append({"CidrIp": "10.0.0.0/8"})
        revoke = self.risky([rule])[0]
        self.assertEqual(revoke["IpRanges"], [{"CidrIp": "0.0.0.0/0"}])

    def test_icmp_is_ignored(self):
        rule = {"IpProtocol": "icmp", "FromPort": -1, "ToPort": -1,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        self.assertEqual(self.risky([rule]), [])


class SecurityGroupPlaybook(BaseCase):
    event = api_event("AuthorizeSecurityGroupIngress", {"groupId": "sg-1"},
                      "ec2.amazonaws.com")

    def test_revokes_risky_rules_and_keeps_others(self):
        FAKES["ec2"] = ec2 = FakeEC2([tcp(22), tcp(443)])
        result = sg_playbook.lambda_handler(self.event, None)
        self.assertEqual(result["status"], "remediated")
        self.assertEqual([r["FromPort"] for r in ec2.revoked], [22])
        self.assertEqual(len(ec2.permissions), 1)
        self.assertEqual(len(self.s3.objects), 1)  # evidence saved first
        self.assertTrue(self.subjects()[0].startswith("[HIGH] Open security group"))

    def test_alert_only_mode_changes_nothing(self):
        os.environ["REMEDIATION_MODE"] = "ALERT_ONLY"
        FAKES["ec2"] = ec2 = FakeEC2([tcp(22)])
        self.assertEqual(sg_playbook.lambda_handler(self.event, None)["status"],
                         "alert_only")
        self.assertEqual(ec2.revoked, [])

    def test_exempt_group_is_left_alone(self):
        FAKES["ec2"] = ec2 = FakeEC2([tcp(22)],
                                     tags=[{"Key": "ir-exempt", "Value": "true"}])
        self.assertEqual(sg_playbook.lambda_handler(self.event, None)["status"],
                         "exempt")
        self.assertEqual(ec2.revoked, [])

    def test_safe_group_needs_no_action(self):
        FAKES["ec2"] = FakeEC2([tcp(443)])
        self.assertEqual(sg_playbook.lambda_handler(self.event, None)["status"],
                         "no_action")
        self.assertEqual(self.sns.published, [])

    def test_missing_group_is_handled(self):
        FAKES["ec2"] = FakeEC2([], exists=False)
        self.assertEqual(sg_playbook.lambda_handler(self.event, None)["status"],
                         "group_not_found")

    def test_own_role_event_is_skipped(self):
        FAKES["ec2"] = FakeEC2([tcp(22)])
        event = api_event("AuthorizeSecurityGroupIngress", {"groupId": "sg-1"},
                          "ec2.amazonaws.com", issuer="sg-role")
        self.assertEqual(sg_playbook.lambda_handler(event, None)["status"], "skipped")


class S3Playbook(BaseCase):
    event = api_event("PutBucketPolicy", {"bucketName": "demo"})

    def test_public_policy_is_contained_with_evidence(self):
        self.s3.policy_public = True
        result = s3_playbook.lambda_handler(self.event, None)
        self.assertEqual(result["status"], "remediated")
        self.assertEqual(self.s3.put_block_calls, [s3_playbook.BLOCK_ALL])
        self.assertTrue(self.s3.objects[0]["Key"].startswith("evidence/s3/demo/"))
        self.assertIn("contained", self.subjects()[0])

    def test_public_acl_is_contained(self):
        self.s3.acl_public = True
        self.assertEqual(s3_playbook.lambda_handler(self.event, None)["status"],
                         "remediated")

    def test_bucket_with_full_block_needs_no_action(self):
        self.s3.policy_public = True
        self.s3.block = dict(s3_playbook.BLOCK_ALL)
        self.assertEqual(s3_playbook.lambda_handler(self.event, None)["status"],
                         "no_action")
        self.assertEqual(self.s3.put_block_calls, [])

    def test_private_bucket_needs_no_action(self):
        self.assertEqual(s3_playbook.lambda_handler(self.event, None)["status"],
                         "no_action")

    def test_alert_only_mode_changes_nothing(self):
        os.environ["REMEDIATION_MODE"] = "ALERT_ONLY"
        self.s3.policy_public = True
        self.assertEqual(s3_playbook.lambda_handler(self.event, None)["status"],
                         "alert_only")
        self.assertEqual(self.s3.put_block_calls, [])

    def test_exempt_bucket_is_left_alone(self):
        self.s3.policy_public = True
        self.s3.tags = [{"Key": "ir-exempt", "Value": "TRUE"}]
        self.assertEqual(s3_playbook.lambda_handler(self.event, None)["status"],
                         "exempt")
        self.assertEqual(self.s3.put_block_calls, [])

    def test_missing_bucket_is_handled(self):
        self.s3.exists = False
        self.assertEqual(s3_playbook.lambda_handler(self.event, None)["status"],
                         "bucket_not_found")

    def test_unverified_block_escalates_to_critical(self):
        self.s3.policy_public = True
        self.s3.put_public_access_block = lambda **kw: None  # silently ineffective
        result = s3_playbook.lambda_handler(self.event, None)
        self.assertEqual(result["status"], "unverified")
        self.assertTrue(self.subjects()[0].startswith("[CRITICAL]"))

    def test_evidence_failure_does_not_block_containment(self):
        self.s3.policy_public = True

        def boom(**kwargs):
            raise error("AccessDenied")
        self.s3.put_object = boom
        self.assertEqual(s3_playbook.lambda_handler(self.event, None)["status"],
                         "remediated")
        self.assertIn("NOT SAVED", self.sns.published[0]["Message"])

    def test_own_role_event_is_skipped(self):
        self.s3.policy_public = True
        event = api_event("PutBucketPublicAccessBlock", {"bucketName": "demo"},
                          issuer="s3-role")
        self.assertEqual(s3_playbook.lambda_handler(event, None)["status"], "skipped")

    def test_unexpected_api_error_propagates_for_retry_and_alarm(self):
        def denied(**kwargs):
            raise error("AccessDenied")
        self.s3.get_bucket_acl = denied
        with self.assertRaises(ClientError):
            s3_playbook.lambda_handler(self.event, None)


class AlertHandler(BaseCase):
    def test_root_activity_is_critical(self):
        event = api_event("ConsoleLogin", {})
        event["detail"]["userIdentity"] = {"type": "Root"}
        result = alert_handler.lambda_handler(event, None)
        self.assertEqual(result["severity"], "CRITICAL")

    def test_stop_logging_is_critical_and_report_is_complete(self):
        event = api_event("StopLogging", {"name": "trail"}, "cloudtrail.amazonaws.com")
        alert_handler.lambda_handler(event, None)
        message = self.sns.published[0]["Message"]
        for text in ("CRITICAL", "StopLogging", "203.0.113.9", "name=trail",
                     "arn:aws:iam::123456789012:user/dev"):
            self.assertIn(text, message)

    def test_failed_call_is_reported_as_failed(self):
        event = api_event("PutBucketPolicy", {"bucketName": "demo"})
        event["detail"]["errorCode"] = "AccessDenied"
        alert_handler.lambda_handler(event, None)
        self.assertIn("FAILED (AccessDenied)", self.sns.published[0]["Message"])

    def test_unknown_api_defaults_to_low(self):
        self.assertEqual(alert_handler.classify({"eventName": "ListBuckets"}), "LOW")

    def test_null_request_parameters_do_not_crash(self):
        event = api_event("CreateUser", None)
        self.assertEqual(alert_handler.lambda_handler(event, None)["status"], "alerted")

    def test_playbook_role_events_are_not_alerted(self):
        event = api_event("PutBucketPublicAccessBlock", {"bucketName": "d"},
                          issuer="s3-role")
        self.assertEqual(alert_handler.lambda_handler(event, None)["status"],
                         "skipped")
        self.assertEqual(self.sns.published, [])


class TemplateConsistency(unittest.TestCase):
    """Guards against drift between template.yaml and the Python code."""

    @classmethod
    def setUpClass(cls):
        class Loader(yaml.SafeLoader):
            pass

        def tag(loader, suffix, node):
            if isinstance(node, yaml.ScalarNode):
                return {suffix: loader.construct_scalar(node)}
            if isinstance(node, yaml.SequenceNode):
                return {suffix: loader.construct_sequence(node, deep=True)}
            return {suffix: loader.construct_mapping(node, deep=True)}

        Loader.add_multi_constructor("!", tag)
        cls.template = yaml.load((ROOT / "template.yaml").read_text(), Loader)

    def test_alert_rule_matches_severity_table(self):
        rule = self.template["Resources"]["SuspiciousApiRule"]["Properties"]
        names = rule["EventPattern"]["detail"]["eventName"]
        self.assertEqual(set(names), set(alert_handler.SEVERITY_BY_EVENT))

    def test_every_handler_exists(self):
        for name, res in self.template["Resources"].items():
            if res["Type"] == "AWS::Lambda::Function":
                module, func = res["Properties"]["Handler"].split(".")
                self.assertTrue(hasattr(sys.modules[module], func), name)

    def test_sensitive_ports_cover_template_lab_rules(self):
        group = self.template["Resources"]["LabSecurityGroup"]["Properties"]
        for rule in group["SecurityGroupIngress"]:
            self.assertIn(rule["FromPort"], sg_playbook.SENSITIVE_PORTS)

    def test_every_rule_has_a_lambda_permission(self):
        res = self.template["Resources"]
        for rule in [k for k, v in res.items() if v["Type"] == "AWS::Events::Rule"]:
            granted = [p for p in res.values()
                       if p["Type"] == "AWS::Lambda::Permission"
                       and p["Properties"]["SourceArn"] == {"GetAtt": f"{rule}.Arn"}]
            self.assertTrue(granted, rule)


if __name__ == "__main__":
    unittest.main()
