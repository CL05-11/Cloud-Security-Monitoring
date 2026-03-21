"""
Cloud Security Monitoring System
test_local.py — Run detection logic locally without AWS.

Usage:
    python3 test_local.py
"""

import sys
import time
from unittest.mock import MagicMock

# ---------------------------------------------------------------
# Mock boto3 BEFORE importing any project modules
# ---------------------------------------------------------------
mock_table = MagicMock()
mock_table.query.return_value = {"Items": []}
mock_table.put_item.return_value = {}
mock_sns = MagicMock()
mock_sns.publish.return_value = {"MessageId": "mock-message-id"}

mock_boto3 = MagicMock()
mock_boto3.resource.return_value.Table.return_value = mock_table
mock_boto3.client.return_value = mock_sns
sys.modules["boto3"] = mock_boto3

# Now safe to import project modules
from detection_rules import DetectionEngine
from alert_manager import AlertManager

# Inject mock table directly into engine
engine = DetectionEngine()
engine.counters_table = mock_table

# ---------------------------------------------------------------
# Sample test events
# ---------------------------------------------------------------
SAMPLE_EVENTS = [
    {
        "name": "Single failed login (should NOT trigger brute force)",
        "event": {
            "event_type": "failed_login",
            "source_ip": "203.0.113.42",
            "username": "jsmith",
            "log_group": "/aws/ec2/auth",
            "timestamp": int(time.time()),
        },
        "expect_rules": ["EXTERNAL_IP_ACCESS"],
        "counter_value": 1
    },
    {
        "name": "Brute force login (5+ failures same IP)",
        "event": {
            "event_type": "failed_login",
            "source_ip": "203.0.113.42",
            "username": "jsmith",
            "log_group": "/aws/ec2/auth",
            "timestamp": int(time.time()),
        },
        "expect_rules": ["BRUTE_FORCE_LOGIN", "EXTERNAL_IP_ACCESS"],
        "counter_value": 6
    },
    {
        "name": "External IP unauthorized access",
        "event": {
            "event_type": "unauthorized_access",
            "source_ip": "45.33.32.156",
            "username": "deploy-user",
            "log_group": "/aws/ec2/app",
            "timestamp": int(time.time()),
        },
        "expect_rules": ["UNAUTHORIZED_ACCESS", "EXTERNAL_IP_ACCESS"],
        "counter_value": 0
    },
    {
        "name": "Internal IP unauthorized access (no external alert)",
        "event": {
            "event_type": "unauthorized_access",
            "source_ip": "10.0.1.55",
            "username": "deploy-user",
            "log_group": "/aws/ec2/app",
            "timestamp": int(time.time()),
        },
        "expect_rules": ["UNAUTHORIZED_ACCESS"],
        "counter_value": 0
    },
    {
        "name": "Root account usage via CloudTrail",
        "event": {
            "eventName": "CreateUser",
            "userIdentity": {"type": "Root"},
            "source_ip": "198.51.100.10",
            "awsRegion": "us-east-1",
            "log_group": "aws-cloudtrail-logs",
            "timestamp": int(time.time()),
        },
        "expect_rules": ["ROOT_ACCOUNT_USAGE", "EXTERNAL_IP_ACCESS"],
        "counter_value": 0
    },
    {
        "name": "CloudTrail disabled (attacker covering tracks)",
        "event": {
            "eventName": "StopLogging",
            "userIdentity": {"type": "IAMUser", "userName": "attacker"},
            "source_ip": "185.220.101.47",
            "awsRegion": "us-east-1",
            "log_group": "aws-cloudtrail-logs",
            "timestamp": int(time.time()),
        },
        "expect_rules": ["CLOUDTRAIL_DISABLED", "EXTERNAL_IP_ACCESS"],
        "counter_value": 0
    },
    {
        "name": "Activity from unapproved region",
        "event": {
            "eventName": "DescribeInstances",
            "source_ip": "203.0.113.99",
            "awsRegion": "ap-southeast-1",
            "log_group": "aws-cloudtrail-logs",
            "timestamp": int(time.time()),
        },
        "expect_rules": ["UNUSUAL_REGION_ACTIVITY", "EXTERNAL_IP_ACCESS"],
        "counter_value": 0
    },
    {
        "name": "Admin user activity",
        "event": {
            "event_type": "privileged_action",
            "source_ip": "10.0.0.5",
            "username": "admin",
            "log_group": "/aws/ec2/auth",
            "timestamp": int(time.time()),
        },
        "expect_rules": ["PRIVILEGED_USER_ACTIVITY"],
        "counter_value": 0
    },
]


def run_tests():
    print("=" * 60)
    print("Cloud Security Monitor — Local Detection Tests")
    print("=" * 60)

    passed = 0
    failed = 0

    for test in SAMPLE_EVENTS:
        print(f"\nTest: {test['name']}")

        # Reset mock completely before each test
        mock_table.reset_mock()
        mock_table.query.return_value = {"Items": []}
        mock_table.put_item.return_value = {}

        # Set counter to exact value defined per test case
        mock_table.update_item.return_value = {
            "Attributes": {"count": test["counter_value"]}
        }

        findings = engine.analyze(test["event"])
        fired_rules = [f["rule_id"] for f in findings]

        print(f"  Expected rules : {test['expect_rules']}")
        print(f"  Fired rules    : {fired_rules}")

        if sorted(fired_rules) == sorted(test["expect_rules"]):
            print("  PASS ✓")
            passed += 1
        else:
            print("  FAIL ✗")
            failed += 1

        for finding in findings:
            print(f"    [{finding['severity']}] {finding['rule_id']}: {finding['description'][:80]}...")

    print("\n" + "=" * 60)
    print(f"Results: {passed} passed, {failed} failed out of {len(SAMPLE_EVENTS)} tests")
    print("=" * 60)


if __name__ == "__main__":
    run_tests()