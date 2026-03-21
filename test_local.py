"""
Cloud Security Monitoring System
test_local.py — Run detection logic locally without AWS.

Usage:
    python test_local.py

This mocks out DynamoDB and SNS so you can test detection rules
on your laptop before deploying to Lambda.
"""

import json
import time
import unittest
from unittest.mock import MagicMock, patch

# ---------------------------------------------------------------
# Mock AWS services before importing our modules
# ---------------------------------------------------------------
# boto3 - AWS SDK for Python — connects Lambda to DynamoDB and SNS for alert storage and notifications
import boto3
from unittest.mock import patch

# Patch boto3 so no real AWS calls are made
mock_dynamodb = MagicMock()
mock_sns = MagicMock()

# Simulate DynamoDB counter returning 0 (first occurrence)
mock_table = MagicMock()
mock_table.update_item.return_value = {"Attributes": {"count": 1}}
mock_table.query.return_value = {"Items": []}  # No duplicates
mock_table.put_item.return_value = {}
mock_dynamodb.Table.return_value = mock_table
mock_sns.publish.return_value = {"MessageId": "mock-message-id"}

with patch("boto3.resource", return_value=mock_dynamodb), \
     patch("boto3.client", return_value=mock_sns):

    from detection_rules import DetectionEngine
    from alert_manager import AlertManager

engine = DetectionEngine()
engine.counters_table = mock_table  # inject mock table

manager = AlertManager()
manager.alerts_table = mock_table
manager.sns_client = mock_sns


# ---------------------------------------------------------------
# Sample log events to test against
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
        "expect_rules": []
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
        "expect_rules": ["UNAUTHORIZED_ACCESS", "EXTERNAL_IP_ACCESS"]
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
        "expect_rules": ["UNAUTHORIZED_ACCESS"]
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
        "expect_rules": ["ROOT_ACCOUNT_USAGE", "EXTERNAL_IP_ACCESS"]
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
        "expect_rules": ["CLOUDTRAIL_DISABLED", "EXTERNAL_IP_ACCESS"]
    },
    {
        "name": "Activity from unapproved region",
        "event": {
            "eventName": "DescribeInstances",
            "source_ip": "203.0.113.99",
            "awsRegion": "ap-southeast-1",  # Not in approved list
            "log_group": "aws-cloudtrail-logs",
            "timestamp": int(time.time()),
        },
        "expect_rules": ["UNUSUAL_REGION_ACTIVITY", "EXTERNAL_IP_ACCESS"]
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
        "expect_rules": ["PRIVILEGED_USER_ACTIVITY"]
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

        # Simulate brute force by making counter return high value for that test
        if "brute force" in test["name"].lower():
            mock_table.update_item.return_value = {"Attributes": {"count": 6}}
        elif test["event"].get("event_type") == "failed_login":
            mock_table.update_item.return_value = {"Attribute": {"count": 1}}
        else:
            mock_table.update_item.return_value = {"Attributes": {"count": 1}}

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

        # Print finding details
        for finding in findings:
            print(f"    [{finding['severity']}] {finding['rule_id']}: {finding['description'][:80]}...")

    print("\n" + "=" * 60)
    print(f"Results: {passed} passed, {failed} failed out of {len(SAMPLE_EVENTS)} tests")
    print("=" * 60)


if __name__ == "__main__":
    run_tests()
