"""
Cloud Security Monitoring System
detection_rules.py — All detection logic lives here.

Each rule is a method that receives a parsed log event (dict)
and returns a Finding dict if the rule fires, or None.

The DetectionEngine runs all rules and returns a list of findings.
Stateful rules (e.g. brute force counting) use DynamoDB counters.

Rules:
    1. Brute Force Login
    2. Unauthorized Access
    3. Privileged User Activity
    4. External IP Access
    5. Root Account Usage
    6. CloudTrail Disabled
    7. Unusual Region Activity
    8. XSS Attempt          ← NEW
    9. SQL Injection         ← NEW
"""

import os
import re
import time
import boto3
import logging
from typing import Optional

logger = logging.getLogger()

# DynamoDB table for IP/user counters used in stateful rules
COUNTERS_TABLE = os.environ.get("COUNTERS_TABLE", "security-counters")
dynamodb = boto3.resource("dynamodb")
counters_table = dynamodb.Table(COUNTERS_TABLE)

# Known safe IP ranges (expand for your org)
TRUSTED_IP_PREFIXES = ["10.", "172.16.", "192.168."]

# Privileged usernames that warrant extra scrutiny
PRIVILEGED_USERS = {"root", "admin", "administrator", "superuser"}

# XSS attack patterns aligned with OWASP Top 10
XSS_PATTERNS = [
    r"<script.*?>",
    r"</script>",
    r"javascript\s*:",
    r"onerror\s*=",
    r"onload\s*=",
    r"onclick\s*=",
    r"onmouseover\s*=",
    r"alert\s*\(",
    r"document\.cookie",
    r"document\.write",
    r"eval\s*\(",
    r"<iframe.*?>",
    r"<img.*?onerror",
    r"<svg.*?onload",
]

# SQL injection patterns aligned with OWASP Top 10
SQL_PATTERNS = [
    r"union\s+select",
    r"drop\s+table",
    r"drop\s+database",
    r"insert\s+into",
    r"delete\s+from",
    r"update\s+.+\s+set",
    r"'.*or.*'.*=.*'",
    r"or\s+1\s*=\s*1",
    r"and\s+1\s*=\s*1",
    r";\s*drop",
    r";\s*delete",
    r"--\s*$",
    r"/\*.*?\*/",
    r"xp_cmdshell",
    r"exec\s*\(",
]


def make_finding(rule_id: str, severity: str, title: str,
                 description: str, event: dict) -> dict:
    """Helper to build a consistent finding dict."""
    return {
        "rule_id": rule_id,
        "severity": severity,          # LOW | MEDIUM | HIGH | CRITICAL
        "title": title,
        "description": description,
        "source_ip": event.get("source_ip", "unknown"),
        "username": event.get("username", "unknown"),
        "event_type": event.get("event_type", "unknown"),
        "log_group": event.get("log_group", "unknown"),
        "raw_event": event,
        "detected_at": int(time.time()),
    }


class DetectionEngine:
    """Runs all detection rules against a parsed log event."""

    def __init__(self):
        self.counters_table = counters_table

    def analyze(self, event: dict) -> list[dict]:
        findings = []

        rules = [
            self.rule_brute_force,
            self.rule_unauthorized_access,
            self.rule_privileged_user_activity,
            self.rule_external_ip_access,
            self.rule_root_account_usage,
            self.rule_cloudtrail_disabled,
            self.rule_multiple_regions,
            self.rule_xss_attempt,        # NEW
            self.rule_sql_injection,      # NEW
        ]

        for rule in rules:
            try:
                finding = rule(event)
                if finding:
                    findings.append(finding)
            except Exception as e:
                logger.error(f"Rule {rule.__name__} error: {e}")

        return findings

    # ------------------------------------------------------------------
    # Rule 1: Brute Force Login
    # Fires when the same IP has 5+ failed logins within 10 minutes.
    # This is more meaningful than a single failure — it signals
    # automated credential stuffing or password spraying.
    # ------------------------------------------------------------------
    def rule_brute_force(self, event: dict) -> Optional[dict]:
        if event.get("event_type") != "failed_login":
            return None

        ip = event.get("source_ip", "unknown")
        if ip == "unknown":
            return None

        count = self._increment_counter(
            key=f"brute_force#{ip}",
            window_seconds=600  # 10-minute rolling window
        )

        if count >= 5:
            return make_finding(
                rule_id="BRUTE_FORCE_LOGIN",
                severity="HIGH",
                title="Brute Force Login Detected",
                description=(
                    f"IP {ip} has had {count} failed login attempts "
                    f"in the last 10 minutes. Possible credential stuffing attack."
                ),
                event=event
            )
        return None

    # ------------------------------------------------------------------
    # Rule 2: Unauthorized Access Attempt
    # Single unauthorized access events are worth logging at MEDIUM.
    # ------------------------------------------------------------------
    def rule_unauthorized_access(self, event: dict) -> Optional[dict]:
        if event.get("event_type") != "unauthorized_access":
            return None

        return make_finding(
            rule_id="UNAUTHORIZED_ACCESS",
            severity="MEDIUM",
            title="Unauthorized Access Attempt",
            description=(
                f"Access denied for user '{event.get('username', 'unknown')}' "
                f"from IP {event.get('source_ip', 'unknown')}."
            ),
            event=event
        )

    # ------------------------------------------------------------------
    # Rule 3: Privileged User Activity
    # Admin/root actions are high-value targets. Any activity from
    # privileged accounts should be logged for audit purposes.
    # ------------------------------------------------------------------
    def rule_privileged_user_activity(self, event: dict) -> Optional[dict]:
        username = (event.get("username") or "").lower()
        if username not in PRIVILEGED_USERS:
            return None

        # Only alert if this isn't already covered by root account rule
        if username == "root":
            return None

        return make_finding(
            rule_id="PRIVILEGED_USER_ACTIVITY",
            severity="MEDIUM",
            title="Privileged User Activity",
            description=(
                f"Privileged account '{username}' was active from "
                f"IP {event.get('source_ip', 'unknown')}. "
                f"Review if this was an approved action."
            ),
            event=event
        )

    # ------------------------------------------------------------------
    # Rule 4: External IP Access
    # Any login or access from a non-RFC-1918 IP warrants scrutiny.
    # Internal services shouldn't be accessed from the public internet.
    # ------------------------------------------------------------------
    def rule_external_ip_access(self, event: dict) -> Optional[dict]:
        ip = event.get("source_ip", "")
        if not ip or ip == "unknown":
            return None

        # Skip trusted (private) ranges
        if any(ip.startswith(prefix) for prefix in TRUSTED_IP_PREFIXES):
            return None

        # Fire on security event types OR any CloudTrail API event from external IP
        event_type = event.get("event_type", "")
        event_name = event.get("eventName", "")
        is_security_event = event_type in ("failed_login", "unauthorized_access", "privileged_action")
        is_cloudtrail_event = bool(event_name)
        if not is_security_event and not is_cloudtrail_event:
            return None

        return make_finding(
            rule_id="EXTERNAL_IP_ACCESS",
            severity="MEDIUM",
            title="Access from External IP",
            description=(
                f"Security event from external IP {ip}. "
                f"Verify this is expected or block via security group."
            ),
            event=event
        )

    # ------------------------------------------------------------------
    # Rule 5: Root Account Usage
    # AWS best practice: root account should never be used for
    # day-to-day operations. Any root activity is CRITICAL.
    # ------------------------------------------------------------------
    def rule_root_account_usage(self, event: dict) -> Optional[dict]:
        user_identity = event.get("userIdentity", {})
        user_type = user_identity.get("type", "")
        username = (event.get("username") or "").lower()

        is_root = (user_type == "Root") or (username == "root")
        if not is_root:
            return None

        return make_finding(
            rule_id="ROOT_ACCOUNT_USAGE",
            severity="CRITICAL",
            title="Root Account Activity Detected",
            description=(
                "The AWS root account was used. This violates least-privilege "
                "principles. Investigate immediately and rotate credentials if unexpected."
            ),
            event=event
        )

    # ------------------------------------------------------------------
    # Rule 6: CloudTrail Logging Disabled
    # Disabling CloudTrail is a common attacker technique to cover tracks.
    # ------------------------------------------------------------------
    def rule_cloudtrail_disabled(self, event: dict) -> Optional[dict]:
        event_name = event.get("eventName", "")
        if event_name not in ("StopLogging", "DeleteTrail"):
            return None

        return make_finding(
            rule_id="CLOUDTRAIL_DISABLED",
            severity="CRITICAL",
            title="CloudTrail Logging Disabled",
            description=(
                f"'{event_name}' was called — CloudTrail logging may have been "
                f"stopped. This is a common attacker technique to hide activity."
            ),
            event=event
        )

    # ------------------------------------------------------------------
    # Rule 7: API calls from unusual regions
    # Detects API activity originating from regions your org doesn't use.
    # ------------------------------------------------------------------
    def rule_multiple_regions(self, event: dict) -> Optional[dict]:
        approved_regions = {"us-east-1", "us-west-2", "ca-central-1"}

        aws_region = event.get("awsRegion", "")
        if not aws_region or aws_region in approved_regions:
            return None

        return make_finding(
            rule_id="UNUSUAL_REGION_ACTIVITY",
            severity="MEDIUM",
            title="Activity from Unapproved AWS Region",
            description=(
                f"AWS API call detected from region '{aws_region}', "
                f"which is not in the approved regions list. "
                f"Could indicate compromised credentials."
            ),
            event=event
        )

    # ------------------------------------------------------------------
    # Rule 8: XSS Attempt — NEW
    # Detects cross-site scripting patterns in request data.
    # Aligned with OWASP Top 10 A03:2021 Injection.
    # Scans raw_message, request_uri, and username fields.
    # ------------------------------------------------------------------
    def rule_xss_attempt(self, event: dict) -> Optional[dict]:
        # Check all fields that could carry user-supplied input
        fields_to_check = [
            event.get("raw_message", ""),
            event.get("request_uri", ""),
            event.get("username", ""),
            event.get("user_agent", ""),
        ]
        message = " ".join(str(f) for f in fields_to_check if f)

        if not message.strip():
            return None

        for pattern in XSS_PATTERNS:
            if re.search(pattern, message, re.IGNORECASE):
                return make_finding(
                    rule_id="XSS_ATTEMPT",
                    severity="HIGH",
                    title="XSS Attack Pattern Detected",
                    description=(
                        f"Cross-site scripting pattern detected in request from "
                        f"IP {event.get('source_ip', 'unknown')}. "
                        f"Pattern matched: {pattern}. "
                        f"Aligned with OWASP Top 10 A03:2021."
                    ),
                    event=event
                )
        return None

    # ------------------------------------------------------------------
    # Rule 9: SQL Injection — NEW
    # Detects SQL injection patterns in request data.
    # Aligned with OWASP Top 10 A03:2021 Injection.
    # Scans raw_message and request_uri fields.
    # ------------------------------------------------------------------
    def rule_sql_injection(self, event: dict) -> Optional[dict]:
        # Check fields that commonly carry SQL injection payloads
        fields_to_check = [
            event.get("raw_message", ""),
            event.get("request_uri", ""),
            event.get("query_string", ""),
        ]
        message = " ".join(str(f) for f in fields_to_check if f)

        if not message.strip():
            return None

        for pattern in SQL_PATTERNS:
            if re.search(pattern, message, re.IGNORECASE):
                return make_finding(
                    rule_id="SQL_INJECTION",
                    severity="HIGH",
                    title="SQL Injection Attempt Detected",
                    description=(
                        f"SQL injection pattern detected in request from "
                        f"IP {event.get('source_ip', 'unknown')}. "
                        f"Pattern matched: {pattern}. "
                        f"Aligned with OWASP Top 10 A03:2021."
                    ),
                    event=event
                )
        return None

    # ------------------------------------------------------------------
    # Internal helper: increment a rolling counter in DynamoDB.
    # Uses TTL to automatically expire old counters.
    # Returns the current count after incrementing.
    # ------------------------------------------------------------------
    def _increment_counter(self, key: str, window_seconds: int) -> int:
        expiry = int(time.time()) + window_seconds
        try:
            response = self.counters_table.update_item(
                Key={"counter_key": key},
                UpdateExpression=(
                    "SET #count = if_not_exists(#count, :zero) + :one, "
                    "#ttl = :expiry"
                ),
                ExpressionAttributeNames={
                    "#count": "count",
                    "#ttl": "ttl"
                },
                ExpressionAttributeValues={
                    ":zero": 0,
                    ":one": 1,
                    ":expiry": expiry
                },
                ReturnValues="UPDATED_NEW"
            )
            return int(response["Attributes"]["count"])
        except Exception as e:
            logger.error(f"Counter update failed for {key}: {e}")
            return 0
