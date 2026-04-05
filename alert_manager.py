"""
Cloud Security Monitoring System
alert_manager.py — Stores alerts in DynamoDB and sends SNS notifications.

Handles:
  - Alert deduplication (same rule + same IP within 5 minutes = skip)
  - Severity-based SNS routing (only HIGH/CRITICAL trigger email)
  - Structured storage for dashboard querying
"""

import os
import time
import uuid
import json
import boto3
import logging

logger = logging.getLogger()

ALERTS_TABLE = os.environ.get("ALERTS_TABLE", "security-alerts")
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")  # Set in Lambda env vars
DEDUP_WINDOW = 300  # 5 minutes — don't re-alert on the same rule+IP

dynamodb = boto3.resource("dynamodb")
alerts_table = dynamodb.Table(ALERTS_TABLE)
sns_client = boto3.client("sns")


class AlertManager:

    def handle(self, finding: dict):
        """
        Main entry point. Deduplicates, stores, and conditionally alerts.
        """
        if self._is_duplicate(finding):
            logger.info(
                f"Duplicate suppressed: {finding['rule_id']} / "
                f"{finding['source_ip']}"
            )
            return

        alert_id = self._store_alert(finding)
        logger.info(f"Alert stored: {alert_id} [{finding['severity']}] {finding['title']}")

        # Only page for HIGH and CRITICAL — avoid alert fatigue
        if finding["severity"] in ("HIGH", "CRITICAL"):
            self._send_sns_alert(alert_id, finding)

    def _is_duplicate(self, finding: dict) -> bool:
        """
        Check if the same rule fired for the same IP in the last 5 minutes.
        Uses DynamoDB conditional read to avoid storing unnecessary duplicates.
        """
        dedup_key = f"{finding['rule_id']}#{finding['source_ip']}"
        cutoff = int(time.time()) - DEDUP_WINDOW

        try:
            response = alerts_table.query(
                IndexName="dedup-index",  # GSI on dedup_key + detected_at
                KeyConditionExpression=(
                    "dedup_key = :dk AND detected_at > :cutoff"
                ),
                ExpressionAttributeValues={
                    ":dk": dedup_key,
                    ":cutoff": cutoff
                },
                Limit=1
            )
            return len(response.get("Items", [])) > 0
        except Exception as e:
            # If dedup check fails, allow the alert through
            logger.warning(f"Dedup check failed: {e}. Allowing alert.")
            return False

    def _store_alert(self, finding: dict) -> str:
        """
        Write the alert to DynamoDB.
        Partition key: severity (for querying by severity)
        Sort key: alert_id (UUID for uniqueness)
        """
        alert_id = str(uuid.uuid4())
        dedup_key = f"{finding['rule_id']}#{finding['source_ip']}"

        item = {
            "alert_id": alert_id,
            "severity": finding["severity"],
            "rule_id": finding["rule_id"],
            "title": finding["title"],
            "description": finding["description"],
            "source_ip": finding["source_ip"],
            "username": finding["username"],
            "log_group": finding["log_group"],
            "detected_at": finding["detected_at"],
            "dedup_key": dedup_key,
            "status": "OPEN",                     # OPEN | ACKNOWLEDGED | RESOLVED
            "raw_event": json.dumps(finding.get("raw_event", {})),
            # TTL: auto-delete alerts after 90 days to control storage costs
            "ttl": finding["detected_at"] + (90 * 24 * 3600)
        }

        alerts_table.put_item(Item=item)
        return alert_id

    def _send_sns_alert(self, alert_id: str, finding: dict):
        """
        Publish a formatted alert to SNS.
        SNS can fan out to email, Slack, PagerDuty, etc.
        """
        if not SNS_TOPIC_ARN:
            logger.warning("SNS_TOPIC_ARN not configured — skipping notification.")
            return

        severity_emoji = {"HIGH": "🔴", "CRITICAL": "🚨"}.get(finding["severity"], "⚠️")

        subject = (
            f"{severity_emoji} [{finding['severity']}] "
            f"{finding['title']}"
        )

        message = f"""
SECURITY ALERT
==============
Alert ID  : {alert_id}
Severity  : {finding['severity']}
Rule      : {finding['rule_id']}
Title     : {finding['title']}

Details
-------
{finding['description']}

Source IP : {finding['source_ip']}
Username  : {finding['username']}
Log Group : {finding['log_group']}
Detected  : {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(finding['detected_at']))}

Status    : OPEN — Investigate immediately.
""".strip()

        try:
            sns_client.publish(
                TopicArn=SNS_TOPIC_ARN,
                Subject=subject[:100],  # SNS subject limit
                Message=message,
                MessageAttributes={
                    "severity": {
                        "DataType": "String",
                        "StringValue": finding["severity"]
                    },
                    "rule_id": {
                        "DataType": "String",
                        "StringValue": finding["rule_id"]
                    }
                }
            )
            logger.info(f"SNS notification sent for alert {alert_id}")
        except Exception as e:
            logger.error(f"SNS publish failed: {e}")
