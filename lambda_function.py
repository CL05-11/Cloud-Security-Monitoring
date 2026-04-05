"""
Cloud Security Monitoring System
lambda_function.py — Entry point for CloudWatch Logs trigger
"""

import json
import base64
import gzip
import re
import logging
from detection_rules import DetectionEngine
from alert_manager import AlertManager

logger = logging.getLogger()
logger.setLevel(logging.INFO)

detection_engine = DetectionEngine()
alert_manager = AlertManager()


def lambda_handler(event, context):
    """
    Triggered by CloudWatch Logs subscription filter.
    Decodes log data, runs detection rules, stores and sends alerts.
    """
    if event.get("direct_test"):
        findings = detection_engine.analyze(event)
        for finding in findings:
            alert_manager.handle(finding)
        return {"findings_count": len(findings), "findings": [f["rule_id"] for f in findings]}
    # Decode CloudWatch Logs payload (base64 + gzip compressed)
    compressed = base64.b64decode(event["awslogs"]["data"])
    raw = gzip.decompress(compressed)
    log_data = json.loads(raw)

    log_group = log_data.get("logGroup", "unknown")
    log_stream = log_data.get("logStream", "unknown")
    log_events = log_data.get("logEvents", [])

    logger.info(f"Processing {len(log_events)} events from {log_group}/{log_stream}")

    results = {"processed": 0, "alerts_created": 0, "errors": 0}

    for log_event in log_events:
        try:
            message = log_event.get("message", "")
            timestamp = log_event.get("timestamp", 0)

            parsed = parse_log_message(message)
            if not parsed:
                continue

            parsed["timestamp"] = timestamp
            parsed["log_group"] = log_group
            parsed["log_stream"] = log_stream
            results["processed"] += 1

            # Run all detection rules against this event
            findings = detection_engine.analyze(parsed)

            for finding in findings:
                alert_manager.handle(finding)
                results["alerts_created"] += 1

        except Exception as e:
            logger.error(f"Error processing log event: {e}")
            results["errors"] += 1

    logger.info(f"Done. Results: {results}")
    return results


def parse_log_message(message: str) -> dict | None:
    """
    Parse a log line into a structured dict.
    Tries JSON first, falls back to plain-text pattern extraction.
    Returns None if no security-relevant fields found.
    """
    # Try JSON (CloudTrail, structured app logs)
    try:
        return json.loads(message)
    except json.JSONDecodeError:
        pass

    # Plain-text extraction
    # Example: "2024-01-15 10:23:45 FAILED LOGIN user=admin ip=192.168.1.100"
    parsed = {"raw_message": message}
    lower = message.lower()

    if "failed" in lower and "login" in lower:
        parsed["event_type"] = "failed_login"
    elif "unauthorized" in lower or "access denied" in lower:
        parsed["event_type"] = "unauthorized_access"
    elif "root" in lower or "admin" in lower:
        parsed["event_type"] = "privileged_action"
    else:
        return None  # Not security-relevant

    ip_match = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", message)
    if ip_match:
        parsed["source_ip"] = ip_match.group(1)

    user_match = re.search(r"user[=:\s]+(\S+)", message, re.IGNORECASE)
    if user_match:
        parsed["username"] = user_match.group(1)

    return parsed
