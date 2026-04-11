# Cloud Security Monitoring System

A serverless, event-driven security monitoring pipeline built on AWS that detects and alerts on suspicious cloud activity in real time.

---

## Architecture

```
CloudWatch Logs → AWS Lambda → Detection Engine → DynamoDB → SNS Alert
```

Log events from CloudWatch trigger a Lambda function which runs detection rules against each event. Suspicious findings are stored in DynamoDB and high-severity alerts are sent via SNS email notification.

---

## Detection Rules

| Rule | Severity | Trigger |
|------|----------|---------|
| Brute Force Login | HIGH | 5+ failed logins from same IP within 10 minutes |
| Unauthorized Access | MEDIUM | Any access denied event |
| Privileged User Activity | MEDIUM | Admin account activity detected |
| External IP Access | MEDIUM | Security event from non-private IP address |
| Root Account Usage | CRITICAL | Any AWS root account activity |
| CloudTrail Disabled | CRITICAL | StopLogging or DeleteTrail API call detected |
| Unusual Region Activity | MEDIUM | API call from unapproved AWS region |

---

## Tech Stack

| Tool | Purpose |
|------|---------|
| Python | Core detection logic and Lambda function |
| boto3 | AWS SDK — connects Lambda to DynamoDB and SNS |
| AWS Lambda | Serverless compute triggered by CloudWatch log events |
| Amazon DynamoDB | Stores security alerts and IP counters for brute force detection |
| Amazon SNS | Sends real-time email notifications for HIGH and CRITICAL alerts |
| Amazon CloudWatch | Log source that triggers Lambda on new events |
| AWS Security Hub | Aggregates findings across AWS services |

---

## Project Structure

```
cloud-security-monitor/
├── lambda_function.py    # Lambda entry point — decodes and parses CloudWatch logs
├── detection_rules.py    # All 7 detection rules and the detection engine
├── alert_manager.py      # DynamoDB storage, alert deduplication, SNS notifications
├── test_local.py         # Local test suite — runs without AWS using mocked services
├── setup_aws.md          # Step-by-step AWS setup guide
└── requirements.txt      # Python dependencies
```

---

## Key Design Decisions

**Modular architecture** — Detection logic, alert management, and log ingestion are separated into independent modules. This means new detection rules can be added to `detection_rules.py` without touching the Lambda handler or alert storage logic.

**Alert deduplication** — The same rule firing for the same IP within a 5-minute window is suppressed. This prevents alert fatigue from repeated events during an ongoing attack.

**Severity-based alerting** — Only HIGH and CRITICAL findings trigger SNS email notifications. LOW and MEDIUM findings are stored in DynamoDB for review but do not page the on-call team.

**Rolling counters with TTL** — Brute force detection uses DynamoDB counters with automatic TTL expiry. Counters reset after 10 minutes so a slow attack spread over time does not permanently flag a legitimate user.

**boto3 for AWS integration** — boto3 is the official AWS SDK for Python. It handles authentication, request signing, and API calls automatically inside Lambda, eliminating the need for manual HTTP requests to AWS APIs.

---

## Standards Alignment

| Framework | How This Project Aligns |
|-----------|------------------------|
| NIST CSF | Detect (DE) — real-time threat detection and alerting |
| NIST CSF | Respond (RS) — automated SNS escalation and DynamoDB incident tracking |
| ISO 27001 | A.8.16 — Monitoring activities |
| ISO 27001 | A.5.25 — Incident management support |

---

## Running Tests Locally

No AWS account needed — all AWS services are mocked.

```bash
# Install dependencies
pip install boto3

# Run tests
python3 test_local.py
```

Expected output:
```
============================================================
Cloud Security Monitor — Local Detection Tests
============================================================
  PASS  External IP unauthorized access
  PASS  Internal IP unauthorized access (no external alert)
  PASS  Root account usage via CloudTrail
  PASS  CloudTrail disabled (attacker covering tracks)
  PASS  Activity from unapproved region
  PASS  Admin user activity
  PASS  Brute force login detected
============================================================
Results: 7 passed, 0 failed
============================================================
```

---

## AWS Deployment

See [setup_aws.md](setup_aws.md) for full step-by-step instructions including:
- DynamoDB table creation
- SNS topic and email subscription
- Lambda function deployment
- IAM role and permissions
- CloudWatch log group subscription

---

## Status

🚧 In Progress — Detection rules and local test suite complete. AWS deployment in progress.

---

## Author

**Damanpreet Kaur Nanrhe**  
Information Security Analyst | BSc Computer Science, Simon Fraser University  
[LinkedIn]([www.linkedin.com/in/damannanrhe](https://www.linkedin.com/in/damannanrhe/)) | damannanrhe@gmail.com
