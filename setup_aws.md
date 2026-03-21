# Cloud Security Monitoring System
## AWS Setup Guide

---

### Project Structure
```
cloud_security_monitor/
├── lambda_function.py    # Lambda entry point
├── detection_rules.py    # All detection logic (7 rules)
├── alert_manager.py      # DynamoDB storage + SNS alerts
├── test_local.py         # Run tests locally without AWS
├── setup_aws.md          # This file
└── requirements.txt      # Python dependencies
```

---

### Step 1 — DynamoDB Tables

Create two tables in the AWS Console or CLI:

**Table 1: security-alerts**
- Partition key: `severity` (String)
- Sort key: `alert_id` (String)
- TTL attribute: `ttl`
- GSI (Global Secondary Index):
  - Index name: `dedup-index`
  - Partition key: `dedup_key` (String)
  - Sort key: `detected_at` (Number)

**Table 2: security-counters**
- Partition key: `counter_key` (String)
- TTL attribute: `ttl`

CLI commands:
```bash
# security-alerts table
aws dynamodb create-table \
  --table-name security-alerts \
  --attribute-definitions \
    AttributeName=severity,AttributeType=S \
    AttributeName=alert_id,AttributeType=S \
    AttributeName=dedup_key,AttributeType=S \
    AttributeName=detected_at,AttributeType=N \
  --key-schema \
    AttributeName=severity,KeyType=HASH \
    AttributeName=alert_id,KeyType=RANGE \
  --global-secondary-indexes '[
    {
      "IndexName": "dedup-index",
      "KeySchema": [
        {"AttributeName":"dedup_key","KeyType":"HASH"},
        {"AttributeName":"detected_at","KeyType":"RANGE"}
      ],
      "Projection":{"ProjectionType":"ALL"}
    }
  ]' \
  --billing-mode PAY_PER_REQUEST

# Enable TTL
aws dynamodb update-time-to-live \
  --table-name security-alerts \
  --time-to-live-specification Enabled=true,AttributeName=ttl

# security-counters table
aws dynamodb create-table \
  --table-name security-counters \
  --attribute-definitions AttributeName=counter_key,AttributeType=S \
  --key-schema AttributeName=counter_key,KeyType=HASH \
  --billing-mode PAY_PER_REQUEST

aws dynamodb update-time-to-live \
  --table-name security-counters \
  --time-to-live-specification Enabled=true,AttributeName=ttl
```

---

### Step 2 — SNS Topic (for email alerts)

```bash
# Create topic
aws sns create-topic --name security-alerts

# Subscribe your email
aws sns subscribe \
  --topic-arn arn:aws:sns:us-east-1:YOUR_ACCOUNT_ID:security-alerts \
  --protocol email \
  --notification-endpoint your@email.com
```
Check your email and confirm the subscription.

---

### Step 3 — Lambda Function

1. Zip the project files:
```bash
zip -r security-monitor.zip lambda_function.py detection_rules.py alert_manager.py
```

2. Create the Lambda function:
```bash
aws lambda create-function \
  --function-name cloud-security-monitor \
  --runtime python3.12 \
  --handler lambda_function.lambda_handler \
  --zip-file fileb://security-monitor.zip \
  --role arn:aws:iam::YOUR_ACCOUNT_ID:role/lambda-security-role \
  --timeout 60 \
  --memory-size 256
```

3. Set environment variables:
```bash
aws lambda update-function-configuration \
  --function-name cloud-security-monitor \
  --environment Variables="{
    ALERTS_TABLE=security-alerts,
    COUNTERS_TABLE=security-counters,
    SNS_TOPIC_ARN=arn:aws:sns:us-east-1:YOUR_ACCOUNT_ID:security-alerts
  }"
```

---

### Step 4 — Lambda IAM Role

Your Lambda execution role needs these permissions:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:Query",
        "dynamodb:GetItem"
      ],
      "Resource": [
        "arn:aws:dynamodb:*:*:table/security-alerts",
        "arn:aws:dynamodb:*:*:table/security-alerts/index/*",
        "arn:aws:dynamodb:*:*:table/security-counters"
      ]
    },
    {
      "Effect": "Allow",
      "Action": ["sns:Publish"],
      "Resource": "arn:aws:sns:*:*:security-alerts"
    },
    {
      "Effect": "Allow",
      "Action": [
        "logs:CreateLogGroup",
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "logs:GetLogEvents",
        "logs:FilterLogEvents"
      ],
      "Resource": "arn:aws:logs:*:*:*"
    }
  ]
}
```

---

### Step 5 — Connect CloudWatch Logs

Subscribe a log group to your Lambda:
```bash
aws logs put-subscription-filter \
  --log-group-name /aws/ec2/auth \
  --filter-name security-monitor-filter \
  --filter-pattern "" \
  --destination-arn arn:aws:lambda:us-east-1:YOUR_ACCOUNT_ID:function:cloud-security-monitor
```

Add Lambda permission to allow CloudWatch to invoke it:
```bash
aws lambda add-permission \
  --function-name cloud-security-monitor \
  --statement-id allow-cloudwatch-logs \
  --action lambda:InvokeFunction \
  --principal logs.amazonaws.com \
  --source-arn arn:aws:logs:us-east-1:YOUR_ACCOUNT_ID:log-group:/aws/ec2/auth:*
```

---

### Testing Locally (no AWS required)

```bash
pip install boto3
python test_local.py
```

---

### Detection Rules Summary

| Rule ID                  | Severity | Trigger                                      |
|--------------------------|----------|----------------------------------------------|
| BRUTE_FORCE_LOGIN        | HIGH     | 5+ failed logins from same IP in 10 min      |
| UNAUTHORIZED_ACCESS      | MEDIUM   | Any access denied event                      |
| PRIVILEGED_USER_ACTIVITY | MEDIUM   | Admin account activity                       |
| EXTERNAL_IP_ACCESS       | MEDIUM   | Security event from non-RFC-1918 IP          |
| ROOT_ACCOUNT_USAGE       | CRITICAL | Any AWS root account activity                |
| CLOUDTRAIL_DISABLED      | CRITICAL | StopLogging or DeleteTrail API call          |
| UNUSUAL_REGION_ACTIVITY  | MEDIUM   | API call from unapproved AWS region          |
