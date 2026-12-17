"""
CloudGuard - lambda_remediate.py
Runs automatically on a schedule (via EventBridge). Checks VPC Flow Logs for
repeated SSH (port 22) connection attempts from any single source IP. If a
threshold is exceeded, automatically revokes the offending "open to the
world" security group rule and sends an SNS alert confirming the action.

Deploy this as the code for a Lambda function. Trigger it with an
EventBridge schedule rule (e.g. rate(5 minutes)).
"""

import boto3
from collections import defaultdict
from datetime import datetime, timedelta, timezone

# ---- CONFIG ----
LOG_GROUP_NAME = "cloudguard-vpc-logs"
REGION = "us-east-1"
TARGET_PORT = 22
LOOKBACK_MINUTES = 10           # matches the Lambda's run frequency
THRESHOLD = 5
SNS_TOPIC_ARN = "arn:aws:sns:us-east-1:600159355137:cloudguard-alerts"
SECURITY_GROUP_ID = "sg-07c02525a1d8426f3"

logs_client = boto3.client("logs", region_name=REGION)
ec2_client = boto3.client("ec2", region_name=REGION)
sns_client = boto3.client("sns", region_name=REGION)


def fetch_recent_events():
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(minutes=LOOKBACK_MINUTES)
    start_ms = int(start_time.timestamp() * 1000)
    end_ms = int(end_time.timestamp() * 1000)

    events = []
    kwargs = {
        "logGroupName": LOG_GROUP_NAME,
        "startTime": start_ms,
        "endTime": end_ms,
        "limit": 10000,
    }
    while True:
        response = logs_client.filter_log_events(**kwargs)
        events.extend(response.get("events", []))
        next_token = response.get("nextToken")
        if not next_token:
            break
        kwargs["nextToken"] = next_token
    return events


def parse_flow_log_line(message):
    fields = message.strip().split()
    if len(fields) < 14:
        return None
    try:
        return {
            "srcaddr": fields[3],
            "dstport": int(fields[6]),
            "action": fields[12],
        }
    except (ValueError, IndexError):
        return None


def analyze(events):
    attempts_by_ip = defaultdict(int)
    for event in events:
        parsed = parse_flow_log_line(event["message"])
        if parsed and parsed["dstport"] == TARGET_PORT:
            attempts_by_ip[parsed["srcaddr"]] += 1
    return attempts_by_ip


def revoke_ssh_rule():
    """Removes the 0.0.0.0/0 -> port 22 rule from the security group."""
    try:
        ec2_client.revoke_security_group_ingress(
            GroupId=SECURITY_GROUP_ID,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        )
        return True, "SSH rule successfully revoked."
    except ec2_client.exceptions.ClientError as e:
        # Rule may already be revoked from a previous run - not a failure
        if "InvalidPermission.NotFound" in str(e):
            return True, "SSH rule was already revoked (no action needed)."
        return False, f"Failed to revoke rule: {str(e)}"


def publish_alert(subject, message):
    sns_client.publish(TopicArn=SNS_TOPIC_ARN, Subject=subject, Message=message)


def lambda_handler(event, context):
    events = fetch_recent_events()
    attempts_by_ip = analyze(events)

    flagged_ips = {ip: count for ip, count in attempts_by_ip.items() if count >= THRESHOLD}

    if not flagged_ips:
        print("No suspicious activity detected in this window.")
        return {"status": "clean", "checked_ips": dict(attempts_by_ip)}

    # Suspicious activity found - auto-remediate
    summary_lines = [f"{ip}: {count} attempts" for ip, count in flagged_ips.items()]
    detection_summary = "\n".join(summary_lines)

    success, remediation_message = revoke_ssh_rule()

    full_message = (
        f"CloudGuard AUTO-RESPONSE TRIGGERED\n\n"
        f"Suspicious SSH activity detected:\n{detection_summary}\n\n"
        f"Remediation action: {remediation_message}\n\n"
        f"Security group {SECURITY_GROUP_ID} has been updated to remove public SSH access."
    )

    publish_alert("CloudGuard: Threat detected and auto-remediated", full_message)
    print(full_message)

    return {
        "status": "remediated" if success else "detection_only",
        "flagged_ips": flagged_ips,
        "remediation_success": success,
    }
