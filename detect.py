"""
CloudGuard - detect.py
Pulls recent VPC Flow Log entries from CloudWatch Logs, looks for repeated
connection attempts to port 22 (SSH) from the same source IP, and flags
anything over a threshold as suspicious.

Requires: boto3, and AWS credentials already configured via `aws configure`
Run: python detect.py
"""

import boto3
from collections import defaultdict
from datetime import datetime, timedelta, timezone

# ---- CONFIG ----
LOG_GROUP_NAME = "cloudguard-vpc-logs"
REGION = "us-east-1"
TARGET_PORT = 22
LOOKBACK_MINUTES = 30          # how far back to pull logs
THRESHOLD = 5                  # attempts from same source IP to flag as suspicious
SNS_TOPIC_ARN = "arn:aws:sns:us-east-1:600159355137:cloudguard-alerts"

# ---- SETUP ----
logs_client = boto3.client("logs", region_name=REGION)

def fetch_recent_events():
    """Pull recent log events from the VPC flow log group."""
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
    """
    VPC Flow Log default format:
    version account-id interface-id srcaddr dstaddr srcport dstport
    protocol packets bytes start end action log-status
    """
    fields = message.strip().split()
    if len(fields) < 14:
        return None

    try:
        return {
            "srcaddr": fields[3],
            "dstaddr": fields[4],
            "srcport": fields[5],
            "dstport": int(fields[6]),
            "protocol": fields[7],
            "action": fields[12],
        }
    except (ValueError, IndexError):
        return None


def analyze(events):
    """Count connection attempts to TARGET_PORT per source IP."""
    attempts_by_ip = defaultdict(int)

    for event in events:
        parsed = parse_flow_log_line(event["message"])
        if not parsed:
            continue
        if parsed["dstport"] == TARGET_PORT:
            attempts_by_ip[parsed["srcaddr"]] += 1

    return attempts_by_ip


def send_alert(ip, count):
    """Push an alert to SNS if configured, otherwise just print."""
    message = (
        f"CloudGuard ALERT: Source IP {ip} made {count} connection attempts "
        f"to port {TARGET_PORT} in the last {LOOKBACK_MINUTES} minutes. "
        f"Threshold: {THRESHOLD}."
    )
    print(f"[ALERT] {message}")

    if SNS_TOPIC_ARN:
        sns_client = boto3.client("sns", region_name=REGION)
        sns_client.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject="CloudGuard: Suspicious SSH activity detected",
            Message=message,
        )
        print("  -> Alert published to SNS.")


def main():
    print(f"Fetching flow log events from the last {LOOKBACK_MINUTES} minutes...")
    events = fetch_recent_events()
    print(f"Retrieved {len(events)} log events.")

    attempts_by_ip = analyze(events)

    if not attempts_by_ip:
        print(f"No traffic found on port {TARGET_PORT} in this window.")
        return

    print(f"\nConnection attempts to port {TARGET_PORT} by source IP:")
    for ip, count in sorted(attempts_by_ip.items(), key=lambda x: -x[1]):
        print(f"  {ip}: {count} attempt(s)")

    print("\nChecking against threshold...")
    flagged = False
    for ip, count in attempts_by_ip.items():
        if count >= THRESHOLD:
            flagged = True
            send_alert(ip, count)

    if not flagged:
        print(f"No source IP exceeded the threshold of {THRESHOLD} attempts.")


if __name__ == "__main__":
    main()
