# CloudGuard — Automated Threat Detection & Auto-Remediation on AWS

A self-built cloud security pipeline that detects and automatically responds to attacks on a live AWS environment — without relying on a managed threat-detection service.

## Overview

CloudGuard simulates a real-world cloud security incident end-to-end:

1. A deliberately vulnerable AWS environment is deployed (EC2 with SSH open to the internet, S3 bucket with public read access).
2. The environment is attacked using real reconnaissance (Nmap) and a custom Python script that simulates SSH attack traffic (repeated connection attempts to port 22).
3. All network activity is captured via AWS VPC Flow Logs.
4. A custom-built Python detection engine analyzes the logs, correctly distinguishing genuine attack patterns from routine internet background noise.
5. Upon detecting a threat, the system automatically revokes the exposed security group rule and sends a real-time email alert — with zero human intervention.
6. The entire pipeline runs on a schedule (every 5 minutes) via Amazon EventBridge, making the system fully autonomous.

## Why a custom detection engine instead of GuardDuty

AWS GuardDuty is a managed, black-box threat detection service. This project instead implements detection logic from scratch in Python, parsing raw VPC Flow Log entries and applying a self-designed threshold rule (5+ connection attempts to port 22 from a single source IP within a 10-minute window = flagged as suspicious). This demonstrates the underlying detection methodology rather than just enabling a managed service.

## Architecture

```
 Attacker (Nmap + Python script)
            │
            ▼
   EC2 instance (SSH exposed)  ──┐
                                 │
   S3 bucket (public access)  ──┤
                                 ▼
                        VPC Flow Logs / CloudTrail
                                 │
                                 ▼
                          CloudWatch Logs
                                 │
                   EventBridge (every 5 min)
                                 │
                                 ▼
                    Lambda (cloudguard-auto-remediate)
                     │                          │
                     ▼                          ▼
        Revokes exposed SSH rule      Publishes alert via SNS
         (ec2:RevokeSecurityGroupIngress)   (email notification)
```

See `screenshots/architecture-diagram.png` for the visual version.

## AWS services used

| Service | Purpose |
|---|---|
| EC2 | Vulnerable target instance |
| S3 | Vulnerable storage bucket |
| VPC Flow Logs | Captures all network connection attempts |
| CloudTrail | Logs account-level API activity |
| CloudWatch Logs | Stores and hosts flow log data |
| Lambda | Runs detection + remediation logic |
| EventBridge | Triggers Lambda on a 5-minute schedule |
| SNS | Sends email alerts |
| IAM | Least-privilege roles for Lambda execution |

## Files in this repo

- **`detect.py`** — standalone detection script (manual run version, prints/emails alerts)
- **`lambda_remediate.py`** — the automated version deployed to AWS Lambda; detects and auto-remediates
- **`simulate_attack.py`** — generates simulated SSH brute-force traffic for testing
- **`screenshots/`** — evidence of the full pipeline working end-to-end

## How it works — walkthrough

### 1. Vulnerable environment
An EC2 instance was launched with its security group allowing inbound SSH (port 22) from `0.0.0.0/0` — a common real-world misconfiguration. An S3 bucket was configured with public read access and a bucket policy granting `s3:GetObject` to all users.

### 2. Attack simulation
`simulate_attack.py` opens repeated TCP connections to port 22, simulating the traffic pattern of an automated brute-force attempt. An Nmap scan was also run to simulate reconnaissance.

### 3. Detection
`lambda_remediate.py` runs every 5 minutes. It pulls recent log events from CloudWatch, parses each VPC Flow Log entry, and counts connection attempts to port 22 per source IP over a rolling window. Any source IP exceeding 5 attempts in that window is flagged.

### 4. Automated response
When a threat is flagged, the Lambda function calls `ec2:RevokeSecurityGroupIngress` to immediately remove the offending security group rule, closing the exposed port without any human action. It then publishes a detailed alert to an SNS topic, which emails the account owner.

### 5. Verification
Testing confirmed the full loop: simulated attack → correctly flagged in logs → security group rule automatically revoked (inbound rules dropped from 1 to 0) → confirmation email received.

## Known limitations

- The detection rule is a single static threshold (5+ connections to port 22 from one IP), so it does not distinguish accepted from rejected connections or identify actual login attempts.
- After the SSH rule has been revoked, the Lambda keeps counting later connection attempts and can send repeat alerts. A fix would count only `ACCEPT` records and skip remediation when the rule is already gone.
- Flow Logs batch records, so detection is near-real-time at best, not instant.

## Results

- Successfully distinguished a genuine attack pattern (8 connection attempts from one IP) from random internet background scanning noise (1 attempt each from unrelated IPs) — no false positives observed.
- In testing, the Lambda detected the simulated attack and revoked the exposed SSH rule automatically on its next scheduled run, roughly 6 minutes after the attack began. Response time is bounded by VPC Flow Log delivery delay (up to 10 minutes at default aggregation) and the 5-minute schedule; the Lambda itself executes in about 2 seconds.
- System runs fully autonomously on a 5-minute schedule with no manual intervention required.

## Potential improvements

- Migrate infrastructure setup to Terraform for repeatable, version-controlled deployment
- Add DynamoDB to track remediation history and prevent duplicate actions within a cooldown window
- Extend detection to cover S3 access patterns (e.g., anonymous `GetObject` calls) in addition to network-level SSH activity
- Add a Slack webhook alongside email for faster team notification

## Author

Amogh Panditrao — Master of Information Technology (Cybersecurity), University of Technology Sydney
