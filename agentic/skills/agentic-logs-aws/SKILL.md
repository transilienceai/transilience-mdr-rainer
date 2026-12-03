---
name: agentic-logs-aws
description: Normalize AWS CloudTrail (Records, LookupEvents, JSONL) and GuardDuty findings into the canonical Agentic Detections envelope so agentic-detections-core can catch EC2 DryRun bursts, AccessDenied API sweeps, machine-speed credential abuse (GetCallerIdentity -> GetSecretValue/SendCommand), kill-chain compression, and canary trips.
---

# Agentic Logs — AWS (CloudTrail & GuardDuty)

Use this vendor skill to normalize AWS CloudTrail exports or GuardDuty findings into the canonical `transilience.ai/agentic-telemetry/v1` JSONL envelope and pipe directly into `agentic-detections-core`.

## Quick Start

```bash
python3 agentic/skills/agentic-logs-aws/scripts/normalize_aws.py \
  --input cloudtrail_export.json \
  --output aws_normalized.jsonl

python3 agentic/skills/agentic-detections-core/scripts/detect_agentic.py \
  --input aws_normalized.jsonl \
  --md-out aws_agentic_report.md
```

## Safe Read-Only Export Example (AWS CLI)

Use ambient AWS credentials or a read-only named profile (`--profile readonly`):

```bash
aws cloudtrail lookup-events \
  --profile readonly \
  --max-results 200 \
  --output json > cloudtrail_export.json
```

## High-Signal AWS Agentic Patterns Caught

- **EC2 DryRun permission bursts:** `Client.DryRunOperation` / `Client.UnauthorizedOperation` bursts (`>= 6` calls across `>= 3` actions or `>= 10` calls in 5m).
- **AccessDenied discovery sweeps:** `>= 8` distinct denied API actions from one IAM principal.
- **Machine-speed credential / foothold chains:** `GetCallerIdentity` -> `DescribeInstanceAttribute` (`userData`) / `GetSecretValue` / `GetParameter` -> `SendCommand` / `CreateAccessKey` / `AttachUserPolicy`.
- **ARTEX CloudTrail User-Agents:** `artex-agent`, `artex-judge-`, `artex-readonly/`, `CyberStrikeAI/`.
- **Canary / honeytoken IAM roles or secrets** touched by autonomous planners.
