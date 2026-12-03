---
name: agentic-logs-okta
description: Normalize Okta System Log JSON/JSONL events (user.session.start, user.account.lock, oauth2 token requests) into the canonical Agentic Detections envelope so agentic-detections-core detects Storm-0940 fixed-rhythm password sprays, UA-family rotation bursts, and adaptive auth pivots.
---

# Agentic Logs — Okta System Log

Normalize exported Okta System Log JSON arrays or JSONL into `transilience.ai/agentic-telemetry/v1` and pipe into `agentic-detections-core`.

## Quick Start

```bash
python3 agentic/skills/agentic-logs-okta/scripts/normalize_okta.py \
  --input okta_system_log.json \
  --output okta_normalized.jsonl

python3 agentic/skills/agentic-detections-core/scripts/detect_agentic.py \
  --input okta_normalized.jsonl \
  --md-out okta_agentic_report.md
```

## High-Signal Okta Patterns Caught

- **Fixed-Rhythm Password Sprays:** Failed `user.session.start` and `user.account.lock` events from one IP across `>= 4` users at a robotic `<= 3s` median cadence.
- **Single-IP Multi-UA Rotation Bursts:** One external IP cycling `>= 4` distinct User-Agent strings during failed authentication sweeps.
- **Adaptive Endpoint/App Pivoting:** Denied auth followed within `<= 60s` by mutated targets or OAuth client pivots.
