# Agentic Detections — User & Contributor Guide

> View the interactive web version of this guide at [docs/index.html](index.html) (or via GitHub Pages at `https://transilienceai.github.io/transilience-mdr-rainer/`).

## How the Modular Architecture Works

```text
Vendor Exports (AWS · Cloudflare · Azure/Entra · Okta · Endpoint/EDR)
        │
        ▼  Vendor Normalizer Skill (normalize_*.py — stdlib only)
Canonical Metadata-Only JSONL Envelope (transilience.ai/agentic-telemetry/v1)
        │
        ▼  Core Skill (detect_agentic.py — 11 deterministic rules + secret redaction)
Structured JSON Findings + Markdown Triage Report ("Unknown is not green")
        │
        ▼  Claude Code / Agent Triage
Evidence-Gap Verification, Business Context & Operator-Approved Next Steps
```

## Installing in Claude Code

```text
/plugin marketplace add transilienceai/transilience-mdr-rainer
/plugin install agentic-detections@transilience-mdr-rainer
```

## Step-by-Step Usage by Vendor

### 1. AWS CloudTrail & GuardDuty
```bash
aws cloudtrail lookup-events --profile readonly --max-results 200 --output json > cloudtrail.json
python3 agentic/skills/agentic-logs-aws/scripts/normalize_aws.py -i cloudtrail.json -o aws.jsonl
python3 agentic/skills/agentic-detections-core/scripts/detect_agentic.py -i aws.jsonl --md-out aws_report.md
```

### 2. Cloudflare HTTP / WAF / Workers Logpush
```bash
python3 agentic/skills/agentic-logs-cloudflare/scripts/normalize_cloudflare.py -i cf_http.jsonl -o cf.jsonl
python3 agentic/skills/agentic-detections-core/scripts/detect_agentic.py -i cf.jsonl --md-out cf_report.md
```

### 3. Azure Activity ARM & Microsoft Entra ID Sign-In Logs
```bash
python3 agentic/skills/agentic-logs-azure-entra/scripts/normalize_azure_entra.py -i entra_arm.jsonl -o azure.jsonl
python3 agentic/skills/agentic-detections-core/scripts/detect_agentic.py -i azure.jsonl --md-out azure_report.md
```

### 4. Okta System Log
```bash
python3 agentic/skills/agentic-logs-okta/scripts/normalize_okta.py -i okta_logs.json -o okta.jsonl
python3 agentic/skills/agentic-detections-core/scripts/detect_agentic.py -i okta.jsonl --md-out okta_report.md
```

### 5. Endpoint / EDR Process Creation Logs
```bash
python3 agentic/skills/agentic-logs-endpoint/scripts/normalize_endpoint.py -i edr_procs.jsonl -o edr.jsonl
python3 agentic/skills/agentic-detections-core/scripts/detect_agentic.py -i edr.jsonl --md-out edr_report.md
```

### 6. Cross-Plane Correlation (All Vendors Together)
```bash
python3 agentic/skills/agentic-detections-core/scripts/detect_agentic.py \
  -i aws.jsonl -i cf.jsonl -i azure.jsonl -i okta.jsonl -i edr.jsonl \
  --json-out findings.json \
  --md-out cross_plane_report.md
```

## Adding a Community Vendor Plugin

1. Create `agentic/skills/agentic-logs-<vendor>/` with `SKILL.md`, `agents/openai.yaml`, and `scripts/normalize_<vendor>.py`.
2. Emit records matching `agentic/skills/agentic-detections-core/references/envelope_schema.json`.
3. Add both true-positive and benign false-positive synthetic tests to `agentic/tests/test_agentic_detections.py`.
4. Verify with:
   ```bash
   python3 scripts/skill_linter.py
   python3 -m unittest discover -s agentic/tests -v
   ```

## Attribution

Rules and indicators integrate MIT-licensed detections adapted from [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) alongside TPSE's IP/UA-agnostic behavioral invariants and public research from Microsoft, Google Threat Intelligence Group, Datadog Security Labs, Elastic Security Labs, Corelight, Cisco Talos, SOC Prime, Censys, and ReversingLabs.
