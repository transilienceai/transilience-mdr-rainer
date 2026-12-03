#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${ROOT}/agentic/outputs"
mkdir -p "${OUT}"

echo "[1/3] Running unit & vendor-normalizer test suite..."
python3 -m unittest discover -s "${ROOT}/agentic/tests" -v

echo "[2/3] Generating synthetic cross-vendor smoke dataset (AWS + Cloudflare + Azure + Okta + Endpoint)..."
python3 - <<'PY' "${OUT}/synthetic_normalized.jsonl"
import json, sys
from datetime import datetime, timedelta, timezone

base = datetime(2026, 12, 3, 14, 0, 0, tzinfo=timezone.utc)
iso = lambda s: (base + timedelta(seconds=s)).isoformat().replace("+00:00", "Z")
rows = [
    {"eventId": "cf-1", "ts": iso(1), "sourcePlane": "cloudflare", "service": "edge.example.test", "actor": "ip:203.0.113.10", "action": "GET /zzz-nonexistent-xyz123", "target": "/zzz-nonexistent-xyz123", "outcome": "DENY", "statusCode": 404, "sourceIp": "203.0.113.10", "userAgent": "artex-pentest/1.0", "summary": "ARTEX probe path"},
    {"eventId": "cf-2", "ts": iso(3), "sourcePlane": "cloudflare", "service": "api.example.test", "actor": "ip:203.0.113.11", "action": "GET /api/admin", "target": "/api/admin?token=eyJhbGciOiJub25lI.payload.", "outcome": "DENY", "statusCode": 401, "sourceIp": "203.0.113.11", "userAgent": "curl/8.5", "summary": "Unsigned JWT probe"},
    {"eventId": "edr-1", "ts": iso(10), "sourcePlane": "endpoint", "service": "edr", "actor": "dev-host-01:eng", "action": "proc.exec:nuclei", "target": "nuclei -u https://target.example.test", "outcome": "WARN", "statusCode": 200, "sourceIp": "198.51.100.5", "userAgent": "", "summary": "parent=(claude-code --dangerously-skip-permissions) -> child=(nuclei)"},
]
for i in range(6):
    rows.append({"eventId": f"aws-dry-{i}", "ts": iso(20 + i * 2), "sourcePlane": "aws", "service": "ec2", "actor": "arn:aws:iam::111122223333:user/stolen", "action": f"ec2:DescribeAction{i % 3}", "target": "ec2", "outcome": "DENY", "statusCode": 403, "sourceIp": "198.51.100.10", "userAgent": "aws-cli/2", "summary": "Client.DryRunOperation"})
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    for r in rows:
        fh.write(json.dumps(r) + "\n")
PY

echo "[3/3] Running detect_agentic.py -> JSON & Markdown triage report..."
python3 "${ROOT}/agentic/skills/agentic-detections-core/scripts/detect_agentic.py" \
  --input "${OUT}/synthetic_normalized.jsonl" \
  --json-out "${OUT}/smoke_findings.json" \
  --md-out "${OUT}/smoke_triage_report.md"

cat "${OUT}/smoke_triage_report.md"
