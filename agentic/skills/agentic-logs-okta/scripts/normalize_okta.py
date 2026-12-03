#!/usr/bin/env python3
"""Normalize Okta System Log JSON or JSONL into canonical Agentic Detections JSONL."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def normalize_record(rec: dict[str, Any], idx: int) -> dict[str, Any]:
    client = rec.get("client") if isinstance(rec.get("client"), dict) else {}
    ua_obj = client.get("userAgent") if isinstance(client.get("userAgent"), dict) else {}
    actor_obj = rec.get("actor") if isinstance(rec.get("actor"), dict) else {}
    outcome_obj = rec.get("outcome") if isinstance(rec.get("outcome"), dict) else {}
    targets = rec.get("target") if isinstance(rec.get("target"), list) else []
    first_target = targets[0] if targets and isinstance(targets[0], dict) else {}

    ip = str(client.get("ipAddress") or "")
    ua = str(ua_obj.get("rawUserAgent") or "")
    actor = str(actor_obj.get("alternateId") or actor_obj.get("id") or (f"ip:{ip}" if ip else "okta:unknown"))
    target = str(first_target.get("alternateId") or first_target.get("displayName") or actor)
    event_type = str(rec.get("eventType") or "okta.event")
    result = str(outcome_obj.get("result") or "SUCCESS").upper()
    reason = str(outcome_obj.get("reason") or "")
    failed = result in {"FAILURE", "DENY", "CHALLENGE"}
    return {
        "eventId": str(rec.get("uuid") or f"okta:{idx}"),
        "ts": str(rec.get("published") or ""),
        "sourcePlane": "okta",
        "service": "okta-system-log",
        "actor": f"ip:{ip}" if ip and failed else actor,
        "action": event_type,
        "target": target,
        "outcome": "DENY" if failed else "ALLOW",
        "statusCode": 401 if failed else 200,
        "sourceIp": ip,
        "userAgent": ua,
        "summary": f"{event_type} result={result} target={target}" + (f" reason={reason}" if reason else ""),
    }


def _load(path: str) -> list[dict[str, Any]]:
    text = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    stripped = text.strip()
    if not stripped:
        return []
    if stripped.startswith("["):
        return [r for r in json.loads(stripped) if isinstance(r, dict)]
    return [json.loads(line) for line in stripped.splitlines() if line.strip()]


def main() -> None:
    parser = argparse.ArgumentParser(description="Normalize Okta System Log JSON/JSONL into canonical JSONL.")
    parser.add_argument("--input", "-i", required=True, help="Input Okta JSON or JSONL path (or '-' for stdin)")
    parser.add_argument("--output", "-o", default="-", help="Output JSONL path (default: stdout)")
    args = parser.parse_args()

    rows = [normalize_record(r, i) for i, r in enumerate(_load(args.input))]
    out_text = "\n".join(json.dumps(r) for r in rows) + ("\n" if rows else "")
    if args.output == "-":
        sys.stdout.write(out_text)
    else:
        Path(args.output).write_text(out_text, encoding="utf-8")


if __name__ == "__main__":
    main()
