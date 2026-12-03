#!/usr/bin/env python3
"""Normalize EDR / Endpoint process creation JSON or JSONL into canonical Agentic Detections JSONL."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def normalize_record(rec: dict[str, Any], idx: int) -> dict[str, Any]:
    host = str(rec.get("DeviceName") or rec.get("hostname") or rec.get("host") or "endpoint")
    user = str(rec.get("AccountName") or rec.get("user") or "unknown")
    parent_img = str(rec.get("InitiatingProcessFileName") or rec.get("parentImage") or rec.get("parent_process") or "")
    parent_cmd = str(rec.get("InitiatingProcessCommandLine") or rec.get("parentCommandLine") or rec.get("parent_cmdline") or "")
    proc_img = str(rec.get("FileName") or rec.get("image") or rec.get("process") or "proc")
    proc_cmd = str(rec.get("ProcessCommandLine") or rec.get("commandLine") or rec.get("cmdline") or proc_img)
    return {
        "eventId": str(rec.get("ReportId") or rec.get("eventId") or f"edr:{idx}"),
        "ts": str(rec.get("Timestamp") or rec.get("TimeGenerated") or rec.get("ts") or ""),
        "sourcePlane": "endpoint",
        "service": str(rec.get("vendor") or "edr-process"),
        "actor": f"{host}:{user}",
        "action": f"proc.exec:{proc_img}",
        "target": proc_cmd[:200],
        "outcome": "WARN",
        "statusCode": 200,
        "sourceIp": str(rec.get("LocalIP") or rec.get("ip") or ""),
        "userAgent": "",
        "summary": f"parent=({parent_img} {parent_cmd}) -> child=({proc_img} {proc_cmd})"[:320],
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
    parser = argparse.ArgumentParser(description="Normalize EDR process creation logs into canonical JSONL.")
    parser.add_argument("--input", "-i", required=True, help="Input EDR JSON or JSONL path (or '-' for stdin)")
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
