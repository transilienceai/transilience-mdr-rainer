#!/usr/bin/env python3
"""Normalize Cloudflare HTTP/WAF/Workers Logpush JSON or JSONL into canonical Agentic Detections JSONL."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _to_iso(val: Any) -> str:
    if isinstance(val, (int, float)):
        sec = val / 1e9 if val > 1e15 else (val / 1e3 if val > 1e12 else val)
        return datetime.fromtimestamp(sec, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    return str(val or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"))


def normalize_record(rec: dict[str, Any], idx: int) -> dict[str, Any]:
    ip = str(rec.get("ClientIP") or rec.get("clientIP") or rec.get("ip") or "")
    method = str(rec.get("ClientRequestMethod") or rec.get("method") or "GET")
    uri = str(rec.get("ClientRequestURI") or rec.get("uri") or rec.get("path") or "/")
    host = str(rec.get("ClientRequestHost") or rec.get("host") or "cloudflare-edge")
    ua = str(rec.get("ClientRequestUserAgent") or rec.get("userAgent") or "")
    status = rec.get("EdgeResponseStatus") or rec.get("OriginResponseStatus") or rec.get("status")
    status_code = int(status) if isinstance(status, (int, float)) else 200
    waf_action = str(rec.get("FirewallMatchesActions") or rec.get("SecurityAction") or "")
    headers = rec.get("RequestHeaders") if isinstance(rec.get("RequestHeaders"), dict) else {}
    header_hint = " ".join(f"{k}:{v}" for k, v in headers.items() if k.lower() in {"x-artx-key", "x-artex-replay-nonce", "authorization"})

    if status_code in (401, 403) or "block" in waf_action.lower() or "deny" in waf_action.lower():
        outcome = "DENY"
    elif status_code >= 500:
        outcome = "ERROR"
    elif status_code >= 400:
        outcome = "WARN"
    else:
        outcome = "ALLOW"

    summary = f"{method} {uri} -> HTTP {status_code}"
    if header_hint:
        summary = f"{summary} [{header_hint}]"
    return {
        "eventId": str(rec.get("RayID") or rec.get("rayId") or f"cf:{idx}"),
        "ts": _to_iso(rec.get("EdgeStartTimestamp") or rec.get("timestamp") or rec.get("ts")),
        "sourcePlane": "cloudflare",
        "service": host[:80],
        "actor": f"ip:{ip}" if ip else f"cf:{host}",
        "action": f"{method} {uri.split('?')[0]}"[:160],
        "target": uri[:200],
        "outcome": outcome,
        "statusCode": status_code,
        "sourceIp": ip,
        "userAgent": ua[:160],
        "summary": summary[:320],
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
    parser = argparse.ArgumentParser(description="Normalize Cloudflare Logpush HTTP/WAF logs to canonical JSONL.")
    parser.add_argument("--input", "-i", required=True, help="Input Cloudflare JSON/JSONL path (or '-' for stdin)")
    parser.add_argument("--output", "-o", default="-", help="Output JSONL path (default: stdout)")
    args = parser.parse_args()

    out_rows = [normalize_record(r, i) for i, r in enumerate(_load(args.input))]
    out_text = "\n".join(json.dumps(r) for r in out_rows) + ("\n" if out_rows else "")
    if args.output == "-":
        sys.stdout.write(out_text)
    else:
        Path(args.output).write_text(out_text, encoding="utf-8")


if __name__ == "__main__":
    main()
