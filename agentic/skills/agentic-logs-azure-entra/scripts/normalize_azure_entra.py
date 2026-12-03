#!/usr/bin/env python3
"""Normalize Azure Entra ID SigninLogs and Azure Activity ARM logs into canonical JSONL."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def normalize_record(rec: dict[str, Any], idx: int) -> dict[str, Any]:
    # Entra ID SigninLogs / AADNonInteractiveUserSignInLogs
    if "UserPrincipalName" in rec or "ResultType" in rec:
        result_type = str(rec.get("ResultType") or "0")
        ok = result_type == "0"
        ip = str(rec.get("IPAddress") or "")
        upn = str(rec.get("UserPrincipalName") or rec.get("AppDisplayName") or "entra-user")
        ua = str(rec.get("UserAgent") or "")
        return {
            "eventId": str(rec.get("Id") or rec.get("CorrelationId") or f"entra:{idx}"),
            "ts": str(rec.get("TimeGenerated") or rec.get("CreatedDateTime") or ""),
            "sourcePlane": "azure",
            "service": "entra-id",
            "actor": f"ip:{ip}" if ip else upn,
            "action": "entra:signin",
            "target": upn,
            "outcome": "ALLOW" if ok else "DENY",
            "statusCode": 200 if ok else 401,
            "sourceIp": ip,
            "userAgent": ua,
            "summary": f"Entra sign-in for {upn} ResultType={result_type} App={rec.get('AppDisplayName') or 'unknown'}",
        }

    # Azure Activity / ARM log shape
    caller = str(rec.get("Caller") or rec.get("caller") or "azure-caller")
    op = str(rec.get("OperationNameValue") or rec.get("operationName") or "azure:activity")
    status = str(rec.get("ActivityStatusValue") or rec.get("status") or "Succeeded")
    target = str(rec.get("ResourceId") or rec.get("resourceId") or rec.get("ResourceGroup") or "azure-sub")
    ip = str(rec.get("CallerIpAddress") or rec.get("callerIpAddress") or "")
    failed = status.lower() in {"failed", "failure", "denied", "forbidden"}
    return {
        "eventId": str(rec.get("EventDataId") or rec.get("CorrelationId") or f"arm:{idx}"),
        "ts": str(rec.get("TimeGenerated") or rec.get("eventTimestamp") or ""),
        "sourcePlane": "azure",
        "service": "azure-arm",
        "actor": caller,
        "action": op,
        "target": target,
        "outcome": "DENY" if "denied" in status.lower() or "forbidden" in status.lower() else ("ERROR" if failed else "ALLOW"),
        "statusCode": 403 if failed else 200,
        "sourceIp": ip,
        "userAgent": str(rec.get("UserAgent") or ""),
        "summary": f"{op} status={status} on {target}",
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
    parser = argparse.ArgumentParser(description="Normalize Azure Activity & Entra ID logs into canonical JSONL.")
    parser.add_argument("--input", "-i", required=True, help="Input Azure/Entra JSON or JSONL path (or '-' for stdin)")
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
