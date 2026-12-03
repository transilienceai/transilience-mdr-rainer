#!/usr/bin/env python3
"""Normalize AWS CloudTrail (Records, LookupEvents, JSONL) and GuardDuty JSON into canonical JSONL."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def _extract_records(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, list):
        return [r for r in raw if isinstance(r, dict)]
    if isinstance(raw, dict):
        if isinstance(raw.get("Records"), list):
            return [r for r in raw["Records"] if isinstance(r, dict)]
        if isinstance(raw.get("Events"), list):
            out: list[dict[str, Any]] = []
            for ev in raw["Events"]:
                if isinstance(ev, dict) and isinstance(ev.get("CloudTrailEvent"), str):
                    try:
                        out.append(json.loads(ev["CloudTrailEvent"]))
                        continue
                    except Exception:
                        pass
                if isinstance(ev, dict):
                    out.append(ev)
            return out
        if isinstance(raw.get("Findings"), list):
            return [r for r in raw["Findings"] if isinstance(r, dict)]
        return [raw]
    return []


def normalize_record(rec: dict[str, Any], idx: int) -> dict[str, Any]:
    # GuardDuty finding shape
    if "Type" in rec and "Severity" in rec and "Resource" in rec:
        sev = float(rec.get("Severity") or 0)
        res = rec.get("Resource") if isinstance(rec.get("Resource"), dict) else {}
        access_key = res.get("AccessKeyDetails") if isinstance(res.get("AccessKeyDetails"), dict) else {}
        actor = str(access_key.get("PrincipalId") or access_key.get("UserName") or res.get("ResourceType") or "aws-resource")
        return {
            "eventId": str(rec.get("Id") or f"gd:{idx}"),
            "ts": str(rec.get("UpdatedAt") or rec.get("CreatedAt") or ""),
            "sourcePlane": "aws",
            "service": "aws-guardduty",
            "actor": actor,
            "action": str(rec.get("Type") or "guardduty:finding"),
            "target": str(rec.get("Arn") or rec.get("Id") or "aws-account"),
            "outcome": "ERROR" if sev >= 7.0 else ("WARN" if sev >= 4.0 else "ALLOW"),
            "statusCode": 500 if sev >= 7.0 else 200,
            "sourceIp": "aws-cloud",
            "userAgent": "aws-guardduty",
            "summary": f"{rec.get('Title') or rec.get('Type')} (severity={sev})",
        }

    # CloudTrail event shape
    uid = rec.get("userIdentity") if isinstance(rec.get("userIdentity"), dict) else {}
    actor = str(uid.get("arn") or uid.get("principalId") or uid.get("userName") or uid.get("type") or "aws:unknown")
    event_source = str(rec.get("eventSource") or "cloudtrail").split(".")[0]
    event_name = str(rec.get("eventName") or "unknown")
    err_code = str(rec.get("errorCode") or "")
    err_msg = str(rec.get("errorMessage") or "")
    req_params = rec.get("requestParameters") if isinstance(rec.get("requestParameters"), dict) else {}
    target = str(
        req_params.get("secretId")
        or req_params.get("roleArn")
        or req_params.get("bucketName")
        or req_params.get("name")
        or req_params.get("userName")
        or rec.get("eventSource")
        or "aws"
    )
    is_deny = any(k in err_code.lower() for k in ("denied", "unauthorized", "dryrun", "forbidden"))
    outcome = "DENY" if is_deny else ("ERROR" if err_code else "ALLOW")
    status_code = 403 if is_deny else (500 if err_code else 200)
    summary = f"{event_source}:{event_name}" + (f" ({err_code}: {err_msg})" if err_code else "")
    return {
        "eventId": str(rec.get("eventID") or f"ct:{idx}"),
        "ts": str(rec.get("eventTime") or ""),
        "sourcePlane": "aws",
        "service": event_source,
        "actor": actor,
        "action": f"{event_source}:{event_name}",
        "target": target,
        "outcome": outcome,
        "statusCode": status_code,
        "sourceIp": str(rec.get("sourceIPAddress") or ""),
        "userAgent": str(rec.get("userAgent") or ""),
        "summary": summary[:320],
    }


def load_raw(path: str) -> list[dict[str, Any]]:
    text = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    stripped = text.strip()
    if not stripped:
        return []
    try:
        return _extract_records(json.loads(stripped))
    except json.JSONDecodeError:
        out: list[dict[str, Any]] = []
        for line in stripped.splitlines():
            if line.strip():
                out.extend(_extract_records(json.loads(line)))
        return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Normalize AWS CloudTrail / GuardDuty logs into canonical JSONL.")
    parser.add_argument("--input", "-i", required=True, help="Path to CloudTrail/GuardDuty JSON or JSONL (or '-' for stdin)")
    parser.add_argument("--output", "-o", default="-", help="Output JSONL path (default: stdout)")
    args = parser.parse_args()

    records = [normalize_record(r, idx) for idx, r in enumerate(load_raw(args.input))]
    out_text = "\n".join(json.dumps(r) for r in records) + ("\n" if records else "")
    if args.output == "-":
        sys.stdout.write(out_text)
    else:
        Path(args.output).write_text(out_text, encoding="utf-8")


if __name__ == "__main__":
    main()
