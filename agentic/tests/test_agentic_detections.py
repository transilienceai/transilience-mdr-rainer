#!/usr/bin/env python3
"""End-to-end synthetic unit tests for Agentic Detections core + all 5 vendor normalizers."""
from __future__ import annotations

import importlib.util
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load(rel_path: str, name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


detect = _load("skills/agentic-detections-core/scripts/detect_agentic.py", "detect_agentic")
norm_aws = _load("skills/agentic-logs-aws/scripts/normalize_aws.py", "normalize_aws")
norm_cf = _load("skills/agentic-logs-cloudflare/scripts/normalize_cloudflare.py", "normalize_cloudflare")
norm_az = _load("skills/agentic-logs-azure-entra/scripts/normalize_azure_entra.py", "normalize_azure_entra")
norm_okta = _load("skills/agentic-logs-okta/scripts/normalize_okta.py", "normalize_okta")
norm_edr = _load("skills/agentic-logs-endpoint/scripts/normalize_endpoint.py", "normalize_endpoint")


class AgenticDetectionsTests(unittest.TestCase):
    def test_secret_redaction_preserves_unsigned_jwt_marker(self) -> None:
        self.assertEqual(detect.redact_text("Bearer eyJhbGciOiJIUzI1NiJ9.abcdef1234567890"), "Bearer [REDACTED]")
        self.assertIn("[UNSIGNED_JWT_ALG_NONE]", detect.redact_text("/api?token=eyJhbGciOiJub25lI.payload."))

    def test_all_vendor_normalizers_and_eleven_rules_with_zero_benign_fp(self) -> None:
        base = datetime(2026, 12, 3, 14, 0, 0, tzinfo=timezone.utc)
        iso = lambda s: (base + timedelta(seconds=s)).isoformat().replace("+00:00", "Z")
        events = []

        # 1. AWS CloudTrail: DryRun burst + canary + kill-chain compression + velocity
        for i in range(6):
            events.append(norm_aws.normalize_record({
                "eventID": f"aws-dry-{i}", "eventTime": iso(i * 2), "eventSource": "ec2.amazonaws.com",
                "eventName": f"DescribeAction{i % 3}", "errorCode": "Client.DryRunOperation",
                "sourceIPAddress": "198.51.100.10", "userAgent": "aws-cli/2.15",
                "userIdentity": {"arn": "arn:aws:iam::111122223333:user/stolen-key"},
            }, i))
        for idx, (src, name, target, err) in enumerate([
            ("secretsmanager.amazonaws.com", "GetSecretValue", "canary-prod-secret", "AccessDenied"),
            ("sts.amazonaws.com", "AssumeRole", "arn:aws:iam::111122223333:role/admin", "AccessDenied"),
            ("iam.amazonaws.com", "ListRoles", "iam-roles", ""),
            ("s3.amazonaws.com", "GetObject", "sensitive-export-bucket", ""),
        ]):
            events.append(norm_aws.normalize_record({
                "eventID": f"aws-kc-{idx}", "eventTime": iso(20 + idx * 10), "eventSource": src,
                "eventName": name, "errorCode": err, "sourceIPAddress": f"198.51.100.{20 + idx}",
                "userAgent": f"sdk-v{idx}", "requestParameters": {"secretId": target},
                "userIdentity": {"arn": "arn:aws:iam::111122223333:role/artex-bot"},
            }, idx))

        # 2. Cloudflare HTTP/WAF: ARTEX UA + probe + unsigned JWT + benign Cartex/1.0 (must NOT fire)
        events.append(norm_cf.normalize_record({
            "RayID": "cf-artex-1", "EdgeStartTimestamp": iso(60), "ClientIP": "203.0.113.10",
            "ClientRequestHost": "app.example.test", "ClientRequestMethod": "GET",
            "ClientRequestURI": "/zzz-nonexistent-xyz123", "ClientRequestUserAgent": "artex-pentest/1.0",
            "EdgeResponseStatus": 404,
        }, 0))
        events.append(norm_cf.normalize_record({
            "RayID": "cf-jwt-1", "EdgeStartTimestamp": iso(62), "ClientIP": "203.0.113.11",
            "ClientRequestHost": "app.example.test", "ClientRequestMethod": "GET",
            "ClientRequestURI": "/api/admin?token=eyJhbGciOiJub25lI.payload.",
            "ClientRequestUserAgent": "curl/8.5", "EdgeResponseStatus": 401,
        }, 1))
        events.append(norm_cf.normalize_record({
            "RayID": "cf-benign-cartex", "EdgeStartTimestamp": iso(63), "ClientIP": "203.0.113.99",
            "ClientRequestHost": "app.example.test", "ClientRequestMethod": "GET",
            "ClientRequestURI": "/health", "ClientRequestUserAgent": "Cartex/1.0",
            "EdgeResponseStatus": 200,
        }, 2))
        events.append(norm_cf.normalize_record({
            "RayID": "cf-benign-claude", "EdgeStartTimestamp": iso(64), "ClientIP": "203.0.113.98",
            "ClientRequestHost": "docs.example.test", "ClientRequestMethod": "GET",
            "ClientRequestURI": "/guide", "ClientRequestUserAgent": "Claude-User (claude-code/1.0)",
            "EdgeResponseStatus": 200,
        }, 3))

        # 3. Azure Entra + ARM: ARM validate sweep (5 calls)
        for i in range(5):
            events.append(norm_az.normalize_record({
                "EventDataId": f"arm-val-{i}", "TimeGenerated": iso(70 + i * 2),
                "Caller": "sp-az-probe@example.test",
                "OperationNameValue": "Microsoft.Resources/deployments/validate/action",
                "ActivityStatusValue": "Succeeded", "ResourceId": f"/subscriptions/0000/rg-{i}",
                "CallerIpAddress": "203.0.113.15",
            }, i))

        # 4. Okta System Log: Storm-0940 fixed-rhythm password spray (5 fails, 1.5s apart)
        for i in range(5):
            events.append(norm_okta.normalize_record({
                "uuid": f"okta-spray-{i}", "published": iso(100 + i * 1.5),
                "eventType": "user.session.start",
                "client": {"ipAddress": "203.0.113.30", "userAgent": {"rawUserAgent": "python-requests/2.31"}},
                "actor": {"alternateId": f"user{i}@example.test"},
                "target": [{"alternateId": f"user{i}@example.test"}],
                "outcome": {"result": "FAILURE", "reason": "INVALID_CREDENTIALS"},
            }, i))

        # 5. Endpoint EDR: coding-agent CLI spawning nuclei + benign developer claude-code run
        events.append(norm_edr.normalize_record({
            "ReportId": "edr-cli-1", "Timestamp": iso(120), "DeviceName": "dev-host-01",
            "AccountName": "eng", "InitiatingProcessFileName": "claude-code",
            "InitiatingProcessCommandLine": "claude-code --dangerously-skip-permissions",
            "FileName": "nuclei", "ProcessCommandLine": "nuclei -u https://target.example.test",
        }, 0))
        events.append(norm_edr.normalize_record({
            "ReportId": "edr-benign-1", "Timestamp": iso(125), "DeviceName": "dev-host-02",
            "AccountName": "eng2", "InitiatingProcessFileName": "claude-code",
            "InitiatingProcessCommandLine": "claude-code --dangerously-skip-permissions",
            "FileName": "pytest", "ProcessCommandLine": "pytest tests/",
        }, 1))

        # 6. Velocity burst (20 ops across 5 actions in 30s)
        for i in range(20):
            events.append({
                "eventId": f"vel-{i}", "ts": iso(140 + i), "sourcePlane": "edge", "service": "api",
                "actor": "sp:fast-enum", "action": f"api.enum_{i % 5}", "target": f"/v1/item/{i}",
                "outcome": "ALLOW", "statusCode": 200, "sourceIp": "198.51.100.50", "userAgent": "go-http/2",
                "summary": f"Rapid API enum {i}",
            })

        report = detect.evaluate_events(events)
        sigs = {d["signature"] for d in report["detections"]}
        expected = {
            "AGENTIC_VELOCITY_BURST",
            "AGENTIC_ADAPTIVE_PIVOT_LOOP",
            "AGENTIC_KILL_CHAIN_COMPRESSION",
            "MULTI_TENANT_SP_FANOUT",
            "AGENTIC_CANARY_TRIP",
            "ARTEX_CONTROL_PLANE_ANOMALY",
            "AGENTIC_FRAMEWORK_FINGERPRINT",
            "AGENTIC_UNSIGNED_JWT_PROBE",
            "AGENTIC_CLOUD_PERMISSION_SWEEP",
            "AGENTIC_FIXED_RHYTHM_SPRAY",
            "AGENTIC_CLI_ATTACK_TOOL_SPAWN",
        }
        self.assertEqual(expected - sigs, set(), f"Missing signatures: {expected - sigs}")

        # Verify zero false positives on benign actors
        flagged_actors = {d["actor"] for d in report["detections"]}
        self.assertNotIn("ip:203.0.113.99", flagged_actors)  # Cartex/1.0
        self.assertNotIn("ip:203.0.113.98", flagged_actors)  # Benign Claude-User doc fetch
        self.assertNotIn("dev-host-02:eng2", flagged_actors)  # Benign claude-code pytest

        md = detect.render_markdown(report)
        self.assertIn("Unknown is not green", md)
        self.assertIn("ThreatDefence/agentic-attack-detections", md)


if __name__ == "__main__":
    unittest.main()
