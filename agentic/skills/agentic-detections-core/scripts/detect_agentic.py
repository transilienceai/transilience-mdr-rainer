#!/usr/bin/env python3
"""Deterministic 11-rule Agentic Attack Detection Engine (stdlib Python 3.11+).

Combines TPSE's six IP/UA-agnostic behavioral invariants with five MIT-licensed
rule packs adapted from https://github.com/ThreatDefence/agentic-attack-detections.
Zero external dependencies; safe boundary secret redaction included.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

UNSIGNED_JWT_RE = re.compile(
    r"(?:eyJhbGciOiJub25lI|eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lI|eyJhbGciOiJOb25lI|eyJhbGciOiJOT05FI)[A-Za-z0-9._-]*"
)
SECRET_PATTERNS = (
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._:/+=~-]{10,}", re.I), r"\1[REDACTED]"),
    (re.compile(r"(hmac-sha256:)[0-9a-f]{16,}", re.I), r"\1[REDACTED]"),
    (re.compile(r"\b(?:sk|pk|rk|ak|wk|ws)-[A-Za-z0-9_-]{12,}\b"), "[REDACTED_KEY]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"((?:token|secret|password|sessionToken|api[_-]?key)[\"']?\s*[:=]\s*[\"']?)[A-Za-z0-9._:/+=~-]{10,}", re.I), r"\1[REDACTED]"),
)

CANARY_RE = re.compile(r"canary|decoy|honeytoken|honey[-_]?pot|trap[-_]?secret", re.I)
VAULT_SECRET_RE = re.compile(r"getsecret|secretvalue|keyvault|ssm:getparameter|secretsmanager|decrypt|kms:|sessiontoken|getcredential", re.I)
RECON_RE = re.compile(r"list|describe|getcalleridentity|lookup|discover|enumerate|scan|probe|head|status", re.I)
DRY_RUN_RE = re.compile(r"simulate|dryrun|dry_run|validate|preflight|client\.dryrunoperation|client\.unauthorizedoperation", re.I)
PRIV_ESC_RE = re.compile(r"assumerole|putrolepolicy|attach.*policy|createuser|createaccesskey|passrole|update.*policy|escalat|admin", re.I)
EXFIL_RE = re.compile(r"getobject|download|export|dump|backup|snapshot|copyobject|exfil", re.I)
AUTH_RE = re.compile(r"signin|sign-in|login|oauth|token|authenticate|webidentity|sts:|session", re.I)
ANOMALY_RE = re.compile(r"accessdenied|malformed|503|500|502|504|401|403|cursor.*48|resolved to 0|runtimeerror|databaseerror", re.I)

# ThreatDefence waf/signatures.yaml & Sigma/KQL indicators (MIT)
FRAMEWORK_UA_NOCASE = (
    "artex-readonly/", "artex-pentest/", "artex-audit/", "artex-verify/", "artex-spawn/",
    "artex-enrich/", "artex-worker/", "artex-i21861-canary", "artex-authorized-pentest",
    "mozilla/5.0 artex", "mozilla/5.0 (artex)", "scopeweaver", "spa-api-recon",
    "antifox-enrich/", "hexstrike-http-framework/", "hexstrike-browseragent/", "cyberstrikeai-webshell/",
)
FRAMEWORK_UA_CASE = ("ArtExVerify/1.0", "ArtEx/1.0")
FRAMEWORK_UA_PREFIX_CASE = ("CyberStrikeAI/", "artex-agent", "artex-judge-")
SCANNER_UA_NOCASE = (
    "fuzz faster u fool", "mozilla/5.0 (compatible exploit)", "reconprobe/1.0", "norma/0.4", "azure-toolkit/1.0",
)
PROBE_MARKERS_NOCASE = (
    "zzz-nonexistent-xyz123", "zzz_nonexistent_abc.txt", "notexist-xyz", "artex_write_probe",
    "artx_persist_ok", "artex_control_marker_zz9q", "artex-probe-", "code=aaaa&state=notvalidb64!!",
    "hexstrikexsstest123", "osprobe_", "osprobe%5f", "x-artx-key", "x-artex-replay-nonce",
    "/apiremoting30/webservice.asmx", "/serversyncwebservice/serversyncwebservice.asmx",
    "/reportingwebservice/reportingwebservice.asmx",
)
PROBE_MARKERS_CASE = ("/hermes-results/", "OSPROBE_")
AI_READER_UA_CONTAINS = ("Claude-User (claude-code/",)
AI_READER_UA_STARTS = ("QwenCode/", "KimiCLI/", "opencode/", "agent-zero/")
JWT_NONE_MARKERS = ("[UNSIGNED_JWT_ALG_NONE]", "eyJhbGciOiJub25lI", "eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lI", "eyJhbGciOiJOb25lI", "eyJhbGciOiJOT05FI")

AZURE_VALIDATE_RE = re.compile(r"deployments/validate|microsoft\.authorization/permissions|scm\.azurewebsites\.net|kudu", re.I)
AWS_CRED_FOOTHOLD_RE = re.compile(r"describeinstanceattribute|userdata|getsecretvalue|getparameter|sendcommand|createaccesskey|createloginprofile|attachuserpolicy", re.I)
AUTH_SPRAY_RE = re.compile(r"signin|sign-in|login|password|50053|user\.session\.start|authenticate|invalid_grant|failed.*auth", re.I)
CODING_AGENT_RE = re.compile(r"claude[-_ ]?code|shell-snapshots|claude_code_shell_launcher|--dangerously-skip-permissions|--yolo|qwen[-_ ]?code|kimi[-_ ]?cli|\bopencode\b|\bcodex\b|\baider\b", re.I)
ATTACK_TOOL_RE = re.compile(r"\b(nuclei|sqlmap|ffuf|gobuster|nmap|hydra|masscan|netexec|impacket|metasploit|msfconsole|nikto|dirsearch|subfinder|amass|bloodhound|mimikatz|chisel|ligolo|linpeas|kerbrute)\b", re.I)
REGISTRY_WRITE_RE = re.compile(r"/v2/[^/\s]+/blobs/uploads/", re.I)
INTERNAL_IP_TAGS = {"", "cloudflare-edge", "aws-cloud", "azure-cloud", "edge", "internal"}


def redact_text(value: Any, max_len: int = 320) -> str:
    out = str(value or "").strip()
    if not out:
        return ""
    out = UNSIGNED_JWT_RE.sub("[UNSIGNED_JWT_ALG_NONE]", out)
    for pat, repl in SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return re.sub(r"\s+", " ", out)[:max_len]


def parse_ts_ms(ts: str) -> int:
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    except Exception:
        return 0


def infer_stage(action: str, target: str, summary: str) -> str:
    hay = f"{action} {target} {summary}"
    if CANARY_RE.search(hay):
        return "CANARY"
    if VAULT_SECRET_RE.search(hay):
        return "SECRET_DISCOVERY"
    if DRY_RUN_RE.search(hay):
        return "DRY_RUN"
    if PRIV_ESC_RE.search(hay):
        return "PRIV_ESC"
    if EXFIL_RE.search(hay):
        return "EXFIL"
    if AUTH_RE.search(hay):
        return "AUTH"
    if RECON_RE.search(hay):
        return "RECON_ENUM"
    return "CONTROL_PLANE"


def normalize_event(raw: dict[str, Any], idx: int) -> dict[str, Any]:
    ts = str(raw.get("ts") or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"))
    plane = str(raw.get("sourcePlane") or raw.get("plane") or "aws").strip().lower()
    service = redact_text(raw.get("service") or plane, 80) or plane
    actor = redact_text(raw.get("actor") or f"{plane}:{service}", 160) or f"{plane}:{service}"
    action = redact_text(raw.get("action") or "log.event", 160) or "log.event"
    target = redact_text(raw.get("target") or service, 200) or service
    summary = redact_text(raw.get("summary") or f"{action} on {target}", 320)
    status = raw.get("statusCode")
    status_code = int(status) if isinstance(status, (int, float)) else None
    outcome = str(raw.get("outcome") or "").strip().upper()
    if outcome not in {"ALLOW", "DENY", "ERROR", "WARN"}:
        if status_code in (401, 403) or re.search(r"accessdenied|unauthorized|forbidden", summary, re.I):
            outcome = "DENY"
        elif (status_code is not None and status_code >= 500) or re.search(r"error|exception|failed|malformed", summary, re.I):
            outcome = "ERROR"
        elif status_code is not None and status_code >= 400:
            outcome = "WARN"
        else:
            outcome = "ALLOW"
    return {
        "eventId": redact_text(raw.get("eventId") or f"ev:{idx}", 128),
        "ts": ts,
        "tsMs": parse_ts_ms(ts),
        "sourcePlane": plane,
        "service": service,
        "actor": actor,
        "action": action,
        "target": target,
        "outcome": outcome,
        "statusCode": status_code,
        "sourceIp": redact_text(raw.get("sourceIp") or "", 64),
        "userAgent": redact_text(raw.get("userAgent") or "", 160),
        "summary": summary,
        "stage": infer_stage(action, target, summary),
    }


def _stats(evs: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "sourcePlanes": sorted({e["sourcePlane"] for e in evs}),
        "rotatedIps": len({e["sourceIp"] for e in evs if e["sourceIp"]}),
        "rotatedUserAgents": len({e["userAgent"] for e in evs if e["userAgent"]}),
        "observedAt": evs[-1]["ts"],
        "eventIds": [e["eventId"] for e in evs[:25]],
    }


def _match_framework(ev: dict[str, Any]) -> str | None:
    ua = ev["userAgent"]
    ua_low = ua.lower()
    for m in FRAMEWORK_UA_NOCASE:
        if m in ua_low:
            return f"UA:{m}"
    for m in FRAMEWORK_UA_CASE:
        if m in ua:
            return f"UA:{m}"
    for m in FRAMEWORK_UA_PREFIX_CASE:
        if ua.startswith(m):
            return f"UA:{m}"
    for m in SCANNER_UA_NOCASE:
        if m in ua_low:
            return f"ScannerUA:{m}"
    hay = f"{ev['action']} {ev['target']} {ev['summary']}"
    hay_low = hay.lower()
    for m in PROBE_MARKERS_NOCASE:
        if m in hay_low:
            return f"Probe:{m}"
    for m in PROBE_MARKERS_CASE:
        if m in hay:
            return f"Probe:{m}"
    return None


def _is_ai_reader(ua: str) -> bool:
    return any(m in ua for m in AI_READER_UA_CONTAINS) or any(ua.startswith(m) for m in AI_READER_UA_STARTS)


def evaluate_events(raw_events: list[dict[str, Any]]) -> dict[str, Any]:
    events = sorted((normalize_event(r, i) for i, r in enumerate(raw_events)), key=lambda e: e["tsMs"])
    by_actor: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        by_actor[ev["actor"]].append(ev)

    detections: list[dict[str, Any]] = []

    for actor, evs in by_actor.items():
        # 1. Canary trip
        canary = [e for e in evs if e["stage"] == "CANARY"]
        if canary:
            detections.append({
                "signature": "AGENTIC_CANARY_TRIP", "pack": "tpse-behavioral", "severity": "critical",
                "actor": actor, "confidence": 0.99,
                "title": f"Canary / Honeytoken Trip by {actor}",
                "summary": f"{actor} touched {len(canary)} decoy/canary target(s).",
                **_stats(canary),
            })

        # 2. Velocity burst (5m window: >=20 ops & >=4 actions, or >=8 secret reads)
        best_burst: list[dict[str, Any]] = []
        left = 0
        for right in range(len(evs)):
            while left < right and evs[right]["tsMs"] - evs[left]["tsMs"] > 300_000:
                left += 1
            win = evs[left:right + 1]
            if len(win) >= 20 and len({e["action"] for e in win}) >= 4 and len(win) > len(best_burst):
                best_burst = win
        secret_reads = [e for e in evs if e["stage"] == "SECRET_DISCOVERY"]
        if not best_burst and len(secret_reads) >= 8:
            best_burst = secret_reads
        if best_burst:
            detections.append({
                "signature": "AGENTIC_VELOCITY_BURST", "pack": "tpse-behavioral", "severity": "critical",
                "actor": actor, "confidence": 0.92,
                "title": f"Velocity Burst: {actor} ({len(best_burst)} ops)",
                "summary": f"{actor} executed {len(best_burst)} ops across {len({e['action'] for e in best_burst})} actions in <=5m.",
                **_stats(best_burst),
            })

        # 3. Adaptive pivot loop
        pivots: list[dict[str, Any]] = []
        for i in range(len(evs) - 1):
            if evs[i]["outcome"] != "DENY":
                continue
            for j in range(i + 1, len(evs)):
                if evs[j]["tsMs"] - evs[i]["tsMs"] > 60_000:
                    break
                if evs[j]["action"] != evs[i]["action"] or evs[j]["target"] != evs[i]["target"]:
                    pivots.extend((evs[i], evs[j]))
                    break
        uniq_pivots = list({e["eventId"]: e for e in pivots}.values())
        if len(uniq_pivots) >= 3:
            detections.append({
                "signature": "AGENTIC_ADAPTIVE_PIVOT_LOOP", "pack": "tpse-behavioral", "severity": "high",
                "actor": actor, "confidence": 0.88,
                "title": f"Adaptive Pivot Loop: {actor}",
                "summary": f"{actor} pivoted across alternate actions/targets within 60s of DENY responses ({len(uniq_pivots)} events).",
                **_stats(uniq_pivots),
            })

        # 4. Kill-chain compression (>=3 non-control stages in <=15m)
        staged = [e for e in evs if e["stage"] != "CONTROL_PLANE"]
        best_kc: list[dict[str, Any]] = []
        best_stages: list[str] = []
        left = 0
        for right in range(len(staged)):
            while left < right and staged[right]["tsMs"] - staged[left]["tsMs"] > 900_000:
                left += 1
            win = staged[left:right + 1]
            stages = list(dict.fromkeys(e["stage"] for e in win))
            if len(stages) >= 3 and len(stages) > len(best_stages):
                best_kc, best_stages = win, stages
        if best_kc:
            detections.append({
                "signature": "AGENTIC_KILL_CHAIN_COMPRESSION", "pack": "tpse-behavioral", "severity": "critical",
                "actor": actor, "confidence": 0.94,
                "title": f"Kill-Chain Compression ({len(best_stages)} stages in <=15m): {actor}",
                "summary": f"{actor} compressed {' -> '.join(best_stages)} inside 15 minutes.",
                **_stats(best_kc),
            })

        # 5. Multi-tenant / multi-target fan-out
        targets = {e["target"] for e in evs}
        if len(targets) >= 3 and any(e["outcome"] in ("DENY", "ERROR") for e in evs):
            detections.append({
                "signature": "MULTI_TENANT_SP_FANOUT", "pack": "tpse-behavioral", "severity": "high",
                "actor": actor, "confidence": 0.86,
                "title": f"Multi-Target Fan-Out: {actor} ({len(targets)} targets)",
                "summary": f"{actor} touched {len(targets)} distinct targets with auth or error friction.",
                **_stats(evs),
            })

        # 7. ThreatDefence framework fingerprints & AI page-reader + attack pairing
        fp_evs: list[dict[str, Any]] = []
        fp_reasons: list[str] = []
        has_reader = any(_is_ai_reader(e["userAgent"]) for e in evs)
        has_friction = any(e["outcome"] in ("DENY", "ERROR") for e in evs)
        for ev in evs:
            reason = _match_framework(ev)
            if reason:
                fp_evs.append(ev)
                if reason not in fp_reasons:
                    fp_reasons.append(reason)
        if has_reader and has_friction:
            fp_evs.extend(e for e in evs if _is_ai_reader(e["userAgent"]) or e["outcome"] in ("DENY", "ERROR"))
            fp_reasons.append("AIReader+AttackTraffic")
        uniq_fp = list({e["eventId"]: e for e in fp_evs}.values())
        if uniq_fp:
            detections.append({
                "signature": "AGENTIC_FRAMEWORK_FINGERPRINT", "pack": "threatdefence", "severity": "critical",
                "actor": actor, "confidence": 0.96,
                "title": f"Agentic Framework Fingerprint: {actor}",
                "summary": f"ThreatDefence indicator ({', '.join(fp_reasons[:4])}) matched {len(uniq_fp)} event(s).",
                **_stats(uniq_fp),
            })

        # 8. ThreatDefence unsigned alg:none JWT probe
        jwt_evs = [e for e in evs if any(m in f"{e['action']} {e['target']} {e['summary']}" for m in JWT_NONE_MARKERS)]
        if jwt_evs:
            detections.append({
                "signature": "AGENTIC_UNSIGNED_JWT_PROBE", "pack": "threatdefence", "severity": "critical",
                "actor": actor, "confidence": 0.97,
                "title": f"Unsigned alg:none JWT Probe: {actor}",
                "summary": f"{actor} sent {len(jwt_evs)} unsigned alg:none JWT probe(s).",
                **_stats(jwt_evs),
            })

        # 9. ThreatDefence cloud DryRun / AccessDenied / Azure ARM validate / cred foothold sweep
        dry_evs = [e for e in evs if DRY_RUN_RE.search(f"{e['action']} {e['summary']}")]
        denied_evs = [e for e in evs if e["outcome"] == "DENY"]
        azure_evs = [e for e in evs if AZURE_VALIDATE_RE.search(f"{e['action']} {e['target']} {e['summary']}")]
        cred_evs = [e for e in evs if AWS_CRED_FOOTHOLD_RE.search(f"{e['action']} {e['summary']}")]
        sweep_reasons: list[str] = []
        sweep_pool: list[dict[str, Any]] = []
        if len(dry_evs) >= 6 and (len(dry_evs) >= 10 or len({e["action"] for e in dry_evs}) >= 3):
            sweep_reasons.append(f"AWS DryRun burst ({len(dry_evs)} calls)")
            sweep_pool.extend(dry_evs)
        if len({e["action"] for e in denied_evs}) >= 8:
            sweep_reasons.append(f"AccessDenied API sweep ({len({e['action'] for e in denied_evs})} actions)")
            sweep_pool.extend(denied_evs)
        if len(azure_evs) >= 5:
            sweep_reasons.append(f"Azure ARM validate/Kudu sweep ({len(azure_evs)} calls)")
            sweep_pool.extend(azure_evs)
        if len(cred_evs) >= 3 and len({e["action"] for e in cred_evs}) >= 2:
            sweep_reasons.append(f"Machine-speed cloud cred/foothold chain ({len(cred_evs)} ops)")
            sweep_pool.extend(cred_evs)
        uniq_sweep = list({e["eventId"]: e for e in sweep_pool}.values())
        if uniq_sweep:
            detections.append({
                "signature": "AGENTIC_CLOUD_PERMISSION_SWEEP", "pack": "threatdefence",
                "severity": "critical" if any("foothold" in r for r in sweep_reasons) else "high",
                "actor": actor, "confidence": 0.91,
                "title": f"Cloud Permission / Capability Sweep: {actor}",
                "summary": f"ThreatDefence cloud correlation: {'; '.join(sweep_reasons)}.",
                **_stats(uniq_sweep),
            })

        # 11. ThreatDefence AI coding-agent CLI spawning attack tool or container registry write probe
        cli_evs = [
            e for e in evs
            if (CODING_AGENT_RE.search(f"{e['action']} {e['target']} {e['userAgent']} {e['summary']}")
                and ATTACK_TOOL_RE.search(f"{e['action']} {e['target']} {e['userAgent']} {e['summary']}"))
            or (REGISTRY_WRITE_RE.search(f"{e['action']} {e['target']} {e['summary']}")
                and (_is_ai_reader(e["userAgent"]) or CODING_AGENT_RE.search(f"{e['action']} {e['summary']}") or e["outcome"] == "DENY"))
        ]
        if cli_evs:
            detections.append({
                "signature": "AGENTIC_CLI_ATTACK_TOOL_SPAWN", "pack": "threatdefence", "severity": "critical",
                "actor": actor, "confidence": 0.94,
                "title": f"AI Agent CLI Offensive Tool / Registry Probe: {actor}",
                "summary": f"ThreatDefence rule matched {len(cli_evs)} event(s) where an AI coding agent invoked offensive tooling or registry write tests.",
                **_stats(cli_evs),
            })

    # 6. Cross-stack control-plane anomalies
    anomalies: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        if ev["outcome"] in ("ERROR", "DENY") or ANOMALY_RE.search(ev["summary"]):
            anomalies[f"{ev['sourcePlane']}:{ev['service']}"].append(ev)
    for key, evs in anomalies.items():
        if len(evs) >= 2 or any(e["outcome"] == "ERROR" for e in evs):
            detections.append({
                "signature": "ARTEX_CONTROL_PLANE_ANOMALY", "pack": "tpse-behavioral",
                "severity": "high" if any(e["outcome"] == "ERROR" for e in evs) else "medium",
                "actor": key, "confidence": 0.9,
                "title": f"Control-Plane Anomaly · {key}",
                "summary": f"{len(evs)} error/deny event(s) on {key}: {evs[-1]['summary']}",
                **_stats(evs),
            })

    # 10. ThreatDefence Storm-0940 fixed-rhythm password spray & single-IP UA-family burst
    by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        src = ev["sourceIp"] if ev["sourceIp"] and ev["sourceIp"].lower() not in INTERNAL_IP_TAGS else ev["actor"]
        by_source[src].append(ev)
    for src, evs in by_source.items():
        auth_fails = [e for e in evs if (e["outcome"] == "DENY" or e["statusCode"] == 401) and AUTH_SPRAY_RE.search(f"{e['action']} {e['summary']}")]
        spray_evs: list[dict[str, Any]] = []
        detail = ""
        if len(auth_fails) >= 5 and len({e["target"] for e in auth_fails}) >= 4:
            gaps = sorted(
                (auth_fails[i]["tsMs"] - auth_fails[i - 1]["tsMs"]) / 1000.0
                for i in range(1, len(auth_fails))
                if 0 <= (auth_fails[i]["tsMs"] - auth_fails[i - 1]["tsMs"]) <= 30_000
            )
            med = gaps[len(gaps) // 2] if gaps else 99.0
            if med <= 3.0:
                spray_evs = auth_fails
                detail = f"fixed-rhythm password spray ({len(auth_fails)} fails across {len({e['target'] for e in auth_fails})} targets, median gap {med:.1f}s)"
        is_real_ip = bool(evs[0]["sourceIp"]) and evs[0]["sourceIp"].lower() not in INTERNAL_IP_TAGS
        uas = {e["userAgent"] for e in evs if e["userAgent"]}
        if not spray_evs and is_real_ip and len(uas) >= 4 and any(e["outcome"] in ("DENY", "ERROR") for e in evs):
            spray_evs = evs
            detail = f"UA-family rotation burst ({len(uas)} distinct User-Agents from {src} with auth/error friction)"
        if spray_evs:
            detections.append({
                "signature": "AGENTIC_FIXED_RHYTHM_SPRAY", "pack": "threatdefence", "severity": "high",
                "actor": src, "confidence": 0.89,
                "title": f"Fixed-Rhythm Spray / UA Burst: {src}",
                "summary": f"ThreatDefence cadence rule detected {detail}.",
                **_stats(spray_evs),
            })

    sev_rank = {"critical": 0, "high": 1, "medium": 2}
    detections.sort(key=lambda d: (sev_rank.get(d["severity"], 9), -d["confidence"], d["signature"]))
    return {
        "apiVersion": "transilience.ai/agentic-detections-report/v1",
        "generatedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "eventsEvaluated": len(events),
        "planes": sorted({e["sourcePlane"] for e in events}),
        "detectionsCount": len(detections),
        "detections": detections,
        "epistemicPolicy": {
            "impact": "Unknown until asset criticality and observed data/access changes are verified",
            "likelihood": "Unknown until business authorization of the actor/source is confirmed",
        },
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Agentic Detections Triage Report",
        "",
        f"- **Generated (UTC):** `{report['generatedAt']}`",
        f"- **Events Evaluated:** `{report['eventsEvaluated']}` across planes `{', '.join(report['planes']) or 'none'}`",
        f"- **Detections Triggered:** `{report['detectionsCount']}`",
        "- **Assessment Policy:** *Unknown is not green.* Source severity is a review priority signal, not confirmed compromise. Validate asset criticality and business authorization before taking containment action.",
        "",
    ]
    if not report["detections"]:
        lines.append("No agentic behavioral or ThreatDefence signatures triggered in this telemetry window.")
        return "\n".join(lines) + "\n"
    lines.extend([
        "| Severity | Signature | Pack | Actor / Source | Planes | IP / UA | Summary |",
        "| :--- | :--- | :--- | :--- | :--- | :---: | :--- |",
    ])
    for d in report["detections"]:
        lines.append(
            f"| **{d['severity'].upper()}** | `{d['signature']}` | `{d['pack']}` | `{d['actor']}` | "
            f"{', '.join(d['sourcePlanes'])} | {d['rotatedIps']} / {d['rotatedUserAgents']} | {d['summary']} |"
        )
    lines.extend([
        "",
        "## Attribution",
        "Behavioral and framework detections combine TPSE invariants with MIT-licensed rules adapted from [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections).",
        "",
    ])
    return "\n".join(lines)


def _load_inputs(paths: list[str]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for p in paths:
        raw_text = sys.stdin.read() if p == "-" else Path(p).read_text(encoding="utf-8")
        stripped = raw_text.strip()
        if not stripped:
            continue
        if stripped.startswith("["):
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                records.extend(r for r in parsed if isinstance(r, dict))
        else:
            for line in stripped.splitlines():
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                if isinstance(obj, dict):
                    records.append(obj)
    return records


def main() -> None:
    parser = argparse.ArgumentParser(description="Run deterministic 11-rule Agentic Detections engine on normalized JSONL.")
    parser.add_argument("--input", "-i", action="append", required=True, help="Input normalized JSONL/JSON path (repeatable, or '-' for stdin)")
    parser.add_argument("--json-out", help="Optional path to write structured JSON report")
    parser.add_argument("--md-out", help="Optional path to write Markdown triage report")
    args = parser.parse_args()

    events = _load_inputs(args.input)
    report = evaluate_events(events)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.md_out:
        Path(args.md_out).write_text(render_markdown(report), encoding="utf-8")
    if not args.json_out and not args.md_out:
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
