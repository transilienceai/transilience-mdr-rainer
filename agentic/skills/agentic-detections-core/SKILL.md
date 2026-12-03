---
name: agentic-detections-core
description: Core behavioral and signature-based detection engine for autonomous AI / agentic attacks (ARTEX, AntiFox, HexStrike, CyberStrikeAI, Cairn, Hermes, Storm-0940). Use after normalizing any vendor log export (AWS CloudTrail, Cloudflare WAF/Workers, Azure/Entra ID, Okta, or Endpoint/EDR) to run deterministic 11-rule detection first, enforce secret redaction, and produce evidence-backed MDR triage reports without hallucinating impact.
---

# Agentic Detections Core

Run **deterministic, zero-LLM behavioral + framework detection first**, then use Claude to review evidence gaps, correlate business context, and draft analyst next steps.

This skill combines **6 TPSE IP/UA-agnostic behavioral invariants** with **5 MIT-licensed rule packs adapted from [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)** covering ARTEX, AntiFox, HexStrike, CyberStrikeAI, Cairn, Hermes, Storm-0940, and coding-agent CLI offensive-tool abuse.

## Quick Start

Pipe any normalized JSONL file (from a vendor log skill such as `agentic-logs-aws`, `agentic-logs-cloudflare`, `agentic-logs-azure-entra`, `agentic-logs-okta`, or `agentic-logs-endpoint`) into `detect_agentic.py`:

```bash
python3 agentic/skills/agentic-detections-core/scripts/detect_agentic.py \
  --input normalized_events.jsonl \
  --json-out findings.json \
  --md-out triage_report.md
```

You can also pass multiple `--input` files (or `--input -` for stdin) to correlate across cloud, edge, identity, and endpoint silos in one sweep:

```bash
python3 agentic/skills/agentic-detections-core/scripts/detect_agentic.py \
  --input aws.jsonl --input cloudflare.jsonl --input entra.jsonl --input endpoint.jsonl \
  --json-out cross_stack_findings.json \
  --md-out cross_stack_report.md
```

## Detection Rules (11 Total)

See `references/rule_catalog.json` for full MITRE ATT&CK mappings and source attributions:

- **TPSE Behavioral Invariants (IP & User-Agent rotation resilient):**
  1. `AGENTIC_VELOCITY_BURST` — High-diversity API enumeration (`>= 20` ops across `>= 4` actions in `<= 5m`) or rapid secret/vault sweeps.
  2. `AGENTIC_ADAPTIVE_PIVOT_LOOP` — `DENY`/`401`/`403`/`AccessDenied` followed within `<= 60s` by mutated actions or alternate targets.
  3. `AGENTIC_KILL_CHAIN_COMPRESSION` — `>= 3` distinct kill-chain stages compressed inside `<= 15m`.
  4. `MULTI_TENANT_SP_FANOUT` — Non-interactive principal sweeping `>= 3` distinct targets/tenants with auth or error friction.
  5. `AGENTIC_CANARY_TRIP` — Direct touch against a decoy secret, canary IAM role, or honeytoken path.
  6. `ARTEX_CONTROL_PLANE_ANOMALY` — Active cross-stack auth/5xx bursts, STS denials, or collector/state failures.
- **ThreatDefence Agentic Attack Detection Packs (MIT):**
  7. `AGENTIC_FRAMEWORK_FINGERPRINT` — ARTEX, AntiFox, HexStrike, CyberStrikeAI, Cairn, Hermes UAs, scanner UAs, probe markers, WSUS-from-internet, and dual-use AI page-reader + attack pairing (with case-sensitive guards against benign products such as `Cartex/1.0`).
  8. `AGENTIC_UNSIGNED_JWT_PROBE` — Unsigned `alg:none` JWT probes (`eyJhbGciOiJub25lI`, etc.), preserved safely via `[UNSIGNED_JWT_ALG_NONE]` during secret redaction.
  9. `AGENTIC_CLOUD_PERMISSION_SWEEP` — AWS EC2 DryRun bursts, AWS `AccessDenied` API sweeps, Azure ARM `deployments/validate` / Kudu sweeps, and machine-speed cloud credential/foothold chains.
  10. `AGENTIC_FIXED_RHYTHM_SPRAY` — Storm-0940 robotic `1-3s` password spray cadences across `>= 4` targets or single-IP multi-User-Agent rotation bursts.
  11. `AGENTIC_CLI_ATTACK_TOOL_SPAWN` — Coding-agent CLI (`claude-code`, `codex`, `qwen-code`, `kimi-cli`, `opencode`) invoking offensive security tools (`nuclei`, `sqlmap`, `ffuf`, `nmap`, `impacket`, etc.) or container registry write tests.

## Triage & Epistemic Honesty Rules

1. **System One first, LLM last:** Always execute `detect_agentic.py` before analyzing raw logs in prose. Never summarize unparsed multi-megabyte logs directly.
2. **Secret redaction at the boundary:** `detect_agentic.py` redacts Bearer tokens, AWS keys (`AKIA`/`ASIA`), and inline secrets before emitting findings. Never paste unredacted credentials into reports.
3. **Unknown is not green:** A behavioral hit is a *review priority signal*, not proof of compromise. Keep **Impact** and **Likelihood** explicitly `Unknown` until asset criticality, business authorization, and observed data/access changes are verified.
4. **Separate observation time from delivery time:** Report the exact UTC `observedAt` window from source logs.

## Attribution

Behavioral and framework signatures include MIT-licensed detections adapted from [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) and public threat research by Microsoft, Google Threat Intelligence Group, Datadog Security Labs, Corelight, Cisco Talos, SOC Prime, and Censys/ReversingLabs.
