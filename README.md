# Transilience MDR & Agentic Detections Skills

<div align="center">

[![Built by Transilience](https://img.shields.io/badge/Built%20by-Transilience.ai-4A90D9)](https://www.transilience.ai)
[![MIT License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Agentic Detections](https://img.shields.io/badge/Agentic%20Detections-11%20Rules-7c3aed)](docs/agentic-detections.md)
[![Claude Code](https://img.shields.io/badge/Claude%20Code-Plugin%20Marketplace-blue)](.claude-plugin/marketplace.json)

**Open-source Claude Code skills and modular vendor log plugins for detecting autonomous AI / agentic attacks (ARTEX, CyberStrikeAI, HexStrike, Cairn, Hermes, Storm-0940), AWS CloudTrail MDR, shadow-AI discovery, and attack-path chaining.**

[Interactive Usage Page](https://transilienceai.github.io/transilience-mdr-rainer/) | [Free Hosted Threat Tester](https://agentic-threat-tester.transilience.dev) | [Agentic Detections Guide](docs/agentic-detections.md) | [Quick Start](#quick-start) | [Vendor Plugins](#agentic-detections-core--vendor-log-plugins) | [Acknowledgements](#acknowledgements--sources) | [Contributing](CONTRIBUTING.md)

</div>

---

## Why This Repo Exists

Autonomous offensive frameworks like **ARTEX**, **CyberStrikeAI**, **HexStrike**, **Cairn**, and **Hermes** run planner + worker LLM loops backed by shared target knowledge graphs. They rotate source IPs and User-Agents on every request, pivot within seconds of `401`/`403`/`AccessDenied` responses, and compress full cloud kill chains into **under 15 minutes**.

Static IP blocklists and single-console SIEM regexes break against that cadence—and piping raw multi-megabyte logs directly into an LLM is slow, expensive, and error-prone.

This repository packages **Transilience's "System One First, LLM Last" MDR methodology** as open-source **Claude Code plugins & portable `SKILL.md` skills**:
1. **Run deterministic detection scripts first** (zero pip dependencies, zero LLM token burn, boundary secret redaction).
2. **Use modular vendor log skills** so any cloud, edge, identity, or EDR export normalizes into one canonical JSONL envelope (`transilience.ai/agentic-telemetry/v1`).
3. **Let Claude handle contextual triage & evidence gaps** under strict **"Unknown is not green"** epistemic honesty—never fabricating impact or compromise without proof.

---

## Quick Start

### Option A: Install via Claude Code Plugin Marketplace (Recommended)

```text
/plugin marketplace add transilienceai/transilience-mdr-rainer
/plugin install agentic-detections@transilience-mdr-rainer
```

You can also install any of the other lifecycle plugins (`cloud-detection`, `cloud-chaining`, `cloud-investigation`, `cloud-collection`, `cloud-reporting`).

### Option B: Install Across Any Agent (`SKILL.md` Standard — Claude Code, Antigravity, Codex, Cursor, Gemini CLI)

```bash
npx skills add transilienceai/transilience-mdr-rainer
```

### Option C: Run the Local Synthetic Smoke Test (Zero Cloud Credentials Required)

```bash
git clone https://github.com/transilienceai/transilience-mdr-rainer.git
cd transilience-mdr-rainer

# 1. Run the 11-rule Agentic Detections test suite + synthetic cross-vendor demo
bash agentic/examples/run_smoke.sh

# 2. Run the AWS CloudTrail MDR smoke workflow
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cd projects/aws-mdr && bash examples/run_smoke.sh
```

---

## Agentic Detections: Core + Vendor Log Plugins

The **`agentic/`** plugin separates the **deterministic 11-rule core detection engine** from **modular vendor normalizer skills**. Every vendor skill outputs the same canonical JSONL envelope (`agentic/skills/agentic-detections-core/references/envelope_schema.json`) so you can inspect a single vendor or correlate **AWS + Cloudflare + Azure/Entra + Okta + Endpoint** in one pass.

### Core Detection Engine

| Skill | Role | Scripts & References |
| :--- | :--- | :--- |
| [`agentic/skills/agentic-detections-core`](agentic/skills/agentic-detections-core/SKILL.md) | Evaluates normalized JSONL against **11 behavioral & framework rules** (6 TPSE invariants + 5 ThreatDefence MIT packs), enforces secret redaction (preserving `[UNSIGNED_JWT_ALG_NONE]`), and generates JSON + Markdown triage reports. | `scripts/detect_agentic.py`, `references/rule_catalog.json`, `references/envelope_schema.json` |

### Modular Vendor Log Skills

| Vendor Skill | Log Sources Covered | Example Agentic Patterns Detected |
| :--- | :--- | :--- |
| [`agentic-logs-aws`](agentic/skills/agentic-logs-aws/SKILL.md) | AWS CloudTrail (`Records`, `LookupEvents`, JSONL) & GuardDuty | EC2 `DryRun` bursts, `AccessDenied` API sweeps, `GetCallerIdentity -> GetSecretValue / SendCommand` chains, ARTEX CloudTrail UAs, canary IAM/secret trips |
| [`agentic-logs-cloudflare`](agentic/skills/agentic-logs-cloudflare/SKILL.md) | Cloudflare HTTP, WAF & Workers Logpush JSONL | ARTEX/AntiFox/HexStrike/CyberStrikeAI/Cairn/Hermes UAs & probe URIs, `x-artx-key` / `x-artex-replay-nonce`, unsigned `alg:none` JWTs, AI page-reader + attack pairing, single-IP UA bursts |
| [`agentic-logs-azure-entra`](agentic/skills/agentic-logs-azure-entra/SKILL.md) | Entra ID `SigninLogs` / `AADNonInteractiveUserSignInLogs` & Azure Activity ARM | Storm-0940 fixed-rhythm password sprays (`1-3s` gap, `ResultType 50053`), ARM `deployments/validate` & Kudu sweeps, multi-target SP fan-out |
| [`agentic-logs-okta`](agentic/skills/agentic-logs-okta/SKILL.md) | Okta System Log JSON / JSONL | Fixed-rhythm `user.session.start` sprays & account lockouts, multi-UA rotation bursts, adaptive auth pivots |
| [`agentic-logs-endpoint`](agentic/skills/agentic-logs-endpoint/SKILL.md) | Defender XDR `DeviceProcessEvents`, SentinelOne, CrowdStrike, Linux `auditd` | Coding-agent CLIs (`claude-code`, `codex`, `qwen-code`, `kimi-cli`, `opencode`, `--dangerously-skip-permissions`, `--yolo`) spawning `nuclei`, `sqlmap`, `ffuf`, `nmap`, `hydra`, `impacket`, etc. |
| [`agentic-aws-outside-in`](agentic/skills/agentic-aws-outside-in/SKILL.md) | 14 zero-name AWS public catalogs + `crt.sh`/CertSpotter CT logs + DNS DoH + Web HTML S3 mining | Public EBS/AMI/RDS/Aurora/DocumentDB/Neptune/Redshift snapshots, SSM docs, PrivateLink, ECR Public, SAR, Image Builder, CloudFormation, dangling S3 CNAME takeovers, and sample S3 key correlation (zero target-account setup) |

### End-to-End Cross-Vendor Pipeline Example

```bash
# Normalize each vendor export into the shared envelope
python3 agentic/skills/agentic-logs-aws/scripts/normalize_aws.py -i cloudtrail.json -o aws.jsonl
python3 agentic/skills/agentic-logs-cloudflare/scripts/normalize_cloudflare.py -i cf_http.jsonl -o cf.jsonl
python3 agentic/skills/agentic-logs-azure-entra/scripts/normalize_azure_entra.py -i entra_arm.jsonl -o azure.jsonl
python3 agentic/skills/agentic-logs-okta/scripts/normalize_okta.py -i okta.json -o okta.jsonl
python3 agentic/skills/agentic-logs-endpoint/scripts/normalize_endpoint.py -i edr.jsonl -o edr.jsonl

# Correlate all planes together with zero LLM token burn
python3 agentic/skills/agentic-detections-core/scripts/detect_agentic.py \
  -i aws.jsonl -i cf.jsonl -i azure.jsonl -i okta.jsonl -i edr.jsonl \
  --json-out findings.json \
  --md-out triage_report.md
```

Or simply prompt Claude Code:
> *"Use `$agentic-logs-aws` and `$agentic-logs-cloudflare` to normalize `./exports/cloudtrail.json` and `./exports/cf_waf.jsonl`, run `$agentic-detections-core`, and walk me through any high-priority findings and missing evidence."*

---

## Full Plugin Catalog in This Repository

| Plugin (`.claude-plugin/marketplace.json`) | Directory | Focus |
| :--- | :--- | :--- |
| **`agentic-detections`** | `agentic/` | Core 11-rule agentic attack engine + AWS, Cloudflare, Azure/Entra, Okta, and Endpoint vendor log skills |
| **`cloud-detection`** | `detection/` | AWS CloudTrail baselines & portable detection specs + Shadow-AI detection across VPC Flow Logs, Git, and Google Workspace |
| **`cloud-chaining`** | `chaining/` | Proactive AWS attack-path graph building, kill-chain enumeration, GuardDuty correlation, and red-team reporting |
| **`cloud-investigation`** | `investigation/` | Post-incident AWS CloudTrail raw-evidence packaging and business-context triage |
| **`cloud-collection`** | `collection/` | Shared CloudTrail lookup/normalization and Google Workspace admin-report collectors |
| **`cloud-reporting`** | `reporting/` | Markdown, CSV, and JSON report packagers for MDR and security operations review |

---

## Contributing a New Vendor Log Plugin

Want to add **CrowdStrike Falcon**, **GCP Cloud Audit Logs**, **Palo Alto Networks**, **QRadar**, **Splunk**, **Datadog**, or **Zeek/Suricata**? You don't have to touch the core engine—just add **3 small files** under `agentic/skills/agentic-logs-<vendor>/`:
1. `SKILL.md` (read-only export recipes + vendor-specific patterns)
2. `agents/openai.yaml` (display name & default prompt)
3. `scripts/normalize_<vendor>.py` (stdlib-only normalizer emitting `envelope_schema.json`)

Add synthetic test cases (both true-positive and benign false-positive guards) to `agentic/tests/test_agentic_detections.py` and run:

```bash
python3 -m py_compile agentic/skills/*/scripts/*.py
python3 scripts/skill_linter.py
python3 -m unittest discover -s agentic/tests -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/agentic-detections.md](docs/agentic-detections.md) for full details.

---

## Acknowledgements & Sources

We stand on the shoulders of open security engineering and threat-intelligence teams. The **Agentic Detections** plugin builds directly on and gratefully acknowledges:

- **[ThreatDefence — `agentic-attack-detections`](https://github.com/ThreatDefence/agentic-attack-detections)** *(MIT License)*: Source for the framework User-Agent & probe-marker catalogs (ARTEX, AntiFox, HexStrike, CyberStrikeAI, Cairn, Hermes, Agent Zero, and dual-use AI readers), case-sensitive false-positive guards (`Cartex/1.0`, `smartex-agent`), unsigned `alg:none` JWT Suricata/Sigma signatures, AWS EC2 `DryRun` & `AccessDenied` Sigma correlations, Azure ARM `deployments/validate` sweeps, Storm-0940 fixed-rhythm password spray and single-IP UA-family burst KQL hunts, and coding-agent CLI attack-tool spawn Sigma rules.
- **Published Threat Intelligence & Research:**
  - **Microsoft Threat Intelligence** — *Storm-0940 uses ARTEX agentic AI* reporting (fixed-rhythm sprays and autonomous intrusion cadence).
  - **Google Threat Intelligence Group** — *ARTEX and friends enter agentic offensive frameworks* (AWS `DryRun` and Azure capability sweeps).
  - **Datadog Security Labs** — *ARTEX agentic attacks in AWS environments* (`AccessDenied` sweeps and CloudTrail behavioral patterns).
  - **Elastic Security Labs, Corelight, Cisco Talos, SOC Prime, Censys, and ReversingLabs** — public reporting on CyberStrikeAI, HexStrike, Cairn, machine-speed AWS credential abuse, and autonomous exploitation artifacts.
- **Transilience AI (`TPSE`)** — Six IP/UA-agnostic behavioral invariants (`AGENTIC_VELOCITY_BURST`, `AGENTIC_ADAPTIVE_PIVOT_LOOP`, `AGENTIC_KILL_CHAIN_COMPRESSION`, `MULTI_TENANT_SP_FANOUT`, `AGENTIC_CANARY_TRIP`, `ARTEX_CONTROL_PLANE_ANOMALY`), boundary secret redaction, and the **"Unknown is not green"** epistemic triage model.

---

## Security & Legal

These skills are strictly for **authorized MDR, detection engineering, threat hunting, and incident response**. Never collect or analyze cloud telemetry without explicit authorization, and never commit customer logs, credentials, tokens, or real account inventories. See [SECURITY.md](SECURITY.md) for vulnerability reporting.
