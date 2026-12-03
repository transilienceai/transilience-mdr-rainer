---
name: agentic-logs-endpoint
description: Normalize Endpoint / EDR process creation logs (Defender XDR DeviceProcessEvents, SentinelOne, CrowdStrike, Linux auditd JSONL) into the canonical Agentic Detections envelope so agentic-detections-core detects AI coding-agent CLIs (Claude Code, Codex, Qwen Code, Kimi CLI, opencode) spawning offensive security tools (nuclei, sqlmap, ffuf, nmap, hydra, impacket, etc.).
---

# Agentic Logs — Endpoint & EDR Process Telemetry

Normalize process-creation JSON/JSONL exports from Defender XDR (`DeviceProcessEvents`), SentinelOne, CrowdStrike, or Linux `auditd` into `transilience.ai/agentic-telemetry/v1` and pipe into `agentic-detections-core`.

## Quick Start

```bash
python3 agentic/skills/agentic-logs-endpoint/scripts/normalize_endpoint.py \
  --input edr_processes.jsonl \
  --output endpoint_normalized.jsonl

python3 agentic/skills/agentic-detections-core/scripts/detect_agentic.py \
  --input endpoint_normalized.jsonl \
  --md-out endpoint_agentic_report.md
```

## High-Signal Endpoint Patterns Caught

- **AI Agent CLI Spawning Attack Tools (ThreatDefence Sigma `proc_creation_lnx_coding_agent_bypass_spawns_attack_tool.yml`):** Parent or grandparent coding-agent CLI (`claude-code`, `shell-snapshots`, `CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT`, `qwen-code`, `kimi-cli`, `opencode`, `codex`, `aider`, `--dangerously-skip-permissions`, `--yolo`) invoking `nuclei`, `sqlmap`, `ffuf`, `gobuster`, `nmap`, `hydra`, `masscan`, `netexec`, `impacket`, `metasploit`, `nikto`, `dirsearch`, `subfinder`, `bloodhound`, `chisel`, `ligolo`, or `kerbrute`.
- **Zero false positives on routine developer CLI usage:** Auto-approve flags alone do NOT alert; pairing with an offensive security binary/script is required.
