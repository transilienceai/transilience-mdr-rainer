---
name: agentic-logs-cloudflare
description: Normalize Cloudflare HTTP, WAF, and Workers Logpush JSONL logs into the canonical Agentic Detections envelope so agentic-detections-core can detect ARTEX/HexStrike/CyberStrikeAI/Cairn/Hermes User-Agents, probe URIs, custom headers (x-artx-key, x-artex-replay-nonce), unsigned alg:none JWTs, AI page-reader + attack pairing, and single-IP UA-family bursts.
---

# Agentic Logs — Cloudflare (HTTP, WAF & Workers)

Normalize Cloudflare Logpush HTTP/WAF JSONL exports into `transilience.ai/agentic-telemetry/v1` and pipe into `agentic-detections-core`.

## Quick Start

```bash
python3 agentic/skills/agentic-logs-cloudflare/scripts/normalize_cloudflare.py \
  --input cloudflare_http.jsonl \
  --output cloudflare_normalized.jsonl

python3 agentic/skills/agentic-detections-core/scripts/detect_agentic.py \
  --input cloudflare_normalized.jsonl \
  --md-out cloudflare_agentic_report.md
```

## High-Signal Cloudflare Patterns Caught

- **Agentic Framework User-Agents:** `artex-pentest/`, `artex-readonly/`, `antifox-enrich/`, `hexstrike-http-framework/`, `CyberStrikeAI/`, case-sensitive `ArtEx/1.0` (ignoring benign `Cartex/1.0`).
- **Probe URIs & Headers:** `zzz-nonexistent-xyz123`, `artex_write_probe`, `hexstrikexsstest123`, `/hermes-results/`, `OSPROBE_`, `x-artx-key`, `x-artex-replay-nonce`, and WSUS webservice paths from the internet.
- **Unsigned `alg:none` JWT Probes:** Case-sensitive base64 headers (`eyJhbGciOiJub25lI`, etc.) in URI or `Authorization` header.
- **Dual-use AI Page Readers (`Claude-User (claude-code/`, `QwenCode/`, `KimiCLI/`, `opencode/`):** Logged cleanly and ONLY alerted when paired with `DENY`/`ERROR` attack traffic from the same source.
- **Single-IP UA-Family Bursts:** One client IP rotating across `>= 4` User-Agents while hitting `401`/`403`/`5xx` friction.
