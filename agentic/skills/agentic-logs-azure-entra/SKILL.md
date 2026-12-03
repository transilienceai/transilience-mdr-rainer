---
name: agentic-logs-azure-entra
description: Normalize Microsoft Entra ID sign-in logs (SigninLogs, AADNonInteractiveUserSignInLogs) and Azure Activity ARM logs into the canonical Agentic Detections envelope to detect Storm-0940 fixed-rhythm password sprays (1-3s cadence, ResultType 50053), ARM deployments/validate sweeps, Kudu capability probes, and multi-target SP fan-out.
---

# Agentic Logs — Azure Activity & Microsoft Entra ID

Normalize exported Entra ID sign-in logs or Azure Activity ARM logs into `transilience.ai/agentic-telemetry/v1` JSONL for `agentic-detections-core`.

## Quick Start

```bash
python3 agentic/skills/agentic-logs-azure-entra/scripts/normalize_azure_entra.py \
  --input entra_and_arm.jsonl \
  --output azure_normalized.jsonl

python3 agentic/skills/agentic-detections-core/scripts/detect_agentic.py \
  --input azure_normalized.jsonl \
  --md-out azure_agentic_report.md
```

## High-Signal Azure / Entra Patterns Caught

- **Storm-0940 Fixed-Rhythm Password Sprays:** Failed sign-ins (`ResultType != "0"`, including `50053` lockouts) from one source IP across `>= 4` distinct UPNs with median inter-arrival gap `<= 3s`.
- **Azure ARM `deployments/validate` & Kudu Sweeps:** `>= 5` `Microsoft.Resources/deployments/validate` or `Microsoft.Authorization/permissions` / `scm.azurewebsites.net` capability checks from one caller.
- **Multi-Target Service Principal Fan-Out:** Non-interactive app/SP hitting `>= 3` distinct resources with auth/error friction.
