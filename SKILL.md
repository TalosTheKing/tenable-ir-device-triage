---
name: tenable-ir-device-triage
description: Triages a specific device for open Critical/High vulnerabilities, enumerates remediation steps, generates a snapshot remediation tracker, notes available patches, and starts a NIST-aligned incident response report draft. Use when an incident responder needs to prioritize and track remediation for a known compromised or high-risk device.
---

# Tenable IR Device Triage

Read-only skill that triages a device for exposed vulnerabilities.

## When to use
- You have a specific asset ID that needs IR triage
- You want a ranked list of Critical/High findings with remediation steps
- You need a snapshot tracker and a starter IR report draft

## Requirements
- `TO_ACCESS_KEY` and `TO_SECRET_KEY` environment variables
- Tenable One license with Inventory Findings Search access

## Usage
```bash
export TO_ACCESS_KEY=...
export TO_SECRET_KEY=...
python3 scripts/triage_device.py --asset-id <uuid> --limit 10
```

**`--asset-id` is required.**

## Outputs (local snapshot only)
- `remediation_tracker.json` / `remediation_tracker.md` — snapshot of findings with status, VPR, CVEs, solution, and patch
- `ir_draft.json` — starter incident report structure

Each run overwrites the tracker files (snapshot, not a living merge).

## Known limitations
See README.md.
