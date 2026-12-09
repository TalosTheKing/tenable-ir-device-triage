---
name: tenable-ir-device-triage
description: "Triages a device potentially compromised by exposed vulnerabilities: pulls high/critical findings, enumerates remediation steps, creates an active remediation tracker, notes available patches, and begins a NIST-aligned incident response report draft. Read-only against Tenable. Keys from environment only."
type: tool
lifecycle: active
---

# Tenable IR Device Triage

Triages a specific DEVICE asset that may be compromised due to exposed vulnerabilities. Uses Tenable One inventory findings search to surface open Critical/High findings, extracts remediation guidance and patch indicators, generates a living remediation tracker, and produces a starter NIST-aligned IR report draft.

## Task

1. Accept an asset ID (or default to a high-AES device).
2. Search findings for that asset (open Critical/High).
3. Enumerate remediation steps from finding solutions.
4. Create a remediation tracker (markdown + JSON) with status tracking.
5. Identify available patches (KB/update references).
6. Generate a starter IR report JSON (compatible with NIST SP 800-61r3 structure) for further development.

## APIs

- Findings search: `POST https://cloud.tenable.com/api/v1/t1/inventory/findings/search`
- Docs: https://developer.tenable.com/reference (Inventory findings search)
- Auth: `X-ApiKeys` header

## Workflow

1. Read keys from `TO_ACCESS_KEY` / `TO_SECRET_KEY` only.
2. Query findings with extra properties (solution, CVEs, VPR).
3. Build tracker and IR draft.
4. Output artifacts to the working directory (tracker.md, tracker.json, ir_draft.json).

## Script

`scripts/triage_device.py --asset-id <uuid> [--limit 10]`

## Safety

Read-only against Tenable. No writes to the platform. Keys never persisted. Tracker and report are local only.
