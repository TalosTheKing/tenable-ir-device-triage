# Tenable IR Device Triage

Read-only skill that triages a device for exposed vulnerabilities, enumerates remediation steps, creates an active tracker, notes available patches, and starts a NIST-aligned IR report draft.

## Task
Prioritize and track remediation of Critical/High findings on a specific asset, then seed an incident response report.

## API Docs
https://developer.tenable.com/reference (Tenable One Inventory findings search)

## Usage
```bash
export TO_ACCESS_KEY=...
export TO_SECRET_KEY=...
python3 scripts/triage_device.py --asset-id <uuid> --limit 10
```

Outputs (local only):
- `remediation_tracker.json` / `.md` — living tracker with status, solution, patch
- `ir_draft.json` — starter NIST SP 800-61r3 report structure

Keys are never written to disk.

## License
MIT
