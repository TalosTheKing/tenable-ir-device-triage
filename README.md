# Tenable IR Device Triage

Read-only skill that triages a specific device for open Critical/High vulnerabilities, enumerates remediation steps, generates a snapshot remediation tracker, notes available patches, and starts a NIST-aligned incident response report draft.

## Prerequisites

- **Python 3.8+** (standard library only — no extra packages required)
- **Tenable One license** with access to Inventory Findings Search
- **API key** with at least the `Basic` or `Scan Operator` role (or any role that can read inventory findings)

Set credentials via environment variables only:

```bash
export TO_ACCESS_KEY=your_access_key
export TO_SECRET_KEY=your_secret_key
```

Keys are never written to disk.

## Install in Claude Code

1. Clone or download this repository.
2. Copy the skill directory into your Claude Code skills folder:

```bash
mkdir -p ~/.claude/skills
cp -r tenable-ir-device-triage ~/.claude/skills/
```

3. Restart Claude Code or reload skills.
4. Invoke with:

```
/tenable-ir-device-triage
```

You will be prompted for the asset ID (or supply it in the conversation).

## Direct usage (without Claude Code)

```bash
python3 scripts/triage_device.py --asset-id <asset-uuid> --limit 10
```

`--asset-id` is required.

## Outputs

Each run produces a **snapshot** (files are overwritten):

| File | Description |
|------|-------------|
| `remediation_tracker.json` | Structured tracker with status, VPR, CVEs, solution, patch |
| `remediation_tracker.md` | Human-readable Markdown table |
| `ir_draft.json` | Starter NIST SP 800-61r3–aligned IR report draft |

Statuses and notes added by hand are **not** preserved across runs. Treat the tracker as a point-in-time snapshot, not a living merge.

## Known limitations

- Only the first N findings are returned (default 10). No automatic pagination.
- API endpoint is fixed to `https://cloud.tenable.com`.
- Patch detection is a simple keyword/KB match against finding name and solution text.
- IR report fields (type, severity, status, ID) are placeholders for the responder to complete.
- Findings with missing names are skipped or labeled “Unnamed finding” to avoid crashes.
- Tracker files are overwritten on every run (snapshot behavior).

## License

MIT
