#!/usr/bin/env python3
"""
Tenable IR Device Triage
Read-only: pulls Critical/High findings for an asset, builds a snapshot
remediation tracker, notes patches, and starts an IR report draft.
Keys only from environment. Never writes secrets.
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

BASE = "https://cloud.tenable.com"
FINDINGS_URL = f"{BASE}/api/v1/t1/inventory/findings/search"

def get_keys():
    ak = os.environ.get("TO_ACCESS_KEY")
    sk = os.environ.get("TO_SECRET_KEY")
    if not ak or not sk:
        print("Error: set TO_ACCESS_KEY and TO_SECRET_KEY", file=sys.stderr)
        sys.exit(1)
    return ak, sk

def post(url, body, ak, sk):
    data = json.dumps(body).encode()
    req = Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("X-ApiKeys", f"accessKey={ak};secretKey={sk}")
    try:
        with urlopen(req, timeout=60) as resp:
            return json.loads(resp.read().decode())
    except HTTPError as e:
        print(f"HTTP {e.code}: {e.read().decode()[:500]}", file=sys.stderr)
        sys.exit(1)
    except URLError as e:
        print(f"Request failed: {e}", file=sys.stderr)
        sys.exit(1)

def extract_patch(name, solution):
    text = f"{name or ''} {solution or ''}"
    m = re.search(r"\bKB\d{6,7}\b", text, re.I)
    if m:
        return m.group(0).upper()
    m = re.search(r"(update|patch|upgrade|hotfix)\s+[\w.\-]+", text, re.I)
    if m:
        return m.group(0).strip()
    return None

def main():
    parser = argparse.ArgumentParser(description="Triage a device for IR")
    parser.add_argument("--asset-id", required=True, help="Asset UUID (required)")
    parser.add_argument("--limit", type=int, default=10, help="Max findings (default 10)")
    args = parser.parse_args()

    ak, sk = get_keys()

    body = {
        "filter": {
            "and": [
                {"property": "asset.id", "operator": "eq", "value": args.asset_id},
                {"property": "state", "operator": "eq", "value": "OPEN"},
                {"property": "severity", "operator": "in", "value": ["CRITICAL", "HIGH"]},
            ]
        },
        "fields": [
            "id", "name", "severity", "vpr.score", "cve",
            "solution", "asset.name", "first_found", "last_found"
        ],
        "limit": args.limit,
    }

    print(f"Fetching findings for asset {args.asset_id} ...")
    data = post(FINDINGS_URL, body, ak, sk)
    findings = data.get("findings") or data.get("data") or []

    # Sort by VPR descending (highest risk first)
    def vpr_key(f):
        try:
            return float(f.get("vpr", {}).get("score") or 0)
        except (TypeError, ValueError):
            return 0.0
    findings.sort(key=vpr_key, reverse=True)

    asset_name = None
    rows = []
    for f in findings:
        name = f.get("name") or "Unnamed finding"
        if not asset_name:
            asset_name = (f.get("asset") or {}).get("name")
        solution = f.get("solution") or ""
        patch = extract_patch(name, solution)
        rows.append({
            "status": "pending",
            "severity": f.get("severity"),
            "vpr": (f.get("vpr") or {}).get("score"),
            "finding": name,
            "cves": f.get("cve") or [],
            "solution": solution,
            "patch": patch,
            "finding_id": f.get("id"),
        })

    now = datetime.now(timezone.utc).isoformat()
    tracker = {
        "asset_id": args.asset_id,
        "asset_name": asset_name or "Unknown",
        "generated_at": now,
        "note": "Snapshot only — re-running overwrites this file. Statuses are not persisted.",
        "findings": rows,
    }

    with open("remediation_tracker.json", "w") as fh:
        json.dump(tracker, fh, indent=2)

    # Markdown snapshot
    md_lines = [
        f"# Remediation Snapshot — {asset_name or args.asset_id}",
        f"Generated: {now}",
        "",
        "> This is a point-in-time snapshot. Re-running the skill overwrites these files.",
        "",
        "| Status | Severity | VPR | Finding | Patch | Solution |",
        "|--------|----------|-----|---------|-------|----------|",
    ]
    for r in rows:
        sol = (r["solution"] or "").replace("|", "\\|")[:120]
        md_lines.append(
            f"| {r['status']} | {r['severity']} | {r['vpr'] or '—'} | {r['finding'][:60]} | {r['patch'] or '—'} | {sol} |"
        )
    with open("remediation_tracker.md", "w") as fh:
        fh.write("\n".join(md_lines) + "\n")

    # IR draft (starter, r3-oriented note)
    ir = {
        "report_id": "IR-DRAFT",
        "generated_at": now,
        "asset_id": args.asset_id,
        "asset_name": asset_name or "Unknown",
        "incident_type": "PLACEHOLDER — fill in (e.g. Compromised Device)",
        "severity": "PLACEHOLDER",
        "status": "PLACEHOLDER — Draft",
        "notes": "Starter template aligned with NIST SP 800-61r3 / CSF 2.0 functions. Complete containment, eradication, recovery, and lessons-learned sections manually.",
        "findings_summary": [
            {"finding": r["finding"], "severity": r["severity"], "patch": r["patch"]}
            for r in rows
        ],
    }
    with open("ir_draft.json", "w") as fh:
        json.dump(ir, fh, indent=2)

    print(f"\nProcessed {len(rows)} findings (sorted by VPR desc).")
    print("Wrote: remediation_tracker.json, remediation_tracker.md, ir_draft.json")
    if rows:
        print("\nTop finding:", rows[0]["finding"], f"(VPR {rows[0]['vpr']})")

if __name__ == "__main__":
    main()
