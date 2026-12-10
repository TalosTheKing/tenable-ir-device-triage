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
from urllib.parse import urlencode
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
        print(f"HTTP {e.code}: {e.read().decode()[:800]}", file=sys.stderr)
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
        "filters": [
            {
                "property": "asset_id",
                "operator": "=",
                "value": [args.asset_id],
            },
            {
                "property": "state",
                "operator": "=",
                "value": ["ACTIVE", "RESURFACED"],
            },
            {
                "property": "finding_severity",
                "operator": "=",
                "value": ["CRITICAL", "HIGH"],
            },
        ]
    }

    query = {
        "limit": str(args.limit),
        "extra_properties": "finding_vpr_score,finding_solution,asset_name,finding_cves",
        "sort": "finding_vpr_score:desc",
    }
    url = f"{FINDINGS_URL}?{urlencode(query)}"

    print(f"Fetching findings for asset {args.asset_id} ...")
    data = post(url, body, ak, sk)
    findings = data.get("data") or data.get("findings") or []

    asset_name = None
    rows = []
    for f in findings:
        name = f.get("name") or "Unnamed finding"
        extra = f.get("extra_properties") or {}
        if not asset_name:
            asset_name = extra.get("asset_name")
        solution = extra.get("finding_solution") or ""
        vpr_raw = extra.get("finding_vpr_score")
        try:
            vpr = float(vpr_raw) if vpr_raw is not None else None
        except (TypeError, ValueError):
            vpr = None
        patch = extract_patch(name, solution)
        rows.append({
            "status": "pending",
            "severity": f.get("severity"),
            "vpr": vpr,
            "finding": name,
            "cves": extra.get("finding_cves") or [],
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
            f"| {r['status']} | 
