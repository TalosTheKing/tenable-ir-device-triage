#!/usr/bin/env python3
"""IR triage for a device: findings, remediation steps, tracker, patches, IR draft.
Read-only. Keys from env only."""

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

ENDPOINT = "https://cloud.tenable.com/api/v1/t1/inventory/findings/search"


def get_keys():
    access = os.environ.get("TO_ACCESS_KEY", "").strip()
    secret = os.environ.get("TO_SECRET_KEY", "").strip()
    if not access or not secret:
        print("ERROR: Set TO_ACCESS_KEY and TO_SECRET_KEY", file=sys.stderr)
        sys.exit(2)
    return access, secret


def search_findings(access, secret, asset_id, limit):
    url = (
        f"{ENDPOINT}?limit={limit}"
        "&extra_properties=finding_solution,finding_cves,finding_vpr_score,finding_name"
        ""
    )
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-ApiKeys": f"accessKey={access};secretKey={secret}",
    }
    body = json.dumps({
        "filters": [
            {"property": "asset_id", "operator": "=", "value": [asset_id]},
            {"property": "state", "operator": "!=", "value": ["FIXED"]},
            {"property": "finding_severity", "operator": "=", "value": ["CRITICAL", "HIGH"]},
        ]
    }).encode()
    req = Request(url, data=body, headers=headers, method="POST")
    try:
        with urlopen(req, timeout=90) as resp:
            return json.loads(resp.read().decode())
    except HTTPError as e:
        print(f"HTTP {e.code}: {e.read().decode()[:400]}", file=sys.stderr)
        sys.exit(1)
    except URLError as e:
        print(f"Network: {e}", file=sys.stderr)
        sys.exit(1)


def extract_patch(name, solution):
    text = f"{name} {solution or ''}".upper()
    for token in ["KB", "UPDATE", "PATCH", "HOTFIX"]:
        if token in text:
            # Simple extraction of KB-like or update references
            import re
            kbs = re.findall(r"KB\d+", text)
            if kbs:
                return ", ".join(kbs)
            if "UPDATE" in text or "PATCH" in text:
                return "Security update / patch indicated in finding"
    return "None clearly indicated"


def build_tracker(findings, asset_id):
    items = []
    for f in findings:
        extra = f.get("extra_properties") or {}
        sol = extra.get("finding_solution") or "Apply vendor patch or follow vendor guidance."
        items.append({
            "finding_id": f.get("id"),
            "name": f.get("name"),
            "severity": f.get("severity"),
            "vpr": extra.get("finding_vpr_score"),
            "cves": extra.get("finding_cves") or [],
            "solution": sol,
            "available_patch": extract_patch(f.get("name", ""), sol),
            "status": "pending",
            "notes": "",
            "assigned_to": "",
            "target_date": "",
        })
    return {
        "asset_id": asset_id,
        "created": datetime.now(timezone.utc).isoformat(),
        "items": items,
    }


def build_ir_draft(tracker, asset_name="Unknown"):
    high_crit = [i for i in tracker["items"] if i["severity"] in ("CRITICAL", "HIGH")]
    summary_lines = [
        f"Device {asset_name} ({tracker['asset_id']}) has {len(high_crit)} open Critical/High findings.",
        "Immediate prioritization of remediation is recommended.",
    ]
    recs = [f"- {i['name']}: {i['solution']}" for i in high_crit[:5]]
    return {
        "title": "Incident Response Report — Exposed Vulnerability Compromise",
        "incident_id": f"IR-{datetime.now(timezone.utc).strftime('%Y%m%d')}-001",
        "incident_type": "Malware | Other",
        "severity": "High",
        "status": "Active",
        "detection_date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "report_date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "prepared_by": "Tenable IR Device Triage Skill",
        "author": "Incident Response Team",
        "sections": {
            "executive_summary": " ".join(summary_lines),
            "incident_overview": f"Asset under triage: {asset_name}. Findings sourced from Tenable One inventory.",
            "timeline": [f"{datetime.now(timezone.utc).isoformat()} — Triage initiated via findings search"],
            "detection_analysis": "High/Critical findings identified via Tenable One inventory findings search.",
            "containment_eradication_recovery": "Remediation steps enumerated in attached tracker. Apply patches and verify.",
            "impact_assessment": "Exposure score and open findings indicate elevated risk. Impact under investigation.",
            "notifications_communications": "Internal IR team notified via this draft. External notifications TBD.",
            "lessons_learned": "TBD after containment.",
            "recommendations": recs or ["Complete full finding review and apply all indicated patches."],
            "appendices": "See remediation tracker for detailed steps and patch references.",
        },
    }


def write_outputs(tracker, ir_draft, out_dir="."):
    tracker_path = os.path.join(out_dir, "remediation_tracker.json")
    md_path = os.path.join(out_dir, "remediation_tracker.md")
    ir_path = os.path.join(out_dir, "ir_draft.json")
    with open(tracker_path, "w") as f:
        json.dump(tracker, f, indent=2)
    with open(ir_path, "w") as f:
        json.dump(ir_draft, f, indent=2)
    # Markdown tracker
    lines = ["# Remediation Tracker", f"Asset: {tracker['asset_id']}", f"Created: {tracker['created']}", "",
             "| Status | Severity | Finding | Patch | Solution |",
             "|--------|----------|---------|-------|----------|"]
    for i in tracker["items"]:
        lines.append(
            f"| {i['status']} | {i['severity']} | {i['name'][:60]} | {i['available_patch']} | {i['solution'][:80]} |"
        )
    with open(md_path, "w") as f:
        f.write("\n".join(lines))
    return tracker_path, md_path, ir_path


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--asset-id", required=True, help="Tenable asset UUID")
    p.add_argument("--limit", type=int, default=10)
    p.add_argument("--out-dir", default=".")
    args = p.parse_args()
    access, secret = get_keys()
    result = search_findings(access, secret, args.asset_id, args.limit)
    findings = result.get("data") or []
    tracker = build_tracker(findings, args.asset_id)
    ir_draft = build_ir_draft(tracker)
    t_path, md_path, ir_path = write_outputs(tracker, ir_draft, args.out_dir)
    print(f"Triage complete for asset {args.asset_id}")
    print(f"Open Critical/High findings processed: {len(findings)}")
    print(f"Tracker JSON: {t_path}")
    print(f"Tracker MD:   {md_path}")
    print(f"IR draft JSON: {ir_path}")
    if findings:
        print("\nTop findings:")
        for f in findings[:5]:
            extra = f.get("extra_properties") or {}
            print(f"  - [{f.get('severity')}] {f.get('name')[:70]}")
            print(f"    Solution: {(extra.get('finding_solution') or 'N/A')[:100]}")


if __name__ == "__main__":
    main()
