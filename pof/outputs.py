"""Per-run artifacts: FedRAMP-style inventory workbook, POA&M workbook, OSCAL-shaped POA&M JSON,
the decision log, and a hash-chained ledger that makes each day's evidence tamper-evident."""
from __future__ import annotations

import csv
import hashlib
import json
import uuid
from dataclasses import asdict
from pathlib import Path

from .xlsx import write_xlsx

NS = uuid.UUID("5d1f0b3e-6a49-4c8f-9e0e-2b7f3c1a9d11")

# Column names follow the FedRAMP Integrated Inventory Workbook (Rev 5). This is not the official template file.
IIW_COLUMNS = ["UNIQUE ASSET IDENTIFIER", "IPv4 or IPv6 Address", "Virtual", "Public", "DNS Name or URL",
               "NetBIOS Name", "MAC Address", "Authenticated Scan", "Baseline Configuration Name",
               "OS Name and Version", "Location", "Asset Type", "Hardware Make/Model", "In Latest Scan",
               "Software/Database Vendor", "Software/Database Name & Version", "Patch Level", "Diagram Label",
               "Comments", "Serial #/Asset Tag#", "VLAN/Network ID", "System Administrator/Owner",
               "Application Administrator/Owner", "Function"]

# Column names follow the FedRAMP POA&M template (Rev 5), Open and Closed tabs.
POAM_COLUMNS = ["POAM ID", "Controls", "Weakness Name", "Weakness Description", "Weakness Detector Source",
                "Weakness Source Identifier", "Asset Identifier", "Point of Contact", "Resources Required",
                "Overall Remediation Plan", "Original Detection Date", "Scheduled Completion Date",
                "Planned Milestones", "Milestone Changes", "Status Date", "Vendor Dependency",
                "Last Vendor Check-in Date", "Vendor Dependent Product Name", "Original Risk Rating",
                "Adjusted Risk Rating", "Risk Adjustment", "False Positive", "Operational Requirement",
                "Deviation Rationale", "Supporting Documents", "Comments", "Auto-Approve",
                "Completion Date", "Closure Evidence"]


def iiw_rows(assets, scans):
    rows = [IIW_COLUMNS]
    for a in sorted(assets.values(), key=lambda x: x.asset_id):
        sc = scans[a.asset_id]
        in_scan = {"ok": "Yes", "not-scannable": "No - provider-managed or not running"}.get(sc.status, f"No - {sc.reason}")
        rows.append([a.asset_id, a.ip or a.public_ip, "Yes", "Yes" if a.public_ip else "No", a.dns, "", "",
                     "Yes" if a.asset_type == "EC2 instance" and sc.status == "ok" else "N/A", a.baseline, a.os,
                     a.location, a.asset_type, "AWS", in_scan, "", a.image or "", "", a.name, a.state, "", "",
                     a.owner, a.owner, a.function])
    return rows


def poam_rows(items, assets, status):
    rows = [POAM_COLUMNS]
    for it in sorted(items, key=lambda i: i.poam_id):
        if it.status != status:
            continue
        a = assets.get(it.asset_id)
        owner = a.owner if a else ""
        plan = (f"Upgrade {it.package} to {it.fixed_version} or later and redeploy; closes automatically when a "
                "trusted scan of the deployed asset shows the package upgraded or removed."
                if it.kind == "vulnerability" else "Restore scanning for this asset; closes when a trusted scan succeeds.")
        fp = "Yes" if it.closure_reason.startswith("false positive") else "No"
        rows.append([it.poam_id, it.controls, it.title, it.description,
                     "Trivy" if it.kind == "vulnerability" else "proof-of-fix coverage check", it.weakness_id,
                     it.asset_id, owner, "", plan, it.detected_on, it.due_on, "", "", it.history[-1]["date"] if it.history else "",
                     "No", "", "", it.original_risk, it.adjusted_risk, "Yes" if it.adjusted_risk else "No", fp,
                     "No", it.deviation, "", it.verification, "No", it.closed_on,
                     json.dumps(it.closure_evidence, sort_keys=True) if it.closure_evidence else ""])
    return rows


def oscal_poam(items, as_of):
    """OSCAL-shaped plan-of-action-and-milestones. Not validated against the OSCAL schema."""
    def u(s):
        return str(uuid.uuid5(NS, s))
    poam_items, risks = [], []
    for it in sorted(items, key=lambda i: i.poam_id):
        ru = u("risk:" + it.key)
        risks.append({"uuid": ru, "title": it.title, "description": it.description,
                      "statement": it.verification or it.description,
                      "status": "closed" if it.status == "closed" else "open",
                      "props": [{"name": "risk-rating", "value": it.adjusted_risk or it.original_risk},
                                {"name": "poam-id", "value": it.poam_id}],
                      "deadline": it.due_on + "T23:59:59Z"})
        poam_items.append({"uuid": u("poam:" + it.key), "title": it.title, "description": it.description,
                           "props": [{"name": "POAM-ID", "value": it.poam_id},
                                     {"name": "asset-id", "value": it.asset_id},
                                     {"name": "controls", "value": it.controls}],
                           "related-risks": [{"risk-uuid": ru}]})
    return {"plan-of-action-and-milestones": {
        "uuid": u("poam-doc:" + as_of),
        "metadata": {"title": "Demo system POA&M", "last-modified": as_of + "T00:00:00Z",
                     "version": as_of, "oscal-version": "1.1.2"},
        "risks": risks, "poam-items": poam_items}}


def write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows(rows)


def sha256(p: Path) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def write_run(out: Path, as_of: str, assets, scans, state, decisions) -> Path:
    d = out / "runs" / as_of
    d.mkdir(parents=True, exist_ok=True)
    items = list(state["items"].values())
    iiw = iiw_rows(assets, scans)
    open_rows, closed_rows = poam_rows(items, assets, "open"), poam_rows(items, assets, "closed")
    write_xlsx(d / "inventory_workbook.xlsx", {"Inventory": iiw})
    write_xlsx(d / "poam.xlsx", {"Open POA&M Items": open_rows, "Closed POA&M Items": closed_rows})
    write_csv(d / "inventory_workbook.csv", iiw)
    write_csv(d / "poam_open.csv", open_rows)
    write_csv(d / "poam_closed.csv", closed_rows)
    (d / "poam.oscal.json").write_text(json.dumps(oscal_poam(items, as_of), indent=2) + "\n", newline="\n")
    (d / "decisions.json").write_text(json.dumps([asdict(x) for x in decisions], indent=2) + "\n", newline="\n")
    scan_rows = [{"asset_id": k, "status": v.status, "reason": v.reason, "report_sha256": v.report_sha256,
                  "db_updated_at": v.db_updated_at} for k, v in sorted(scans.items())]
    (d / "scan_coverage.json").write_text(json.dumps(scan_rows, indent=2) + "\n", newline="\n")
    return d


# --------------------------------------------------------------------------- ledger
def _entry_hash(e: dict) -> str:
    body = {k: v for k, v in e.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def append_ledger(out: Path, as_of: str, run_dir: Path, inputs: dict[str, Path]) -> dict:
    ledger = out / "ledger.jsonl"
    prev = "0" * 64
    if ledger.exists():
        lines = [json.loads(x) for x in ledger.read_text().splitlines() if x.strip()]
        lines = [x for x in lines if x["as_of"] < as_of]   # re-running a day replaces it and anything after
        prev = lines[-1]["hash"] if lines else prev
    else:
        lines = []
    entry = {"as_of": as_of,
             "inputs": {k: sha256(p) for k, p in sorted(inputs.items())},
             "outputs": {p.name: sha256(p) for p in sorted(run_dir.iterdir()) if p.is_file()},
             "prev": prev}
    entry["hash"] = _entry_hash(entry)
    lines.append(entry)
    ledger.write_text("".join(json.dumps(x, sort_keys=True) + "\n" for x in lines), newline="\n")
    return entry


def verify_ledger(out: Path) -> list[str]:
    problems, prev = [], "0" * 64
    ledger = out / "ledger.jsonl"
    if not ledger.exists():
        return ["no ledger found"]
    for line in ledger.read_text().splitlines():
        e = json.loads(line)
        if e["prev"] != prev:
            problems.append(f"{e['as_of']}: chain broken (prev hash does not match the entry before it)")
        if _entry_hash(e) != e["hash"]:
            problems.append(f"{e['as_of']}: ledger entry was edited")
        for name, h in e["outputs"].items():
            p = out / "runs" / e["as_of"] / name
            if not p.exists():
                problems.append(f"{e['as_of']}: {name} is missing")
            elif sha256(p) != h:
                problems.append(f"{e['as_of']}: {name} changed after it was recorded")
        prev = e["hash"]
    return problems
