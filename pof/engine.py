"""The decision engine: inventory + scans + yesterday's POA&M -> today's POA&M, with a reason for every change.

The rule this project exists for: a POA&M item closes only on positive evidence.
A finding that is merely missing from today's scan is not evidence of a fix.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict
from datetime import date, datetime, timedelta
from pathlib import Path

# FedRAMP continuous monitoring remediation windows, counted from detection.
SLA_DAYS = {"CRITICAL": 30, "HIGH": 30, "MEDIUM": 90, "LOW": 180, "UNKNOWN": 180}
RISK = {"CRITICAL": "High", "HIGH": "High", "MEDIUM": "Moderate", "LOW": "Low", "UNKNOWN": "Low"}
MAX_DB_AGE_HOURS = 48          # a scan with an older vulnerability DB cannot prove anything
COVERAGE_SEVERITY = "MEDIUM"   # an in-inventory asset without a usable scan
SCANNABLE = {"EC2 instance", "ECS service"}


# --------------------------------------------------------------------------- inputs
@dataclass
class Asset:
    asset_id: str
    asset_type: str
    name: str
    state: str
    ip: str = ""
    public_ip: str = ""
    dns: str = ""
    os: str = ""
    baseline: str = ""
    function: str = ""
    owner: str = ""
    location: str = ""
    image: str = ""         # containers: repo@sha256:digest actually running
    digest: str = ""
    scannable: bool = False


def _tags(items, k="Key", v="Value"):
    return {t[k]: t[v] for t in items or []}


def load_inventory(path: Path) -> tuple[dict, dict[str, Asset]]:
    raw = json.loads(Path(path).read_text())
    region = raw.get("region", "")
    assets: dict[str, Asset] = {}
    for i in raw.get("ec2_instances", []):
        t = _tags(i.get("Tags"))
        assets[i["InstanceId"]] = Asset(
            i["InstanceId"], "EC2 instance", t.get("Name", i["InstanceId"]), i["State"]["Name"],
            ip=i.get("PrivateIpAddress", ""), public_ip=i.get("PublicIpAddress", ""), dns=i.get("PrivateDnsName", ""),
            os=t.get("OS", i.get("PlatformDetails", "")), baseline=t.get("Baseline", ""), function=t.get("Function", ""),
            owner=t.get("Owner", ""), location=i.get("Placement", {}).get("AvailabilityZone", region),
            scannable=i["State"]["Name"] == "running")
    for s in raw.get("ecs_services", []):
        t = _tags(s.get("tags"), "key", "value")
        cluster = s["clusterArn"].rsplit("/", 1)[-1]
        aid = f"ecs/{cluster}/{s['serviceName']}"
        digest = s["image"].split("@sha256:")[-1] if "@sha256:" in s["image"] else ""
        assets[aid] = Asset(aid, "ECS service", s["serviceName"], "running", function=t.get("Function", ""),
                            owner=t.get("Owner", ""), location=region, image=s["image"], digest=digest,
                            os="Container (Fargate)", scannable=True)
    for d in raw.get("rds_instances", []):
        t = _tags(d.get("TagList"))
        assets[d["DBInstanceIdentifier"]] = Asset(
            d["DBInstanceIdentifier"], "RDS instance", d["DBInstanceIdentifier"], "available",
            dns=d.get("Endpoint", {}).get("Address", ""), os=f"{d['Engine']} {d['EngineVersion']}",
            function=t.get("Function", ""), owner=t.get("Owner", ""), location=region)
    for b in raw.get("s3_buckets", []):
        t = _tags(b.get("Tags"))
        assets[f"s3/{b['Name']}"] = Asset(f"s3/{b['Name']}", "S3 bucket", b["Name"], "active",
                                          function=t.get("Function", ""), owner=t.get("Owner", ""), location=region)
    for lb in raw.get("load_balancers", []):
        assets[f"elb/{lb['LoadBalancerName']}"] = Asset(
            f"elb/{lb['LoadBalancerName']}", "Load balancer", lb["LoadBalancerName"], "active",
            dns=lb.get("DNSName", ""), location=region, public_ip="internet-facing" if lb.get("Scheme") == "internet-facing" else "")
    return raw, assets


@dataclass
class ScanResult:
    asset_id: str
    status: str            # ok | failed | stale-db | wrong-artifact | missing | not-scannable
    reason: str
    report_sha256: str = ""
    report_path: str = ""
    scanned_digest: str = ""
    db_updated_at: str = ""
    packages: dict = field(default_factory=dict)       # name -> version
    vulns: list = field(default_factory=list)          # trivy vulnerability dicts


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def load_scans(index_path: Path, assets: dict[str, Asset], as_of: datetime) -> dict[str, ScanResult]:
    base = Path(index_path).parent
    entries = {e["asset_id"]: e for e in json.loads(Path(index_path).read_text())["scans"]}
    out: dict[str, ScanResult] = {}
    for aid, a in assets.items():
        if not a.scannable:
            out[aid] = ScanResult(aid, "not-scannable", f"{a.asset_type} ({a.state}): provider-managed or not running")
            continue
        e = entries.get(aid)
        if not e:
            out[aid] = ScanResult(aid, "missing", "no scan was attempted for this asset")
            continue
        db = e.get("scanner", {}).get("db_updated_at", "")
        if e.get("exit_code") != 0 or not e.get("report"):
            out[aid] = ScanResult(aid, "failed", f"scan failed (exit {e.get('exit_code')}): {e.get('error') or 'no report'}",
                                  db_updated_at=db)
            continue
        rp = base / e["report"]
        rep = json.loads(rp.read_text())
        r = ScanResult(aid, "ok", "scan succeeded", report_sha256=_sha(rp), report_path=str(rp), db_updated_at=db)
        digests = rep.get("Metadata", {}).get("RepoDigests") or []
        r.scanned_digest = digests[0].split("@sha256:")[-1] if digests else ""
        has_pkg_list = False
        for res in rep.get("Results", []):
            if "Packages" in res:
                has_pkg_list = True
            for p in res.get("Packages", []) or []:
                r.packages[p["Name"]] = p["Version"]
            r.vulns.extend(res.get("Vulnerabilities") or [])
        age = (as_of - datetime.fromisoformat(db.replace("Z", "+00:00")).replace(tzinfo=None)) if db else None
        if a.asset_type == "ECS service" and r.scanned_digest != a.digest:
            r.status, r.reason = "wrong-artifact", (f"scanned image sha256:{r.scanned_digest[:12]} but production runs "
                                                     f"sha256:{a.digest[:12]}")
        elif age is None or age > timedelta(hours=MAX_DB_AGE_HOURS):
            r.status, r.reason = "stale-db", f"vulnerability DB from {db or 'unknown'} is older than {MAX_DB_AGE_HOURS}h"
        elif not has_pkg_list:
            r.status, r.reason = "failed", "report has no package list (run Trivy with --list-all-pkgs)"
        out[aid] = r
    return out


@dataclass
class Review:
    asset_id: str
    vuln_id: str
    kind: str              # false_positive | risk_adjustment | operational_requirement
    adjusted_risk: str
    rationale: str
    approver: str
    approved_on: str
    expires_on: str


def load_reviews(path: Path) -> list[Review]:
    import csv
    if not Path(path).exists():
        return []
    with open(path, newline="", encoding="utf-8") as f:
        return [Review(**{k: (v or "").strip() for k, v in row.items()}) for row in csv.DictReader(f)]


# --------------------------------------------------------------------------- POA&M state
@dataclass
class Item:
    poam_id: str
    key: str
    kind: str              # vulnerability | coverage
    asset_id: str
    weakness_id: str
    title: str
    description: str
    package: str
    installed_version: str
    fixed_version: str
    severity: str
    original_risk: str
    detected_on: str
    due_on: str
    controls: str
    status: str = "open"           # open | closed
    verification: str = ""         # what today's evidence says
    closed_on: str = ""
    closure_reason: str = ""
    closure_evidence: dict = field(default_factory=dict)
    adjusted_risk: str = ""
    deviation: str = ""
    last_seen: str = ""
    history: list = field(default_factory=list)


def load_state(path: Path) -> dict:
    if Path(path).exists():
        s = json.loads(Path(path).read_text())
        s["items"] = {k: Item(**v) for k, v in s["items"].items()}
        return s
    return {"next_id": 1, "items": {}, "runs": []}


def save_state(state: dict, path: Path) -> None:
    s = dict(state, items={k: asdict(v) for k, v in state["items"].items()})
    Path(path).write_text(json.dumps(s, indent=2, sort_keys=True) + "\n", newline="\n")


# --------------------------------------------------------------------------- the run
@dataclass
class Decision:
    poam_id: str
    asset_id: str
    weakness_id: str
    action: str            # opened | still-open | closed | unverified | reopened | deviation-applied | deviation-ignored | deviation-expired
    reason: str
    evidence: dict = field(default_factory=dict)
    naive_would_close: bool = False


def _new(state, kind, key, **kw) -> Item:
    pid = f"{'V' if kind == 'vulnerability' else 'C'}-{state['next_id']:04d}"
    state["next_id"] += 1
    it = Item(poam_id=pid, key=key, kind=kind, **kw)
    state["items"][key] = it
    return it


def run(as_of: str, assets: dict[str, Asset], scans: dict[str, ScanResult], reviews: list[Review], state: dict,
        inventory_ok: bool = True) -> list[Decision]:
    today = date.fromisoformat(as_of)
    decisions: list[Decision] = []
    seen: set[str] = set()

    def log(it: Item, action, reason, evidence=None, naive=False):
        it.history.append({"date": as_of, "action": action, "reason": reason})
        decisions.append(Decision(it.poam_id, it.asset_id, it.weakness_id, action, reason, evidence or {}, naive))

    # 1. Findings present in today's trustworthy scans.
    for aid, sc in scans.items():
        if sc.status != "ok":
            continue
        for v in sc.vulns:
            key = f"{aid}|{v['VulnerabilityID']}|{v['PkgName']}"
            seen.add(key)
            ev = {"report_sha256": sc.report_sha256, "installed": v["InstalledVersion"], "db_updated_at": sc.db_updated_at}
            it = state["items"].get(key)
            if it is None:
                sev = v.get("Severity", "UNKNOWN").upper()
                it = _new(state, "vulnerability", key, asset_id=aid, weakness_id=v["VulnerabilityID"],
                          title=v.get("Title", v["VulnerabilityID"]),
                          description=f"{v['PkgName']} {v['InstalledVersion']} is affected by {v['VulnerabilityID']}.",
                          package=v["PkgName"], installed_version=v["InstalledVersion"],
                          fixed_version=v.get("FixedVersion", ""), severity=sev, original_risk=RISK.get(sev, "Low"),
                          detected_on=as_of, due_on=str(today + timedelta(days=SLA_DAYS.get(sev, 180))),
                          controls="RA-5, SI-2")
                it.last_seen, it.verification = as_of, "present in today's scan"
                log(it, "opened", f"{v.get('Severity')} finding detected; due in {SLA_DAYS.get(sev, 180)} days", ev)
            elif it.status == "closed" and it.deviation == "applied" and it.closure_reason.startswith("false positive"):
                it.last_seen = as_of
                log(it, "still-open", "still reported by the scanner; stays closed as an approved false positive", ev)
            elif it.status == "closed":
                it.status, it.closed_on, it.closure_reason, it.closure_evidence = "open", "", "", {}
                it.last_seen, it.verification = as_of, "present in today's scan"
                log(it, "reopened", "finding is back after being closed", ev)
            else:
                it.last_seen, it.verification = as_of, "present in today's scan"
                log(it, "still-open", "still present in today's scan", ev)

    # 2. Open findings missing from today's scans: decide whether the evidence proves a fix.
    for key, it in state["items"].items():
        if it.kind != "vulnerability" or it.status != "open" or key in seen:
            continue
        a, sc = assets.get(it.asset_id), scans.get(it.asset_id)
        # A naive pipeline closes anything missing from whatever report it got today (or from no report at all).
        naive = not (sc and any(v["VulnerabilityID"] == it.weakness_id and v["PkgName"] == it.package for v in sc.vulns))
        if a is None or a.state in ("terminated", "stopped") and not a.scannable:
            if inventory_ok:
                close(it, as_of, "asset retired", {"inventory_state": a.state if a else "absent"})
                log(it, "closed", f"asset {'is ' + a.state if a else 'no longer in inventory'}", it.closure_evidence, naive)
            continue
        if sc is None or sc.status != "ok":
            it.verification = f"UNVERIFIED: {sc.reason if sc else 'no scan'}"
            log(it, "unverified", it.verification, {"scan_status": sc.status if sc else "none"}, naive)
            continue
        now = sc.packages.get(it.package)
        ev = {"report_sha256": sc.report_sha256, "db_updated_at": sc.db_updated_at,
              "package": it.package, "version_at_detection": it.installed_version, "version_now": now or "(not installed)"}
        if it.asset_id.startswith("ecs/"):
            ev["deployed_digest"] = a.digest
        if now is None:
            close(it, as_of, f"package {it.package} removed", ev)
            log(it, "closed", f"{it.package} is no longer installed", ev, naive)
        elif now == it.installed_version:
            it.verification = (f"UNVERIFIED: finding missing but {it.package} is still {now}; "
                               "likely a scanner/advisory change, needs review")
            log(it, "unverified", it.verification, ev, naive)
        else:
            close(it, as_of, f"{it.package} upgraded {it.installed_version} -> {now}", ev)
            log(it, "closed", it.closure_reason, ev, naive)

    # 3. Coverage: every scannable asset in the inventory must have a usable scan today.
    for aid, a in assets.items():
        sc = scans[aid]
        key = f"{aid}|COVERAGE"
        it = state["items"].get(key)
        if a.scannable and sc.status != "ok":
            if it is None or it.status == "closed":
                if it is None:
                    it = _new(state, "coverage", key, asset_id=aid, weakness_id="SCAN-COVERAGE",
                              title=f"No usable vulnerability scan for {a.name}",
                              description=f"{a.asset_type} {aid} is in the inventory but has no scan that can be trusted: {sc.reason}.",
                              package="", installed_version="", fixed_version="", severity=COVERAGE_SEVERITY,
                              original_risk=RISK[COVERAGE_SEVERITY], detected_on=as_of,
                              due_on=str(today + timedelta(days=SLA_DAYS[COVERAGE_SEVERITY])), controls="RA-5, CM-8")
                    log(it, "opened", sc.reason, {"scan_status": sc.status})
                else:
                    it.status, it.closed_on, it.closure_reason = "open", "", ""
                    log(it, "reopened", sc.reason, {"scan_status": sc.status})
            else:
                log(it, "still-open", sc.reason, {"scan_status": sc.status})
            it.verification = sc.reason
        elif it is not None and it.status == "open":
            close(it, as_of, "asset scanned successfully" if a.scannable else f"asset {a.state}",
                  {"scan_status": sc.status, "report_sha256": sc.report_sha256})
            log(it, "closed", it.closure_reason, it.closure_evidence)
    for key, it in state["items"].items():
        if it.kind == "coverage" and it.status == "open" and it.asset_id not in assets:
            close(it, as_of, "asset no longer in inventory", {})
            log(it, "closed", it.closure_reason)

    # 4. Deviation requests: applied only when approved and in date.
    by_key = {(i.asset_id, i.weakness_id): i for i in state["items"].values() if i.kind == "vulnerability"}
    for r in reviews:
        it = by_key.get((r.asset_id, r.vuln_id))
        if it is None:
            continue
        valid = bool(r.approver) and r.approved_on and r.approved_on <= as_of
        expired = bool(r.expires_on) and as_of > r.expires_on
        label = f"{r.kind.replace('_', ' ')} ({r.rationale})"
        if not valid:
            if it.deviation != "ignored":
                it.deviation = "ignored"
                log(it, "deviation-ignored", f"{label} has no approver, so it is not applied")
            continue
        if expired:
            if it.deviation == "applied":
                it.deviation, it.adjusted_risk = "expired", ""
                if r.kind == "false_positive" and it.status == "closed" and it.closure_reason.startswith("false positive"):
                    it.status, it.closed_on, it.closure_reason = "open", "", ""
                    it.verification = "reopened: false-positive approval expired"
                log(it, "deviation-expired", f"{label} expired on {r.expires_on}; item is back to its original treatment")
            continue
        if it.deviation != "applied":
            it.deviation = "applied"
            if r.kind == "false_positive" and it.status == "open":
                close(it, as_of, f"false positive, approved by {r.approver} until {r.expires_on or 'no expiry'}",
                      {"approver": r.approver, "approved_on": r.approved_on})
            elif r.kind == "risk_adjustment":
                it.adjusted_risk = r.adjusted_risk
            log(it, "deviation-applied", f"{label}, approved by {r.approver} on {r.approved_on}")
    return decisions


def close(it: Item, as_of: str, reason: str, evidence: dict) -> None:
    it.status, it.closed_on, it.closure_reason, it.closure_evidence = "closed", as_of, reason, evidence
    it.verification = "closed with evidence"
