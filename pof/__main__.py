"""proof-of-fix command line.

  python -m pof demo                      reset and run the three demo days, build the report
  python -m pof run --day DIR --as-of D   run one day from DIR/aws_inventory.json + DIR/scan_index.json
  python -m pof verify                    check the evidence ledger and every recorded file
  python -m pof collect --region R [--profile P] --out DIR   (live, read-only AWS inventory)
  python -m pof scan --day DIR            (live, Trivy scan of the deployed images)
"""
from __future__ import annotations

import argparse
import shutil
import sys
from datetime import datetime
from pathlib import Path

from . import engine, outputs, report

ROOT = Path(__file__).resolve().parents[1]
DEMO_DAYS = ["2026-12-14", "2026-12-15", "2026-12-16"]


def run_day(day_dir: Path, as_of: str, out: Path, reviews_path: Path, quiet=False):
    inv_path, idx_path = day_dir / "aws_inventory.json", day_dir / "scan_index.json"
    raw, assets = engine.load_inventory(inv_path)
    scans = engine.load_scans(idx_path, assets, datetime.fromisoformat(as_of + "T23:59:59"))
    reviews = engine.load_reviews(reviews_path)
    state_path = out / "state.json"
    state = engine.load_state(state_path)
    decisions = engine.run(as_of, assets, scans, reviews, state)
    state["runs"] = [r for r in state["runs"] if r < as_of] + [as_of]
    engine.save_state(state, state_path)
    run_dir = outputs.write_run(out, as_of, assets, scans, state, decisions)
    inputs = {"aws_inventory.json": inv_path, "scan_index.json": idx_path}
    if reviews_path.exists():
        inputs["reviews.csv"] = reviews_path
    outputs.append_ledger(out, as_of, run_dir, inputs)
    if not quiet:
        summarize(as_of, decisions, state)
    return decisions


def summarize(as_of, decisions, state):
    count = lambda a: sum(d.action == a for d in decisions)
    naive_wrong = sum(d.naive_would_close and d.action == "unverified" for d in decisions)
    open_items = [i for i in state["items"].values() if i.status == "open"]
    print(f"\n== {as_of} ==")
    print(f"  opened {count('opened')}  closed with proof {count('closed')}  unverified {count('unverified')}  "
          f"reopened {count('reopened') + count('deviation-expired')}  open POA&M items {len(open_items)}")
    if naive_wrong:
        print(f"  a 'missing = fixed' pipeline would have wrongly closed {naive_wrong} item(s) today")
    for d in decisions:
        if d.action in ("closed", "unverified", "reopened", "deviation-applied", "deviation-expired", "deviation-ignored"):
            print(f"  {d.poam_id:7} {d.action:18} {d.asset_id:22} {d.weakness_id:15} {d.reason}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pof", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo")
    r = sub.add_parser("run")
    r.add_argument("--day", required=True, type=Path)
    r.add_argument("--as-of", required=True)
    r.add_argument("--out", type=Path, default=ROOT / "out")
    r.add_argument("--reviews", type=Path, default=ROOT / "data" / "reviews.csv")
    v = sub.add_parser("verify")
    v.add_argument("--out", type=Path, default=ROOT / "out")
    c = sub.add_parser("collect")
    c.add_argument("--region", required=True)
    c.add_argument("--profile")
    c.add_argument("--out", required=True, type=Path)
    s = sub.add_parser("scan")
    s.add_argument("--day", required=True, type=Path)
    a = ap.parse_args(argv)

    if a.cmd == "demo":
        out = ROOT / "out"
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir()
        for d in DEMO_DAYS:
            run_day(ROOT / "data" / "demo" / d, d, out, ROOT / "data" / "reviews.csv")
        report.build(out)
        problems = outputs.verify_ledger(out)
        print(f"\nledger: {'OK, ' + str(len(DEMO_DAYS)) + ' days chained' if not problems else problems}")
        print(f"report: {out / 'report.html'}")
    elif a.cmd == "run":
        a.out.mkdir(parents=True, exist_ok=True)
        run_day(a.day, a.as_of, a.out, a.reviews)
        report.build(a.out)
    elif a.cmd == "verify":
        problems = outputs.verify_ledger(a.out)
        print("ledger OK: every recorded file matches its hash and the chain is unbroken" if not problems
              else "\n".join(problems))
        sys.exit(1 if problems else 0)
    elif a.cmd == "collect":
        from .live import collect_aws
        a.out.mkdir(parents=True, exist_ok=True)
        collect_aws(a.out / "aws_inventory.json", a.region, a.profile)
    elif a.cmd == "scan":
        from .live import scan_images
        scan_images(a.day / "aws_inventory.json", a.day)


if __name__ == "__main__":
    main()
