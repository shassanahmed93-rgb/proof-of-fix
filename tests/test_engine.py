import json
import shutil
import tempfile
import unittest
from pathlib import Path

from pof import engine, outputs
from pof.__main__ import DEMO_DAYS, ROOT, run_day

DEMO = ROOT / "data" / "demo"
REVIEWS = ROOT / "data" / "reviews.csv"


class DemoRun(unittest.TestCase):
    """Runs the three demo days into a temp folder and checks the decisions that matter."""

    @classmethod
    def setUpClass(cls):
        cls.out = Path(tempfile.mkdtemp())
        cls.days = {d: run_day(DEMO / d, d, cls.out, REVIEWS, quiet=True) for d in DEMO_DAYS}
        cls.state = engine.load_state(cls.out / "state.json")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.out)

    def item(self, asset, weakness):
        return next(i for i in self.state["items"].values() if i.asset_id == asset and i.weakness_id == weakness)

    def action(self, day, asset, weakness):
        return next(d.action for d in self.days[day] if d.asset_id == asset and d.weakness_id == weakness)

    def test_day1_opens_findings_with_fedramp_due_dates(self):
        crit = self.item("ecs/acme-prod/api", "CVE-0000-1003")
        self.assertEqual((crit.detected_on, crit.due_on, crit.original_risk), ("2026-12-14", "2027-01-13", "High"))
        low = self.item("ecs/acme-prod/worker", "CVE-0000-1005")
        self.assertEqual(low.due_on, "2027-06-12")

    def test_second_run_closes_a_real_fix_on_its_own(self):
        self.assertEqual(self.action("2026-12-15", "ecs/acme-prod/web", "CVE-0000-1001"), "closed")
        it = self.item("ecs/acme-prod/web", "CVE-0000-1001")
        self.assertEqual(it.closure_evidence["version_now"], "3.0.15-1~deb12u1")
        self.assertEqual(it.closure_evidence["deployed_digest"], "a2" * 32)

    def test_scan_of_a_different_image_is_not_proof(self):
        self.assertEqual(self.action("2026-12-15", "ecs/acme-prod/api", "CVE-0000-1003"), "unverified")
        self.assertEqual(self.action("2026-12-16", "ecs/acme-prod/api", "CVE-0000-1003"), "closed")

    def test_failed_scan_keeps_item_open_and_opens_coverage_gap(self):
        self.assertEqual(self.action("2026-12-15", "i-0demo00000000003", "CVE-0000-1006"), "unverified")
        self.assertEqual(self.action("2026-12-15", "i-0demo00000000003", "SCAN-COVERAGE"), "opened")
        self.assertEqual(self.action("2026-12-16", "i-0demo00000000003", "SCAN-COVERAGE"), "closed")

    def test_missing_finding_with_unchanged_package_is_not_a_fix(self):
        it = self.item("i-0demo00000000002", "CVE-0000-1007")
        self.assertEqual(it.status, "open")
        self.assertIn("still 1.9.9-1ubuntu2.4", it.verification)

    def test_stale_vulnerability_db_proves_nothing(self):
        self.assertEqual(self.action("2026-12-16", "ecs/acme-prod/worker", "CVE-0000-1010"), "unverified")

    def test_unscanned_new_asset_is_a_coverage_gap_until_retired(self):
        self.assertEqual(self.action("2026-12-15", "i-0demo00000000004", "SCAN-COVERAGE"), "opened")
        it = self.item("i-0demo00000000004", "SCAN-COVERAGE")
        self.assertEqual((it.status, it.closure_reason), ("closed", "asset terminated"))

    def test_deviations_need_an_approver_and_expire(self):
        self.assertEqual(self.item("ecs/acme-prod/web", "CVE-0000-1002").adjusted_risk, "")  # no approver
        fp = self.item("i-0demo00000000001", "CVE-0000-1009")
        self.assertEqual(fp.status, "open")                    # approval expired on day 2
        self.assertEqual(self.action("2026-12-15", "i-0demo00000000001", "CVE-0000-1009"), "still-open")
        self.assertEqual(fp.deviation, "expired")

    def test_naive_pipeline_count(self):
        wrong = {d: sum(x.naive_would_close and x.action == "unverified" for x in ds) for d, ds in self.days.items()}
        self.assertEqual(wrong, {"2026-12-14": 0, "2026-12-15": 3, "2026-12-16": 2})

    def test_outputs_and_ledger(self):
        run = self.out / "runs" / "2026-12-15"
        for f in ("inventory_workbook.xlsx", "poam.xlsx", "poam.oscal.json", "decisions.json"):
            self.assertTrue((run / f).exists(), f)
        self.assertEqual(outputs.verify_ledger(self.out), [])
        (run / "poam_open.csv").write_text("tampered")
        self.assertTrue(any("changed after it was recorded" in p for p in outputs.verify_ledger(self.out)))

    def test_rerun_is_byte_identical(self):
        other = Path(tempfile.mkdtemp())
        try:
            for d in DEMO_DAYS:
                run_day(DEMO / d, d, other, REVIEWS, quiet=True)
            a = json.loads((other / "ledger.jsonl").read_text().splitlines()[-1])
            b = json.loads((self.out / "ledger.jsonl").read_text().splitlines()[-1])
            self.assertEqual(a["inputs"], b["inputs"])
            self.assertEqual(a["outputs"]["poam.xlsx"], b["outputs"]["poam.xlsx"])
        finally:
            shutil.rmtree(other)


if __name__ == "__main__":
    unittest.main()
