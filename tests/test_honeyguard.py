import json, os, tempfile, time, unittest
from pathlib import Path
from honeyguard.core import HoneyGuard, DECOYS

class HoneyGuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.hg = HoneyGuard(Path(self.tmp.name) / "data")
        self.hg.setup()
    def tearDown(self):
        self.tmp.cleanup()

    def test_setup_creates_all_decoys_labelled_fake(self):
        for name, *_ in DECOYS:
            p = self.hg.decoy_dir / name
            self.assertTrue(p.exists(), name)
            self.assertIn("DECOY", p.read_text(encoding="utf-8").upper())
    def test_baseline_hashes_recorded(self):
        base = self.hg.load_baseline()
        self.assertEqual(len(base), len(DECOYS))
        for info in base.values():
            self.assertEqual(len(info["sha256"]), 64)
    def test_clean_check_no_high_alerts(self):
        alerts = self.hg.check_once()
        self.assertFalse([a for a in alerts if a["severity"] in ("HIGH","CRITICAL")])
    def test_simulated_access_modification_detected_critical(self):
        target = self.hg.decoy_dir / DECOYS[0][0]
        target.write_text(target.read_text() + "attacker was here\n")
        alerts = self.hg.check_once()
        hit = [a for a in alerts if a["file"] == DECOYS[0][0]]
        self.assertTrue(hit)
        self.assertEqual(hit[0]["severity"], "CRITICAL")
        self.assertEqual(hit[0]["event"], "modified")
    def test_simulated_touch_detected(self):
        target = self.hg.decoy_dir / DECOYS[1][0]
        st = target.stat()
        os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
        alerts = self.hg.check_once()
        hit = [a for a in alerts if a["file"] == DECOYS[1][0]]
        self.assertTrue(hit); self.assertEqual(hit[0]["event"], "touched")
    def test_deleted_decoy_detected_high(self):
        (self.hg.decoy_dir / DECOYS[2][0]).unlink()
        alerts = self.hg.check_once()
        hit = [a for a in alerts if a["event"] == "deleted"]
        self.assertTrue(hit); self.assertEqual(hit[0]["severity"], "HIGH")
    def test_integrity_ok_then_modified(self):
        self.assertTrue(self.hg.integrity_check()["ok"])
        p = self.hg.decoy_dir / DECOYS[3][0]
        p.write_text("tampered")
        result = self.hg.integrity_check()
        self.assertFalse(result["ok"])
        self.assertEqual(result["files"][DECOYS[3][0]], "MODIFIED")
    def test_alert_log_is_jsonl_with_severity(self):
        self.hg.test_alert()
        lines = self.hg.alerts_path.read_text().strip().splitlines()
        parsed = [json.loads(l) for l in lines]
        self.assertTrue(all("severity" in a and "ts" in a for a in parsed))
        self.assertEqual(parsed[-1]["event"], "test-alert")
    def test_monitor_loop_bounded_cycles(self):
        total = self.hg.monitor_loop(interval=0.01, cycles=3)
        self.assertIsInstance(total, int)
    def test_report_html_generated(self):
        self.hg.test_alert()
        out = self.hg.report_html()
        text = out.read_text(encoding="utf-8")
        self.assertIn("HoneyGuard Report", text)
        self.assertIn("test-alert", text)
    def test_setup_does_not_overwrite_existing(self):
        p = self.hg.decoy_dir / DECOYS[0][0]
        p.write_text("owner edited")
        self.hg.setup()  # no force
        self.assertEqual(p.read_text(), "owner edited")

if __name__ == "__main__":
    unittest.main()
