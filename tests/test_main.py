"""Test runner offline bằng script giả thay Suricata và test pcap_check.

Dữ liệu EVE do script giả sinh theo expected_sids; đây không phải kết quả thực nghiệm Suricata.
"""
import csv
import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from src.main import RunnerError, load_catalog, main, select_cases
from src.pcap_check import verify_traffic

ROOT = Path(__file__).resolve().parents[1]
PCAPS = ROOT / "tests/pcaps"
CASES = {c.test_id: c for c in load_catalog(ROOT / "tests/tests.csv")}

FAKE_SURICATA = '''#!/usr/bin/env python3
import csv, json, os, shutil, sys, tempfile
mode = os.environ.get("FAKE_MODE", "ok")
expected = {r["test_id"]: r["expected_sids"] for r in csv.DictReader(open(os.environ["FAKE_CATALOG"]))}
run = tempfile.mkdtemp(prefix="offline_", dir=os.environ["FAKE_OUT"])
print("Lượt offline:", run)
for i, pcap in enumerate(sys.argv[1:], start=1):
    d = os.path.join(run, "%03d" % i)
    os.mkdir(d)
    shutil.copy(pcap, os.path.join(d, "input.pcap"))
    tid = os.path.basename(pcap)[:3]
    lines = []
    for sid in filter(None, expected[tid].split(";")):
        if mode == "miss" and tid == "T01":
            continue
        lines.append({"timestamp": "2025-11-29T10:00:00.000000+0700", "event_type": "alert",
                      "src_ip": "10.10.10.10", "dest_ip": "10.10.10.20", "alert": {"signature_id": int(sid)}})
    if mode != "nostats":
        lines.append({"timestamp": "2025-11-29T10:00:01.000000+0700", "event_type": "stats", "stats": {}})
    open(os.path.join(d, "eve.json"), "w").write("".join(json.dumps(x) + "\\n" for x in lines))
'''


class PcapCheckTests(unittest.TestCase):
    def test_every_catalog_pcap_matches_its_spec(self):
        for test_id, case in CASES.items():
            pcap = next(PCAPS.glob(f"{test_id}_*.pcap"))
            ok, reason = verify_traffic(case, pcap)
            self.assertTrue(ok, f"{test_id}: {reason}")

    def test_wrong_pcap_is_rejected(self):
        self.assertFalse(verify_traffic(CASES["T01"], PCAPS / "T02_http.pcap")[0])  # sai URI
        self.assertFalse(verify_traffic(CASES["T12"], PCAPS / "T01_http.pcap")[0])  # thiếu request
        self.assertFalse(verify_traffic(CASES["T13"], PCAPS / "T14_tcp_syn.pcap")[0])  # thiếu SYN
        self.assertFalse(verify_traffic(CASES["T05"], PCAPS / "T09_dns.pcap")[0])  # sai tên

    def test_missing_or_garbage_pcap_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            junk = Path(tmp) / "junk.pcap"
            junk.write_bytes(b"not a pcap")
            self.assertFalse(verify_traffic(CASES["T01"], junk)[0])
            self.assertFalse(verify_traffic(CASES["T01"], Path(tmp) / "none.pcap")[0])


class SelectCasesTests(unittest.TestCase):
    def test_select_and_reject(self):
        cases = list(CASES.values())
        self.assertEqual([c.test_id for c in select_cases(cases, "t05, T01")], ["T05", "T01"])
        for bad in ("T99", "T01,T01", ","):
            with self.assertRaises(ValueError):
                select_cases(cases, bad)


class OfflineRunTests(unittest.TestCase):
    def run_main(self, tests, mode="ok", runs=1):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        fake = base / "fake_run_offline.py"
        fake.write_text(FAKE_SURICATA, encoding="utf-8")
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        (base / "src").mkdir()
        env = {"FAKE_MODE": mode, "FAKE_CATALOG": str(ROOT / "tests/tests.csv"), "FAKE_OUT": str(base / "src")}
        old = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        self.addCleanup(lambda: [os.environ.pop(k) if v is None else os.environ.__setitem__(k, v)
                                 for k, v in old.items()])
        out = base / "suite"
        with redirect_stdout(io.StringIO()):
            code = main(["--mode", "offline", "--tests", tests, "--runs", str(runs),
                         "--out", str(out), "--run-offline", str(fake)])
        with (out / "results.csv").open(encoding="utf-8") as stream:
            rows = list(csv.DictReader(stream))
        return code, out, rows

    def test_all_pass_and_outputs_written(self):
        code, out, rows = self.run_main("T01,T02,T05,T12,T13,T14")
        self.assertEqual(code, 0)
        self.assertEqual({r["status"] for r in rows}, {"PASS"})
        for name in ("results.csv", "metrics.json", "manifest.json", "report.html"):
            self.assertTrue((out / name).is_file(), name)
        case_manifest = json.loads((out / "r1/T12/manifest.json").read_text())
        self.assertTrue(case_manifest["traffic_valid"])
        self.assertEqual(case_manifest["alert_count"], 1)
        metrics = json.loads((out / "metrics.json").read_text())
        self.assertEqual(metrics["overall"]["FN"], 0)

    def test_missed_alert_is_fail_not_invalid(self):
        code, _, rows = self.run_main("T01,T02", mode="miss")
        self.assertEqual(code, 1)
        self.assertEqual({r["test_id"]: r["status"] for r in rows}, {"T01": "FAIL", "T02": "PASS"})

    def test_engine_without_stats_is_invalid(self):
        code, _, rows = self.run_main("T01,T02", mode="nostats")
        self.assertEqual(code, 1)
        self.assertEqual({r["status"] for r in rows}, {"INVALID"})

    def test_multiple_runs_get_distinct_run_ids(self):
        _, _, rows = self.run_main("T01,T02", runs=2)
        self.assertEqual(len(rows), 4)
        self.assertEqual(len({r["run_id"] for r in rows}), 2)
        self.assertTrue(all(r["run_id"].startswith("offline_") for r in rows))

    def test_missing_script_output_is_runner_error(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            bad = Path(tmp) / "bad.sh"
            bad.write_text("#!/usr/bin/env bash\nexit 1\n")
            bad.chmod(0o755)
            code = main(["--mode", "offline", "--tests", "T01", "--out", str(Path(tmp) / "o"),
                         "--run-offline", str(bad)])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
