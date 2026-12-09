"""Mock/unit test cho Web Live (live_web.py, live.serve, make_live_report).

Dùng script run_live.sh giả và eve.json giả: không phải số liệu thực nghiệm Suricata.
"""
import contextlib
import io
import json
import os
import stat
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from src.eval_metrics import engine_summary, load_rule_messages
from src.eve_parser import EveTailer
from src.live import serve
from src.live_web import LiveState, LiveWebServer
from src.main import Settings

CLIENT, SERVER = "10.10.10.10", "10.10.10.20"


def alert_line(sid, ts, signature="IDS LAB exact HTTP URI marker", **extra):
    event = {"timestamp": ts, "event_type": "alert", "src_ip": CLIENT, "src_port": 40000,
             "dest_ip": SERVER, "dest_port": 80, "proto": "TCP", "app_proto": "http",
             "alert": {"signature_id": sid, "signature": signature}, **extra}
    return json.dumps(event, ensure_ascii=False) + "\n"


def stats_line(uptime, pkts, drops=0):
    return json.dumps({"timestamp": "2026-12-07T10:00:00.000000+0700", "event_type": "stats",
                       "stats": {"uptime": uptime, "capture": {"kernel_packets": pkts, "kernel_drops": drops},
                                 "decoder": {"pkts": pkts, "bytes": pkts * 100}, "flow": {"total": 3}}}) + "\n"


def now_ts(offset=0.0):
    t = time.time() + offset
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(t)) + f".{int(t % 1 * 1e6):06d}" + time.strftime("%z")


def get(url, timeout=5):
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return resp.status, resp.headers.get("Content-Type"), resp.read()


class EngineAndStateTests(unittest.TestCase):
    def test_engine_summary_na_and_rate(self):
        self.assertIsNone(engine_summary(None))
        first = engine_summary({"uptime": 8})
        self.assertIsNone(first["kernel_packets"])
        self.assertIsNone(first["drop_pct"])  # thiếu số liệu -> N/A, không phải 0
        a = engine_summary(json.loads(stats_line(8, 100))["stats"])
        b = engine_summary(json.loads(stats_line(16, 500, drops=5))["stats"], a)
        self.assertEqual(b["pkts_per_sec"], 50)
        self.assertAlmostEqual(b["drop_pct"], 1.0)
        self.assertEqual(b["flows"], 3)

    def test_rule_messages_cover_configured_sids(self):
        from src.eval_metrics import configured_sids
        self.assertEqual(set(load_rule_messages()), set(configured_sids()))

    def test_view_lists_every_rule_sid_and_timeline(self):
        clock = [1_800_000_000.0]
        state = LiveState(iface="eth1", rule_messages={1000001: "uri", 1000002: "ua"}, clock=lambda: clock[0])
        with tempfile.TemporaryDirectory() as d:
            eve = Path(d) / "eve.json"
            ts = time.strftime("%Y-%m-%dT%H:%M:%S.000000%z", time.localtime(clock[0] - 5))
            eve.write_text(alert_line(1000001, ts) + alert_line(1000001, ts) + alert_line(4242, ts, "lạ")
                           + stats_line(8, 10))
            state.update(EveTailer(eve).read_new())
        view = state.view()
        rows = {r["sid"]: r for r in view["by_sid"]}
        self.assertEqual(rows[1000001]["count"], 2)
        self.assertEqual(rows[1000002]["count"], 0)  # SID chưa có alert vẫn hiện
        self.assertFalse(rows[4242]["in_rules"])
        self.assertEqual(view["alerts_10s"], 3)
        self.assertEqual(sum(view["timeline"]["counts"]), 3)
        self.assertEqual(len(view["timeline"]["counts"]), 300)
        self.assertEqual(view["engine"]["kernel_packets"], 10)
        self.assertEqual(view["recent_alerts"][0]["sid"], 4242)  # mới nhất trước
        json.dumps(view)  # JSON-able
        clock[0] += 120
        state.set("stopped")
        final = state.final()
        self.assertEqual(sum(b["count"] for b in final["timeline_per_minute"]), 3)
        self.assertEqual(final["elapsed_s"], 120.0)


class WebServerTests(unittest.TestCase):
    def setUp(self):
        self.state = LiveState(iface="lo", rule_messages={1000001: "uri"})
        self.web = LiveWebServer(self.state, "127.0.0.1", 0, refresh=0.05)
        self.web.start()
        self.base = self.web.url()

    def tearDown(self):
        self.web.stop()

    def test_routes(self):
        code, ctype, body = get(self.base)
        self.assertEqual(code, 200)
        self.assertIn("text/html", ctype)
        self.assertIn(b"EventSource", body)
        code, ctype, body = get(self.base + "api/snapshot")
        self.assertEqual(json.loads(body)["iface"], "lo")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            get(self.base + "nope")
        self.assertEqual(ctx.exception.code, 404)
        ctx.exception.close()
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            get(self.base + "report")  # chưa dừng -> chưa có báo cáo
        self.assertEqual(ctx.exception.code, 404)
        ctx.exception.close()

    def test_sse_stream_ends_when_stopped(self):
        self.state.set("stopped")
        with urllib.request.urlopen(self.base + "events", timeout=5) as resp:
            self.assertIn("text/event-stream", resp.headers["Content-Type"])
            text = resp.read().decode()
        data = [l for l in text.splitlines() if l.startswith("data: ")]
        self.assertEqual(json.loads(data[-1][6:])["status"], "stopped")

    def test_port_in_use_raises(self):
        other = LiveWebServer(self.state, "127.0.0.1", self.web.bound_port)
        with self.assertRaises(OSError):
            other.start()


FAKE_RUN_LIVE = """#!/usr/bin/env bash
set -eu
case $1 in
  start) mkdir -p "$FAKE_LIVE_DIR/config"; : > "$FAKE_LIVE_DIR/eve.json"
         echo 'commit' > "$FAKE_LIVE_DIR/git-commit.txt"
         printf 'Live đang chạy trên %s\\nEVE: %s/eve.json\\n' "$2" "$FAKE_LIVE_DIR" ;;
  stop)  cat "$FAKE_LIVE_DIR/final.json" >> "$FAKE_LIVE_DIR/eve.json" 2>/dev/null || true
         printf 'Live đã dừng.\\n' ;;
esac
"""


class ServeEndToEndTests(unittest.TestCase):
    def test_serve_streams_to_web_and_saves_results(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            script = d / "run_live.sh"
            script.write_text(FAKE_RUN_LIVE)
            script.chmod(script.stat().st_mode | stat.S_IXUSR)
            live_dir = d / "live_run"
            os.environ["FAKE_LIVE_DIR"] = str(live_dir)
            self.addCleanup(os.environ.pop, "FAKE_LIVE_DIR", None)
            cfg = Settings(mode="live", cases=[], runs=1, out_dir=d / "results" / "suite_live_x",
                           stamp="x", client_ip=CLIENT, catalog=d, pcap_dir=d, run_offline=script,
                           run_live=script, iface="lo", refresh=0.05, web_host="127.0.0.1", web_port=0)
            stop = threading.Event()
            box = {}
            import src.live as live_mod
            original = live_mod.LiveWebServer

            class Capture(original):
                def start(self_inner):
                    super().start()
                    box["web"] = self_inner
            live_mod.LiveWebServer = Capture
            self.addCleanup(setattr, live_mod, "LiveWebServer", original)
            def run():
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    box["rc"] = serve(cfg, stop)
            thread = threading.Thread(target=run)
            thread.start()
            try:
                eve = live_dir / "eve.json"
                deadline = time.time() + 5
                while not (eve.exists() and "web" in box) and time.time() < deadline:
                    time.sleep(0.02)
                base = box["web"].url()
                with eve.open("a", encoding="utf-8") as f:  # ghi dở một dòng rồi mới ghi nốt
                    line = alert_line(1000001, now_ts(), signature="<script>alert(1)</script>")
                    f.write(line[:40]); f.flush(); time.sleep(0.15)
                    f.write(line[40:] + alert_line(1000003, now_ts(), "IDS LAB exact DNS marker"))
                (live_dir / "final.json").write_text(stats_line(8, 42))
                snap = {}
                while time.time() < deadline:
                    snap = json.loads(get(base + "api/snapshot")[2])
                    if snap["alert_count"] == 2:
                        break
                    time.sleep(0.05)
                self.assertEqual(snap["status"], "running")
                self.assertEqual(snap["alert_count"], 2)
                self.assertEqual(snap["parser_errors"], 0)  # dòng ghi dở không thành lỗi
            finally:
                stop.set()
                thread.join(10)
            self.assertFalse(thread.is_alive())
            self.assertEqual(box["rc"], 0)

            out = cfg.out_dir
            for name in ("evidence/eve.json", "evidence/git-commit.txt", "alerts.csv",
                         "metrics.json", "manifest.json", "report.html"):
                self.assertTrue((out / name).is_file(), name)
            manifest = json.loads((out / "manifest.json").read_text())
            self.assertTrue(manifest["valid"])
            self.assertEqual(manifest["alert_count_check"], {"live": 2, "file": 2, "match": True})
            metrics = json.loads((out / "metrics.json").read_text())
            self.assertEqual(metrics["status"], "stopped")
            self.assertEqual(metrics["engine"]["kernel_packets"], 42)
            report = (out / "report.html").read_text()
            self.assertNotIn("<script>alert(1)", report)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", report)
            self.assertEqual(len((out / "alerts.csv").read_text().splitlines()), 3)


    def test_report_stays_available_during_linger(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            script = d / "run_live.sh"
            script.write_text(FAKE_RUN_LIVE)
            script.chmod(script.stat().st_mode | stat.S_IXUSR)
            os.environ["FAKE_LIVE_DIR"] = str(d / "live_run")
            self.addCleanup(os.environ.pop, "FAKE_LIVE_DIR", None)
            cfg = Settings(mode="live", cases=[], runs=1, out_dir=d / "results" / "suite_live_y",
                           stamp="y", client_ip=CLIENT, catalog=d, pcap_dir=d, run_offline=script,
                           run_live=script, iface="lo", refresh=0.05, web_host="127.0.0.1", web_port=0,
                           web_linger=1.5)
            stop, box = threading.Event(), {}
            import src.live as live_mod
            original = live_mod.LiveWebServer

            class Capture(original):
                def start(self_inner):
                    super().start()
                    box["web"] = self_inner
            live_mod.LiveWebServer = Capture
            self.addCleanup(setattr, live_mod, "LiveWebServer", original)
            out = io.StringIO()

            def run():
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    box["rc"] = serve(cfg, stop)
            thread = threading.Thread(target=run)
            thread.start()
            try:
                deadline = time.time() + 5
                while "web" not in box and time.time() < deadline:
                    time.sleep(0.02)
                base = box["web"].url()
                stop.set()
                while time.time() < deadline:
                    if json.loads(get(base + "api/snapshot")[2])["status"] == "stopped":
                        break
                    time.sleep(0.05)
                code, ctype, body = get(base + "report")  # vẫn mở sau khi đã dừng và lưu
                self.assertEqual(code, 200)
                self.assertIn("text/html", ctype)
                self.assertTrue(thread.is_alive())
            finally:
                stop.set()
                thread.join(10)
            self.assertFalse(thread.is_alive())
            self.assertIn("Ctrl+C để thoát ngay", out.getvalue())


if __name__ == "__main__":
    unittest.main()
