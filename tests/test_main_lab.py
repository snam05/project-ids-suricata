"""Unit test cho main.py: bật/tắt nginx, bind9 (LabServices), chặn luật chưa commit,
offline không đụng tới lab. Không gọi systemctl, sudo hay git thật (đều được giả lập)."""
import contextlib
import io
import subprocess
import unittest
from unittest import mock

import src.main as m

NGINX, BIND = m.LAB_UNITS


class FakeSystem:
    """Giả lập systemctl is-active, start_lab.sh và stop_lab.sh."""

    def __init__(self, running=(), start_ok=(NGINX, BIND), start_rc=0):
        self.running = set(running)
        self.start_ok, self.start_rc = start_ok, start_rc
        self.calls = []

    def active(self, unit):
        return unit in self.running

    def run(self, cmd, **kwargs):
        self.calls.append([str(c) for c in cmd])
        if cmd[0] == str(m.START_LAB):
            self.running.update(self.start_ok)
            return subprocess.CompletedProcess(cmd, self.start_rc)
        if cmd[0] == str(m.STOP_LAB):
            self.running.difference_update(cmd[1:] or m.LAB_UNITS)
            return subprocess.CompletedProcess(cmd, 0)
        raise AssertionError(f"lệnh không mong đợi: {cmd}")

    def stop_calls(self):
        return [c[1:] for c in self.calls if c[0] == str(m.STOP_LAB)]


class LabServicesTests(unittest.TestCase):
    def use(self, fake):
        patches = [mock.patch.object(m, "unit_active", fake.active),
                   mock.patch.object(m.subprocess, "run", fake.run)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        quiet = contextlib.redirect_stdout(io.StringIO())
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)

    def test_both_running_left_alone(self):
        fake = FakeSystem(running=(NGINX, BIND))
        self.use(fake)
        with m.LabServices():
            pass
        self.assertEqual(fake.calls, [])
        self.assertEqual(fake.running, {NGINX, BIND})

    def test_none_running_started_and_stopped(self):
        fake = FakeSystem()
        self.use(fake)
        with m.LabServices():
            self.assertEqual(fake.running, {NGINX, BIND})
        self.assertEqual(fake.stop_calls(), [[NGINX, BIND]])
        self.assertEqual(fake.running, set())

    def test_partial_running_only_stops_what_it_started(self):
        fake = FakeSystem(running=(NGINX,))
        self.use(fake)
        with m.LabServices():
            pass
        self.assertEqual(fake.stop_calls(), [[BIND]])
        self.assertEqual(fake.running, {NGINX})

    def test_start_failure_cleans_up_partial_start(self):
        fake = FakeSystem(start_ok=(NGINX,), start_rc=1)  # nginx lên, bind9 lỗi
        self.use(fake)
        with self.assertRaises(m.RunnerError):
            with m.LabServices():
                self.fail("không được vào thân with khi bật lỗi")
        self.assertEqual(fake.stop_calls(), [[NGINX]])
        self.assertEqual(fake.running, set())

    def test_keep_and_disabled(self):
        fake = FakeSystem()
        self.use(fake)
        with m.LabServices(keep=True):
            pass
        self.assertEqual(fake.stop_calls(), [])
        self.assertEqual(fake.running, {NGINX, BIND})
        fake2 = FakeSystem()
        with mock.patch.object(m.subprocess, "run", fake2.run):
            with m.LabServices(enabled=False):
                pass
        self.assertEqual(fake2.calls, [])


class UncommittedRulesTests(unittest.TestCase):
    def test_parses_git_status(self):
        out = " M rules/local.rules\n?? rules/new.rules\n"
        done = subprocess.CompletedProcess([], 0, stdout=out, stderr="")
        with mock.patch.object(m.subprocess, "run", return_value=done) as run:
            self.assertEqual(m.uncommitted_rule_changes(), ["rules/local.rules", "rules/new.rules"])
        cmd = run.call_args.args[0]
        self.assertEqual(cmd[:2], ["git", "status"])
        self.assertIn("config/suricata.yaml", cmd)

    def run_main(self, argv, dirty):
        err = io.StringIO()
        with mock.patch.object(m, "uncommitted_rule_changes", return_value=dirty), \
             mock.patch.object(m, "run_suite", return_value=0) as suite, \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = m.main(argv)
        return rc, suite, err.getvalue()

    def test_offline_refuses_dirty_rules(self):
        rc, suite, err = self.run_main(["--mode", "offline", "--tests", "T01"], ["rules/local.rules"])
        self.assertEqual(rc, 2)
        self.assertIn("chưa commit", err)
        suite.assert_not_called()

    def test_check_only_warns(self):
        rc, _, err = self.run_main(["--check"], ["rules/local.rules"])
        self.assertEqual(rc, 0)
        self.assertIn("CẢNH BÁO", err)

    def test_offline_clean_does_not_touch_lab(self):
        with mock.patch.object(m, "unit_active", side_effect=AssertionError("offline không được đụng lab")):
            rc, suite, _ = self.run_main(["--mode", "offline", "--tests", "T01"], [])
        self.assertEqual(rc, 0)
        cfg = suite.call_args.args[0]
        self.assertFalse(cfg.manage_lab)


if __name__ == "__main__":
    unittest.main()
