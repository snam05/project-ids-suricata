"""Kiểm tra logic tập SID; mock không được dùng làm kết quả lab."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from src.eval_metrics import LiveMetricsAccumulator, aggregate_metrics, evaluate_case
from src.eve_parser import EveTailer, parse_eve
from src.live import summarize_eve
from src.main import parse_sids

# Cố định nhóm 4 SID gốc để các con số TP/FP/TN/FN không đổi khi local.rules có thêm luật.
GROUP_SIDS = frozenset({1000001, 1000002, 1000003, 1000004})


def valid_case(expected, observed, **kwargs):
    options = dict(engine_ok=True, evidence_complete=True)
    options.update(kwargs)
    return evaluate_case("MOCK_ONLY", "T01", frozenset(expected), frozenset(observed),
                         True, "tests/fixtures/NOT_REAL_EVIDENCE", **options)


class EvaluationTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch("src.eval_metrics.configured_sids", return_value=GROUP_SIDS)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_real_rule_files_contain_group_sids(self):
        from src.eval_metrics import load_sids
        self.assertTrue(GROUP_SIDS <= load_sids())
    def test_wrong_sid_is_one_fn_and_one_fp(self):
        result = valid_case({1000001}, {1000002})
        self.assertEqual(result.status, "FAIL")
        overall = aggregate_metrics([result])["overall"]
        self.assertEqual((overall["TP"], overall["FP"], overall["TN"], overall["FN"]), (0, 1, 2, 1))

    def test_exact_sets_and_repeated_alert_sid(self):
        self.assertEqual(valid_case({1000001, 1000002}, {1000002, 1000001}).status, "PASS")
        self.assertEqual(valid_case({1000001}, [1000001] * 3).status, "PASS")
        self.assertEqual(valid_case(set(), set()).status, "PASS")

    def test_invalid_is_excluded_and_zero_denominator_is_na(self):
        invalid = valid_case({1000001}, set(), parser_errors=1)
        self.assertEqual(invalid.status, "INVALID")
        summary = aggregate_metrics([invalid])
        self.assertEqual(summary["case_counts"]["INVALID"], 1)
        self.assertEqual(summary["overall"]["FN"], 0)
        self.assertIsNone(summary["overall"]["precision"])
        self.assertIsNone(summary["overall"]["recall"])

    def test_negative_case_needs_traffic_and_evidence(self):
        result = evaluate_case("MOCK_ONLY", "T02", frozenset(), frozenset(), False,
                               "tests/fixtures/NOT_REAL_EVIDENCE", engine_ok=True, evidence_complete=True)
        self.assertEqual(result.status, "INVALID")
        self.assertEqual(valid_case(set(), set(), evidence_complete=False).status, "INVALID")
        self.assertEqual(valid_case(set(), set(), engine_ok=False).status, "INVALID")
        # Mặc định không có bằng chứng/engine OK: không thể PASS.
        self.assertEqual(evaluate_case("MOCK_ONLY", "T02", frozenset(), frozenset(), True,
                                      "tests/fixtures/NOT_REAL_EVIDENCE").status, "INVALID")

    def test_unknown_observed_sid_fails_but_matrix_uses_four_group_sids(self):
        result = valid_case(set(), {9999999})
        self.assertEqual(result.status, "FAIL")
        self.assertEqual(aggregate_metrics([result])["overall"]["TN"], 4)

    def test_precision_recall_and_per_sid(self):
        results = [valid_case({1000001}, {1000001}),
                   valid_case({1000001}, set()), valid_case(set(), {1000001})]
        summary = aggregate_metrics(results)
        self.assertEqual(summary["overall"]["precision"], 0.5)
        self.assertEqual(summary["overall"]["recall"], 0.5)
        self.assertEqual(summary["per_sid"]["1000001"]["TP"], 1)
        self.assertEqual(sum(summary["overall"][k] for k in ("TP", "FP", "TN", "FN")), 12)

    def test_sid_csv_contract_rejects_bad_tokens(self):
        self.assertEqual(parse_sids("1000002;1000001"), {1000001, 1000002})
        self.assertEqual(parse_sids(""), set())
        for value in ("1;", "zero", "0", "1;;2"):
            with self.assertRaises(ValueError):
                parse_sids(value)


class LiveMetricsAccumulatorTests(unittest.TestCase):
    def _eve_line(self, event_type: str, ts: str, **extra) -> str:
        payload = {"timestamp": ts, "event_type": event_type, **extra}
        return json.dumps(payload)

    def test_incremental_accumulation_matches_summarize_eve_and_bounds_recent_alerts(self):
        lines = [
            self._eve_line(
                "alert", "2026-12-06T10:00:01+0700",
                src_ip="10.10.10.10", dest_ip="10.10.10.20", dest_port=80,
                alert={"signature_id": 1000001, "signature": "URI marker"},
            ),
            self._eve_line(
                "http", "2026-12-06T10:00:01+0700",
                src_ip="10.10.10.10", dest_ip="10.10.10.20",
            ),
            self._eve_line(
                "alert", "2026-12-06T10:00:03+0700",
                src_ip="10.10.10.10", dest_ip="10.10.10.20", dest_port=80,
                alert={"signature_id": 1000002, "signature": "UA marker"},
            ),
            self._eve_line(
                "alert", "2026-12-06T10:00:02+0700",
                src_ip="10.10.10.15", dest_ip="10.10.10.20", dest_port=80,
                alert={"signature_id": 1000001, "signature": "URI marker"},
            ),
        ]
        with tempfile.TemporaryDirectory() as directory:
            eve_path = Path(directory) / "eve.json"
            eve_path.write_text("\n".join(lines[:2]) + "\n", encoding="utf-8")

            tailer = EveTailer(eve_path)
            acc = LiveMetricsAccumulator(max_recent_alerts=2)
            alerts1 = acc.update_batch(tailer.read_new())
            self.assertEqual(len(alerts1), 1)
            snap1 = acc.snapshot(include_recent=True)
            self.assertEqual(snap1["alert_count"], 1)
            self.assertEqual(snap1["by_sid"], [{"sid": 1000001, "count": 1, "signature": "URI marker"}])
            self.assertEqual(snap1["by_pair"], {"10.10.10.10 -> 10.10.10.20": 1})
            self.assertEqual(len(snap1["recent_alerts"]), 1)

            with eve_path.open("a", encoding="utf-8") as stream:
                stream.write("\n".join(lines[2:]) + "\nbad-json-line\n")

            alerts2 = acc.update_batch(tailer.read_new())
            self.assertEqual(len(alerts2), 2)
            snap2 = acc.snapshot(include_recent=True)
            self.assertEqual(snap2["alert_count"], 3)
            self.assertEqual(snap2["line_count"], 5)
            self.assertEqual(snap2["parser_errors"], 1)
            self.assertEqual(snap2["first_alert"], "2026-12-06T10:00:01+0700")
            self.assertEqual(snap2["last_alert"], "2026-12-06T10:00:03+0700")
            self.assertEqual(snap2["by_sid"], [
                {"sid": 1000001, "count": 2, "signature": "URI marker"},
                {"sid": 1000002, "count": 1, "signature": "UA marker"},
            ])
            self.assertEqual(snap2["by_pair"], {
                "10.10.10.10 -> 10.10.10.20": 2,
                "10.10.10.15 -> 10.10.10.20": 1,
            })
            self.assertEqual(snap2["event_counts"], {"alert": 3, "http": 1})
            self.assertEqual([a["sid"] for a in snap2["recent_alerts"]], [1000002, 1000001])

            # Đối chiếu schema và số liệu với summarize_eve(parse_eve)
            expected = summarize_eve(parse_eve(eve_path))
            self.assertEqual(acc.snapshot(include_recent=False), expected)

            acc.reset()
            self.assertEqual(acc.snapshot()["alert_count"], 0)
            self.assertEqual(acc.snapshot()["line_count"], 0)

    def test_invalid_max_recent_alerts_raises(self):
        for bad in (-1, True, "10"):
            with self.assertRaises(ValueError):
                LiveMetricsAccumulator(max_recent_alerts=bad)
