"""Phép đánh giá tập SID, ma trận theo ca–SID và bộ cộng dồn thống kê live real-time.

Input:
- Offline: SID kỳ vọng, SID quan sát; ngữ cảnh và kết luận xác minh của runner.
- Live: các dòng ParsedLine đọc nối tiếp từ EveTailer.
Output: CaseResult, aggregate_metrics (offline) và LiveMetricsAccumulator.snapshot() (live).
Các cờ True ở offline là kết luận từ bước xác minh, không phải mặc định tự suy ra.
"""
import re
from collections import Counter, deque
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .eve_parser import Alert, ParsedLine

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = ROOT / "config/suricata.yaml"
_SID_RE = re.compile(r"\bsid\s*:\s*(\d+)\s*;")
_MSG_RE = re.compile(r'\bmsg\s*:\s*"((?:[^"\\]|\\.)*)"\s*;')


def _rule_files(config: Path) -> list[Path]:
    """Đọc default-rule-path và rule-files từ suricata.yaml (không cần PyYAML)."""
    rule_path, files, in_files = "", [], False
    for raw in config.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if line.startswith("default-rule-path:"):
            rule_path = line.split(":", 1)[1].strip().strip("\"'")
        elif line.startswith("rule-files:"):
            in_files = True
        elif in_files and line.lstrip().startswith("- "):
            files.append(line.lstrip()[2:].strip().strip("\"'"))
        elif in_files and not line.startswith((" ", "\t")):
            in_files = False
    base = Path(rule_path) if rule_path else Path()
    if not base.is_absolute():
        base = config.parent.parent / base  # đường dẫn tương đối so với gốc dự án
    return [Path(f) if Path(f).is_absolute() else base / f for f in files]


@lru_cache(maxsize=None)
def load_sids(config: Path | str = DEFAULT_CONFIG) -> frozenset[int]:
    """Tập SID của mọi luật (không comment) trong các rule-files của suricata.yaml."""
    sids: set[int] = set()
    for path in _rule_files(Path(config)):
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if line and not line.startswith("#"):
                sids.update(int(m) for m in _SID_RE.findall(line))
    if not sids:
        raise ValueError(f"Không tìm thấy SID nào trong rule-files của {config}")
    return frozenset(sids)


def configured_sids() -> frozenset[int]:
    return load_sids(DEFAULT_CONFIG)


@lru_cache(maxsize=None)
def load_rule_messages(config: Path | str = DEFAULT_CONFIG) -> dict[int, str]:
    """SID -> msg của các luật trong rule-files (để hiển thị cả SID chưa có alert)."""
    messages: dict[int, str] = {}
    for path in _rule_files(Path(config)):
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            sid, msg = _SID_RE.search(line), _MSG_RE.search(line)
            if sid:
                messages[int(sid.group(1))] = msg.group(1).replace('\\"', '"') if msg else ""
    return messages


def _nested_int(obj, *path: str) -> int | None:
    for key in path:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj if type(obj) is int else None


def engine_summary(stats: dict | None, previous: dict | None = None) -> dict | None:
    """Số liệu engine từ object stats của Suricata. Thiếu trường -> None (N/A), không phải 0.

    pkts_per_sec tính từ hai sự kiện stats liên tiếp (previous là engine_summary trước đó).
    """
    if not isinstance(stats, dict):
        return None
    packets = _nested_int(stats, "capture", "kernel_packets")
    drops = _nested_int(stats, "capture", "kernel_drops")
    summary = {
        "uptime": _nested_int(stats, "uptime"),
        "kernel_packets": packets,
        "kernel_drops": drops,
        "drop_pct": drops / packets * 100 if packets and drops is not None else None,
        "decoder_pkts": _nested_int(stats, "decoder", "pkts"),
        "decoder_bytes": _nested_int(stats, "decoder", "bytes"),
        "flows": _nested_int(stats, "flow", "total"),
        "pkts_per_sec": None,
    }
    if previous and summary["uptime"] is not None and previous.get("uptime") is not None:
        d_up = summary["uptime"] - previous["uptime"]
        if d_up > 0 and summary["decoder_pkts"] is not None and previous.get("decoder_pkts") is not None:
            summary["pkts_per_sec"] = (summary["decoder_pkts"] - previous["decoder_pkts"]) / d_up
    return summary


@dataclass(frozen=True)
class CaseResult:
    run_id: str
    test_id: str
    expected_sids: frozenset[int]
    observed_sids: frozenset[int]
    traffic_valid: bool
    status: str
    evidence_dir: str


def evaluate_case(
    run_id: str, test_id: str, expected: frozenset[int], observed: frozenset[int],
    traffic_valid: bool, evidence_dir: str, *, engine_ok: bool = False,
    evidence_complete: bool = False, parser_errors: int = 0,
) -> CaseResult:
    if not expected <= configured_sids():
        raise ValueError("Expected SID không có trong rule-files của suricata.yaml")
    if parser_errors < 0:
        raise ValueError("Số lỗi parser không thể âm")
    valid = (traffic_valid is True and engine_ok is True
             and evidence_complete is True and parser_errors == 0
             and bool(run_id) and bool(test_id) and bool(evidence_dir))
    status = ("PASS" if expected == observed else "FAIL") if valid else "INVALID"
    return CaseResult(run_id, test_id, expected, observed, traffic_valid, status, evidence_dir)


def aggregate_metrics(results: list[CaseResult]) -> dict:
    """Chỉ dùng sau khi caller xác nhận cùng mode; INVALID bị loại khỏi ma trận."""
    sids = configured_sids()
    totals = dict(TP=0, FP=0, TN=0, FN=0)
    per_sid = {str(sid): dict(TP=0, FP=0, TN=0, FN=0) for sid in sorted(sids)}
    counts = dict(PASS=0, FAIL=0, INVALID=0)
    for result in results:
        if result.status not in counts:
            raise ValueError("Status không hợp lệ")
        counts[result.status] += 1
        if result.status == "INVALID":
            continue
        for sid in sids:
            exp, obs = sid in result.expected_sids, sid in result.observed_sids
            key = ("TP" if obs else "FN") if exp else ("FP" if obs else "TN")
            totals[key] += 1
            per_sid[str(sid)][key] += 1
    for bucket in [totals, *per_sid.values()]:
        bucket["precision"] = bucket["TP"] / (bucket["TP"] + bucket["FP"]) if bucket["TP"] + bucket["FP"] else None
        bucket["recall"] = bucket["TP"] / (bucket["TP"] + bucket["FN"]) if bucket["TP"] + bucket["FN"] else None
    # JSON null = N/A; renderer phải hiển thị N/A, không đổi thành 0.
    return {"case_counts": counts, "overall": totals, "per_sid": per_sid}


class LiveMetricsAccumulator:
    """Bộ cộng dồn thống kê real-time O(1) mỗi dòng cho chế độ Live / Web Live.

    Duy trì tổng số alert, số alert theo SID, theo cặp IP (`src_ip -> dest_ip`),
    mốc thời gian alert đầu/cuối, đếm sự kiện EVE, số dòng lỗi và danh sách
    các cảnh báo gần nhất mà không cần đọc lại toàn bộ `eve.json`.
    """

    def __init__(self, *, max_recent_alerts: int = 100) -> None:
        if type(max_recent_alerts) is not int or max_recent_alerts < 0:
            raise ValueError("max_recent_alerts phải là số nguyên >= 0")
        self._max_recent_alerts = max_recent_alerts
        self.reset()

    def reset(self) -> None:
        """Đặt lại toàn bộ bộ đếm thống kê về trạng thái rỗng."""
        self.alert_count: int = 0
        self.by_sid: Counter[int] = Counter()
        self._signatures: dict[int, str | None] = {}
        self.by_pair: Counter[str] = Counter()
        self.first_alert: str | None = None
        self.last_alert: str | None = None
        self._first_dt = None
        self._last_dt = None
        self.event_counts: Counter[str] = Counter()
        self.line_count: int = 0
        self.parser_errors: int = 0
        self.last_stats: dict | None = None
        self.recent_alerts: deque[dict] = deque(maxlen=self._max_recent_alerts)
        self.per_second: Counter[int] = Counter()  # epoch giây (theo timestamp alert) -> số alert
        self.engine: dict | None = None

    def update_line(self, parsed_line: "ParsedLine") -> bool:
        """Cập nhật bộ đếm từ một ParsedLine. Trả True nếu dòng có alert mới."""
        self.line_count += 1
        if parsed_line.error is not None:
            self.parser_errors += 1
            return False

        if parsed_line.event_type:
            self.event_counts[parsed_line.event_type] += 1
        if parsed_line.stats is not None:
            self.last_stats = parsed_line.stats
            self.engine = engine_summary(parsed_line.stats, self.engine)

        alert = parsed_line.alert
        if alert is None:
            return False

        self.alert_count += 1
        self.by_sid[alert.sid] += 1
        if alert.sid not in self._signatures or (self._signatures[alert.sid] is None and alert.signature is not None):
            self._signatures[alert.sid] = alert.signature
        self.by_pair[f"{alert.src_ip} -> {alert.dest_ip}"] += 1

        ts_dt = alert.parsed_timestamp
        self.per_second[int(ts_dt.timestamp())] += 1
        if self._first_dt is None or ts_dt < self._first_dt:
            self._first_dt = ts_dt
            self.first_alert = alert.timestamp
        if self._last_dt is None or ts_dt > self._last_dt:
            self._last_dt = ts_dt
            self.last_alert = alert.timestamp

        if self._max_recent_alerts > 0:
            self.recent_alerts.append(alert.to_dict())
        return True

    def update_batch(self, lines: list["ParsedLine"]) -> list["Alert"]:
        """Cập nhật hàng loạt ParsedLine mới và trả danh sách Alert phát sinh trong đợt."""
        new_alerts: list["Alert"] = []
        for line in lines:
            if self.update_line(line) and line.alert is not None:
                new_alerts.append(line.alert)
        return new_alerts

    def snapshot(self, *, include_recent: bool = False) -> dict:
        """Trả bản chụp thống kê dạng dict JSON đồng nhất với `summarize_eve`."""
        data = {
            "alert_count": self.alert_count,
            "by_sid": [
                {"sid": sid, "count": count, "signature": self._signatures.get(sid)}
                for sid, count in sorted(self.by_sid.items())
            ],
            "by_pair": dict(self.by_pair.most_common()),
            "first_alert": self.first_alert,
            "last_alert": self.last_alert,
            "event_counts": dict(self.event_counts),
            "line_count": self.line_count,
            "parser_errors": self.parser_errors,
        }
        if include_recent:
            data["recent_alerts"] = list(self.recent_alerts)
        return data

    def timeline(self, end: int, seconds: int = 300) -> list[int]:
        """Số alert mỗi giây trong `seconds` giây kết thúc tại epoch `end` (điền 0)."""
        return [self.per_second.get(end - seconds + 1 + i, 0) for i in range(seconds)]

    def per_minute(self, start: int, end: int, max_buckets: int = 24 * 60) -> list[tuple[int, int]]:
        """(epoch đầu phút, số alert) từ start đến end, mở rộng để chứa mọi alert.

        Nếu khoảng quá dài (timestamp alert lệch xa phiên) thì chỉ giữ phút có alert.
        """
        minutes: Counter[int] = Counter()
        for sec, n in self.per_second.items():
            minutes[sec - sec % 60] += n
        lo, hi = start - start % 60, end - end % 60
        if minutes:
            lo, hi = min(lo, min(minutes)), max(hi, max(minutes))
        keys = sorted(minutes) if (hi - lo) // 60 + 1 > max_buckets else range(lo, hi + 60, 60)
        return [(k, minutes.get(k, 0)) for k in keys]
