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

        alert = parsed_line.alert
        if alert is None:
            return False

        self.alert_count += 1
        self.by_sid[alert.sid] += 1
        if alert.sid not in self._signatures or (self._signatures[alert.sid] is None and alert.signature is not None):
            self._signatures[alert.sid] = alert.signature
        self.by_pair[f"{alert.src_ip} -> {alert.dest_ip}"] += 1

        ts_dt = alert.parsed_timestamp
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
