"""Bộ đọc EVE JSON Lines của Suricata, hỗ trợ đọc một lần và đọc liên tục (tail -f).

Input: một eve.json đã đóng (chế độ offline) hoặc đang được Suricata ghi thêm (chế độ live).
Output:
- `parse_eve`: trả về ParseResult gồm danh sách alert, số dòng, lỗi từng dòng,
  thống kê event_type và thông tin stats cuối cùng (nếu có).
- `EveTailer` / `tail_eve`: đọc tăng dần theo byte offset theo kiểu `tail -f`, giữ
  buffer dòng ghi dở và phát hiện file xoay vòng/cắt ngắn để phục vụ thống kê real-time.

Parser không tự suy ra PASS từ tập alert rỗng và không thay thế bước xác minh PCAP.
"""
import argparse
import csv
import json
import re
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import ip_address
from pathlib import Path

_TZ_COMPACT_RE = re.compile(r"([+-]\d{2})(\d{2})$")


def parse_timestamp(value: str) -> datetime:
    """Kiểm tra và phân tích chuỗi thời gian ISO-8601 có múi giờ từ Suricata EVE."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("thiếu timestamp")
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    else:
        normalized = _TZ_COMPACT_RE.sub(r"\1:\2", normalized)
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("timestamp thiếu thông tin múi giờ (timezone)")
    return dt


def _optional_int(obj: dict, key: str, *, min_value: int = 0, max_value: int | None = None) -> int | None:
    if key not in obj or obj[key] is None:
        return None
    val = obj[key]
    if type(val) is not int or val < min_value:
        raise ValueError(f"trường {key} phải là số nguyên >= {min_value}")
    if max_value is not None and val > max_value:
        raise ValueError(f"trường {key} vượt quá {max_value}")
    return val


def _optional_str(obj: dict, key: str) -> str | None:
    if key not in obj or obj[key] is None:
        return None
    val = obj[key]
    if not isinstance(val, str):
        raise ValueError(f"trường {key} phải là chuỗi")
    return val


def _normalize_filter_args(
    src_ip: str | None,
    dest_ip: str | None,
    dest_port: int | None,
) -> tuple[str | None, str | None, int | None]:
    norm_src = str(ip_address(src_ip)) if src_ip is not None else None
    norm_dest = str(ip_address(dest_ip)) if dest_ip is not None else None
    if dest_port is not None and (type(dest_port) is not int or not 1 <= dest_port <= 65535):
        raise ValueError("dest_port không hợp lệ")
    return norm_src, norm_dest, dest_port


def _matches_alert_filter(
    alert: "Alert",
    norm_src: str | None,
    norm_dest: str | None,
    dest_port: int | None,
) -> bool:
    if norm_src is not None and str(ip_address(alert.src_ip)) != norm_src:
        return False
    if norm_dest is not None and str(ip_address(alert.dest_ip)) != norm_dest:
        return False
    if dest_port is not None and alert.dest_port != dest_port:
        return False
    return True


@dataclass(frozen=True)
class Alert:
    sid: int
    timestamp: str
    src_ip: str
    dest_ip: str
    line_number: int
    src_port: int | None = None
    dest_port: int | None = None
    proto: str | None = None
    app_proto: str | None = None
    signature: str | None = None
    gid: int | None = None
    rev: int | None = None
    severity: int | None = None
    action: str | None = None
    flow_id: int | None = None
    in_iface: str | None = None
    pkt_src: str | None = None
    direction: str | None = None

    @property
    def parsed_timestamp(self) -> datetime:
        return parse_timestamp(self.timestamp)

    def to_dict(self) -> dict:
        """Chuyển thông tin alert sang dict phục vụ manifest và giao diện Web Live."""
        return {
            "sid": self.sid,
            "timestamp": self.timestamp,
            "src_ip": self.src_ip,
            "dest_ip": self.dest_ip,
            "line_number": self.line_number,
            "src_port": self.src_port,
            "dest_port": self.dest_port,
            "proto": self.proto,
            "app_proto": self.app_proto,
            "signature": self.signature,
        }


@dataclass(frozen=True)
class ParsedLine:
    """Kết quả phân tích một dòng đơn lẻ trong tệp eve.json."""

    line_number: int
    event_type: str | None = None
    alert: Alert | None = None
    stats: dict | None = None
    error: str | None = None


def parse_eve_line(line: str, line_number: int) -> ParsedLine:
    """Phân tích và kiểm tra hợp lệ một dòng JSON Lines từ tệp EVE."""
    try:
        event = json.loads(line)
        if not isinstance(event, dict):
            raise ValueError("dòng EVE phải là JSON object")
        event_type = event.get("event_type")
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("thiếu event_type/object")

        if "timestamp" in event:
            parse_timestamp(event["timestamp"])

        if event_type != "alert":
            for ip_field in ("src_ip", "dest_ip"):
                if ip_field in event and event[ip_field] is not None:
                    if not isinstance(event[ip_field], str):
                        raise ValueError("địa chỉ IP phải là chuỗi")
                    ip_address(event[ip_field])
            stats_obj = None
            if event_type == "stats":
                raw_stats = event.get("stats")
                if raw_stats is not None and not isinstance(raw_stats, dict):
                    raise ValueError("trường stats phải là object")
                if isinstance(raw_stats, dict):
                    stats_obj = raw_stats
            return ParsedLine(line_number=line_number, event_type=event_type, stats=stats_obj)

        alert_obj = event.get("alert")
        if not isinstance(alert_obj, dict):
            raise ValueError("thiếu đối tượng alert")
        sid = alert_obj["signature_id"]
        if type(sid) is not int or sid <= 0:
            raise ValueError("signature_id phải là số nguyên dương")

        timestamp = event["timestamp"]
        parse_timestamp(timestamp)

        for field_name in ("src_ip", "dest_ip"):
            if not isinstance(event[field_name], str):
                raise ValueError("địa chỉ IP phải là chuỗi")
            ip_address(event[field_name])

        alert = Alert(
            sid=sid,
            timestamp=timestamp,
            src_ip=event["src_ip"],
            dest_ip=event["dest_ip"],
            line_number=line_number,
            src_port=_optional_int(event, "src_port", min_value=1, max_value=65535),
            dest_port=_optional_int(event, "dest_port", min_value=1, max_value=65535),
            proto=_optional_str(event, "proto"),
            app_proto=_optional_str(event, "app_proto"),
            signature=_optional_str(alert_obj, "signature"),
            gid=_optional_int(alert_obj, "gid", min_value=1),
            rev=_optional_int(alert_obj, "rev", min_value=1),
            severity=_optional_int(alert_obj, "severity", min_value=1),
            action=_optional_str(alert_obj, "action"),
            flow_id=_optional_int(event, "flow_id", min_value=0),
            in_iface=_optional_str(event, "in_iface"),
            pkt_src=_optional_str(event, "pkt_src"),
            direction=_optional_str(event, "direction"),
        )
        return ParsedLine(line_number=line_number, event_type="alert", alert=alert)
    except (ValueError, KeyError, TypeError) as exc:
        # Không lưu raw line để tránh chép dữ liệu nhạy cảm vào chẩn đoán.
        return ParsedLine(line_number=line_number, error=f"Dòng {line_number}: {type(exc).__name__}")


@dataclass(frozen=True)
class ParseResult:
    alerts: tuple[Alert, ...]
    line_count: int
    errors: tuple[str, ...]
    event_counts: dict[str, int] = field(default_factory=dict)
    last_stats: dict | None = None

    @property
    def observed_sids(self) -> frozenset[int]:
        # Giữ cả SID lạ để evaluator không âm thầm bỏ qua cảnh báo ngoài dự kiến.
        return frozenset(alert.sid for alert in self.alerts)

    @property
    def observed_sids_csv(self) -> str:
        return ";".join(str(sid) for sid in sorted(self.observed_sids))

    @property
    def alert_count(self) -> int:
        return len(self.alerts)

    @property
    def error_count(self) -> int:
        return len(self.errors)

    @property
    def has_errors(self) -> bool:
        return bool(self.errors)

    @property
    def has_stats(self) -> bool:
        return self.event_counts.get("stats", 0) > 0

    def filter(
        self,
        *,
        src_ip: str | None = None,
        dest_ip: str | None = None,
        dest_port: int | None = None,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
    ) -> "ParseResult":
        """Lọc danh sách alert theo phạm vi IP/cổng/thời gian của ca thử."""
        norm_src, norm_dest, dest_port = _normalize_filter_args(src_ip, dest_ip, dest_port)
        start_dt = parse_timestamp(start_time) if isinstance(start_time, str) else start_time
        end_dt = parse_timestamp(end_time) if isinstance(end_time, str) else end_time
        if start_dt is not None and (not isinstance(start_dt, datetime) or start_dt.tzinfo is None):
            raise ValueError("start_time phải có timezone")
        if end_dt is not None and (not isinstance(end_dt, datetime) or end_dt.tzinfo is None):
            raise ValueError("end_time phải có timezone")
        if start_dt is not None and end_dt is not None and start_dt > end_dt:
            raise ValueError("start_time không được lớn hơn end_time")

        filtered = []
        for alert in self.alerts:
            if not _matches_alert_filter(alert, norm_src, norm_dest, dest_port):
                continue
            if start_dt is not None or end_dt is not None:
                ts = alert.parsed_timestamp
                if start_dt is not None and ts < start_dt:
                    continue
                if end_dt is not None and ts > end_dt:
                    continue
            filtered.append(alert)
        return ParseResult(
            tuple(filtered),
            self.line_count,
            self.errors,
            dict(self.event_counts),
            self.last_stats,
        )

    def to_dict(self) -> dict:
        """Xuất thông tin tóm tắt chẩn đoán phục vụ manifest hoặc kiểm tra log."""
        return {
            "line_count": self.line_count,
            "alert_count": len(self.alerts),
            "observed_sids": sorted(self.observed_sids),
            "observed_sids_csv": self.observed_sids_csv,
            "error_count": len(self.errors),
            "errors": list(self.errors),
            "event_counts": dict(self.event_counts),
            "has_stats": self.has_stats,
            "alerts": [alert.to_dict() for alert in self.alerts],
        }


def parse_eve(
    path: Path | str,
    *,
    src_ip: str | None = None,
    dest_ip: str | None = None,
    dest_port: int | None = None,
    start_time: datetime | str | None = None,
    end_time: datetime | str | None = None,
) -> ParseResult:
    eve_path = Path(path)
    alerts: list[Alert] = []
    errors: list[str] = []
    event_counts: dict[str, int] = {}
    last_stats: dict | None = None
    count = 0

    # Lỗi encoding/I/O được ném cho runner; không chuyển thành tập alert rỗng.
    with eve_path.open(encoding="utf-8") as stream:
        for count, line in enumerate(stream, start=1):
            parsed = parse_eve_line(line, count)
            if parsed.error is not None:
                errors.append(parsed.error)
                continue
            assert parsed.event_type is not None
            event_counts[parsed.event_type] = event_counts.get(parsed.event_type, 0) + 1
            if parsed.alert is not None:
                alerts.append(parsed.alert)
            if parsed.stats is not None:
                last_stats = parsed.stats

    result = ParseResult(tuple(alerts), count, tuple(errors), event_counts, last_stats)
    if any(v is not None for v in (src_ip, dest_ip, dest_port, start_time, end_time)):
        return result.filter(
            src_ip=src_ip,
            dest_ip=dest_ip,
            dest_port=dest_port,
            start_time=start_time,
            end_time=end_time,
        )
    return result


class EveTailer:
    """Bộ đọc EVE JSON Lines tăng dần theo byte offset (tương tự `tail -f`).

    - Hỗ trợ gọi non-blocking `read_new()` cho Web Live polling/WebSocket.
    - Hỗ trợ generator blocking `follow()` cho tiến trình theo dõi liên tục.
    - Giữ phần dòng ghi dở chưa có `\\n` vào bộ đệm nội bộ để tránh lỗi giả.
    - Tự phát hiện file bị truncate hoặc thay đổi inode để đọc lại từ đầu.
    """

    def __init__(
        self,
        path: Path | str,
        *,
        start_at_end: bool = False,
        src_ip: str | None = None,
        dest_ip: str | None = None,
        dest_port: int | None = None,
    ) -> None:
        self._path = Path(path)
        self._norm_src, self._norm_dest, self._dest_port = _normalize_filter_args(
            src_ip, dest_ip, dest_port
        )
        self._offset = 0
        self._line_number = 0
        self._file_id: tuple[int, int] | None = None
        self._buffer = b""
        if start_at_end:
            self._seek_to_end()

    def _seek_to_end(self) -> None:
        try:
            st = self._path.stat()
        except FileNotFoundError:
            return
        self._file_id = (st.st_dev, st.st_ino)
        with self._path.open("rb") as stream:
            data = stream.read()
        last_nl = data.rfind(b"\n")
        if last_nl == -1:
            self._offset = 0
            self._line_number = 0
        else:
            complete = data[: last_nl + 1]
            self._offset = len(complete)
            self._line_number = complete.count(b"\n")

    @property
    def path(self) -> Path:
        return self._path

    @property
    def offset(self) -> int:
        return self._offset

    @property
    def line_number(self) -> int:
        return self._line_number

    def reset(self) -> None:
        """Đặt lại con trỏ đọc về đầu tệp."""
        self._offset = 0
        self._line_number = 0
        self._file_id = None
        self._buffer = b""

    def _parse_raw_line(self, raw_line: bytes) -> ParsedLine:
        self._line_number += 1
        try:
            text = raw_line.rstrip(b"\r").decode("utf-8")
        except UnicodeDecodeError:
            return ParsedLine(
                line_number=self._line_number,
                error=f"Dòng {self._line_number}: UnicodeDecodeError",
            )
        parsed = parse_eve_line(text, self._line_number)
        if parsed.alert is not None and not _matches_alert_filter(
            parsed.alert, self._norm_src, self._norm_dest, self._dest_port
        ):
            return ParsedLine(line_number=parsed.line_number, event_type=parsed.event_type)
        return parsed

    def read_new(self) -> list[ParsedLine]:
        """Đọc tất cả các dòng hoàn chỉnh mới ghi thêm kể từ lần gọi trước."""
        try:
            st = self._path.stat()
        except FileNotFoundError:
            return []

        file_id = (st.st_dev, st.st_ino)
        if self._file_id is not None and (file_id != self._file_id or st.st_size < self._offset):
            self._offset = 0
            self._line_number = 0
            self._buffer = b""
        self._file_id = file_id

        if st.st_size == self._offset:
            return []

        with self._path.open("rb") as stream:
            stream.seek(self._offset)
            chunk = stream.read()
            self._offset = stream.tell()

        if not chunk:
            return []

        data = self._buffer + chunk
        last_nl = data.rfind(b"\n")
        if last_nl == -1:
            self._buffer = data
            return []

        complete = data[: last_nl + 1]
        self._buffer = data[last_nl + 1 :]
        return [self._parse_raw_line(raw) for raw in complete.split(b"\n")[:-1]]

    def flush_partial(self) -> ParsedLine | None:
        """Phân tích nốt phần dòng dở trong buffer khi engine đã dừng ghi log."""
        if not self._buffer:
            return None
        raw = self._buffer
        self._buffer = b""
        return self._parse_raw_line(raw)

    def follow(
        self,
        *,
        poll_interval: float = 0.5,
        stop_event: object | None = None,
    ) -> Iterator[ParsedLine]:
        """Sinh liên tục từng ParsedLine mới theo kiểu `tail -f` cho đến khi dừng."""
        if poll_interval <= 0:
            raise ValueError("poll_interval phải > 0")
        while True:
            for item in self.read_new():
                yield item
            if stop_event is not None and stop_event.is_set():
                for item in self.read_new():
                    yield item
                tail = self.flush_partial()
                if tail is not None:
                    yield tail
                break
            if stop_event is not None and hasattr(stop_event, "wait"):
                if stop_event.wait(poll_interval):
                    continue
            else:
                time.sleep(poll_interval)


def tail_eve(
    path: Path | str,
    *,
    poll_interval: float = 0.5,
    start_at_end: bool = False,
    stop_event: object | None = None,
    src_ip: str | None = None,
    dest_ip: str | None = None,
    dest_port: int | None = None,
) -> Iterator[ParsedLine]:
    """Hàm tiện ích đọc luồng sự kiện EVE liên tục kiểu `tail -f`."""
    tailer = EveTailer(
        path,
        start_at_end=start_at_end,
        src_ip=src_ip,
        dest_ip=dest_ip,
        dest_port=dest_port,
    )
    yield from tailer.follow(poll_interval=poll_interval, stop_event=stop_event)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("eve_path", type=Path, help="Đường dẫn tới file eve.json cần phân tích")
    parser.add_argument("--src-ip", help="Lọc alert theo IP nguồn")
    parser.add_argument("--dest-ip", help="Lọc alert theo IP đích")
    parser.add_argument("--dest-port", type=int, help="Lọc alert theo cổng đích")
    parser.add_argument("--start-time", help="Lọc alert từ thời điểm ISO-8601 (có timezone)")
    parser.add_argument("--end-time", help="Lọc alert đến thời điểm ISO-8601 (có timezone)")
    parser.add_argument("--follow", action="store_true", help="Đọc liên tục các dòng mới kiểu tail -f")
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=0.5,
        help="Chu kỳ kiểm tra dòng mới (giây) khi dùng --follow (mặc định: 0.5)",
    )
    parser.add_argument(
        "--start-at-end",
        action="store_true",
        help="Bắt đầu đọc từ cuối tệp khi dùng --follow",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json", "csv"],
        default="text",
        help="Định dạng xuất kết quả (mặc định: text)",
    )
    args = parser.parse_args(argv)

    if args.follow:
        if args.poll_interval <= 0:
            parser.error("--poll-interval phải > 0")
        try:
            for item in tail_eve(
                args.eve_path,
                poll_interval=args.poll_interval,
                start_at_end=args.start_at_end,
                src_ip=args.src_ip,
                dest_ip=args.dest_ip,
                dest_port=args.dest_port,
            ):
                if item.error is not None:
                    print(f"[LỖI] {item.error}", file=sys.stderr, flush=True)
                elif item.alert is not None:
                    if args.format == "json":
                        print(json.dumps(item.alert.to_dict(), ensure_ascii=False), flush=True)
                    else:
                        a = item.alert
                        port = f":{a.dest_port}" if a.dest_port else ""
                        print(
                            f"[{a.timestamp}] SID {a.sid} | {a.src_ip} -> {a.dest_ip}{port} | "
                            f"{a.signature or ''}",
                            flush=True,
                        )
        except ValueError as exc:
            parser.error(str(exc))
        except KeyboardInterrupt:
            return 0
        return 0

    try:
        result = parse_eve(
            args.eve_path,
            src_ip=args.src_ip,
            dest_ip=args.dest_ip,
            dest_port=args.dest_port,
            start_time=args.start_time,
            end_time=args.end_time,
        )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    if args.format == "json":
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    elif args.format == "csv":
        writer = csv.writer(sys.stdout, lineterminator="\n")
        writer.writerow(["eve_path", "line_count", "alert_count", "observed_sids", "error_count"])
        writer.writerow([
            str(args.eve_path),
            result.line_count,
            result.alert_count,
            result.observed_sids_csv,
            result.error_count,
        ])
    else:
        print(f"File: {args.eve_path}")
        print(f"Số dòng: {result.line_count} | Số alert: {result.alert_count} | Số lỗi: {result.error_count}")
        print(f"SID quan sát: {result.observed_sids_csv or '(không có)'}")
        if result.errors:
            print("Lỗi từng dòng:")
            for err in result.errors:
                print(f"  - {err}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
