"""Chế độ live: chạy Suricata trên Server, Client tự gửi request bằng curl/dig/nmap...

Live không dùng bộ ca T01–T14 (bộ ca chỉ dành cho offline). Server bật Suricata bằng
run_live.sh, in alert mới ra terminal theo thời gian thực; khi bấm Ctrl+C thì dừng
phiên, đọc eve.json và in thống kê (số alert theo SID, theo cặp IP, mốc thời gian).
"""
import json
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

from .eve_parser import ParseResult, parse_eve
from .main import ROOT, RunnerError, Settings


def _script_output(cmd: list[str]) -> str:
    done = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
    if done.returncode != 0:
        raise RunnerError(f"{' '.join(cmd[:2])} thất bại: {(done.stderr or done.stdout).strip()}")
    return done.stdout


def _alert_line(alert) -> str:
    when = alert.timestamp[11:23] if len(alert.timestamp) >= 23 else alert.timestamp
    port = f":{alert.dest_port}" if alert.dest_port else ""
    return (f"[{when}] SID {alert.sid} | {alert.src_ip} -> {alert.dest_ip}{port} | "
            f"{alert.signature or '(không có msg)'}")


def summarize_eve(parsed: ParseResult) -> dict:
    """Thống kê một phiên: đếm theo SID, theo cặp IP, và khoảng thời gian có alert."""
    by_sid, by_pair, signature = Counter(), Counter(), {}
    for a in parsed.alerts:
        by_sid[a.sid] += 1
        by_pair[f"{a.src_ip} -> {a.dest_ip}"] += 1
        signature.setdefault(a.sid, a.signature)
    times = sorted(a.timestamp for a in parsed.alerts)
    return {
        "alert_count": parsed.alert_count,
        "by_sid": [{"sid": sid, "count": n, "signature": signature[sid]}
                   for sid, n in sorted(by_sid.items())],
        "by_pair": dict(by_pair.most_common()),
        "first_alert": times[0] if times else None,
        "last_alert": times[-1] if times else None,
        "event_counts": parsed.event_counts,
        "line_count": parsed.line_count,
        "parser_errors": parsed.error_count,
    }


def print_stats(summary: dict, eve: Path) -> None:
    print("\n=== Thống kê phiên live ===")
    print(f"EVE: {eve}")
    print(f"Tổng alert: {summary['alert_count']} "
          f"(từ {summary['first_alert'] or '-'} đến {summary['last_alert'] or '-'})")
    if summary["by_sid"]:
        print("\nTheo SID:")
        for row in summary["by_sid"]:
            print(f"  {row['sid']:>8}  x{row['count']:<4} {row['signature'] or ''}")
        print("\nTheo cặp IP:")
        for pair, n in summary["by_pair"].items():
            print(f"  {pair}  x{n}")
    else:
        print("Không có alert nào.")
    events = ", ".join(f"{k}={v}" for k, v in sorted(summary["event_counts"].items())) or "-"
    print(f"\nSự kiện EVE: {events}")
    if summary["parser_errors"]:
        print(f"CẢNH BÁO: {summary['parser_errors']} dòng EVE không đọc được.")


def serve(cfg: Settings) -> int:
    if not cfg.iface:
        raise RunnerError("Chế độ live cần --iface")
    started = _script_output([str(cfg.run_live), "start", cfg.iface])
    eve_line = next((l for l in started.splitlines() if l.startswith("EVE:")), None)
    if eve_line is None:
        raise RunnerError("run_live.sh start không in đường dẫn EVE")
    eve = Path(eve_line.split(":", 1)[1].strip())
    print(f"Suricata live đang chạy trên {cfg.iface}. EVE: {eve}")
    print("Gửi request từ Client (curl, dig, nmap...). Alert mới hiện bên dưới. "
          "Ctrl+C để dừng và xem thống kê.\n", flush=True)

    shown = 0
    try:
        while True:
            time.sleep(cfg.refresh)
            if eve.is_file():
                alerts = parse_eve(eve).alerts
                for alert in alerts[shown:]:
                    print(_alert_line(alert), flush=True)
                shown = len(alerts)
    except KeyboardInterrupt:
        print("\nĐang dừng Suricata...", file=sys.stderr)

    stopped = subprocess.run([str(cfg.run_live), "stop"], capture_output=True, text=True, cwd=ROOT)
    stop_ok = stopped.returncode == 0
    if not stop_ok:
        print(f"CẢNH BÁO: run_live.sh stop lỗi: {(stopped.stderr or stopped.stdout).strip()}", file=sys.stderr)
    if not eve.is_file():
        raise RunnerError(f"Không thấy {eve}")
    parsed = parse_eve(eve)
    for alert in parsed.alerts[shown:]:  # alert ghi nốt lúc Suricata đóng file
        print(_alert_line(alert))
    summary = summarize_eve(parsed)
    (eve.parent / "live_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print_stats(summary, eve)
    print(f"Đã lưu: {eve.parent / 'live_summary.json'}")
    return 0 if stop_ok else 1
