"""Chế độ live: chạy Suricata trên Server, Client tự gửi request bằng curl/dig/nmap...

Live không dùng tests.csv (chỉ dành cho offline). Server bật Suricata bằng
run_live.sh, đọc nối tiếp eve.json (EveTailer, kiểu tail -f) để in alert mới, cập nhật
thống kê real-time (live_summary.json cạnh eve.json) và hiển thị trên dashboard web
(live_web.py). Khi bấm Ctrl+C: dừng Suricata, đọc nốt eve.json, lưu kết quả vào
results/suite_live_<giờ>/ (evidence/, alerts.csv, metrics.json, manifest.json, report.html),
in bảng thống kê tổng kết, rồi giữ dashboard và /report mở thêm --web-linger giây (Ctrl+C
lần nữa để thoát sớm).
"""
import csv
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

from .eve_parser import EveTailer, ParseResult, parse_eve
from .live_web import LiveState, LiveWebServer, guess_local_ip
from .main import ROOT, VN_TZ, RunnerError, Settings
from .make_report import LIVE_ALERT_FIELDS, make_live_report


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


def _write_summary_atomic(path: Path, data: dict) -> None:
    """Ghi live_summary.json qua file tạm rồi replace nguyên tử để Web Live không đọc dở."""
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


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


def _start_web(cfg: Settings, state: LiveState) -> LiveWebServer | None:
    if not cfg.web:
        return None
    web = LiveWebServer(state, cfg.web_host, cfg.web_port, cfg.refresh)
    try:
        web.start()
    except OSError as exc:
        raise RunnerError(f"Không mở được webserver {cfg.web_host}:{cfg.web_port}: {exc}. "
                          "Đổi cổng bằng --web-port hoặc tắt bằng --no-web.") from exc
    shown = guess_local_ip(cfg.client_ip) if cfg.web_host in ("0.0.0.0", "") else None
    url = web.url(shown)
    web.url_shown = url
    state.set(web_url=url)
    print(f"[web] Dashboard live: {url}  (lắng nghe {cfg.web_host}:{web.bound_port})", flush=True)
    return web


def _stop_suricata(cfg: Settings) -> bool:
    stopped = subprocess.run([str(cfg.run_live), "stop"], capture_output=True, text=True, cwd=ROOT)
    if stopped.returncode != 0:
        print(f"CẢNH BÁO: run_live.sh stop lỗi: {(stopped.stderr or stopped.stdout).strip()}", file=sys.stderr)
    return stopped.returncode == 0


def _linger(web: LiveWebServer, seconds: float, report: Path | None) -> None:
    """Giữ dashboard và /report mở thêm `seconds` giây sau khi dừng; Ctrl+C để thoát sớm."""
    if seconds <= 0:
        return
    where = f"{web.url_shown}report" if report else web.url_shown
    print(f"\n[web] Dashboard{' và báo cáo' if report else ''} vẫn mở tại {where} trong "
          f"{seconds:g} giây nữa. Ctrl+C để thoát ngay.", flush=True)
    deadline = time.monotonic() + seconds
    try:
        while (left := deadline - time.monotonic()) > 0:
            time.sleep(min(left, 0.5))
    except KeyboardInterrupt:
        pass


def _ingest(state: LiveState, lines: list, summary_path: Path) -> None:
    if not lines:
        return
    for alert in state.update(lines):
        print(_alert_line(alert), flush=True)
    _write_summary_atomic(summary_path, state.summary())


def save_live_results(cfg: Settings, state: LiveState, eve: Path, *, stop_ok: bool) -> dict:
    """Lưu kết quả phiên vào cfg.out_dir giống offline: evidence/, alerts.csv, metrics.json,
    manifest.json và report.html. Trả manifest."""
    from .main import environment_info, sha256  # nhập muộn như serve

    out = cfg.out_dir
    evidence = out / "evidence"
    if eve.parent.is_dir():
        shutil.copytree(eve.parent, evidence, ignore=shutil.ignore_patterns("*.tmp", ".config-check.*"))
    eve_copy = evidence / "eve.json"
    parsed = parse_eve(eve_copy) if eve_copy.is_file() else None

    with (out / "alerts.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(LIVE_ALERT_FIELDS)
        for a in parsed.alerts if parsed else ():
            writer.writerow([a.timestamp, a.sid, a.signature or "", a.src_ip, a.src_port or "",
                             a.dest_ip, a.dest_port or "", a.proto or "", a.app_proto or ""])

    state.mark_stop_time()
    metrics = state.final()
    metrics["status"] = "stopped"
    (out / "metrics.json").write_text(json.dumps(metrics, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    live_count = metrics["alert_count"]
    file_count = parsed.alert_count if parsed else None
    manifest = {
        "mode": "live", "run_id": f"live_{cfg.stamp}", "iface": cfg.iface,
        "started_at": metrics["started_at"], "stopped_at": metrics["stopped_at"],
        "duration_s": metrics["elapsed_s"], "client_ip": cfg.client_ip,
        "source_run_dir": str(eve.parent), "eve_sha256": sha256(eve_copy),
        "stop_ok": stop_ok, "evidence_complete": parsed is not None,
        "engine_stats_seen": bool(parsed and parsed.has_stats),
        "parser_errors": parsed.error_count if parsed else None,
        "alert_count": file_count,
        "alert_count_check": {"live": live_count, "file": file_count, "match": live_count == file_count},
        "web_url": state.info.get("web_url"),
        "created": datetime.now(VN_TZ).isoformat(),
        **environment_info(),
    }
    manifest["valid"] = bool(stop_ok and manifest["evidence_complete"] and manifest["engine_stats_seen"]
                             and manifest["parser_errors"] == 0 and manifest["alert_count_check"]["match"])
    (out / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if cfg.report:
        make_live_report(out)
    return manifest


def serve(cfg: Settings, stop_event: threading.Event | None = None) -> int:
    """Chạy phiên live tới khi Ctrl+C (hoặc stop_event được set, dùng cho test)."""
    if not cfg.iface:
        raise RunnerError("Chế độ live cần --iface")
    state = LiveState(iface=cfg.iface)
    web = _start_web(cfg, state)  # bind cổng trước khi bật Suricata: cổng bận thì chưa có gì để dọn
    try:
        cfg.out_dir.parent.mkdir(parents=True, exist_ok=True)
        cfg.out_dir.mkdir()
        started = _script_output([str(cfg.run_live), "start", cfg.iface])
        eve_line = next((l for l in started.splitlines() if l.startswith("EVE:")), None)
        if eve_line is None:
            _stop_suricata(cfg)
            raise RunnerError("run_live.sh start không in đường dẫn EVE")
        eve = Path(eve_line.split(":", 1)[1].strip())
        summary_path = eve.parent / "live_summary.json"
        tailer = EveTailer(eve)
        state.set("running", eve=str(eve))

        print(f"Suricata live đang chạy trên {cfg.iface}. EVE: {eve}")
        print("Gửi request từ Client (curl, dig, nmap...). Alert mới hiện bên dưới và trên "
              "dashboard; Ctrl+C để dừng, lưu kết quả và tạo báo cáo.\n", flush=True)
        try:
            while not (stop_event and stop_event.is_set()):
                if stop_event:
                    stop_event.wait(cfg.refresh)
                else:
                    time.sleep(cfg.refresh)
                _ingest(state, tailer.read_new(), summary_path)
        except KeyboardInterrupt:
            print("\nĐang dừng Suricata...", file=sys.stderr)
        except BaseException:
            _stop_suricata(cfg)
            raise

        state.set("stopping")
        try:
            stop_ok = _stop_suricata(cfg)
        except KeyboardInterrupt:
            stop_ok = False
        state.mark_stop_time()
        final_lines = tailer.read_new()  # alert và stats ghi nốt lúc Suricata đóng file
        tail_line = tailer.flush_partial()
        if tail_line is not None:
            final_lines.append(tail_line)
        _ingest(state, final_lines, summary_path)
        if not eve.is_file():
            state.set(message=f"Không thấy {eve}: phiên không có bằng chứng.")

        manifest = save_live_results(cfg, state, eve, stop_ok=stop_ok)
        report = cfg.out_dir / "report.html"
        state.set("stopped", out_dir=str(cfg.out_dir), report=str(report) if report.is_file() else None)

        print_stats(state.summary(), eve)
        print(f"\nKết quả đã lưu: {cfg.out_dir}")
        if report.is_file():
            print(f"Báo cáo: {report}")
        if not manifest["valid"]:
            print("CẢNH BÁO: phiên chưa đủ tin cậy (xem manifest.json: stop_ok, engine_stats_seen, "
                  "parser_errors, alert_count_check).", file=sys.stderr)
        if web is not None:
            try:
                time.sleep(min(2 * cfg.refresh, 3))  # cho dashboard nhận bản chụp cuối "Đã dừng"
            except KeyboardInterrupt:
                pass
            else:
                _linger(web, cfg.web_linger, report if report.is_file() else None)
        return 0 if manifest["valid"] else 1
    finally:
        if web is not None:
            web.stop()
