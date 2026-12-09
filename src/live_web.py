"""Web Live: trạng thái phiên live dùng chung và webserver hiển thị trực tiếp.

LiveState bọc LiveMetricsAccumulator bằng lock: vòng lặp live (main thread) gọi
update() với các ParsedLine mới từ EveTailer, các luồng HTTP gọi view() để lấy bản
chụp JSON. LiveWebServer chỉ dùng thư viện chuẩn (ThreadingHTTPServer), chỉ có GET:

  /               dashboard (src/web/live.html, không dùng CDN)
  /api/snapshot   JSON trạng thái hiện tại
  /events         Server-Sent Events: đẩy bản chụp mỗi `refresh` giây
  /report         report.html của phiên sau khi đã dừng và lưu kết quả

Không có xác thực: chỉ mở trong mạng lab.
"""
import json
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .eval_metrics import LiveMetricsAccumulator, load_rule_messages

VN_TZ = timezone(timedelta(hours=7))
DASHBOARD = Path(__file__).resolve().parent / "web" / "live.html"
TIMELINE_SECONDS = 300
TOP_PAIRS = 20


def _iso(epoch: float | None) -> str | None:
    return None if epoch is None else datetime.fromtimestamp(epoch, VN_TZ).isoformat(timespec="seconds")


class LiveState:
    """Trạng thái một phiên live, an toàn khi đọc/ghi từ nhiều luồng."""

    def __init__(self, *, iface: str | None = None, max_recent_alerts: int = 200,
                 rule_messages: dict[int, str] | None = None, clock=time.time):
        self._lock = threading.Lock()
        self._clock = clock
        self.acc = LiveMetricsAccumulator(max_recent_alerts=max_recent_alerts)
        self.rule_messages = dict(load_rule_messages() if rule_messages is None else rule_messages)
        self.status = "starting"
        self.info: dict = {"iface": iface, "eve": None, "web_url": None,
                           "out_dir": None, "report": None, "message": None}
        self.started_at = clock()
        self.stopped_at: float | None = None

    def set(self, status: str | None = None, **info) -> None:
        with self._lock:
            if status is not None:
                self.status = status
                if status == "stopped" and self.stopped_at is None:
                    self.stopped_at = self._clock()
            self.info.update(info)

    def mark_stop_time(self) -> None:
        with self._lock:
            if self.stopped_at is None:
                self.stopped_at = self._clock()

    def update(self, lines: list) -> list:
        """Cộng dồn ParsedLine mới; trả các Alert mới (để in ra terminal)."""
        with self._lock:
            return self.acc.update_batch(lines)

    def summary(self) -> dict:
        """Bản chụp dạng summarize_eve (dùng cho print_stats và live_summary.json)."""
        with self._lock:
            return self.acc.snapshot(include_recent=True)

    # -- bản chụp cho dashboard / metrics.json --

    def _sid_rows(self) -> list[dict]:
        acc = self.acc
        snap_sig = {row["sid"]: row["signature"] for row in acc.snapshot()["by_sid"]}
        rows = []
        for sid in sorted(set(self.rule_messages) | set(acc.by_sid)):
            rows.append({
                "sid": sid, "count": acc.by_sid.get(sid, 0),
                "signature": self.rule_messages.get(sid) or snap_sig.get(sid),
                "in_rules": sid in self.rule_messages,
            })
        return rows

    def _base(self) -> dict:
        acc = self.acc
        end = self.stopped_at if self.stopped_at is not None else self._clock()
        return {
            "mode": "live", "status": self.status, **self.info,
            "started_at": _iso(self.started_at), "stopped_at": _iso(self.stopped_at),
            "elapsed_s": round(end - self.started_at, 1),
            "alert_count": acc.alert_count, "distinct_sids": len(acc.by_sid),
            "rule_sid_count": len(self.rule_messages),
            "first_alert": acc.first_alert, "last_alert": acc.last_alert,
            "line_count": acc.line_count, "parser_errors": acc.parser_errors,
            "event_counts": dict(sorted(acc.event_counts.items())),
            "by_sid": self._sid_rows(),
            "engine": dict(acc.engine) if acc.engine else None,
        }

    def view(self) -> dict:
        """Bản chụp JSON cho dashboard."""
        with self._lock:
            now = int(self._clock())
            counts = self.acc.timeline(now, TIMELINE_SECONDS)
            return {
                **self._base(),
                "now": now,
                "alerts_10s": sum(counts[-10:]), "alerts_60s": sum(counts[-60:]),
                "by_pair": [{"pair": p, "count": n} for p, n in self.acc.by_pair.most_common(TOP_PAIRS)],
                "recent_alerts": list(reversed(self.acc.recent_alerts)),
                "timeline": {"end": now, "step": 1, "counts": counts},
            }

    def final(self) -> dict:
        """Tổng kết đầy đủ của phiên cho metrics.json và report.html."""
        with self._lock:
            end = self.stopped_at if self.stopped_at is not None else self._clock()
            return {
                **self._base(),
                "by_pair": [{"pair": p, "count": n} for p, n in self.acc.by_pair.most_common()],
                "timeline_per_minute": [{"minute": _iso(k), "count": n}
                                        for k, n in self.acc.per_minute(int(self.started_at), int(end))],
                "last_stats": self.acc.last_stats,
            }


def guess_local_ip(peer: str = "10.10.10.10") -> str | None:
    """IP của interface đi tới `peer` (UDP connect không gửi gói nào)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((peer, 9))
            return sock.getsockname()[0]
    except OSError:
        return None


class LiveWebServer:
    """Webserver đọc-chỉ cho dashboard live, chạy ở luồng nền."""

    def __init__(self, state: LiveState, host: str = "0.0.0.0", port: int = 8080, refresh: float = 1.0):
        self.state, self.host, self.port, self.refresh = state, host, port, refresh
        self.url_shown = ""  # URL in ra cho người dùng (IP lab thay cho 0.0.0.0)
        self._closing = threading.Event()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def bound_port(self) -> int:
        return self._httpd.server_address[1] if self._httpd else self.port

    def url(self, display_host: str | None = None) -> str:
        host = display_host or ("127.0.0.1" if self.host in ("0.0.0.0", "") else self.host)
        return f"http://{host}:{self.bound_port}/"

    def start(self) -> None:
        """Bind cổng (ném OSError nếu cổng bận) rồi phục vụ ở luồng nền."""
        handler = type("LiveHandler", (_Handler,), {"web": self})
        self._httpd = ThreadingHTTPServer((self.host, self.port), handler)
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(target=self._httpd.serve_forever, name="live-web", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._closing.set()
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None


class _Handler(BaseHTTPRequestHandler):
    web: LiveWebServer
    server_version = "IDSLabLive/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):  # không in log truy cập ra terminal live
        pass

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                         "style-src 'self' 'unsafe-inline'; img-src 'self' data:")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in ("/", "/index.html"):
            self._send(200, DASHBOARD.read_bytes(), "text/html; charset=utf-8")
        elif path == "/api/snapshot":
            body = json.dumps(self.web.state.view(), ensure_ascii=False).encode("utf-8")
            self._send(200, body, "application/json; charset=utf-8")
        elif path == "/events":
            self._events()
        elif path == "/report":
            report = self.web.state.info.get("report")
            if report and Path(report).is_file():
                self._send(200, Path(report).read_bytes(), "text/html; charset=utf-8")
            else:
                self._send(404, "Báo cáo chưa có: phiên live chưa dừng.".encode(), "text/plain; charset=utf-8")
        else:
            self._send(404, b"Not found", "text/plain; charset=utf-8")

    def _events(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        web = self.web
        try:
            self.wfile.write(f"retry: {int(max(web.refresh, 0.5) * 1000)}\n\n".encode())
            while True:
                view = web.state.view()
                payload = json.dumps(view, ensure_ascii=False)
                self.wfile.write(f"data: {payload}\n\n".encode("utf-8"))
                self.wfile.flush()
                if view["status"] == "stopped" or web._closing.wait(web.refresh):
                    break
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass
