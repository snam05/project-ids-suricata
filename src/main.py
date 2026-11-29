"""Điều phối bộ ca thử T01–T14 của lab Suricata (offline hoặc live).

  python3 -m src.main --check | --list
  python3 -m src.main --mode offline [--tests T01,T05] [--runs N]
  python3 -m src.main --mode live --iface IFACE --client USER@HOST

Mỗi lượt: chạy Suricata qua scripts/run_offline.sh hoặc run_live.sh, kiểm tra
PCAP có đúng ca thử (pcap_check), đọc eve.json (eve_parser), đánh giá
(eval_metrics) rồi ghi results.csv, metrics.json, manifest.json và report.html
vào results/suite_<mode>_<giờ>/. Trạng thái INVALID nghĩa là bằng chứng không
đủ tin cậy, khác FAIL (luật phát hiện sai).
"""
import argparse
import csv
import hashlib
import ipaddress
import json
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .eval_metrics import GROUP_SIDS, CaseResult, aggregate_metrics, evaluate_case
from .eve_parser import ParseResult, parse_eve
from .pcap_check import verify_traffic

ROOT = Path(__file__).resolve().parents[1]
TEST_FIELDS = (
    "test_id", "description", "protocol", "target_ip", "target_port",
    "input_spec", "expected_sids",
)


def parse_sids(value: str) -> frozenset[int]:
    """CSV dùng dấu ;, ô rỗng nghĩa là tập rỗng. Không bỏ qua token lỗi."""
    if not value.strip():
        return frozenset()
    parts = value.split(";")
    if any(not p.strip().isascii() or not p.strip().isdigit() for p in parts):
        raise ValueError(f"SID không hợp lệ: {value!r}")
    sids = frozenset(int(p) for p in parts)
    if any(s <= 0 for s in sids):
        raise ValueError("SID phải là số nguyên dương")
    return sids


def format_sids(sids: frozenset[int]) -> str:
    return ";".join(str(sid) for sid in sorted(sids))


@dataclass(frozen=True)
class TestCase:
    test_id: str
    description: str
    protocol: str
    target_ip: str
    target_port: int
    input_spec: dict
    expected_sids: frozenset[int]


def load_catalog(path: Path) -> list[TestCase]:
    cases = []
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != list(TEST_FIELDS):
            raise ValueError("Header tests.csv phải đúng hợp đồng TEST_FIELDS")
        for row in reader:
            if None in row or any(v is None for v in row.values()):
                raise ValueError("Dòng CSV thừa/thiếu cột")
            expected = parse_sids(row["expected_sids"])
            if not expected <= GROUP_SIDS:
                raise ValueError("Expected SID ngoài 4 SID của nhóm")
            ipaddress.IPv4Address(row["target_ip"])
            port = int(row["target_port"])
            if not 1 <= port <= 65535:
                raise ValueError("Cổng không hợp lệ")
            if row["protocol"] not in {"HTTP", "DNS", "TCP_SYN"}:
                raise ValueError("Protocol không được hỗ trợ")
            spec = json.loads(row["input_spec"])
            if not isinstance(spec, dict):
                raise ValueError("input_spec phải là JSON object")
            if not row["description"].strip():
                raise ValueError("Thiếu mô tả ca thử")
            cases.append(TestCase(
                row["test_id"], row["description"], row["protocol"],
                row["target_ip"], port, spec, expected,
            ))
    if [c.test_id for c in cases] != [f"T{i:02}" for i in range(1, 15)]:
        raise ValueError("Cần đúng T01–T14 theo thứ tự, không trùng hoặc thiếu")
    return cases




# ---------------------------------------------------------------- runner ----

VN_TZ = timezone(timedelta(hours=7))
RESULT_FIELDS = (
    "run_id", "test_id", "expected_sids", "observed_sids",
    "traffic_valid", "status", "evidence_dir",
)


class RunnerError(Exception):
    """Lỗi không thể tiếp tục chạy (thiếu công cụ, script thất bại, ...)."""


@dataclass(frozen=True)
class Settings:
    mode: str
    cases: list
    runs: int
    out_dir: Path
    stamp: str
    client_ip: str
    pcap_dir: Path
    run_offline: Path
    run_live: Path
    iface: str | None
    client: str | None
    gap: float
    settle: float
    skip_service_check: bool


def select_cases(cases: list[TestCase], spec: str | None) -> list[TestCase]:
    if not spec:
        return cases
    wanted = [t.strip().upper() for t in spec.split(",") if t.strip()]
    known = {c.test_id: c for c in cases}
    unknown = [t for t in wanted if t not in known]
    if unknown or not wanted or len(set(wanted)) != len(wanted):
        raise ValueError(f"--tests không hợp lệ (T01–T14, không trùng): {spec!r}")
    return [known[t] for t in wanted]


def sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _capture(cmd: list[str]) -> str | None:
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=10, cwd=ROOT)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return (done.stdout or done.stderr).strip().splitlines()[0] if done.returncode == 0 and (done.stdout or done.stderr).strip() else None


def environment_info() -> dict:
    dirty = _capture(["git", "status", "--porcelain", "--untracked-files=no"])
    return {
        "git_commit": _capture(["git", "rev-parse", "HEAD"]),
        "git_dirty": dirty is not None,
        "suricata": _capture(["suricata", "-V"]),
    }


def assess_case(
    case: TestCase, run_id: str, rel_dir: str, case_dir: Path, parsed: ParseResult | None,
    *, engine_ok: bool, extra: dict,
) -> CaseResult:
    """Đánh giá một ca và ghi manifest.json. Mọi cờ đều dựa trên bằng chứng đọc lại."""
    pcap = case_dir / "input.pcap"
    if pcap.is_file():
        traffic_valid, reason = verify_traffic(case, pcap)
    else:
        traffic_valid, reason = False, "thiếu input.pcap"
    pcap_ok = pcap.is_file() and pcap.stat().st_size > 0
    stats_ok = parsed is not None and parsed.has_stats
    observed = parsed.observed_sids if parsed else frozenset()
    result = evaluate_case(
        run_id, case.test_id, case.expected_sids, observed, traffic_valid, rel_dir,
        engine_ok=engine_ok and stats_ok,
        evidence_complete=pcap_ok and parsed is not None,
        parser_errors=parsed.error_count if parsed else 0,
    )
    manifest = {
        "run_id": run_id, "test_id": case.test_id, "status": result.status,
        "expected_sids": sorted(case.expected_sids), "observed_sids": sorted(observed),
        "traffic_valid": traffic_valid, "traffic_check": reason,
        "engine_ok": engine_ok, "engine_stats_seen": stats_ok,
        "evidence_complete": pcap_ok and parsed is not None,
        "alert_count": parsed.alert_count if parsed else None,
        "parser_errors": parsed.error_count if parsed else None,
        "pcap_sha256": sha256(pcap),
        **extra,
    }
    if parsed is not None:
        manifest["alerts"] = parsed.to_dict()["alerts"]
    (case_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return result


# -- offline --

def run_offline_lap(cfg: Settings, lap: int, run_id: str) -> list[CaseResult]:
    lap_dir = cfg.out_dir / f"r{lap}"
    lap_dir.mkdir(parents=True)
    pcaps = []
    for case in cfg.cases:
        found = sorted(cfg.pcap_dir.glob(f"{case.test_id}_*.pcap"))
        if len(found) != 1:
            raise RunnerError(f"Cần đúng một PCAP {case.test_id}_*.pcap trong {cfg.pcap_dir}")
        pcaps.append(found[0])

    cmd = [str(cfg.run_offline), *map(str, pcaps)]
    print(f"[{run_id}] chạy {cfg.run_offline.name} với {len(pcaps)} PCAP...", flush=True)
    done = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
    (lap_dir / "run_offline.log").write_text(
        f"$ {' '.join(cmd)}\nexit={done.returncode}\n--- stdout ---\n{done.stdout}\n--- stderr ---\n{done.stderr}",
        encoding="utf-8")
    run_dir = next((Path(line.split(":", 1)[1].strip()) for line in done.stdout.splitlines()
                    if line.startswith("Lượt offline:")), None)
    if run_dir is None or not run_dir.is_dir():
        raise RunnerError(f"{cfg.run_offline.name} không tạo thư mục lượt (exit {done.returncode}). "
                          f"Xem {lap_dir / 'run_offline.log'}")
    commit_file = run_dir / "git-commit.txt"
    if commit_file.is_file():
        shutil.copy(commit_file, lap_dir / "git-commit.txt")

    results = []
    for index, case in enumerate(cfg.cases, start=1):
        src, dst = run_dir / f"{index:03d}", lap_dir / case.test_id
        if src.is_dir():
            shutil.copytree(src, dst)
        else:
            dst.mkdir()  # script dừng trước ca này: bằng chứng thiếu -> INVALID
        eve = dst / "eve.json"
        parsed = parse_eve(eve, src_ip=cfg.client_ip, dest_ip=case.target_ip) if eve.is_file() else None
        results.append(assess_case(
            case, run_id, f"r{lap}/{case.test_id}", dst, parsed,
            engine_ok=done.returncode == 0,
            extra={"mode": "offline", "suricata_exit": done.returncode, "source_run_dir": str(run_dir)}))
    return results


# -- live --

def _script_output(cmd: list[str]) -> str:
    done = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
    if done.returncode != 0:
        raise RunnerError(f"{' '.join(cmd[:3])} thất bại: {(done.stderr or done.stdout).strip()}")
    return done.stdout


# Mã sinh traffic chạy trên Client (qua `ssh USER@HOST python3 -`, mã gửi bằng stdin nên
# Client không cần clone repo). Chỉ dùng thư viện chuẩn; biến SPEC được ghép phía trên.
TRAFFIC_BODY = r'''
import ipaddress, random, socket, struct

ip = ipaddress.IPv4Address(SPEC["target_ip"])
if not ip.is_private:
    raise SystemExit("Chỉ gửi traffic tới IP private của lab")
ip, port, spec = str(ip), int(SPEC["target_port"]), SPEC["input_spec"]

if SPEC["protocol"] == "HTTP":
    uri, ua = spec["uri"], spec["user_agent"]
    if any(c in uri + ua for c in "\r\n"):
        raise SystemExit("URI/User-Agent không được chứa CR/LF")
    request = (f"GET {uri} HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: {ua}\r\n"
               "Accept: */*\r\nConnection: close\r\n\r\n").encode()
    for _ in range(int(spec.get("repeat", 1))):  # mỗi request một kết nối mới
        try:
            with socket.create_connection((ip, port), timeout=5) as conn:
                conn.sendall(request)
                while conn.recv(4096):
                    pass
        except OSError as exc:
            print("http:", exc)
elif SPEC["protocol"] == "DNS":
    qtypes = {"A": 1, "AAAA": 28, "TXT": 16, "MX": 15, "CNAME": 5}
    name = b"".join(bytes([len(x)]) + x.encode() for x in spec["query"].rstrip(".").split(".")) + b"\0"
    for _ in range(int(spec.get("tries", 1))):  # không retry trong một lần thử
        query = struct.pack("!HHHHHH", random.getrandbits(16), 0, 1, 0, 0, 0) \
            + name + struct.pack("!HH", qtypes[spec.get("qtype", "A").upper()], 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(3)
            try:
                udp.sendto(query, (ip, port))
                udp.recvfrom(512)
            except OSError as exc:
                print("dns:", exc)
elif SPEC["protocol"] == "TCP_SYN":
    low, _, high = spec["ports"].partition("-")
    for dport in range(int(low), int(high or low) + 1):
        try:  # cổng đóng trả RST ngay nên chỉ có đúng một SYN
            socket.create_connection((ip, dport), timeout=1).close()
        except OSError:
            pass
else:
    raise SystemExit("Protocol không hỗ trợ")
'''


def traffic_command(case: TestCase, client: str) -> tuple[list[str], str]:
    """Trả (lệnh, mã Python gửi qua stdin). client='local' chạy ngay trên Server để thử."""
    payload = {"protocol": case.protocol, "target_ip": case.target_ip,
               "target_port": case.target_port, "input_spec": case.input_spec}
    code = f"SPEC = json.loads({json.dumps(json.dumps(payload))})\n" + TRAFFIC_BODY
    code = "import json\n" + code
    if client == "local":
        return [sys.executable, "-I", "-"], code
    return ["ssh", "-o", "BatchMode=yes", client, "python3", "-I", "-"], code


def _start_capture(cfg: Settings, case: TestCase, pcap: Path) -> subprocess.Popen:
    user = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
    cmd = ["sudo", "-n", "tcpdump", "-i", cfg.iface, "-Z", user, "-s", "0", "-U", "-w", str(pcap),
           "host", cfg.client_ip, "and", "host", case.target_ip]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    for _ in range(50):
        if proc.poll() is not None:
            raise RunnerError(f"tcpdump thoát sớm: {proc.stderr.read().strip()}")
        if pcap.is_file() and pcap.stat().st_size >= 24:
            return proc
        time.sleep(0.1)
    proc.terminate()
    raise RunnerError("tcpdump chưa ghi PCAP sau 5 giây")


def _stop_capture(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def run_live(cfg: Settings, run_ids: list[str]) -> list[CaseResult]:
    if not cfg.iface or not cfg.client:
        raise RunnerError("Chế độ live cần --iface và --client (USER@HOST hoặc local)")
    if not cfg.skip_service_check:
        for unit in ("ids-lab-nginx.service", "ids-lab-bind9.service"):
            if subprocess.run(["systemctl", "is-active", "--quiet", unit]).returncode != 0:
                raise RunnerError(f"{unit} chưa chạy. Chạy scripts/start_lab.sh trước "
                                  "(hoặc --skip-service-check).")
    cfg.out_dir.mkdir(parents=True)
    started = _script_output([str(cfg.run_live), "start", cfg.iface])
    eve_line = next((l for l in started.splitlines() if l.startswith("EVE:")), None)
    if eve_line is None:
        raise RunnerError("run_live.sh start không in đường dẫn EVE")
    live_eve = Path(eve_line.split(":", 1)[1].strip())
    print(f"Live đang chạy, EVE: {live_eve}", flush=True)

    windows = []  # (lap, case, case_dir, t_start, t_end, traffic_rc)
    stop_failed = None
    try:
        first = True
        for lap, run_id in enumerate(run_ids, start=1):
            for case in cfg.cases:
                if not first:
                    time.sleep(cfg.gap)  # > cửa sổ threshold 10s của SID 1000004
                first = False
                case_dir = cfg.out_dir / f"r{lap}" / case.test_id
                case_dir.mkdir(parents=True)
                print(f"[{run_id}] {case.test_id} {case.description}", flush=True)
                cmd, code = traffic_command(case, cfg.client)
                capture = _start_capture(cfg, case, case_dir / "input.pcap")
                try:
                    t_start = datetime.now(timezone.utc)
                    done = subprocess.run(cmd, input=code, capture_output=True, text=True, timeout=120)
                    time.sleep(cfg.settle)
                    t_end = datetime.now(timezone.utc)
                finally:
                    _stop_capture(capture)
                (case_dir / "traffic.log").write_text(
                    f"$ {' '.join(cmd)}\nexit={done.returncode}\n{done.stdout}\n{done.stderr}", encoding="utf-8")
                windows.append((lap, case, case_dir, t_start, t_end, done.returncode, cmd))
    finally:
        stopped = subprocess.run([str(cfg.run_live), "stop"], capture_output=True, text=True, cwd=ROOT)
        if stopped.returncode != 0:
            stop_failed = (stopped.stderr or stopped.stdout).strip()
    engine_ok = stop_failed is None
    if stop_failed:
        print(f"CẢNH BÁO: run_live.sh stop lỗi: {stop_failed}", file=sys.stderr)

    full = parse_eve(live_eve, src_ip=cfg.client_ip) if live_eve.is_file() else None
    if live_eve.is_file():
        shutil.copy(live_eve, cfg.out_dir / "live_eve.json")
    margin = timedelta(seconds=0.5)
    results = []
    for lap, case, case_dir, t_start, t_end, rc, cmd in windows:
        parsed = full.filter(dest_ip=case.target_ip, start_time=t_start - margin, end_time=t_end) if full else None
        results.append(assess_case(
            case, run_ids[lap - 1], f"r{lap}/{case.test_id}", case_dir, parsed,
            engine_ok=engine_ok and rc == 0,
            extra={"mode": "live", "traffic_exit": rc, "traffic_command": cmd,
                   "window_start": t_start.isoformat(), "window_end": t_end.isoformat(),
                   "live_eve": str(live_eve)}))
    return results


# -- tổng hợp --

def write_outputs(cfg: Settings, results: list[CaseResult], run_ids: list[str], report: bool) -> dict:
    out = cfg.out_dir
    with (out / "results.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(RESULT_FIELDS)
        for r in results:
            writer.writerow([r.run_id, r.test_id, format_sids(r.expected_sids), format_sids(r.observed_sids),
                             "true" if r.traffic_valid else "false", r.status, r.evidence_dir])
    metrics = aggregate_metrics(results)
    (out / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    (out / "manifest.json").write_text(json.dumps({
        "mode": cfg.mode, "run_ids": run_ids, "tests": [c.test_id for c in cfg.cases],
        "created": datetime.now(VN_TZ).isoformat(), "client_ip": cfg.client_ip,
        **environment_info(),
    }, indent=2) + "\n", encoding="utf-8")
    if report:
        from .make_report import make_report  # nhập muộn: make_report cũng nhập từ module này
        make_report(out / "results.csv", out / "metrics.json", out / "report.html")
    return metrics


def print_summary(results: list[CaseResult], metrics: dict, out_dir: Path) -> None:
    print(f"\n{'Lượt':<26} {'Ca':<4} {'Kỳ vọng':<17} {'Quan sát':<17} Kết quả")
    for r in results:
        print(f"{r.run_id:<26} {r.test_id:<4} {format_sids(r.expected_sids) or '-':<17} "
              f"{format_sids(r.observed_sids) or '-':<17} {r.status}"
              f"{'' if r.traffic_valid else '  (traffic không hợp lệ)'}")
    c, o = metrics["case_counts"], metrics["overall"]
    fmt = lambda v: "N/A" if v is None else f"{v:.2f}"
    print(f"\nPASS={c['PASS']} FAIL={c['FAIL']} INVALID={c['INVALID']} | "
          f"TP={o['TP']} FP={o['FP']} TN={o['TN']} FN={o['FN']} | "
          f"precision={fmt(o['precision'])} recall={fmt(o['recall'])}")
    print(f"Kết quả: {out_dir}")


def run_suite(cfg: Settings, report: bool = True) -> int:
    run_ids = [f"{cfg.mode}_{cfg.stamp}_r{n}" for n in range(1, cfg.runs + 1)]
    cfg.out_dir.parent.mkdir(parents=True, exist_ok=True)
    if cfg.mode == "offline":
        cfg.out_dir.mkdir(parents=True)
        results = []
        for lap, run_id in enumerate(run_ids, start=1):
            results += run_offline_lap(cfg, lap, run_id)
    else:
        results = run_live(cfg, run_ids)
    metrics = write_outputs(cfg, results, run_ids, report)
    print_summary(results, metrics, cfg.out_dir)
    counts = metrics["case_counts"]
    return 0 if counts["FAIL"] == 0 and counts["INVALID"] == 0 else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--catalog", type=Path, default=ROOT / "tests/tests.csv")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--list", action="store_true", help="Liệt kê 14 ca; không chạy mạng")
    action.add_argument("--check", action="store_true", help="Kiểm tra hợp đồng CSV")
    action.add_argument("--mode", choices=["live", "offline"], help="Chạy bộ ca thử")
    parser.add_argument("--tests", help="Danh sách ca, ví dụ T01,T05 (mặc định: cả 14 ca)")
    parser.add_argument("--runs", type=int, default=1, help="Số lượt lặp lại (mặc định 1)")
    parser.add_argument("--out", type=Path, help="Thư mục kết quả (mặc định results/suite_<mode>_<giờ>)")
    parser.add_argument("--pcap-dir", type=Path, default=ROOT / "tests/pcaps", help="Thư mục PCAP Tnn_*.pcap (offline)")
    parser.add_argument("--client-ip", default="10.10.10.10", help="IP Client lab (lọc alert, bắt gói)")
    parser.add_argument("--iface", help="Interface Server cho live")
    parser.add_argument("--client", help="Live: USER@HOST của Client để SSH, hoặc 'local' để thử cục bộ")
    parser.add_argument("--gap", type=float, default=12.0, help="Live: giây nghỉ giữa các ca (>10 để tránh nhiễu ngưỡng SYN)")
    parser.add_argument("--settle", type=float, default=3.0, help="Live: giây chờ Suricata ghi alert sau mỗi ca")
    parser.add_argument("--skip-service-check", action="store_true", help="Live: bỏ kiểm tra nginx/bind9 của lab")
    parser.add_argument("--no-report", action="store_true", help="Không tạo report.html")
    parser.add_argument("--run-offline", type=Path, default=ROOT / "scripts/run_offline.sh", help=argparse.SUPPRESS)
    parser.add_argument("--run-live", type=Path, default=ROOT / "scripts/run_live.sh", help=argparse.SUPPRESS)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        cases = load_catalog(args.catalog)
        ipaddress.IPv4Address(args.client_ip)
        if args.runs < 1:
            raise ValueError("--runs phải >= 1")
        selected = select_cases(cases, args.tests)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if args.list:
        for case in cases:
            print(f"{case.test_id} | {case.protocol:7} | {format_sids(case.expected_sids) or '(không SID)'} | {case.description}")
        return 0
    if args.check:
        print(f"OK: {len(cases)} ca thử đúng hợp đồng CSV (chưa kiểm tra traffic).")
        return 0

    stamp = datetime.now(VN_TZ).strftime("%Y%m%dT%H%M%S%z")
    cfg = Settings(
        mode=args.mode, cases=selected, runs=args.runs,
        out_dir=args.out or ROOT / "results" / f"suite_{args.mode}_{stamp}", stamp=stamp,
        client_ip=args.client_ip, pcap_dir=args.pcap_dir, run_offline=args.run_offline,
        run_live=args.run_live, iface=args.iface, client=args.client, gap=args.gap,
        settle=args.settle, skip_service_check=args.skip_service_check)
    if cfg.out_dir.exists():
        parser.error(f"Thư mục kết quả đã tồn tại: {cfg.out_dir}")
    try:
        return run_suite(cfg, report=not args.no_report)
    except (RunnerError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
