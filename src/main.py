"""Điều phối bộ ca thử trong tests.csv của lab Suricata (offline hoặc live).

  python3 -m src.main --check | --list
  python3 -m src.main --mode offline [--tests T01,T05] [--runs N]   # mọi ca trong tests.csv
  python3 -m src.main --mode live --iface IFACE   # Client tự gửi curl/dig; dashboard web :8080

Offline (mọi ca trong tests.csv; SID hợp lệ lấy từ rule-files của config/suricata.yaml): chạy PCAP dựng sẵn qua scripts/run_offline.sh, kiểm tra PCAP
có đúng ca thử (pcap_check), đọc eve.json (eve_parser), đánh giá (eval_metrics) rồi ghi
results.csv, metrics.json, manifest.json và report.html vào results/suite_offline_<giờ>/.
INVALID nghĩa là bằng chứng không đủ tin cậy, khác FAIL (luật phát hiện sai).

Suricata chạy config và luật của commit HEAD, nên offline/live từ chối chạy khi rules/ hoặc
config/suricata.yaml còn thay đổi chưa commit (SID dùng để chấm phải khớp luật engine nạp).

Live tự kiểm tra và bật nginx/bind9 của lab trước khi chạy, xong thì chỉ tắt dịch vụ chính
nó đã bật (scripts/start_lab.sh, stop_lab.sh); xem --no-lab và --keep-lab. Offline chỉ phát
lại PCAP nên không đụng tới nginx/bind9.

Live (src/live.py) không dùng bộ ca: Suricata chạy trên Server, Client tự gửi request
bằng curl/dig/nmap; Server đọc eve.json tăng dần, in alert và mở dashboard web
(src/live_web.py, mặc định http://<IP Server>:8080/) cập nhật theo thời gian thực. Khi dừng
(Ctrl+C) kết quả lưu vào results/suite_live_<giờ>/: evidence/, alerts.csv, metrics.json,
manifest.json, report.html (thống kê quan sát, không PASS/FAIL).
"""
import argparse
import csv
import hashlib
import ipaddress
import json
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .eval_metrics import CaseResult, aggregate_metrics, configured_sids, evaluate_case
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
    cases, known_sids = [], configured_sids()
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != list(TEST_FIELDS):
            raise ValueError("Header tests.csv phải đúng hợp đồng TEST_FIELDS")
        for row in reader:
            if None in row or any(v is None for v in row.values()):
                raise ValueError("Dòng CSV thừa/thiếu cột")
            expected = parse_sids(row["expected_sids"])
            if not expected <= known_sids:
                raise ValueError(f"{row['test_id']}: expected SID không có trong rule-files: "
                                 f"{format_sids(expected - known_sids)}")
            if not re.fullmatch(r"[A-Za-z0-9]+", row["test_id"]):
                raise ValueError(f"test_id không hợp lệ: {row['test_id']!r}")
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
    ids = [c.test_id for c in cases]
    if not cases or len(set(ids)) != len(ids):
        raise ValueError("tests.csv phải có ít nhất một ca và test_id không được trùng")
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
    catalog: Path
    pcap_dir: Path
    run_offline: Path
    run_live: Path
    iface: str | None = None
    manage_lab: bool = True
    keep_lab: bool = False
    refresh: float = 1.0
    web: bool = True
    web_host: str = "0.0.0.0"
    web_port: int = 8080
    web_linger: float = 0.0
    report: bool = True


def select_cases(cases: list[TestCase], spec: str | None) -> list[TestCase]:
    if not spec:
        return cases
    wanted = [t.strip().upper() for t in spec.split(",") if t.strip()]
    known = {c.test_id: c for c in cases}
    unknown = [t for t in wanted if t not in known]
    if unknown or not wanted or len(set(wanted)) != len(wanted):
        raise ValueError(f"--tests không hợp lệ (phải có trong tests.csv, không trùng): {spec!r}")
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


# -- nginx và bind9 của lab --

LAB_UNITS = ("ids-lab-nginx.service", "ids-lab-bind9.service")
START_LAB = ROOT / "scripts/start_lab.sh"
STOP_LAB = ROOT / "scripts/stop_lab.sh"


def unit_active(unit: str) -> bool:
    return subprocess.run(["systemctl", "is-active", "--quiet", unit]).returncode == 0


def lab_active() -> bool:
    """True khi cả nginx và bind9 của lab (unit ids-lab-*) đều đang chạy."""
    return all(unit_active(unit) for unit in LAB_UNITS)


class LabServices:
    """Tự kiểm tra, bật nginx/bind9 trước khi chạy và tắt sau khi xong.

    Chỉ tắt đúng unit mà chính main.py đã bật; unit đang chạy sẵn thì để nguyên. Nếu
    start_lab.sh lỗi giữa chừng thì tắt lại phần đã bật được trước khi báo lỗi.
    --no-lab bỏ qua toàn bộ, --keep-lab bật nhưng không tắt khi chạy xong.
    """

    def __init__(self, enabled: bool = True, keep: bool = False):
        self.enabled, self.keep = enabled, keep
        self.started: list[str] = []

    def __enter__(self):
        if not self.enabled:
            return self
        inactive = [unit for unit in LAB_UNITS if not unit_active(unit)]
        if not inactive:
            print("[lab] nginx và bind9 đang chạy sẵn.", flush=True)
            return self
        print(f"[lab] Bật {', '.join(inactive)} bằng scripts/start_lab.sh ...", flush=True)
        try:
            ok = subprocess.run([str(START_LAB)], cwd=ROOT).returncode == 0
        finally:
            self.started = [unit for unit in inactive if unit_active(unit)]
        if not ok or not lab_active():
            self._stop_started()
            raise RunnerError("Không bật được nginx/bind9 của lab (xem thông báo ở trên)")
        return self

    def _stop_started(self) -> None:
        if not self.started:
            return
        print(f"[lab] Tắt {', '.join(self.started)} bằng scripts/stop_lab.sh ...", flush=True)
        if subprocess.run([str(STOP_LAB), *self.started], cwd=ROOT).returncode != 0:
            print("CẢNH BÁO: stop_lab.sh lỗi, nginx/bind9 có thể còn chạy.", file=sys.stderr)
        self.started = []

    def __exit__(self, *exc):
        if not self.keep:
            self._stop_started()
        return False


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


def summarize(results: list[CaseResult], metrics: dict, out_dir: Path) -> dict:
    """Tóm tắt dạng JSON: in ra terminal, hoặc Server trả cho Client."""
    return {
        "out_dir": str(out_dir), "counts": metrics["case_counts"], "overall": metrics["overall"],
        "rows": [{"run_id": r.run_id, "test_id": r.test_id, "expected": format_sids(r.expected_sids),
                  "observed": format_sids(r.observed_sids), "status": r.status,
                  "traffic_valid": r.traffic_valid} for r in results],
    }


def print_summary_dict(summary: dict) -> None:
    print(f"\n{'Lượt':<26} {'Ca':<4} {'Kỳ vọng':<17} {'Quan sát':<17} Kết quả")
    for r in summary["rows"]:
        print(f"{r['run_id']:<26} {r['test_id']:<4} {r['expected'] or '-':<17} "
              f"{r['observed'] or '-':<17} {r['status']}"
              f"{'' if r['traffic_valid'] else '  (traffic không hợp lệ)'}")
    c, o = summary["counts"], summary["overall"]
    fmt = lambda v: "N/A" if v is None else f"{v:.2f}"
    print(f"\nPASS={c['PASS']} FAIL={c['FAIL']} INVALID={c['INVALID']} | "
          f"TP={o['TP']} FP={o['FP']} TN={o['TN']} FN={o['FN']} | "
          f"precision={fmt(o['precision'])} recall={fmt(o['recall'])}")
    print(f"Kết quả (trên máy chạy Suricata): {summary['out_dir']}")


def run_suite(cfg: Settings, report: bool = True) -> int:
    """Chạy offline: mỗi lượt gọi run_offline.sh với các PCAP dựng sẵn."""
    run_ids = [f"{cfg.mode}_{cfg.stamp}_r{n}" for n in range(1, cfg.runs + 1)]
    cfg.out_dir.parent.mkdir(parents=True, exist_ok=True)
    cfg.out_dir.mkdir(parents=True)
    results = []
    for lap, run_id in enumerate(run_ids, start=1):
        results += run_offline_lap(cfg, lap, run_id)
    metrics = write_outputs(cfg, results, run_ids, report)
    summary = summarize(results, metrics, cfg.out_dir)
    print_summary_dict(summary)
    counts = summary["counts"]
    return 0 if counts["FAIL"] == 0 and counts["INVALID"] == 0 else 1


RULE_PATHS = ("rules", "config/suricata.yaml")


def uncommitted_rule_changes() -> list[str]:
    """File trong rules/ và config/suricata.yaml khác commit HEAD (kể cả file chưa track).

    Suricata (run_offline.sh, run_live.sh) chạy luật lấy từ HEAD bằng git archive, còn
    SID dùng để kiểm tra và chấm đọc từ thư mục làm việc: hai bên phải giống nhau.
    """
    done = subprocess.run(["git", "status", "--porcelain", "--untracked-files=all", "--", *RULE_PATHS],
                          capture_output=True, text=True, cwd=ROOT)
    if done.returncode != 0:
        raise RunnerError(f"Không kiểm tra được git status: {done.stderr.strip()}")
    return [line[3:] for line in done.stdout.splitlines() if line.strip()]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--catalog", type=Path, default=ROOT / "tests/tests.csv")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--list", action="store_true", help="Liệt kê các ca trong tests.csv; không chạy mạng")
    action.add_argument("--check", action="store_true", help="Kiểm tra hợp đồng CSV")
    action.add_argument("--mode", choices=["offline", "live"],
                        help="offline: chạy các ca trong tests.csv bằng PCAP dựng sẵn. live: Suricata nhận request từ Client")
    parser.add_argument("--tests", help="offline: danh sách ca, ví dụ T01,T05 (mặc định: mọi ca trong tests.csv)")
    parser.add_argument("--runs", type=int, default=1, help="offline: số lượt lặp lại (mặc định 1)")
    parser.add_argument("--out", type=Path, help="thư mục kết quả (mặc định results/suite_<mode>_<giờ>)")
    parser.add_argument("--pcap-dir", type=Path, default=ROOT / "tests/pcaps", help="offline: thư mục PCAP <test_id>_*.pcap")
    parser.add_argument("--client-ip", default="10.10.10.10", help="offline: IP Client dùng để lọc alert")
    parser.add_argument("--iface", help="live: interface của Server")
    parser.add_argument("--refresh", type=float, default=1.0,
                        help="live: giây giữa các lần đọc eve.json và đẩy lên dashboard (mặc định 1)")
    parser.add_argument("--web-host", default="0.0.0.0", help="live: địa chỉ webserver lắng nghe (mặc định 0.0.0.0)")
    parser.add_argument("--web-port", type=int, default=8080, help="live: cổng webserver (mặc định 8080)")
    parser.add_argument("--no-web", action="store_true", help="live: không mở dashboard web, chỉ in ra terminal")
    parser.add_argument("--web-linger", type=float, default=300.0,
                        help="live: số giây dashboard và /report còn mở sau khi dừng phiên; Ctrl+C để thoát "
                             "sớm, 0 để thoát ngay (mặc định 300)")
    parser.add_argument("--no-lab", action="store_true",
                        help="live: không tự bật/tắt nginx và bind9 (tự quản lý bằng start_lab.sh)")
    parser.add_argument("--keep-lab", action="store_true", help="live: tự bật nginx/bind9 nhưng không tắt khi xong")
    parser.add_argument("--no-report", action="store_true", help="không tạo report.html")
    parser.add_argument("--run-offline", type=Path, default=ROOT / "scripts/run_offline.sh", help=argparse.SUPPRESS)
    parser.add_argument("--run-live", type=Path, default=ROOT / "scripts/run_live.sh", help=argparse.SUPPRESS)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        cases = load_catalog(args.catalog)
        ipaddress.IPv4Address(args.client_ip)
        if args.runs < 1 or args.refresh <= 0 or args.web_linger < 0:
            raise ValueError("--runs phải >= 1, --refresh phải > 0 và --web-linger phải >= 0")
        if args.mode == "live" and not args.iface:
            raise ValueError("--mode live cần --iface (xem interface bằng: ip -4 route get 10.10.10.10)")
        if args.mode == "live" and (args.tests or args.runs != 1):
            raise ValueError("--tests/--runs chỉ dùng cho offline; live không chạy bộ ca")
        if not 0 <= args.web_port <= 65535:
            raise ValueError("--web-port phải trong 0..65535")
        selected = select_cases(cases, args.tests)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if args.list:
        for case in cases:
            print(f"{case.test_id} | {case.protocol:7} | {format_sids(case.expected_sids) or '(không SID)'} | {case.description}")
        return 0
    try:
        dirty = uncommitted_rule_changes()
    except (RunnerError, OSError) as exc:
        if args.mode:
            print(f"Lỗi: {exc}", file=sys.stderr)
            return 2
        dirty = []
    if dirty:
        listing = ", ".join(dirty)
        if args.mode:
            print(f"Lỗi: luật/config chưa commit ({listing}). Suricata chạy luật của commit HEAD "
                  "nên kết quả sẽ lệch với SID đọc từ thư mục làm việc. Commit (hoặc "
                  "git restore) rồi chạy lại.", file=sys.stderr)
            return 2
        print(f"CẢNH BÁO: luật/config chưa commit ({listing}); --check dùng bản trong thư mục "
              "làm việc, còn Suricata sẽ chạy bản của commit HEAD.", file=sys.stderr)
    if args.check:
        print(f"OK: {len(cases)} ca thử hợp lệ theo hợp đồng CSV và SID trong rule-files (chưa kiểm tra traffic).")
        return 0

    stamp = datetime.now(VN_TZ).strftime("%Y%m%dT%H%M%S%z")
    cfg = Settings(
        mode=args.mode, cases=selected, runs=args.runs,
        out_dir=args.out or ROOT / "results" / f"suite_{args.mode}_{stamp}", stamp=stamp,
        client_ip=args.client_ip, catalog=args.catalog, pcap_dir=args.pcap_dir,
        run_offline=args.run_offline, run_live=args.run_live, iface=args.iface,
        manage_lab=args.mode == "live" and not args.no_lab, keep_lab=args.keep_lab, refresh=args.refresh,
        web=not args.no_web, web_host=args.web_host, web_port=args.web_port, web_linger=args.web_linger,
        report=not args.no_report)
    if cfg.out_dir.exists():
        parser.error(f"Thư mục kết quả đã tồn tại: {cfg.out_dir}")
    try:
        with LabServices(cfg.manage_lab, cfg.keep_lab):
            if args.mode == "live":
                from .live import serve  # nhập muộn: live cũng nhập từ module này
                return serve(cfg)
            return run_suite(cfg, report=not args.no_report)
    except (RunnerError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nĐã ngắt.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
