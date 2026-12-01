"""Kiểm tra PCAP có đúng ca thử không (căn cứ cho traffic_valid).

Đọc PCAP classic (libpcap/tcpdump, Ethernet hoặc Linux cooked) bằng thư viện
chuẩn, không cần scapy. verify_traffic so lưu lượng thật trong PCAP với
input_spec của ca thử: số request HTTP, URI, User-Agent, truy vấn DNS, số gói
SYN, số cổng và cửa sổ thời gian. Mã thoát của lệnh sinh traffic không đủ để kết luận.
"""
import re
import struct
from dataclasses import dataclass
from pathlib import Path

_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
_LINK_ETHERNET, _LINK_RAW, _LINK_SLL = 1, 101, 113
_REQUEST_LINE = re.compile(rb"^([A-Z]+) (\S+) HTTP/1\.[01]\r\n")


@dataclass(frozen=True)
class Packet:
    ts: float
    src: str
    dst: str
    proto: int  # 6 = TCP, 17 = UDP
    sport: int
    dport: int
    flags: int
    payload: bytes


def _ip(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


def read_pcap(path: Path | str) -> list[Packet]:
    """Đọc các gói IPv4 TCP/UDP. Gói khác bị bỏ qua; file hỏng ném ValueError."""
    data = Path(path).read_bytes()
    if len(data) < 24 or data[:4] not in _MAGICS:
        raise ValueError("không phải PCAP classic hợp lệ")
    endian, unit = _MAGICS[data[:4]]
    link = struct.unpack(endian + "I", data[20:24])[0]
    if link not in (_LINK_ETHERNET, _LINK_RAW, _LINK_SLL):
        raise ValueError(f"linktype {link} chưa hỗ trợ")
    packets, pos = [], 24
    while pos + 16 <= len(data):
        sec, frac, caplen, _ = struct.unpack(endian + "IIII", data[pos:pos + 16])
        pos += 16
        frame = data[pos:pos + caplen]
        if len(frame) < caplen:
            raise ValueError("PCAP bị cắt giữa chừng")
        pos += caplen
        packet = _decode(frame, link, sec + frac * unit)
        if packet:
            packets.append(packet)
    return packets


def _decode(frame: bytes, link: int, ts: float) -> Packet | None:
    if link == _LINK_ETHERNET:
        if len(frame) < 14:
            return None
        ethertype, offset = struct.unpack("!H", frame[12:14])[0], 14
        if ethertype == 0x8100 and len(frame) >= 18:
            ethertype, offset = struct.unpack("!H", frame[16:18])[0], 18
        if ethertype != 0x0800:
            return None
        ip = frame[offset:]
    elif link == _LINK_SLL:
        if len(frame) < 16 or struct.unpack("!H", frame[14:16])[0] != 0x0800:
            return None
        ip = frame[16:]
    else:
        ip = frame
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return None
    ihl, total, proto = (ip[0] & 0x0F) * 4, struct.unpack("!H", ip[2:4])[0], ip[9]
    if proto not in (6, 17) or len(ip) < ihl + 8:
        return None
    seg = ip[ihl:total] if total >= ihl else ip[ihl:]
    sport, dport = struct.unpack("!HH", seg[:4])
    if proto == 6:
        if len(seg) < 20:
            return None
        flags, payload = seg[13], seg[(seg[12] >> 4) * 4:]
    else:
        flags, payload = 0, seg[8:]
    return Packet(ts, _ip(ip[12:16]), _ip(ip[16:20]), proto, sport, dport, flags, payload)


def _parse_ports(spec: str) -> set[int]:
    ports: set[int] = set()
    for part in str(spec).split(","):
        low, _, high = part.strip().partition("-")
        ports.update(range(int(low), int(high or low) + 1))
    return ports


def _check_http(packets, case):
    spec = case.input_spec
    requests = []
    for p in packets:
        if p.proto == 6 and p.dst == case.target_ip and p.dport == case.target_port:
            match = _REQUEST_LINE.match(p.payload)
            if match:
                ua = re.search(rb"\r\nUser-Agent: ([^\r]*)\r\n", p.payload)
                requests.append((match.group(2).decode("latin-1"),
                                 ua.group(1).decode("latin-1") if ua else None))
    expected = (spec["uri"], spec["user_agent"])
    repeat = int(spec.get("repeat", 1))
    if len(requests) != repeat:
        return False, f"cần {repeat} request HTTP, thấy {len(requests)}"
    if any(r != expected for r in requests):
        return False, f"URI/User-Agent không khớp input_spec: {sorted(set(requests))}"
    return True, f"{repeat} request HTTP đúng input_spec"


def _dns_query(payload: bytes):
    if len(payload) < 17 or payload[2] & 0x80:  # bit QR: bỏ qua phản hồi
        return None
    labels, pos = [], 12
    while pos < len(payload) and payload[pos]:
        length = payload[pos]
        labels.append(payload[pos + 1:pos + 1 + length].decode("latin-1"))
        pos += length + 1
    if pos + 5 > len(payload):
        return None
    return ".".join(labels).lower(), struct.unpack("!H", payload[pos + 1:pos + 3])[0]


def _check_dns(packets, case):
    spec = case.input_spec
    qtypes = {"A": 1, "AAAA": 28, "TXT": 16, "MX": 15, "CNAME": 5}
    queries = [q for p in packets
               if p.proto == 17 and p.dst == case.target_ip and p.dport == case.target_port
               for q in [_dns_query(p.payload)] if q]
    expected = (spec["query"].rstrip(".").lower(), qtypes[spec.get("qtype", "A").upper()])
    tries = int(spec.get("tries", 1))
    if len(queries) != tries:
        return False, f"cần {tries} truy vấn DNS, thấy {len(queries)}"
    if any(q != expected for q in queries):
        return False, f"truy vấn không khớp input_spec: {sorted(set(queries))}"
    return True, f"{tries} truy vấn DNS đúng input_spec"


def _check_syn(packets, case):
    spec = case.input_spec
    ports = _parse_ports(spec["ports"])
    syns = [p for p in packets if p.proto == 6 and p.dst == case.target_ip
            and p.flags & 0x17 == 0x02]  # chỉ SYN thuần
    want = int(spec["syn_packets"])
    if len(syns) != want:
        return False, f"cần {want} gói SYN, thấy {len(syns)} (gồm cả gói gửi lại)"
    seen = {p.dport for p in syns}
    if not seen <= ports or len(seen) != len(ports):
        return False, f"cổng SYN {sorted(seen)} khác input_spec {sorted(ports)}"
    window = spec.get("max_window_seconds")
    span = max(p.ts for p in syns) - min(p.ts for p in syns)
    if window is not None and span > float(window):
        return False, f"SYN trải {span:.1f}s, vượt cửa sổ {window}s"
    return True, f"{want} SYN tới {len(ports)} cổng trong {span:.2f}s"


_CHECKS = {"HTTP": _check_http, "DNS": _check_dns, "TCP_SYN": _check_syn}


def verify_traffic(case, pcap_path: Path | str) -> tuple[bool, str]:
    """Trả (traffic_valid, lý do). Mọi lỗi đọc PCAP đều cho kết quả không hợp lệ."""
    try:
        packets = read_pcap(pcap_path)
    except (OSError, ValueError) as exc:
        return False, f"không đọc được PCAP: {exc}"
    if not packets:
        return False, "PCAP không có gói IPv4 TCP/UDP"
    try:
        return _CHECKS[case.protocol](packets, case)
    except (KeyError, ValueError, TypeError) as exc:
        return False, f"input_spec không dùng được: {type(exc).__name__}"
