#!/usr/bin/env python3
"""Generate one pcap per IDS test case from tests.csv (pure Python, no scapy)."""
import csv, json, os, struct, sys, random

CLIENT_IP = "10.10.10.10"
CLIENT_MAC = bytes.fromhex("020000000a0a")
SERVER_MAC = bytes.fromhex("020000000a14")
BASE_TS = 1764381600.0  # fixed epoch for reproducibility

random.seed(20261129)


def ip2b(ip):
    return bytes(int(x) for x in ip.split("."))


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


_ipid = [0x1000]


def ipv4(src, dst, proto, payload):
    _ipid[0] = (_ipid[0] + 1) & 0xFFFF
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), _ipid[0],
                      0x4000, 64, proto, 0, ip2b(src), ip2b(dst))
    hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
    return hdr + payload


def pseudo(src, dst, proto, length):
    return ip2b(src) + ip2b(dst) + struct.pack("!BBH", 0, proto, length)


def tcp(src, dst, sport, dport, seq, ack, flags, payload=b"", opts=b""):
    off = (20 + len(opts)) // 4
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                      off << 4, flags, 64240, 0, 0) + opts
    c = csum(pseudo(src, dst, 6, len(hdr) + len(payload)) + hdr + payload)
    hdr = hdr[:16] + struct.pack("!H", c) + hdr[18:]
    return ipv4(src, dst, 6, hdr + payload)


def udp(src, dst, sport, dport, payload):
    ln = 8 + len(payload)
    hdr = struct.pack("!HHHH", sport, dport, ln, 0)
    c = csum(pseudo(src, dst, 17, ln) + hdr + payload) or 0xFFFF
    return ipv4(src, dst, 17, hdr[:6] + struct.pack("!H", c) + payload)


def eth(ip_pkt, to_server):
    dst, src = (SERVER_MAC, CLIENT_MAC) if to_server else (CLIENT_MAC, SERVER_MAC)
    return dst + src + b"\x08\x00" + ip_pkt


FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
SYN_OPTS = bytes.fromhex("020405b4") + b"\x01\x03\x03\x07"  # MSS 1460, NOP, WS 7


class Capture:
    def __init__(self, t0):
        self.t = t0
        self.pkts = []

    def add(self, frame, dt=0.0005):
        self.t += dt
        self.pkts.append((self.t, frame))

    def write(self, path):
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts, fr in self.pkts:
                sec = int(ts)
                usec = int(round((ts - sec) * 1e6))
                if usec >= 1000000:
                    sec, usec = sec + 1, usec - 1000000
                f.write(struct.pack("<IIII", sec, usec, len(fr), len(fr)) + fr)


def http_session(cap, server, port, uri, ua, sport):
    c, s = CLIENT_IP, server
    cseq, sseq = random.getrandbits(32), random.getrandbits(32)
    cap.add(eth(tcp(c, s, sport, port, cseq, 0, SYN, opts=SYN_OPTS), True), 0.01)
    cap.add(eth(tcp(s, c, port, sport, sseq, cseq + 1, SYN | ACK, opts=SYN_OPTS), False))
    cseq += 1; sseq += 1
    cap.add(eth(tcp(c, s, sport, port, cseq, sseq, ACK), True))
    req = (f"GET {uri} HTTP/1.1\r\nHost: {server}\r\nUser-Agent: {ua}\r\n"
           f"Accept: */*\r\nConnection: close\r\n\r\n").encode()
    cap.add(eth(tcp(c, s, sport, port, cseq, sseq, PSH | ACK, req), True), 0.001)
    cseq += len(req)
    cap.add(eth(tcp(s, c, port, sport, sseq, cseq, ACK), False))
    body = b"<html><body>IDS lab test page</body></html>\n"
    resp = (b"HTTP/1.1 200 OK\r\nServer: lab-httpd\r\nContent-Type: text/html\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
    cap.add(eth(tcp(s, c, port, sport, sseq, cseq, PSH | ACK, resp), False), 0.002)
    sseq += len(resp)
    cap.add(eth(tcp(c, s, sport, port, cseq, sseq, ACK), True))
    cap.add(eth(tcp(s, c, port, sport, sseq, cseq, FIN | ACK), False))
    sseq += 1
    cap.add(eth(tcp(c, s, sport, port, cseq, sseq, FIN | ACK), True))
    cseq += 1
    cap.add(eth(tcp(s, c, port, sport, sseq, cseq, ACK), False))


QTYPES = {"A": 1, "AAAA": 28, "TXT": 16, "MX": 15, "CNAME": 5}


def qname(name):
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\0"


def dns_exchange(cap, server, port, name, qtype, sport):
    qid = random.getrandbits(16)
    qt = QTYPES[qtype.upper()]
    question = qname(name) + struct.pack("!HH", qt, 1)
    query = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + question
    cap.add(eth(udp(CLIENT_IP, server, sport, port, query), True), 0.01)
    if name.endswith(".ids.test") or name == "ids.test":
        ans = b"\xc0\x0c" + struct.pack("!HHIH", qt, 1, 300, 4) + ip2b("10.10.10.99") if qt == 1 else b""
        resp = struct.pack("!HHHHHH", qid, 0x8580, 1, 1 if ans else 0, 0, 0) + question + ans
    else:  # outside the lab zone -> NXDOMAIN
        resp = struct.pack("!HHHHHH", qid, 0x8183, 1, 0, 0, 0) + question
    cap.add(eth(udp(server, CLIENT_IP, port, sport, resp), False), 0.002)


def parse_ports(spec):
    ports = []
    for part in str(spec).split(","):
        if "-" in part:
            a, b = part.split("-"); ports += list(range(int(a), int(b) + 1))
        else:
            ports.append(int(part))
    return ports


def syn_scan(cap, server, spec):
    ports = parse_ports(spec["ports"])
    n = int(spec.get("syn_packets", len(ports)))
    window = float(spec.get("max_window_seconds", 10))
    gap = min(0.25, (window * 0.8) / max(n, 1))  # keep the whole burst well inside the window
    sport0 = 40000 + random.randint(0, 999)
    # new_sport_per_syn: mỗi SYN một cổng nguồn (kết nối mới, kiểu brute-force),
    # tránh nhiều SYN cùng 5-tuple khi dồn vào một cổng. Mặc định tắt -> T01–T14 không đổi.
    per_syn = bool(spec.get("new_sport_per_syn", False))
    for i in range(n):
        p = ports[i % len(ports)]
        sport = sport0 + i if per_syn else sport0
        seq = random.getrandbits(32)
        cap.add(eth(tcp(CLIENT_IP, server, sport, p, seq, 0, SYN, opts=SYN_OPTS), True),
                0.01 if i == 0 else gap)
        cap.add(eth(tcp(server, CLIENT_IP, p, sport, 0, seq + 1, RST | ACK), False), 0.0003)
    # retries = 0 -> no retransmitted SYNs


def build(row, t0):
    spec = json.loads(row["input_spec"])
    proto, server, port = row["protocol"].upper(), row["target_ip"], int(row["target_port"])
    cap = Capture(t0)
    if proto == "HTTP":
        for i in range(int(spec.get("repeat", 1))):
            http_session(cap, server, port, spec["uri"], spec["user_agent"], 50000 + random.randint(0, 9999))
            cap.t += 0.5
    elif proto == "DNS":
        if spec.get("transport", "udp").lower() != "udp":
            raise ValueError("only UDP DNS implemented")
        for i in range(int(spec.get("tries", 1))):
            dns_exchange(cap, server, port, spec["query"], spec.get("qtype", "A"), 30000 + random.randint(0, 9999))
    elif proto == "TCP_SYN":
        syn_scan(cap, server, spec)
    else:
        raise ValueError(proto)
    return cap


def main(csv_path, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    allcap = Capture(BASE_TS)
    manifest = []
    with open(csv_path, newline="", encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if r.get("test_id")]
    for i, row in enumerate(rows):
        t0 = BASE_TS + i * 60  # each test 60 s apart -> no cross-test threshold bleed
        cap = build(row, t0)
        name = f"{row['test_id']}_{row['protocol'].lower()}.pcap"
        cap.write(os.path.join(out_dir, name))
        allcap.pkts += cap.pkts
        manifest.append((row["test_id"], name, len(cap.pkts), row["expected_sids"] or "(none)", row["description"]))
    allcap.pkts.sort(key=lambda x: x[0])
    allcap.write(os.path.join(out_dir, "ALL_tests_combined.pcap"))
    for m in manifest:
        print("\t".join(map(str, m)))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
