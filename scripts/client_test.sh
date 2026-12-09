#!/usr/bin/env bash
# Chạy trên Client (10.10.10.10) trong lúc Server chạy: ./main.py --mode live --iface IFACE
# Gửi mỗi luật trong rules/local.rules đúng một lần kích hoạt.
# Kỳ vọng trên dashboard: 11 alert, 11/11 SID, cặp 10.10.10.10 -> 10.10.10.20 x11.
set -uo pipefail

usage='Cách dùng: scripts/client_test.sh [IP_SERVER]   (mặc định 10.10.10.20)'
server=${1:-10.10.10.20}
client_ip=10.10.10.10

die() {
  printf 'Lỗi: %s\n' "$*" >&2
  exit 1
}

case $server in
  -h|--help) printf '%s\n' "$usage"; exit 0 ;;
esac
(( $# <= 1 )) || die "$usage"

for tool in curl dig nmap nc; do
  command -v "$tool" >/dev/null || die "Thiếu $tool. Cài: sudo apt install -y curl dnsutils nmap netcat-openbsd"
done
addrs=$(ip -4 -o addr show 2>/dev/null)
if ! grep -qwF -- "$client_ip" <<<"$addrs"; then
  printf 'CẢNH BÁO: máy này không có IP %s; luật chỉ bắt traffic từ %s nên sẽ không có alert.\n' \
    "$client_ip" "$client_ip" >&2
fi

# Hỏi mật khẩu sudo trước cho nmap -sS, để không chen giữa các bước.
sudo -v || die 'Cần sudo cho nmap -sS (SID 1000004).'

http() {
  curl --noproxy '*' -s -o /dev/null --max-time 5 "$@" || printf '  (curl lỗi, exit %s)\n' "$?"
}
dns() {
  dig @"$server" "$@" +tries=1 +time=2 +short >/dev/null || printf '  (dig lỗi, exit %s)\n' "$?"
}
step() {
  printf '%-8s %s\n' "$1" "$2"
}

printf 'Gửi traffic thử tới %s\n\n' "$server"

# HTTP: mỗi lệnh = 1 alert
step 1000001 'URI /ids-demo-check'
http "http://$server/ids-demo-check"
step 1000002 'User-Agent IDS-LAB-TEST'
http -A IDS-LAB-TEST "http://$server/"
step 1000101 'User-Agent sqlmap'
http -A 'sqlmap/1.8.2#stable' "http://$server/index.php?id=1"
step 1000102 'Directory traversal ..%2F'
http "http://$server/download.php?file=..%2F..%2F..%2Fetc%2Fpasswd"
step 1000103 "SQLi ' OR 1=1--"
http "http://$server/products.php?id=1%27%20OR%201=1--"
step 1000104 'XSS <script>'
http "http://$server/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"

# DNS: mỗi lệnh = 1 alert
step 1000003 'DNS alert.ids.test'
dns alert.ids.test
step 1000105 'DNS tên dài 61 ký tự'
dns dGhpcy1pcy1hLXZlcnktbG9uZy1leGZpbHRyYXRpb24tc3RyaW5n.ids.test

# Luật ngưỡng: mỗi nhóm = 1 alert
step 1000106 '10 truy vấn TXT trong 60 giây'
for _ in $(seq 10); do dns txt.ids.test TXT; done
step 1000004 '20 SYN tới 8000-8019 trong 10 giây'
sudo nmap -sS -Pn -n --max-retries 0 -p 8000-8019 "$server" >/dev/null || printf '  (nmap lỗi)\n'
step 1000107 '5 SYN tới cổng 22 trong 30 giây'
for _ in $(seq 5); do nc -z -w1 "$server" 22 2>/dev/null; done

cat <<EOF

Đã gửi xong. Kỳ vọng trên dashboard (http://$server:8080/):
  - Tổng alert = 11, SID đã kích hoạt = 11 / 11 (mỗi SID đúng 1 alert)
  - Theo cặp IP: $client_ip -> $server x11
Con số 11 chỉ đúng với một phiên live mới: alert cộng dồn trong cả phiên. Muốn kiểm lại,
Ctrl+C trên Server, mở phiên live mới và chờ khoảng 1 phút cho hết cửa sổ ngưỡng của
1000004/1000106/1000107 (10/60/30 giây).
Sau Ctrl+C trên Server: alerts.csv có 11 dòng, manifest.json "valid": true.
EOF
