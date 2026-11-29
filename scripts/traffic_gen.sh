#!/usr/bin/env bash
# Sinh traffic cho một ca thử. Chạy trên Client; src.main gửi file này qua SSH
# (ssh USER@CLIENT bash -s -- ARGS < traffic_gen.sh), nên Client không cần clone repo.
#
#   http IP PORT URI USER_AGENT REPEAT   REPEAT request, mỗi request một kết nối mới
#   dns  IP PORT QUERY QTYPE TRIES       TRIES truy vấn UDP, không retry
#   syn  IP PORTS                        một SYN tới mỗi cổng (PORTS: 8000 hoặc 8000-8019)
#
# Mã thoát 0 nghĩa là lệnh đã chạy hết. Việc traffic có đúng ca thử hay không
# do src.main kiểm tra lại bằng PCAP bắt ở Server.
set -euo pipefail

usage='Cách dùng: traffic_gen.sh http IP PORT URI UA REPEAT | dns IP PORT QUERY QTYPE TRIES | syn IP PORTS'
die() { printf 'Lỗi: %s\n' "$*" >&2; exit 2; }
is_private() { [[ $1 =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]]; }
is_num() { [[ ${1:-} =~ ^[0-9]+$ ]]; }

mode=${1:---help}
case $mode in
  --help|-h) printf '%s\n' "$usage"; exit 0 ;;
esac
shift
(( $# >= 2 )) || die "$usage"
ip=$1
is_private "$ip" || die "Chỉ gửi traffic tới IP private của lab, nhận: $ip"

case $mode in
  http)
    (( $# == 5 )) || die "$usage"
    port=$2 uri=$3 ua=$4 repeat=$5
    is_num "$port" && is_num "$repeat" || die 'PORT và REPEAT phải là số'
    for (( i = 1; i <= repeat; i++ )); do
      curl --silent --output /dev/null --max-time 5 --path-as-is \
        --user-agent "$ua" "http://$ip:$port$uri" || true
    done
    ;;
  dns)
    (( $# == 5 )) || die "$usage"
    port=$2 query=$3 qtype=$4 tries=$5
    is_num "$port" && is_num "$tries" || die 'PORT và TRIES phải là số'
    for (( i = 1; i <= tries; i++ )); do
      dig +tries=1 +time=3 +norecurse "@$ip" -p "$port" "$query" "$qtype" >/dev/null || true
    done
    ;;
  syn)
    (( $# == 2 )) || die "$usage"
    low=${2%-*} high=${2#*-}
    is_num "$low" && is_num "$high" || die 'PORTS phải là N hoặc N-M'
    for (( p = low; p <= high; p++ )); do
      # Mỗi cổng một kết nối: SYN đầu tiên là gói duy nhất khi cổng đóng (nhận RST ngay).
      timeout 1 bash -c "exec 3<>/dev/tcp/$ip/$p" 2>/dev/null || true
    done
    ;;
  *) die "$usage" ;;
esac
