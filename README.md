# IDS Suricata

Lab kiểm thử bộ luật Suricata (HTTP, DNS, TCP SYN) giữa hai máy Client và Server trong mạng
`10.10.10.0/24`. Công cụ chính là **`main.py`**, có hai chế độ:

- **offline**: chạy 56 ca thử trong `tests/tests.csv` bằng PCAP dựng sẵn, so SID kỳ vọng,
  ra PASS/FAIL/INVALID, precision/recall và `report.html`;
- **live**: Suricata bắt gói thật trên Server trong lúc Client gửi `curl`/`dig`/`nmap`, hiện
  alert trên terminal và **dashboard web**, khi dừng thì lưu kết quả và báo cáo.

> Trạng thái: có unit test và test end-to-end bằng dữ liệu giả (không cần Suricata).
> Kết quả trên Server lab thật cần được kiểm tra thủ công ở lần chạy đầu.

## Mục lục

1. [Mô hình lab](#mô-hình-lab)
2. [Chuẩn bị Server và Client](#chuẩn-bị-server-và-client)
3. [Bắt đầu nhanh](#bắt-đầu-nhanh)
4. [Offline: chạy bộ ca bằng PCAP](#offline-chạy-bộ-ca-bằng-pcap)
5. [Live: traffic thật từ Client và dashboard web](#live-traffic-thật-từ-client-và-dashboard-web)
6. [Gửi traffic thử từ Client](#gửi-traffic-thử-từ-client)
7. [Luật và 56 ca thử](#luật-và-56-ca-thử)
8. [Đánh giá kết quả](#đánh-giá-kết-quả)
9. [Tham số `main.py`](#tham-số-mainpy) · [Lỗi thường gặp](#lỗi-thường-gặp)
10. [Script hỗ trợ](#script-hỗ-trợ) · [Cấu trúc thư mục](#cấu-trúc-thư-mục) · [Tham khảo](#tham-khảo)

## Mô hình lab

Hai máy Ubuntu Server 24.04 LTS (VirtualBox). Mỗi máy có một adapter **NAT** (cài gói, kéo
repo, giữ default gateway) và một adapter **Internal Network `ids-lab`** mang IP lab.

| Máy | IP lab | Vai trò |
| --- | --- | --- |
| Client | `10.10.10.10/24` | gửi traffic thử (`curl`, `dig`, `nmap`, `nc`) |
| Server | `10.10.10.20/24` | chạy nginx (TCP 80), bind9 (UDP 53, zone `ids.test`), **Suricata 8.0.3**, `main.py`, dashboard (TCP 8080) |

Các địa chỉ này được khai báo trong `config/suricata.yaml` (`HOME_NET`, `LAB_CLIENT`,
`LAB_SERVER`), `config/nginx.conf`, `config/bind/`, cột `target_ip` của `tests/tests.csv`,
`CLIENT_IP` trong `tests/pcaps/gen_pcaps.py`, giá trị mặc định `--client-ip` trong
`src/main.py` và hai biến `server`, `client_ip` trong `scripts/client_test.sh`.
Luật chỉ bắt traffic **từ `10.10.10.10` tới `10.10.10.20`**: request gửi từ máy khác sẽ
không sinh alert. Nếu đổi IP lab, sửa đồng bộ tất cả các chỗ trên rồi sinh lại PCAP
(`gen_pcaps.py`) và commit.

Dịch vụ lab trên Server:

- **nginx** (`config/nginx.conf`): nghe `10.10.10.20:80`, mọi đường dẫn trả `200
  ids-lab reference service`; chỉ để HTTP có phản hồi, không phải ứng dụng thật.
- **bind9** (`config/bind/`): nghe `10.10.10.20:53`, zone `ids.test` (`@`, `ns`, `www` →
  `10.10.10.20`), `recursion no`. Truy vấn tên khác vẫn đi qua cảm biến (được trả
  NXDOMAIN/REFUSED), đủ để Suricata thấy và đánh giá.

## Chuẩn bị Server và Client

**Server** — cài gói, tắt service Suricata mặc định (mỗi lượt/phiên dùng tiến trình riêng),
kéo repo. Nếu chưa có Suricata, xem [hướng dẫn cài của OISF](https://docs.suricata.io/en/suricata-8.0.3/install/ubuntu.html).

```bash
sudo apt update
sudo apt install -y git nginx bind9 python3 tcpdump
suricata -V                         # cần Suricata 8.0.3
sudo systemctl disable --now suricata
git clone https://github.com/snam05/project-ids-suricata.git
cd project-ids-suricata && git switch main
```

Cần Python >= 3.10, **không cần thư viện Python ngoài**. Chạy mọi lệnh từ thư mục gốc repo,
bằng tài khoản thường (không dùng `root`); các script tự gọi `sudo` khi cần.

**Client** — cài công cụ gửi traffic:

```bash
sudo apt install -y curl dnsutils nmap netcat-openbsd
```

Client **không cần clone repo**. Chỉ cần chép thủ công một file `scripts/client_test.sh` từ
Server sang Client (bằng `scp`, thư mục chia sẻ của VirtualBox, USB hoặc dán nội dung vào
file mới), ví dụ chạy trên Client khi Server có SSH:

```bash
scp USER@10.10.10.20:project-ids-suricata/scripts/client_test.sh ~/
chmod +x ~/client_test.sh
```

Chép lại file này mỗi khi Server cập nhật repo có thay đổi luật hoặc script.

Client cần tới được Server qua mạng lab ở TCP 80, UDP 53, TCP 8000–8019 và TCP 22 (cổng
đóng cũng được: luật SYN chỉ đếm gói SYN gửi đi), và TCP 8080 nếu xem dashboard từ Client.

## Bắt đầu nhanh

```bash
scripts/update_repo.sh              # cập nhật code từ GitHub (git pull --ff-only)
./main.py --check                   # kiểm tra tests/tests.csv
./main.py --mode offline            # chạy 56 ca bằng PCAP dựng sẵn
./main.py --mode live --iface eth1  # Suricata bắt gói thật + dashboard http://10.10.10.20:8080/
python3 -m unittest discover -s tests -v   # unit test, không cần Suricata
```

`./main.py` tương đương `python3 -m src.main`. Không chạy `python3 src/main.py` (lỗi import)
và không chạy từ thư mục khác (lỗi `No module named 'src'`).

| | `--mode offline` | `--mode live` |
| --- | --- | --- |
| Mục đích | kiểm tra luật đúng/sai trên dữ liệu chuẩn | quan sát Suricata trên traffic thật |
| Traffic | PCAP dựng sẵn `tests/pcaps/Tnn_*.pcap` | Client tự gửi `curl`, `dig`, `nmap`, `nc` |
| Bộ ca `tests.csv` | có: 56 ca, so SID kỳ vọng | không dùng |
| Theo dõi khi chạy | log tiến trình | alert trên terminal + dashboard web |
| Kết quả | `results/suite_offline_<giờ>/` (PASS/FAIL/INVALID, precision/recall) | `results/suite_live_<giờ>/` (thống kê quan sát) |
| Cần Client | không | có |
| Cần nginx, bind9 | không | có, `main.py` tự bật/tắt |

Ở chế độ live, `main.py` tự kiểm tra và **bật** nginx, bind9 của lab trước khi chạy, rồi chỉ
**tắt** dịch vụ chính nó đã bật (xem [nginx và bind9 tự động](#nginx-và-bind9-tự-động)).
Offline chỉ phát lại PCAP nên không đụng tới hai dịch vụ này.

Suricata luôn chạy config và luật của **commit `HEAD`**. Vì vậy `--mode offline` và
`--mode live` **từ chối chạy** (mã `2`) khi `rules/` hoặc `config/suricata.yaml` còn thay đổi
chưa commit; `--check` chỉ in cảnh báo.

Xem trước, không cần Suricata hay mạng:

```bash
./main.py --check     # header, SID có trong rule-files, IP, cổng, input_spec, test_id không trùng
./main.py --list      # mã ca, giao thức, SID kỳ vọng, mô tả
```

`--check` chỉ kiểm tra cấu trúc dữ liệu, không kiểm chứng traffic hay luật.

## Offline: chạy bộ ca bằng PCAP

```bash
./main.py --mode offline                    # 56 ca, 1 lượt
./main.py --mode offline --runs 3           # 56 ca x 3 lượt = 168 lần thử
./main.py --mode offline --tests T01,T05    # chỉ vài ca
./main.py --mode offline --no-report        # không tạo report.html
```

`main.py` làm lần lượt:

1. Kiểm tra `rules/` và `config/suricata.yaml` không có thay đổi chưa commit.
2. Đọc `tests/tests.csv`, chọn ca theo `--tests`. SID hợp lệ lấy từ các `rule-files` của
   `config/suricata.yaml`.
3. Tìm đúng một file `tests/pcaps/<Tnn>_*.pcap` cho mỗi ca, gọi `scripts/run_offline.sh`.
   Script chạy **một tiến trình Suricata riêng cho từng PCAP** (trạng thái threshold không
   rò sang ca khác) bằng config và rules lấy từ commit `HEAD`.
4. Chép bằng chứng từng ca vào `results/suite_offline_<giờ>/r<N>/<Tnn>/`.
5. Đánh giá từng ca (xem [Đánh giá kết quả](#đánh-giá-kết-quả)), tổng hợp `results.csv`,
   `metrics.json`, `manifest.json`, `report.html`.

```text
results/suite_offline_<giờ>/
├── results.csv  metrics.json  manifest.json  report.html   # tổng hợp
└── r1/
    ├── T01/{input.pcap,eve.json,manifest.json}              # bằng chứng từng ca, từng lượt
    ├── run_offline.log                                      # log script
    └── git-commit.txt                                       # commit đã chạy
```

Mở `report.html` để xem bảng PASS/FAIL/INVALID và precision/recall. Mã thoát: `0` mọi ca
PASS; `1` có ca FAIL hoặc INVALID; `2` lỗi chạy (thiếu công cụ, script thất bại, tham số sai).

PCAP chuẩn trong `tests/pcaps/` được sinh từ `tests.csv` bằng Python thuần (không cần
scapy); `ALL_tests_combined.pcap` ghép mọi ca, cách nhau 60 giây. Sinh lại khi sửa `tests.csv`:

```bash
python3 tests/pcaps/gen_pcaps.py tests/tests.csv tests/pcaps
```

## Live: traffic thật từ Client và dashboard web

```bash
# Server: tìm interface lab (chữ sau "dev"), rồi chạy live
ip -4 route get 10.10.10.10
./main.py --mode live --iface TEN_CARD

# Client: gửi request (xem đủ lệnh ở mục "Gửi traffic thử từ Client")
curl --noproxy '*' http://10.10.10.20/ids-demo-check
dig @10.10.10.20 alert.ids.test
```

`main.py` bật nginx và bind9, mở dashboard, gọi `scripts/run_live.sh start` (Suricata chạy
nền bằng unit systemd tạm `suricata-ids-lab.service`), rồi mỗi `--refresh` giây (mặc định 1)
đọc **phần mới** của `eve.json` (kiểu `tail -f`, `EveTailer` trong `src/eve_parser.py`) và in
từng alert:

```text
[web] Dashboard live: http://10.10.10.20:8080/  (lắng nghe 0.0.0.0:8080)
Suricata live đang chạy trên enp0s8. EVE: .../results/live_<giờ>.XXXXXX/eve.json
[10:15:02.331] SID 1000001 | 10.10.10.10 -> 10.10.10.20:80 | IDS LAB exact HTTP URI marker
```

### Dashboard web

Mở URL in ra bằng trình duyệt trên máy trong mạng lab (ví dụ Client:
`http://10.10.10.20:8080/`). Trang tự cập nhật qua Server-Sent Events và không cần Internet:

- trạng thái phiên, interface, thời gian chạy;
- tổng alert, alert trong 10/60 giây qua, số SID đã kích hoạt trên 11 luật, số dòng EVE và
  lỗi parser, số gói Suricata bắt được và tỉ lệ drop (từ sự kiện `stats`, khoảng 8 giây/lần;
  N/A khi chưa có);
- biểu đồ alert mỗi giây trong 5 phút gần nhất;
- bảng theo SID (đủ 11 luật, luật chưa có alert hiện 0), top cặp IP, alert mới nhất.

Khi phiên dừng, trang hiện đường dẫn kết quả và link **Mở báo cáo**. Dashboard và báo cáo
(`/report`) còn mở thêm **5 phút** (`--web-linger`, đổi được; `0` là thoát ngay), bấm `Ctrl+C`
lần nữa để thoát sớm. Sau đó báo cáo vẫn có ở file `results/suite_live_<giờ>/report.html`.
Webserver chỉ đọc và **không có đăng nhập**: chỉ dùng trong mạng lab.

| Nhu cầu | Cách làm |
| --- | --- |
| Server bật firewall | `sudo ufw allow from 10.10.10.0/24 to any port 8080 proto tcp` |
| Chỉ xem trên Server / qua SSH | `--web-host 127.0.0.1`, rồi `ssh -L 8080:127.0.0.1:8080 user@server` |
| Cổng 8080 bận | `--web-port 8081` |
| Không cần web | `--no-web` |
| Lấy dữ liệu bằng script | `GET /api/snapshot` (JSON), `GET /events` (SSE), `GET /report` (sau khi dừng, trong thời gian `--web-linger`) |

Lưu ý: nếu xem dashboard từ Client qua mạng lab, kết nối tới cổng 8080 cũng đi qua cảm biến
(có trong sự kiện `flow`) nhưng không khớp luật nào.

### Dừng phiên và kết quả

Bấm `Ctrl+C` trên Server. `main.py` dừng Suricata, đọc nốt các dòng ghi lúc đóng file, lưu
kết quả vào `results/suite_live_<giờ>/` (không ghi đè; đổi bằng `--out`), in bảng thống kê,
giữ dashboard và `/report` mở thêm `--web-linger` giây (mặc định 300; `Ctrl+C` lần nữa để
thoát ngay), rồi tắt webserver và tắt nginx/bind9 mà chính nó đã bật:

```text
results/suite_live_<giờ>/
├── evidence/        # bản sao thư mục phiên Suricata: eve.json, git-commit.txt, config/, rules/
├── alerts.csv       # mọi alert: timestamp, sid, signature, src/dest ip:port, proto, app_proto
├── metrics.json     # theo SID, cặp IP, timeline theo phút, sự kiện EVE, số liệu engine
├── manifest.json    # iface, giờ bắt đầu/kết thúc, commit, sha256 eve.json, các cờ tin cậy
└── report.html      # báo cáo live (tạo lại: python3 -m src.make_report --live THU_MUC)
```

Live không có SID kỳ vọng nên báo cáo là **thống kê quan sát**, không có PASS/FAIL hay
TP/FP. `manifest.json` có `valid=true` khi: dừng sạch (`stop_ok`), đọc được bản sao
`eve.json` trong `evidence/` (`evidence_complete`), `eve.json` có sự kiện `stats`
(`engine_stats_seen`), không có dòng lỗi (`parser_errors=0`) và số alert đọc tăng dần
khớp số alert đọc lại toàn file (`alert_count_check`); thiếu điều kiện nào thì báo cáo hiện
cảnh báo. Mã thoát `0` khi `valid`, `1` nếu không. Phiên rất ngắn (dưới ~8 giây) có thể
chưa có sự kiện `stats`.

## Gửi traffic thử từ Client

Chạy trên **Client `10.10.10.10`** trong lúc Server đang chạy live. Cách nhanh nhất là
chạy script gửi đủ 11 luật, mỗi luật kích hoạt đúng một lần. Script đã được chép thủ công
sang Client (xem [Chuẩn bị Server và Client](#chuẩn-bị-server-và-client)):

```bash
~/client_test.sh                    # gửi tới 10.10.10.20; hỏi sudo cho nmap -sS
```

Tham số `IP_SERVER` của script không đổi được luật: luật chỉ khớp `10.10.10.10 ->
10.10.10.20` cố định trong `config/suricata.yaml`, gửi tới IP khác sẽ không có alert.

**Thành công** khi dashboard của **một phiên live mới** hiện **Tổng alert = 11**, **SID đã
kích hoạt = 11 / 11** (mỗi SID đúng 1 alert) và cặp IP `10.10.10.10 -> 10.10.10.20  x11`; sau
`Ctrl+C` trên Server, `alerts.csv` có 11 dòng dữ liệu và `manifest.json` có `"valid": true`.

- Số alert **cộng dồn trong cả phiên**: chạy script lần hai trong cùng phiên sẽ thấy 22 alert,
  mỗi SID 2 (nếu đã hết cửa sổ ngưỡng). Muốn kiểm lại con số 11, `Ctrl+C` trên Server và mở
  phiên live mới.
- Thiếu alert ở 1000004/1000106/1000107 khi chạy lại liên tiếp là do cửa sổ ngưỡng
  (10/60/30 giây) chưa hết: chờ khoảng 1 phút.
- Thừa alert thường do trong phiên đã có traffic khác từ Client (lệnh `curl`/`dig` gõ tay,
  `dig` không có `+tries=1` gửi lại tối đa 3 lần khi không có phản hồi) hoặc đã chạy script
  trước đó.

Từng lệnh riêng lẻ (`--noproxy '*'` để `curl` không đi qua proxy), mỗi lệnh tương ứng một ca
dương trong `tests.csv`:

| SID | Luật | Lệnh trên Client | Ca |
| --- | --- | --- | --- |
| 1000001 | URI chính xác `/ids-demo-check` | `curl --noproxy '*' http://10.10.10.20/ids-demo-check` | T01 |
| 1000002 | User-Agent chính xác `IDS-LAB-TEST` | `curl --noproxy '*' -A IDS-LAB-TEST http://10.10.10.20/` | T03 |
| 1000003 | DNS chính xác `alert.ids.test` | `dig @10.10.10.20 alert.ids.test` | T05 |
| 1000004 | ≥10 SYN tới 8000–8019 trong 10 giây | `sudo nmap -sS -Pn -p 8000-8019 10.10.10.20` | T13 |
| 1000101 | User-Agent công cụ quét | `curl --noproxy '*' -A 'sqlmap/1.8.2#stable' 'http://10.10.10.20/index.php?id=1'` | T15 |
| 1000102 | Directory traversal | `curl --noproxy '*' 'http://10.10.10.20/download.php?file=..%2F..%2F..%2Fetc%2Fpasswd'` | T23 |
| 1000103 | SQL injection trong URI | `curl --noproxy '*' 'http://10.10.10.20/products.php?id=1%27%20OR%201=1--'` | T28 |
| 1000104 | XSS trong URI | `curl --noproxy '*' 'http://10.10.10.20/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E'` | T35 |
| 1000105 | Tên DNS dài hơn 60 ký tự | `dig @10.10.10.20 dGhpcy1pcy1hLXZlcnktbG9uZy1leGZpbHRyYXRpb24tc3RyaW5n.ids.test` | T42 |
| 1000106 | ≥10 truy vấn TXT trong 60 giây | `for i in $(seq 10); do dig @10.10.10.20 txt.ids.test TXT +tries=1 +short; done` | T47 |
| 1000107 | ≥5 SYN tới cổng 22 trong 30 giây | `for i in $(seq 5); do nc -z -w1 10.10.10.20 22; done` | T52 |

Ghi chú:

- Marker HTTP/DNS phải **đúng chính xác**: `/ids-demo-check?x=1`, `IDS-LAB-TESTX` hay
  `alert.ids.test.evil` sẽ **không** báo (đó là các ca âm T07–T10).
- Traversal dạng `../` rõ: `curl` tự rút gọn `../`, phải thêm `--path-as-is`:
  `curl --noproxy '*' --path-as-is http://10.10.10.20/static/../../../etc/passwd` (T22).
- Luật có threshold (1000004, 1000106, 1000107) chỉ báo khi đủ số gói trong cửa sổ thời
  gian, và báo **một lần mỗi cửa sổ** theo IP nguồn. Muốn thử lại, chờ hết cửa sổ
  (10/60/30 giây).
- `nmap -sS` cần `sudo`. Nếu cổng bị firewall chặn, nmap/nc gửi lại SYN nên số gói có thể
  nhiều hơn dự kiến; luật vẫn báo.
- Lệnh không sinh alert để so sánh: `curl --noproxy '*' http://10.10.10.20/index.html`,
  `dig @10.10.10.20 www.ids.test`.

## Luật và 56 ca thử

`config/suricata.yaml` nạp `rules/local.rules` gồm **11 luật**, chia hai nhóm. Mọi ca và
chỉ số dùng đúng tập SID đọc từ `rule-files`; thêm/bớt luật thì `--check` và ma trận tự cập
nhật. Suricata chạy luật của commit `HEAD`, nên phải **commit** thay đổi luật trước khi
chạy; `main.py` từ chối chạy offline/live nếu còn thay đổi chưa commit.

| SID | Nhóm | Phát hiện | Ngưỡng / điều kiện |
| --- | --- | --- | --- |
| 1000001 | gốc | `http.uri` đúng `/ids-demo-check` | `bsize:15`, phân biệt hoa/thường |
| 1000002 | gốc | `http.user_agent` đúng `IDS-LAB-TEST` | `bsize:12` |
| 1000003 | gốc | `dns.query` đúng `alert.ids.test` | `bsize:14`, không phân biệt hoa/thường |
| 1000004 | gốc | SYN thuần tới TCP 8000–8019 | ≥10 gói / 10 giây theo nguồn, `type both` |
| 1000101 | mở rộng | User-Agent `sqlmap/`, `nikto/`, `Nmap Scripting Engine` | PCRE, không phân biệt hoa/thường |
| 1000102 | mở rộng | `../` hoặc `..\` trong URI (sau `url_decode`) | trên `http.uri.raw` |
| 1000103 | mở rộng | SQLi: `UNION SELECT`, `' OR n=n`, `SLEEP(`/`BENCHMARK(`, `information_schema` | trên `http.uri.raw` + `url_decode` |
| 1000104 | mở rộng | XSS: `<script`, `on*=`, `javascript:`, `<iframe`/`<svg` | trên `http.uri.raw` + `url_decode` |
| 1000105 | mở rộng | `dns.query` dài hơn 60 ký tự | `bsize:>60` |
| 1000106 | mở rộng | truy vấn DNS TXT (`rrtype 16`) | ≥10 truy vấn / 60 giây theo nguồn |
| 1000107 | mở rộng | SYN thuần tới TCP 22 | ≥5 gói / 30 giây theo nguồn |

Giới hạn: marker không tự chứng minh tấn công; chỉ thấy HTTP bản rõ (HTTPS không giải mã
thì không bắt được); luật URI không bắt mã hoá kép (`%252e`) hay `%uXXXX`; luật SYN đếm gói,
không đếm số cổng duy nhất. **Chưa có kết quả `suricata -T` và traffic thật trên Server lab
được ghi vào repo.**

### Bộ ca trong `tests/tests.csv`

Mỗi luật có ca dương (phải báo) và ca âm sát biên (không được báo). Xem đủ bằng
`./main.py --list`.

| Ca | Luật | Dương (SID kỳ vọng) | Âm (không SID) |
| --- | --- | --- | --- |
| T01–T14 | 1000001–1000004 | T01, T03, T05, T11 (1000001;1000002), T12 (URI lặp 3 lần, vẫn một ca), T13 (20 SYN / 8000–8019) | T02, T04, T06 URI/UA/DNS thường; T07–T10 thêm hậu tố/tiền tố; T14 một SYN |
| T15–T21 | 1000101 | T15 sqlmap, T16 Nikto, T17 Nmap NSE | T18 Chrome, T19 curl, T20 python-requests, T21 chữ sqlmap chỉ trong URI |
| T22–T27 | 1000102 | T22 `../` rõ, T23 `..%2F`, T24 `..%5c` | T25 URI thường, T26 `..` trong tên file, T27 `./` |
| T28–T34 | 1000103 | T28 `' OR 1=1--`, T29 `UNION+SELECT`, T30 `AND SLEEP(5)` | T31 chữ union, T32 chữ select, T33 `o'brien`, T34 chữ sleep không có `(` |
| T35–T41 | 1000104 | T35 `<script>`, T36 `<img onerror=>`, T37 `javascript:` | T38 chữ javascript, T39 scripting, T40 dấu `<`, T41 chữ online |
| T42–T46 | 1000105 | T42 61 ký tự, T43 nhiều nhãn kiểu exfiltration | T44 tên ngắn, T45 đúng 60 ký tự (biên), T46 57 ký tự |
| T47–T51 | 1000106 | T47 10 TXT (đúng ngưỡng), T48 25 TXT | T49 1 TXT, T50 9 TXT, T51 15 truy vấn A |
| T52–T56 | 1000107 | T52 5 SYN (đúng ngưỡng), T53 30 SYN tới 22 | T54 4 SYN, T55 1 SYN, T56 10 SYN tới 2222 |

Tổng: 56 ca, 24 dương và 32 âm.

## Đánh giá kết quả

`tests/tests.csv`: `test_id,description,protocol,target_ip,target_port,input_spec,expected_sids`.
`input_spec` là JSON object trong ô CSV (URI, User-Agent, số lần lặp, query, qtype, số SYN,
cổng, cửa sổ thời gian...), không được `eval` hay ghép thành lệnh shell. Kỳ vọng chốt trước
khi chạy; SID cách nhau bằng `;`, ô rỗng là tập rỗng.

Mỗi ca được xét bằng bằng chứng, không dựa vào mã thoát của lệnh:

| Điều kiện | Cách kiểm tra |
| --- | --- |
| `traffic_valid` | `pcap_check` đọc `input.pcap`, so với `input_spec`: số request HTTP, URI, User-Agent, truy vấn DNS và qtype, đúng số gói SYN, cổng, cửa sổ thời gian |
| `engine_ok` | `run_offline.sh` thoát 0 và `eve.json` có sự kiện `stats` |
| `evidence_complete` | có `input.pcap` không rỗng và đọc được `eve.json` |

- **PASS:** đủ mọi điều kiện, không có dòng EVE lỗi, tập SID quan sát **bằng** tập kỳ vọng.
- **FAIL:** lần chạy hợp lệ nhưng hai tập khác nhau (kể cả có SID ngoài rule-files).
- **INVALID:** thiếu điều kiện hoặc parser có dòng lỗi; **loại khỏi ma trận**. Không có
  alert chưa đủ để kết luận ca âm PASS; lỗi parse/I/O/encoding không biến thành tập rỗng.

Mỗi ca và lượt có một dòng trong `results.csv`
(`run_id,test_id,expected_sids,observed_sids,traffic_valid,status,evidence_dir`) và một
`manifest.json` riêng (trạng thái, SID kỳ vọng/quan sát, kết quả kiểm tra traffic, cờ
engine/bằng chứng, số alert, số lỗi parser, SHA-256 của PCAP).

TP/FP/TN/FN tính theo từng **cặp ca–SID** trên mọi SID trong rule-files (hiện 11):
kỳ vọng có/quan sát có → TP; có/không → FN; không/có → FP; không/không → TN. Kỳ vọng SID A
nhưng thấy SID B là một FN, một FP và ca FAIL. SID ngoài rule-files vẫn gây FAIL nhưng không
vào ma trận. Precision = TP/(TP+FP), Recall = TP/(TP+FN); mẫu số 0 → **N/A** (`null` trong
JSON). Nhiều dòng alert cùng SID trong một ca vẫn tính là một (ví dụ T12). Kết luận chỉ
giới hạn trong dữ liệu lab.

`tests/fixtures/` chỉ chứa **mock để kiểm thử code**; báo cáo tạo từ đó bị gắn nhãn MOCK.

## Tham số `main.py`

| Tham số | Dùng ở | Ý nghĩa |
| --- | --- | --- |
| `--check` / `--list` | - | kiểm tra / liệt kê ca, không chạy mạng |
| `--mode offline\|live` | - | chọn chế độ |
| `--tests T01,T05` | offline | chọn ca (mặc định cả 56) |
| `--runs N` | offline | lặp N lượt, `run_id` riêng `offline_<giờ>_rN` |
| `--pcap-dir DIR` | offline | thư mục PCAP (mặc định `tests/pcaps`) |
| `--iface IFACE` | live | interface Server bắt gói (bắt buộc) |
| `--refresh S` | live | giây giữa các lần đọc `eve.json` và cập nhật dashboard (mặc định 1) |
| `--web-host HOST` | live | địa chỉ dashboard lắng nghe (mặc định `0.0.0.0`) |
| `--web-port PORT` | live | cổng dashboard (mặc định `8080`) |
| `--web-linger S` | live | số giây dashboard và `/report` còn mở sau khi dừng (mặc định 300, `0` thoát ngay) |
| `--no-web` | live | không mở dashboard, chỉ in ra terminal |
| `--out DIR` | offline, live | thư mục kết quả (mặc định `results/suite_<mode>_<giờ>/`, không ghi đè) |
| `--client-ip IP` | offline, live | offline: IP Client để lọc alert; live: đoán IP Server in trong URL dashboard (mặc định `10.10.10.10`) |
| `--no-report` | offline, live | không tạo `report.html` |
| `--no-lab` | live | không tự bật/tắt nginx và bind9 |
| `--keep-lab` | live | tự bật nginx/bind9 nhưng không tắt khi xong |
| `--catalog FILE` | tất cả | dùng `tests.csv` khác (mặc định `tests/tests.csv`) |

`--tests` và `--runs` bị từ chối với `--mode live` vì live không chạy bộ ca.

### nginx và bind9 tự động

Chỉ ở chế độ live. Trước khi chạy, `main.py` kiểm tra hai unit `ids-lab-nginx.service` và
`ids-lab-bind9.service`, và chỉ tắt **đúng unit chính nó đã bật**:

| Tình huống | Hành vi |
| --- | --- |
| Cả hai đang chạy | giữ nguyên, **không** tắt khi xong |
| Chưa chạy | gọi `scripts/start_lab.sh`, xong thì `scripts/stop_lab.sh` tắt cả hai |
| Chỉ một đang chạy | gọi `start_lab.sh` để bật unit còn thiếu, xong chỉ tắt unit đó; unit chạy từ trước để nguyên |
| `start_lab.sh` lỗi | tắt lại unit vừa bật được (ví dụ nginx lên nhưng bind9 lỗi thì tắt nginx), dừng với mã `2` trước khi chạy Suricata |
| Lỗi hoặc `Ctrl+C` khi Suricata đang chạy | vẫn tắt các unit `main.py` đã bật |

`start_lab.sh`/`stop_lab.sh` tự gọi `sudo`, có thể hỏi mật khẩu. `--no-lab` bỏ qua hoàn toàn
(tự quản lý bằng script); `--keep-lab` bật nhưng để chạy sau khi xong. Service nginx và
bind9 mặc định của hệ thống bị tắt khi bật lab và không tự bật lại.

## Lỗi thường gặp

| Thông báo / hiện tượng | Cách xử lý |
| --- | --- |
| `No module named 'src'` | chạy từ thư mục gốc repo, dùng `./main.py` hoặc `python3 -m src.main` |
| `./main.py: Permission denied` | `git pull` (file đã có quyền thực thi) hoặc `chmod +x main.py` |
| `Cần cài Suricata trên Server` | cài Suricata 8.0.3, kiểm tra `suricata -V` |
| `luật/config chưa commit (...)` | `git add rules config/suricata.yaml && git commit`, hoặc `git restore` để bỏ thay đổi; Suricata chỉ chạy luật của `HEAD` |
| `Không bật được nginx/bind9 của lab` | xem thông báo của `start_lab.sh` ngay phía trên (thiếu gói, config lỗi, cổng 80/53 bị chiếm); chạy `scripts/start_lab.sh` riêng để xem chi tiết |
| `Service Suricata mặc định đang chạy` | `sudo systemctl disable --now suricata` |
| `Đang có phiên live` | `./scripts/run_live.sh stop`, rồi chạy lại |
| `Thư mục kết quả đã tồn tại` | đổi `--out` hoặc bỏ tham số này |
| `Không mở được webserver ...:8080` | cổng bị chiếm: `--web-port 8081` hoặc `--no-web` |
| Không mở được dashboard từ Client | kiểm tra firewall Server (`ufw allow ... port 8080`) và `--web-host` không phải `127.0.0.1` |
| Gửi lệnh từ Client nhưng không có alert | Client phải là `10.10.10.10`, gửi tới `10.10.10.20`; `--iface` phải là card mạng lab; với luật threshold, gửi đủ số gói trong cửa sổ |
| Alert hiện trễ trên dashboard | Suricata có thể buffer `eve.json`: kiểm tra `buffer-size` của `eve-log` |
| `Cần đúng một PCAP Tnn_*.pcap` | kiểm tra `--pcap-dir`, mỗi ca đúng một file |
| Ca bị INVALID | xem `r1/Tnn/manifest.json`: `traffic_check`, `engine_stats_seen`, `parser_errors` |
| Live `valid=false` | xem `manifest.json` của phiên: `stop_ok`, `evidence_complete`, `engine_stats_seen`, `parser_errors`, `alert_count_check`; lỗi engine: `sudo journalctl -u suricata-ids-lab.service -b` |

## Script hỗ trợ

`main.py` gọi các script này; có thể chạy riêng. Script chỉ dựng môi trường và chạy
Suricata; chọn ca và đánh giá nằm ở `main.py`.

| Script | Việc làm |
| --- | --- |
| `scripts/update_repo.sh` | `git pull --ff-only origin main` và in commit hiện tại; `check` chỉ kiểm tra clone sạch, đúng `main`, khớp `origin/main` |
| `scripts/start_lab.sh` / `stop_lab.sh [UNIT...]` | bật/tắt nginx và bind9 bằng config trong `config/`; `stop_lab.sh` không tham số tắt cả hai, có tên unit thì chỉ tắt unit đó |
| `scripts/run_offline.sh PCAP...` | chạy một tiến trình Suricata cho từng PCAP, ghi `eve.json` |
| `scripts/run_live.sh start IFACE\|stop\|status` | quản lý phiên Suricata live (unit tạm `suricata-ids-lab.service`) |
| `scripts/client_test.sh [IP_SERVER]` | chép thủ công sang Client rồi chạy **trên Client**: gửi traffic kích hoạt đủ 11 luật, kỳ vọng 11 alert trong một phiên live mới |

`start_lab.sh` không sửa `/etc/nginx` hay `/etc/bind/named.conf`: nginx chạy
`nginx -c config/nginx.conf` (unit `ids-lab-nginx.service`); bind9 chạy
`named -c /etc/bind/ids-lab/named.conf` (unit `ids-lab-bind9.service`), script chép
`config/bind/` vào `/etc/bind/ids-lab/` vì AppArmor của named chỉ cho đọc trong `/etc/bind`.
Script kiểm tra bằng `nginx -t`, `named-checkconf`, `named-checkzone` và tắt service mặc
định đang giữ cổng 80/53.

`run_offline.sh` và `run_live.sh` không tự cập nhật git: chúng lấy `config/suricata.yaml` và
`rules/` từ commit `HEAD` bằng `git archive`, ghi `git-commit.txt`, kiểm tra bằng
`suricata -T --init-errors-fatal` rồi mới chạy engine. Hai script dùng chung một khóa; mỗi
Server có tối đa một phiên live. Thay đổi luật cần được **commit** mới có hiệu lực. Tra lại
commit của một kết quả cũ:

```bash
git show --no-patch "$(cat THU_MUC_LUOT/git-commit.txt)"
```

Chạy live thủ công (không qua `main.py`, không có dashboard):

```bash
./scripts/run_live.sh start TEN_CARD    # bật Suricata nền, in đường dẫn EVE
./scripts/run_live.sh status
./scripts/run_live.sh stop              # SIGINT, đợi engine đóng file, in đường dẫn eve.json
python3 -m src.eve_parser --follow THU_MUC_PHIEN/eve.json   # xem alert mới kiểu tail -f
```

Muốn thu PCAP thật cho offline, mở terminal khác trên Server sau khi `start`:
`sudo tcpdump -i TEN_CARD -Z "$(id -un)" -s 0 -w THU_MUC_PHIEN/input.pcap 'host 10.10.10.10'`,
bấm `Ctrl+C` để đóng PCAP trước khi `stop`.

## Luồng xử lý

```mermaid
flowchart TB
    subgraph Offline
        P[tests/pcaps/Tnn_*.pcap] --> RO[run_offline.sh<br/>1 Suricata / PCAP]
        RO --> E1[eve.json từng ca]
        E1 --> EP1[eve_parser.parse_eve]
        P --> PC[pcap_check<br/>traffic_valid]
        EP1 --> EV[eval_metrics<br/>so với tests.csv]
        PC --> EV
        EV --> R1[results.csv, metrics.json]
        R1 --> MR1[make_report → report.html]
    end
    subgraph Live
        C[Client curl/dig/nmap/nc] --> RL[run_live.sh<br/>Suricata --pcap IFACE]
        RL --> E2[eve.json đang ghi]
        E2 --> T[EveTailer<br/>đọc tăng dần]
        T --> ACC[LiveMetricsAccumulator]
        ACC --> WEB[live_web: dashboard / SSE]
        ACC --> TERM[terminal]
        ACC -->|Ctrl+C| R2[results/suite_live_*:<br/>alerts.csv, metrics.json, report.html]
    end
```

## Cấu trúc thư mục

```text
project-ids-suricata/
├── main.py                 # Lối tắt: ./main.py ... (gọi src/main.py)
├── config/
│   ├── suricata.yaml       # HOME_NET, LAB_CLIENT/LAB_SERVER, rule-files, các loại sự kiện EVE
│   ├── nginx.conf          # nginx độc lập, 10.10.10.20:80
│   └── bind/               # bind9 (10.10.10.20:53): named.conf và zone db.ids.test
├── rules/local.rules       # 11 luật: 4 gốc (1000001–1000004) + 7 mở rộng (1000101–1000107)
├── scripts/                # update_repo, start_lab/stop_lab, run_offline, run_live, client_test, lib/
├── src/
│   ├── main.py             # CLI: đọc tests.csv, chạy offline, gọi live, ghi kết quả
│   ├── live.py             # Live: tail eve.json, in alert, lưu results/suite_live_<giờ>/
│   ├── live_web.py         # Trạng thái live dùng chung + webserver dashboard (SSE, stdlib)
│   ├── web/live.html       # Dashboard live (HTML/JS thuần, không CDN)
│   ├── pcap_check.py       # Kiểm tra PCAP đúng input_spec (căn cứ traffic_valid)
│   ├── eve_parser.py       # Đọc eve.json một lần (parse_eve) hoặc tăng dần (EveTailer)
│   ├── eval_metrics.py     # SID từ rule-files, PASS/FAIL/INVALID, TP/FP/TN/FN, thống kê live
│   └── make_report.py      # report.html offline (results.csv) và live (--live THU_MUC)
├── tests/
│   ├── tests.csv           # 56 ca: giao thức, đích, input_spec, SID kỳ vọng
│   ├── pcaps/              # T01…T56_*.pcap, ALL_tests_combined.pcap, gen_pcaps.py
│   ├── test_eve_parser.py  # Unit test parser, tailer và báo cáo (dữ liệu giả)
│   ├── test_eval_metrics.py # Unit test so sánh SID, chỉ số, accumulator live
│   ├── test_live_web.py    # Test live: dashboard, SSE, lưu kết quả (script giả)
│   ├── test_main_lab.py    # Test bật/tắt nginx/bind9, chặn luật chưa commit (giả lập)
│   └── fixtures/           # Dữ liệu giả để thử code, không phải số liệu lab
└── results/                # Kết quả từng lần chạy; không đưa lên Git
```

`results/`, `.env`, key/token, cấu hình `*.local.*`, log, PCAP ngoài `tests/pcaps/`, file
VM/video lớn bị `.gitignore`. Không đưa thông tin máy thật lên repository public.

## Tham khảo

Tài liệu Suricata 8.0.3 (phiên bản trên Server lab):

- [Tùy chọn dòng lệnh `-c`, `-T`, `--pcap`, `-r`, `-l`](https://docs.suricata.io/en/suricata-8.0.3/command-line-options.html)
- [`default-rule-path` và `rule-files`](https://docs.suricata.io/en/suricata-8.0.3/configuration/suricata-yaml.html#rule-files)
- [EVE JSON](https://docs.suricata.io/en/suricata-8.0.3/output/eve/eve-json-format.html)
- [HTTP keywords](https://docs.suricata.io/en/suricata-8.0.3/rules/http-keywords.html), [DNS keywords](https://docs.suricata.io/en/suricata-8.0.3/rules/dns-keywords.html)
- [Payload / `bsize`](https://docs.suricata.io/en/suricata-8.0.3/rules/payload-keywords.html), [`url_decode` và transforms](https://docs.suricata.io/en/suricata-8.0.3/rules/transforms.html), [threshold](https://docs.suricata.io/en/suricata-8.0.3/rules/thresholding.html)
- [Nmap SYN scan](https://nmap.org/book/man-port-scanning-techniques.html)
