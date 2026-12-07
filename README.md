# IDS Suricata

Lab kiểm thử bộ luật Suricata (HTTP, DNS, SYN) giữa hai máy Client và Server. Công cụ
chính là **`main.py`**: chạy bộ ca thử trong tests.csv bằng PCAP dựng sẵn (offline) hoặc theo dõi
Suricata nhận request thật từ Client (live), rồi đánh giá và xuất báo cáo.

> Trạng thái: có unit test bằng dữ liệu giả. `main.py` **chưa được chạy với Suricata
> thật** và chưa thử trên Server lab; kết quả đầu tiên cần được kiểm tra thủ công.

## Bắt đầu nhanh

Chạy từ thư mục gốc repo, bằng tài khoản thường (không dùng `root`). Cần Python >= 3.10;
không cần cài thư viện Python ngoài.

```bash
scripts/update_repo.sh              # cập nhật code từ GitHub
./main.py --check                   # kiểm tra tests/tests.csv
./main.py --mode offline            # chạy mọi ca trong tests.csv bằng PCAP dựng sẵn
./main.py --mode live --iface eth1  # theo dõi Suricata nhận request từ Client
```

`./main.py` tương đương `python3 -m src.main`. Không chạy `python3 src/main.py` (lỗi
import) và không chạy từ thư mục khác (lỗi `No module named 'src'`).

| | `--mode offline` | `--mode live` |
| --- | --- | --- |
| Mục đích | kiểm tra lab và luật có đúng không | quan sát Suricata nhận request thật |
| Traffic | PCAP dựng sẵn `tests/pcaps/Tnn_*.pcap` | Client tự gõ `curl`, `dig`, `nmap`... |
| Bộ ca T01–T14 (`tests.csv`) | có: so SID kỳ vọng, ra PASS/FAIL/INVALID | không dùng |
| Theo dõi khi chạy | log tiến trình | alert trên terminal + dashboard web `http://IP_Server:8080/` |
| Kết quả | `results/suite_offline_<giờ>/`: `results.csv`, `metrics.json`, `report.html` | `results/suite_live_<giờ>/`: `alerts.csv`, `metrics.json`, `report.html` (thống kê, không PASS/FAIL) |
| Cần Client | không | có |

`main.py` tự quản lý nginx và bind9 của lab ở cả hai chế độ: kiểm tra, **bật** trước khi
chạy và **tắt** khi xong (xem mục "nginx và bind9 tự động"), nên không cần chạy
`start_lab.sh` trước.

## Cách dùng `main.py`

### Xem trước (không cần Suricata, không dùng mạng)

```bash
./main.py --check     # kiểm tra tests/tests.csv: header, SID, IP, cổng, input_spec, SID có trong rule-files, test_id không trùng
./main.py --list      # in các ca: mã, giao thức, SID kỳ vọng, mô tả
```

`--check` chỉ kiểm tra cấu trúc dữ liệu, không kiểm chứng traffic hay luật Suricata.

### Offline: chạy bộ ca bằng PCAP dựng sẵn

```bash
./main.py --mode offline                    # mọi ca, 1 lượt
./main.py --mode offline --runs 3           # 14 ca x 3 lượt = 42 lần thử
./main.py --mode offline --tests T01,T05    # chỉ vài ca
./main.py --mode offline --no-report        # không tạo report.html
```

Cần Suricata trên máy (`suricata -V`). `main.py` làm lần lượt:

1. Kiểm tra và bật nginx, bind9 của lab (bỏ qua nếu đã chạy sẵn).
2. Đọc `tests/tests.csv`, chọn ca theo `--tests`.
3. Tìm đúng một file `tests/pcaps/<Tnn>_*.pcap` cho mỗi ca, rồi gọi
   `scripts/run_offline.sh`. Script chạy một tiến trình Suricata riêng cho từng PCAP
   bằng config và rules lấy từ commit `HEAD`, ghi `eve.json` cho từng ca.
4. Chép bằng chứng từng ca vào `results/suite_offline_<giờ>/r<N>/<Tnn>/`.
5. Với mỗi ca, xét như bảng dưới, rồi tổng hợp `results.csv`, `metrics.json`,
   `manifest.json` và `report.html`.
6. Tắt nginx và bind9 nếu chính `main.py` đã bật chúng.

Một ca được xét bằng bằng chứng, không dựa vào mã thoát của lệnh:

| Điều kiện | Cách kiểm tra |
| --- | --- |
| `traffic_valid` | `pcap_check` đọc `input.pcap`, so với `input_spec`: số request HTTP, URI, User-Agent, truy vấn DNS, đúng số gói SYN, số cổng, cửa sổ thời gian |
| `engine_ok` | `run_offline.sh` thoát 0 và `eve.json` có sự kiện `stats` cuối phiên |
| `evidence_complete` | có `input.pcap` không rỗng và đọc được `eve.json` |

Thiếu một điều kiện, hoặc parser có dòng lỗi → **INVALID** (loại khỏi ma trận).
Đủ điều kiện thì SID quan sát bằng SID kỳ vọng → **PASS**, khác → **FAIL**.

Kết quả trong `results/suite_offline_<giờ>/` (không ghi đè lần trước):

```text
results.csv  metrics.json  manifest.json  report.html    # tổng hợp
r1/T01/{input.pcap,eve.json,manifest.json}                # bằng chứng từng ca và lượt
r1/run_offline.log  r1/git-commit.txt                     # log script và commit đã chạy
```

Mở `report.html` để xem bảng PASS/FAIL/INVALID và precision/recall. Mã thoát: `0` mọi
ca PASS; `1` có ca FAIL hoặc INVALID; `2` lỗi chạy (thiếu công cụ, script thất bại,
tham số sai).

### Live: Client tự gửi request, Server thống kê

Live không dùng bộ ca. `main.py` tự bật nginx và bind9 của lab trước khi chạy và tắt khi
bạn dừng phiên bằng `Ctrl+C`.

```bash
# Server: tìm interface (chữ sau "dev"), rồi bật Suricata và theo dõi alert
ip -4 route get 10.10.10.10
./main.py --mode live --iface TEN_CARD

# Client: tự gửi request bất kỳ
curl --noproxy '*' http://10.10.10.20/ids-demo-check
curl -A IDS-LAB-TEST http://10.10.10.20/
dig @10.10.10.20 alert.ids.test
```

`main.py` mở dashboard web, bật nginx và bind9, gọi `scripts/run_live.sh start` (Suricata
chạy nền bằng systemd, script tự gọi `sudo`), rồi đọc `eve.json` **tăng dần** (kiểu `tail -f`,
`EveTailer` trong `src/eve_parser.py`) mỗi `--refresh` giây và in từng alert mới:

```text
[web] Dashboard live: http://10.10.10.20:8080/  (lắng nghe 0.0.0.0:8080)
[10:15:02.331] SID 1000001 | 10.10.10.10 -> 10.10.10.20:80 | IDS LAB exact HTTP URI marker
```

#### Dashboard web

Mở URL in ra (mặc định cổng `8080`, lắng nghe mọi interface) bằng trình duyệt trên máy
cùng mạng lab. Trang tự cập nhật mỗi `--refresh` giây qua Server-Sent Events, không cần
Internet (không dùng CDN):

- trạng thái phiên, interface, thời gian chạy;
- tổng alert, alert trong 10/60 giây qua, số SID đã kích hoạt trên tổng số luật, số dòng
  EVE và lỗi parser, số gói Suricata bắt được và tỉ lệ drop (từ sự kiện `stats`, khoảng 8
  giây/lần; N/A khi chưa có);
- biểu đồ alert mỗi giây trong 5 phút gần nhất;
- bảng theo SID (đủ mọi luật trong rule-files, luật chưa có alert hiện số 0), top cặp IP,
  danh sách alert mới nhất.

Khi phiên dừng, trang hiện đường dẫn kết quả và link **Mở báo cáo** (`/report`).
Webserver **không có đăng nhập** và chỉ đọc; chỉ dùng trong mạng lab. Nếu Server bật
firewall: `sudo ufw allow from 10.10.10.0/24 to any port 8080 proto tcp`. Chỉ xem trên Server
(hoặc qua `ssh -L 8080:127.0.0.1:8080`): `--web-host 127.0.0.1`. Không cần web: `--no-web`.
API: `/api/snapshot` (JSON), `/events` (SSE).

#### Dừng phiên và kết quả

Bấm `Ctrl+C` trên Server. `main.py` dừng Suricata, đọc nốt các dòng Suricata ghi lúc đóng
file, in bảng thống kê, rồi lưu kết quả vào `results/suite_live_<giờ>/` (giống offline,
không ghi đè; đổi bằng `--out`):

```text
results/suite_live_<giờ>/
├── evidence/        # bản sao thư mục phiên Suricata: eve.json, git-commit.txt, config/, rules/
├── alerts.csv       # mọi alert: timestamp, sid, signature, src/dest ip:port, proto, app_proto
├── metrics.json     # thống kê cuối: theo SID, cặp IP, timeline theo phút, sự kiện EVE, engine
├── manifest.json    # iface, giờ bắt đầu/kết thúc, commit, sha256 eve.json, các cờ tin cậy
└── report.html      # báo cáo live (tạo lại: python3 -m src.make_report --live THU_MUC)
```

Live không có SID kỳ vọng nên báo cáo là **thống kê quan sát**, không có PASS/FAIL hay
TP/FP. `manifest.json` có `valid=true` khi: dừng sạch (`stop_ok`), `eve.json` có sự kiện
`stats` (`engine_stats_seen`), không có dòng lỗi (`parser_errors=0`) và số alert đọc tăng
dần khớp số alert đọc lại toàn file (`alert_count_check`); thiếu điều kiện nào thì báo cáo
hiện cảnh báo. Mã thoát `0` khi `valid`, `1` nếu không. Trong lúc chạy, `live_summary.json`
cạnh `eve.json` cũng được cập nhật liên tục.

### nginx và bind9 tự động

Trước khi chạy offline hoặc live, `main.py` kiểm tra hai unit `ids-lab-nginx.service` và
`ids-lab-bind9.service`:

| Tình huống | Hành vi |
| --- | --- |
| Cả hai đang chạy | giữ nguyên, **không** tắt khi xong |
| Chưa chạy | gọi `scripts/start_lab.sh` (dùng config trong `config/`), xong thì gọi `scripts/stop_lab.sh` |
| `start_lab.sh` lỗi | dừng với mã `2` trước khi chạy Suricata |
| Lỗi hoặc `Ctrl+C` giữa chừng | vẫn tắt nếu `main.py` là bên đã bật |

`start_lab.sh` và `stop_lab.sh` tự gọi `sudo`, có thể hỏi mật khẩu. `--no-lab` bỏ qua hoàn
toàn việc này (tự quản lý bằng script); `--keep-lab` vẫn bật nhưng để nginx và bind9 chạy
sau khi xong. Service nginx và bind9 mặc định bị tắt khi bật lab và không tự bật lại.

### Tham số

| Tham số | Dùng ở | Ý nghĩa |
| --- | --- | --- |
| `--check` / `--list` | - | kiểm tra / liệt kê danh mục, không chạy mạng |
| `--mode offline\|live` | - | chọn chế độ chạy |
| `--tests T01,T05` | offline | chọn ca (mặc định cả 14) |
| `--runs N` | offline | lặp N lượt, mỗi lượt có `run_id` riêng `offline_<giờ>_rN` |
| `--out DIR` | offline, live | thư mục kết quả (mặc định `results/suite_<mode>_<giờ>/`, không ghi đè) |
| `--pcap-dir DIR` | offline | thư mục PCAP (mặc định `tests/pcaps`) |
| `--client-ip IP` | offline, live | offline: IP Client để lọc alert; live: dùng để đoán IP Server in trong URL dashboard (mặc định `10.10.10.10`) |
| `--no-report` | offline, live | không tạo `report.html` |
| `--iface IFACE` | live | interface Server bắt gói (bắt buộc) |
| `--refresh S` | live | giây giữa các lần đọc `eve.json` và cập nhật dashboard (mặc định 1) |
| `--web-host HOST` | live | địa chỉ webserver lắng nghe (mặc định `0.0.0.0`) |
| `--web-port PORT` | live | cổng dashboard (mặc định `8080`) |
| `--no-web` | live | không mở dashboard, chỉ in ra terminal |
| `--no-lab` | offline, live | không tự bật/tắt nginx và bind9 |
| `--keep-lab` | offline, live | tự bật nginx/bind9 nhưng không tắt khi xong |
| `--catalog FILE` | tất cả | dùng `tests.csv` khác (mặc định `tests/tests.csv`) |

`--tests` và `--runs` với `--mode live` bị từ chối vì live không chạy bộ ca.

### Lỗi thường gặp

| Thông báo | Cách xử lý |
| --- | --- |
| `No module named 'src'` | chạy từ thư mục gốc repo, dùng `./main.py` hoặc `python3 -m src.main` |
| `Cần cài Suricata trên Server` | cài Suricata 8.0.3 và kiểm tra `suricata -V` |
| `Không bật được nginx/bind9 của lab` | xem thông báo của `start_lab.sh` ngay phía trên (thiếu gói, config lỗi, cổng 80/53 bị chiếm); chạy `scripts/start_lab.sh` riêng để xem chi tiết |
| `Service Suricata mặc định đang chạy` | `sudo systemctl disable --now suricata` |
| `Đang có phiên live` | `./scripts/run_live.sh stop`, rồi chạy lại |
| `Thư mục kết quả đã tồn tại` | đổi `--out` hoặc bỏ tham số này |
| `Không mở được webserver ...:8080` | cổng đang bị chiếm: dùng `--web-port 8081` hoặc `--no-web` |
| Không mở được dashboard từ máy khác | kiểm tra firewall Server (`ufw allow ... port 8080`) và `--web-host` không phải `127.0.0.1` |
| Alert hiện trễ trên dashboard | Suricata có thể đang buffer eve.json: kiểm tra `buffer-size` của `eve-log` |
| `Cần đúng một PCAP Tnn_*.pcap` | kiểm tra `--pcap-dir`, mỗi ca đúng một file |
| ca bị INVALID | xem `r1/Tnn/manifest.json`: `traffic_check`, `engine_stats_seen`, `parser_errors` |

## Chuẩn bị lab

Server lab dùng **Suricata 8.0.3 RELEASE**. Hai máy Ubuntu Server 24.04 LTS (VirtualBox),
mỗi máy có một adapter NAT (cài gói, kéo repo) và một adapter Internal Network `ids-lab`
để thử. Gán IP lab cho adapter Internal Network, để default gateway ở adapter NAT.

| Máy | IP lab | Vai trò |
| --- | --- | --- |
| Client | `10.10.10.10/24` | Gửi lưu lượng thử |
| Server | `10.10.10.20/24` | Chạy nginx, bind9 và Suricata, lưu PCAP và EVE |

**Server**: cài gói và dừng service Suricata mặc định để mỗi lượt dùng tiến trình riêng.
Nếu chưa có Suricata, xem [hướng dẫn cài của OISF](https://docs.suricata.io/en/suricata-8.0.3/install/ubuntu.html).

```bash
sudo apt update
sudo apt install -y git nginx bind9 python3 tcpdump
suricata -V
sudo systemctl disable --now suricata
git clone https://github.com/snam05/project-ids-suricata.git
cd project-ids-suricata && git switch main
```

**Client**: cài `curl` và `dnsutils` (có `dig`); cho phép truy cập TCP/80 và UDP/53 của
Server (và TCP 8000–8019 nếu thử SYN) qua mạng lab.

### Script hỗ trợ

`main.py` gọi các script này; bạn cũng có thể chạy riêng. Script chỉ dựng môi trường và
chạy Suricata, việc chọn ca và đánh giá nằm ở `main.py`.

| Script | Việc làm |
| --- | --- |
| `scripts/update_repo.sh` | `git pull --ff-only origin main` và in commit hiện tại; `check` chỉ kiểm tra clone sạch, đúng `main`, khớp `origin/main` |
| `scripts/start_lab.sh` / `stop_lab.sh` | bật/tắt nginx và bind9 bằng config trong `config/` (tự gọi `sudo`) |
| `scripts/run_offline.sh PCAP...` | chạy Suricata đọc từng PCAP, ghi `eve.json` |
| `scripts/run_live.sh start IFACE\|stop\|status` | quản lý phiên Suricata live bằng unit tạm `suricata-ids-lab.service` |

`start_lab.sh` không sửa `/etc/nginx` hay `/etc/bind/named.conf`: nginx chạy
`nginx -c config/nginx.conf` (unit `ids-lab-nginx.service`); bind9 chạy
`named -c /etc/bind/ids-lab/named.conf` (unit `ids-lab-bind9.service`), script chép
`config/bind/` vào `/etc/bind/ids-lab/` vì AppArmor của named chỉ cho đọc trong
`/etc/bind`. Script kiểm tra bằng `nginx -t`, `named-checkconf`, `named-checkzone` và tắt
service mặc định đang giữ cổng 80/53.

`run_offline.sh` và `run_live.sh` không tự cập nhật git; chúng lấy `config/suricata.yaml`
và `rules/` từ commit `HEAD` bằng `git archive`, ghi `git-commit.txt`, kiểm tra bằng
`suricata -T --init-errors-fatal` rồi mới chạy engine. Hai script dùng chung một khóa
checkout, mỗi Server có tối đa một phiên live. Tra lại commit của một kết quả cũ:

```bash
git show --no-patch "$(cat THU_MUC_LUOT/git-commit.txt)"
```

Nếu lab đổi IP, đồng bộ `HOME_NET`, `LAB_CLIENT`, `LAB_SERVER` trong
`config/suricata.yaml`, địa chỉ nghe trong `config/` và `target_ip` trong
`tests/tests.csv` trước khi đưa lên `main`.

### Chạy live thủ công bằng script (không qua `main.py`)

```bash
./scripts/run_live.sh start TEN_CARD    # bật Suricata nền, in đường dẫn EVE
./scripts/run_live.sh status
./scripts/run_live.sh stop              # SIGINT, đợi engine đóng file, in đường dẫn eve.json
```

Muốn thu PCAP cho offline, mở terminal khác trên Server sau khi `start` và chạy
`sudo tcpdump -i TEN_CARD -Z "$(id -un)" -s 0 -w THU_MUC_PHIEN/input.pcap 'host 10.10.10.10 and tcp port 80'`,
bấm `Ctrl+C` để đóng PCAP trước khi `stop`. Xem lỗi bằng
`sudo journalctl -u suricata-ids-lab.service -b`.

## Luồng xử lý (offline)

```mermaid
stateDiagram-v2
    direction TB
    [*] --> Suricata: Luồng gói tin đi vào

    state "Suricata phân tích gói tin" as Suricata
    note right of Suricata
        suricata.yaml: cấu hình
        local.rules: luật phát hiện
    end note

    Suricata --> Log: Ghi sự kiện và cảnh báo
    state "eve.json — nhật ký gốc" as Log

    Log --> Parser
    state "eve_parser.py" as Parser

    Parser --> Evaluate: Trích SID, IP, thời gian
    state "eval_metrics.py" as Evaluate
    note right of Evaluate
        Đọc tests/tests.csv
        So sánh cảnh báo thực tế với kỳ vọng
    end note

    Evaluate --> Results: PASS / FAIL / INVALID và chỉ số
    state "results.csv — bảng kết quả" as Results

    Results --> Report
    state "make_report.py" as Report
    Report --> [*]: Xuất report.html
```

`main.py` điều phối: đọc danh mục, chạy script, gọi `pcap_check`, `eve_parser`,
`eval_metrics` và `make_report`.

## Luật và 14 ca thử

Luật mẫu trong `rules/local.rules`: URI chính xác `/ids-demo-check` → **1000001**;
User-Agent chính xác `IDS-LAB-TEST` → **1000002**; DNS chính xác `alert.ids.test`
(không phân biệt hoa/thường) → **1000003**; ≥10 SYN khớp trong 10 giây theo nguồn,
threshold `both`, dải 8000–8019 → **1000004**. Các marker không tự chứng minh tấn công;
HTTP bản rõ có giới hạn với HTTPS không giải mã; luật SYN không đếm cổng duy nhất.
**Phải kiểm tra `suricata -T` và traffic thật; chưa xác nhận luật đã chạy.**

| Ca | Input | Expected SID |
| --- | --- | --- |
| T01 | URI /ids-demo-check | 1000001 |
| T02 | URI /index.html | Rỗng |
| T03 | User-Agent IDS-LAB-TEST, URI thường | 1000002 |
| T04 | User-Agent Mozilla/5.0, URI thường | Rỗng |
| T05 | DNS alert.ids.test | 1000003 |
| T06 | DNS normal.ids.test | Rỗng |
| T07 | URI /ids-demo-check-safe | Rỗng |
| T08 | User-Agent IDS-LAB-TESTX | Rỗng |
| T09 | DNS alert.ids.test.evil | Rỗng |
| T10 | DNS notalert.ids.test | Rỗng |
| T11 | URI và User-Agent cùng khớp | 1000001;1000002 |
| T12 | URI khớp lặp đúng 3 lần | 1000001, vẫn chỉ một ca |
| T13 | SYN 20 cổng 8000–8019 trong 10 giây | 1000004 |
| T14 | Một SYN tới 8000, không retry | Rỗng |

Offline: **14 ca × 3 lượt = 42 lần thử**, engine mới cho mỗi ca và lượt để đặt lại trạng
thái; không đưa cả thư mục PCAP vào một engine rồi coi các ca độc lập. Bộ PCAP chuẩn
`tests/pcaps/` do `tests/pcaps/gen_pcaps.py` sinh từ `tests.csv`.

## Dữ liệu và đánh giá

`tests/tests.csv`: `test_id,description,protocol,target_ip,target_port,input_spec,expected_sids`.
`input_spec` là JSON object trong ô CSV, không được `eval` hoặc ghép thành lệnh shell.
Kỳ vọng chốt trước khi chạy; SID cách nhau bằng `;`, ô rỗng nghĩa là tập rỗng.

Mỗi ca và lượt có một dòng trong `results.csv`:

```text
run_id,test_id,expected_sids,observed_sids,traffic_valid,status,evidence_dir
```

`traffic_valid` ghi `true`/`false`; không trùng cặp `run_id`/`test_id`. `manifest.json`
của từng ca ghi mode, run, ca, trạng thái, SID kỳ vọng và quan sát, kết quả kiểm tra
traffic, cờ engine/bằng chứng, số alert, số lỗi parser và SHA-256 của PCAP.

- **PASS:** traffic, engine, log và bằng chứng hợp lệ; hai tập SID bằng nhau.
- **FAIL:** lần chạy hợp lệ nhưng tập SID khác nhau, kể cả có SID ngoài nhóm.
- **INVALID:** traffic/engine lỗi, log hỏng hoặc thiếu bằng chứng; loại khỏi ma trận.

Không có alert chưa đủ kết luận ca âm PASS. Lỗi parse, I/O hoặc encoding không được biến
thành tập alert rỗng.

TP/FP/TN/FN tính theo từng **cặp ca–SID** trong 4 SID. Expected có/observed có → TP;
có/không → FN; không/có → FP; không/không → TN. Expected SID 1 nhưng thấy SID 2 là một
FN, một FP và ca FAIL. SID ngoài nhóm vẫn gây FAIL, không thêm vào ma trận.
Precision = TP/(TP+FP), Recall = TP/(TP+FN); mẫu số 0 → **N/A** (`null` trong JSON).
Không đếm số alert thành số ca. Kết luận giới hạn trong dữ liệu lab.

`tests/fixtures/` chỉ chứa **mock để kiểm thử code**, không dùng làm số liệu thật.
`results/`, `.env` thật, key/token, cấu hình `*.local.*`, log, VM/video lớn bị ignore.
Không đưa thông tin VPS thật lên repository public.

## Cấu trúc thư mục

```text
project-ids-suricata/
├── main.py                 # Lối tắt: ./main.py ... (gọi src/main.py)
├── config/
│   ├── suricata.yaml       # Cấu hình chính: IP, bộ luật, các loại sự kiện EVE
│   ├── nginx.conf          # nginx độc lập, cổng 80, dùng bởi start_lab.sh
│   └── bind/               # bind9 (cổng 53): named.conf và zone db.ids.test
├── rules/local.rules       # Bốn luật mẫu: URI, User-Agent, DNS, SYN dồn dập
├── scripts/                # update_repo, start_lab/stop_lab, run_offline, run_live, lib/
├── src/
│   ├── main.py             # Điều phối offline, đánh giá, ghi kết quả và báo cáo
│   ├── live.py             # Chế độ live: tail eve.json, in alert, lưu results/suite_live_<giờ>/
│   ├── live_web.py         # Trạng thái live dùng chung + webserver dashboard (SSE, stdlib)
│   ├── web/live.html       # Dashboard live (HTML/JS thuần, không CDN)
│   ├── pcap_check.py       # Kiểm tra PCAP đúng input_spec (căn cứ traffic_valid)
│   ├── eve_parser.py       # Đọc eve.json (một lần hoặc tăng dần EveTailer), báo lỗi từng dòng
│   ├── eval_metrics.py     # PASS/FAIL/INVALID, TP/FP/TN/FN; LiveMetricsAccumulator cho live
│   └── make_report.py      # report.html offline (results.csv) và live (--live THU_MUC)
├── tests/
│   ├── tests.csv           # 14 ca: giao thức, đích, input_spec, SID kỳ vọng
│   ├── test_eve_parser.py  # Unit test parser và báo cáo bằng dữ liệu giả
│   ├── test_eval_metrics.py # Unit test so sánh SID và chỉ số
│   ├── test_live_web.py    # Unit/e2e test live: dashboard, SSE, lưu kết quả (script giả)
│   ├── fixtures/           # Dữ liệu giả để thử code, không phải số liệu lab
│   └── pcaps/              # T01…T14_*.pcap, ALL_tests_combined.pcap, gen_pcaps.py
└── results/                # Kết quả từng lần chạy; không đưa Git
```

Chạy unit test (không cần Suricata): `python3 -m unittest discover -s tests -v`.

## Tham khảo chính thức

Tài liệu theo phiên bản đang dùng trên Server lab, Suricata 8.0.3:

- [Tùy chọn `-c`, `-T`, `--pcap`, `-r`, `-l`](https://docs.suricata.io/en/suricata-8.0.3/command-line-options.html)
- [Cấu hình `default-rule-path` và `rule-files`](https://docs.suricata.io/en/suricata-8.0.3/configuration/suricata-yaml.html#rule-files)
- [EVE JSON](https://docs.suricata.io/en/suricata-8.0.3/output/eve/eve-json-format.html)
- [HTTP](https://docs.suricata.io/en/suricata-8.0.3/rules/http-keywords.html), [DNS](https://docs.suricata.io/en/suricata-8.0.3/rules/dns-keywords.html)
- [Payload/bsize](https://docs.suricata.io/en/suricata-8.0.3/rules/payload-keywords.html), [threshold](https://docs.suricata.io/en/suricata-8.0.3/rules/thresholding.html)
- [Nmap SYN scan](https://nmap.org/book/man-port-scanning-techniques.html)
