# IDS Suricata

Đã có hai script chạy Suricata live/offline, 4 luật mẫu, 14 ca thử, parser EVE,
logic đánh giá, runner `src.main`, bộ kiểm tra PCAP và báo cáo HTML, có unit test
bằng mock. Runner **chưa được chạy với Suricata thật**; phần live chưa thử trên lab.

## Luồng xử lý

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

Suricata là công cụ phân tích mạng; Python xử lý log sau khi engine ghi xong.
YAML và rules là cấu hình. `main.py` điều phối lần chạy, đọc danh mục và
truyền kỳ vọng/ngữ cảnh cho evaluator; `metrics.json` lưu bảng chỉ số đi kèm kết quả.
Sơ đồ mô tả luồng mục tiêu; phần live chưa được thử trên Server lab.

## Cấu trúc tối giản

```text
project-ids-suricata/
├── README.md               # Hướng dẫn mục tiêu, luồng xử lý, cách kiểm tra và dữ liệu của dự án
├── config/                 # Cấu hình mẫu cho Suricata và các dịch vụ nhận lưu lượng kiểm thử
│   ├── suricata.yaml       # Cấu hình chính của lab: IP, bộ luật và các loại sự kiện EVE
│   ├── nginx.conf          # Cấu hình web HTTP cổng 80 để nhận yêu cầu thử URI và User-Agent
│   └── bind/               # Cấu hình bind9 (cổng 53): named.conf và zone db.ids.test
├── rules/local.rules       # Bốn luật mẫu phát hiện marker URI, User-Agent, DNS và SYN dồn dập
├── main.py                 # Lối tắt: ./main.py --mode offline (gọi src/main.py)
├── scripts/run_live.sh     # Quản lý phiên Suricata live bằng systemd
├── scripts/run_offline.sh  # Chạy Suricata đọc từng PCAP và xuất EVE
├── scripts/lib/            # Khóa checkout, chuẩn bị lượt chạy và kiểm tra cấu hình chung
├── src/                    # Mã Python đọc danh mục, xử lý log, đánh giá và tạo báo cáo
│   ├── __init__.py         # Đánh dấu src là package Python để các module import và chạy cùng nhau
│   ├── main.py             # Điều phối bộ ca thử: chạy live/offline, đánh giá, ghi kết quả và báo cáo
│   ├── pcap_check.py       # Đọc PCAP và kiểm tra traffic có đúng input_spec không (căn cứ traffic_valid)
│   ├── eve_parser.py       # Đọc eve.json, trích SID/IP/thời gian, giữ danh sách alert và báo lỗi từng dòng
│   ├── eval_metrics.py     # So sánh tập SID, xác định PASS/FAIL/INVALID và tính TP/FP/TN/FN, precision/recall
│   └── make_report.py      # Đọc bảng kết quả và chỉ số đã đánh giá để tạo report.html
├── tests/                  # Danh mục ca thử, dữ liệu đầu vào và kiểm thử logic Python
│   ├── tests.csv           # Mô tả 14 ca: giao thức, IP/cổng đích, tham số tạo traffic và SID kỳ vọng
│   ├── test_eve_parser.py  # Kiểm tra đọc alert, gộp SID trùng và báo lỗi log bằng dữ liệu giả
│   ├── test_eval_metrics.py # Kiểm tra so sánh SID, loại INVALID và tính đúng các chỉ số đánh giá
│   ├── fixtures/           # mock_eve.json và mock_results.csv: dữ liệu giả thử code, không phải số liệu lab
│   └── pcaps/              # T01…T14_*.pcap và gen_pcaps.py: bộ đầu vào chuẩn để chạy offline
└── results/                # Lưu PCAP/EVE/manifest và CSV/JSON/HTML theo từng lần chạy; không đưa Git
```

Hướng dẫn chung nằm trong README này. Báo cáo, slide và video bổ sung khi có
sản phẩm thật; không tạo sẵn file giả. `.gitignore` và `.gitattributes` giữ quy tắc
bảo vệ dữ liệu và xuống dòng; `.gitkeep` chỉ giữ hai thư mục chưa có dữ liệu.

## Kiểm tra bộ khung

Từ thư mục gốc, cần Python >=3.10 và Bash; không cần cài thư viện Python ngoài:

```bash
python3 -m src.main --check
python3 -m src.main --list
python3 -m unittest discover -s tests -v
```

`--check` kiểm tra hợp đồng CSV, không kiểm chứng traffic hay luật Suricata.
Chạy bộ ca thử thật bằng `python3 -m src.main --mode offline|live`; xem mục
"6. Chạy bộ ca thử bằng `src.main`".

## Triển khai lab

Server lab hiện dùng **Suricata 8.0.3 RELEASE**. Mỗi lượt dùng bản sao
`config/suricata.yaml` và `rules/` lấy từ commit `HEAD` hiện tại. Bản sao và mã
commit (`git-commit.txt`) nằm trong thư mục kết quả của lượt đó.

Tên thư mục kết quả dùng giờ Việt Nam (UTC+7), có hậu tố `+0700` trong phần
thời gian. Ví dụ `results/live_20261113T171500+0700.A1b2C3/` là phiên tạo lúc
17:15 ngày 13/11/2026. Thư mục offline dùng cùng định dạng với tiền tố `offline_`.

### 1. Chuẩn bị hai máy

| Máy | IP lab | Vai trò |
| --- | --- | --- |
| Client | `10.10.10.10/24` | Gửi lưu lượng thử |
| Server | `10.10.10.20/24` | Chạy nginx, bind9 và Suricata, lưu PCAP và EVE |

Trên hai VM Ubuntu Server 24.04 LTS trong VirtualBox, dùng một adapter NAT để
cài gói và kéo repo, cùng một adapter Internal Network tên `ids-lab` để thử.
Gán IP ở bảng trên cho adapter Internal Network và để default gateway trên
adapter NAT.

Trên **Server**, cài các gói phụ trợ, kiểm tra phiên bản Suricata và dừng service
mặc định để mỗi lượt thử dùng một tiến trình riêng. Nếu VM mới chưa có Suricata,
xem [hướng dẫn cài trên Ubuntu của OISF](https://docs.suricata.io/en/suricata-8.0.3/install/ubuntu.html)
và kiểm tra phiên bản thực tế trước khi thu số liệu.

```bash
sudo apt update
sudo apt install -y git nginx bind9 python3 tcpdump
suricata -V
sudo systemctl disable --now suricata
```

Trên **Client**, cần `python3` (có sẵn trên Ubuntu) để `src.main` sinh traffic qua SSH. Cho phép Client truy
cập TCP/80 của Server qua mạng lab. Khi mở rộng sang ca DNS hoặc SYN, cấu hình
firewall riêng cho các cổng tương ứng trong danh mục ca thử.

### 2. Clone repo trên Server

Clone bằng tài khoản thường. Dùng một bản clone triển khai sạch trên nhánh `main`
để có thể cập nhật trực tiếp từ `origin/main`. Nếu đã clone, vào thư mục có sẵn.

```bash
git clone https://github.com/snam05/project-ids-suricata.git
cd project-ids-suricata
git switch main
git pull --ff-only origin main
```

Cập nhật và kiểm tra phiên bản commit dùng script riêng, chạy trước khi thử:

```bash
scripts/update_repo.sh          # git pull --ff-only origin main, in commit hiện tại
scripts/update_repo.sh check    # chỉ kiểm tra clone sạch, đúng main, khớp origin/main
```

Dòng in ra gồm mã đầy đủ, thời điểm commit, tác giả và tiêu đề commit. Ví dụ:

```text
[commit] 0123456789abcdef0123456789abcdef01234567 | 2026-11-13T17:00:00+07:00 | Lan Nguyen | Update lab rules
```

Dịch vụ nền và Suricata được tách riêng:

- `scripts/start_lab.sh` / `scripts/stop_lab.sh` bật/tắt `nginx` và `bind9` bằng
  config trong `config/`, không dùng config mặc định.
- Suricata chạy riêng bằng `scripts/run_offline.sh` hoặc `scripts/run_live.sh`.
  Hai lệnh này không tự cập nhật git; chúng dùng commit `HEAD` hiện tại của bản
  clone. Mỗi lần chạy:

1. Lấy khóa của bản clone. Nếu một lượt khác đang chuẩn bị đầu vào, lệnh đợi.
2. Lưu mã commit `HEAD`, sao chép config và rules từ commit đó vào thư mục lượt,
   rồi sao chép các PCAP đầu vào nếu chạy offline. Sau đó nhả khóa.
3. Kiểm tra config và rules của lượt bằng `suricata -T --init-errors-fatal`.
   Khi kiểm tra thành công, mở phiên live hoặc xử lý lần lượt từng PCAP.

Nếu cần tra lại thông tin từ kết quả cũ, chạy lệnh sau từ bản clone. Thay
`THU_MUC_LUOT` bằng đường dẫn thư mục phiên live hoặc lượt offline đã in ra:

```bash
git show --no-patch "$(cat THU_MUC_LUOT/git-commit.txt)"
```

Live và offline có thể chạy song song theo thứ tự bất kỳ sau khi nhả khóa.
Dùng cùng bản clone để các lệnh chia sẻ khóa. Mỗi Server có tối đa một phiên
live. Nếu cập nhật hoặc kiểm tra thất bại, script báo lỗi trước khi chạy engine
cho lượt thử. Đưa thay đổi của nhóm lên `main` để Server nhận chúng. Nếu lab đổi
IP, đồng bộ `HOME_NET`, `LAB_CLIENT`, `LAB_SERVER` trong `config/suricata.yaml`,
địa chỉ nghe của dịch vụ trong `config/` và
`target_ip` trong `tests/tests.csv` trước khi đưa thay đổi lên `main`.

### 3. Bật nginx và bind9 bằng config của dự án

```bash
scripts/start_lab.sh   # kiểm tra config, chạy nginx và named từ config của repo
scripts/stop_lab.sh
```

Script tự gọi `sudo`. Nó không sửa `/etc/nginx` hay `/etc/bind/named.conf`:

- nginx chạy `nginx -c config/nginx.conf` thành unit tạm `ids-lab-nginx.service`.
- bind9 chạy `named -c /etc/bind/ids-lab/named.conf` thành unit tạm
  `ids-lab-bind9.service`. Script chép `config/bind/` vào `/etc/bind/ids-lab/`
  vì AppArmor của named chỉ cho đọc config trong `/etc/bind`.
- Trước khi chạy, script kiểm tra bằng `nginx -t`, `named-checkconf`,
  `named-checkzone`. Nếu service mặc định `nginx` hoặc `bind9` đang chạy, script
  tắt chúng để nhả cổng 80 và 53.

### 4. Chạy live

Trên **Server**, xác định interface ở sau `dev` trong kết quả `ip route get`.
Nếu thử HTTP hoặc DNS, bật nginx và bind9 theo mục 3 trước khi gửi request.

```bash
ip -4 route get 10.10.10.10
```

Thay `TEN_CARD` bằng interface vừa xác định:

```bash
./scripts/run_live.sh start TEN_CARD
./scripts/run_live.sh status
```

`start` chạy một tiến trình nền bằng unit tạm `suricata-ids-lab.service` và chờ
engine sẵn sàng. Tiến trình tiếp tục khi đóng SSH. Script tự gọi `sudo` để điều
khiển systemd. Nếu phiên đang chạy, dùng `stop` trước khi bắt đầu phiên mới.
`status` hiển thị trạng thái phiên và đường dẫn EVE. `status` và `stop` dùng
phiên hiện tại, vì vậy hai lệnh này không kéo repo.

Nếu muốn thu PCAP của T01 để chạy offline, mở terminal thứ hai trên Server
sau khi `start` báo thành công. Dùng cùng interface và thư mục phiên đã in ra:

```bash
iface=TEN_CARD
case_dir=/duong/dan/toi/thu_muc_phien_live
sudo tcpdump -i "$iface" -Z "$(id -un)" -s 0 -w "$case_dir/input.pcap" \
  'host 10.10.10.10 and tcp port 80'
```

Để thử T01, gửi yêu cầu từ **Client** sau khi Suricata sẵn sàng và tcpdump
đã bắt đầu nghe nếu dùng bước thu PCAP:

```bash
curl --noproxy '*' --http1.1 --fail --show-error --max-time 10 http://10.10.10.20/ids-demo-check
```

Nếu đang chạy tcpdump, bấm `Ctrl+C` trong terminal đó để đóng PCAP. Sau đó
kết thúc phiên trên **Server**:

```bash
./scripts/run_live.sh stop
```

`stop` gửi `SIGINT`, chờ engine đóng file và in đường dẫn `eve.json`. File
được giữ tại `results/live_<thời_gian>.<hậu_tố>/eve.json`. Với T01, kiểm tra
`alert.signature_id` có giá trị `1000001`. Lần `start` sau tạo tiến trình và
thư mục mới. Xem lỗi bằng `sudo journalctl -u suricata-ids-lab.service -b`.

### 5. Đọc lại PCAP offline

Truyền một hoặc nhiều file PCAP đã có. Ví dụ, dùng file vừa bắt trong phiên live
hoặc các file đã đưa vào `tests/pcaps/`.

```bash
./scripts/run_offline.sh /duong/dan/toi/input.pcap
./scripts/run_offline.sh tests/pcaps/T01.pcap tests/pcaps/T02.pcap
```

Mỗi lần gọi script tạo một lượt `results/offline_<thời_gian>.<hậu_tố>/`. Script
sao chép PCAP thành `001/input.pcap`, `002/input.pcap` theo thứ tự đối số. Mỗi
PCAP có một tiến trình Suricata riêng, ghi `eve.json` cạnh bản sao đó. Truyền
PCAP đã ghi xong để bản sao chứa đầy đủ dữ liệu. Muốn chạy cả 14 ca và có báo
cáo, dùng `src.main` ở mục sau.

### 6. Chạy bộ ca thử bằng `src.main`

`src.main` gọi `run_offline.sh` hoặc `run_live.sh`, đọc EVE, đánh giá PASS/FAIL/INVALID
và tạo `results.csv`, `metrics.json`, `manifest.json`, `report.html`. Trước khi chạy,
cập nhật code bằng `scripts/update_repo.sh`. Chạy từ thư mục gốc repo bằng tài khoản thường.

Có thể gõ ngắn: `./main.py` thay cho `python3 -m src.main` (cùng tham số).

**Xem trước (không chạy mạng):**

```bash
python3 -m src.main --check            # kiểm tra tests/tests.csv
python3 -m src.main --list             # liệt kê 14 ca
```

**Offline** (cần Suricata; dùng `tests/pcaps/Tnn_*.pcap`, mỗi ca một engine mới):

```bash
python3 -m src.main --mode offline                    # cả 14 ca, 1 lượt
python3 -m src.main --mode offline --runs 3           # 14 ca x 3 lượt = 42 lần thử
python3 -m src.main --mode offline --tests T01,T05    # chỉ vài ca
```

**Live** (3 điều kiện: đã chạy `scripts/start_lab.sh`; `sudo` không cần mật khẩu cho
`tcpdump`, `systemd-run`; Server SSH vào Client bằng khóa, không hỏi mật khẩu):

```bash
python3 -m src.main --mode live --iface TEN_CARD --client ubuntu@10.10.10.10
python3 -m src.main --mode live --iface TEN_CARD --client ubuntu@10.10.10.10 \
  --tests T01,T02,T03,T04,T05,T06,T13,T14 --gap 15
```

Chế độ live tự chạy `run_live.sh start`, rồi với mỗi ca: bật `tcpdump` trên Server,
gửi mã sinh traffic trong `src/main.py` qua SSH (`python3 -` trên Client, chỉ dùng
thư viện chuẩn) để sinh traffic từ Client (Client không cần
clone repo), dừng `tcpdump` và nghỉ `--gap` giây (mặc định 12, lớn hơn cửa sổ 10 giây
của SID 1000004). Cuối cùng gọi `run_live.sh stop`, đọc EVE một lần và gán alert
cho từng ca theo cửa sổ thời gian của ca đó. `--client local` chạy traffic ngay
trên Server, chỉ để thử script, không phải kết quả lab.

| Tham số | Ý nghĩa |
| --- | --- |
| `--tests T01,T05` | chỉ chạy các ca đã chọn (mặc định cả 14) |
| `--runs N` | lặp N lượt, mỗi lượt có `run_id` riêng `<mode>_<giờ>_rN` |
| `--out DIR` | thư mục kết quả (mặc định `results/suite_<mode>_<giờ>/`, không ghi đè) |
| `--pcap-dir DIR` | thư mục PCAP cho offline (mặc định `tests/pcaps`) |
| `--client-ip IP` | IP Client dùng để lọc alert và bắt gói (mặc định `10.10.10.10`) |
| `--settle S` | live: giây chờ Suricata ghi alert sau mỗi ca (mặc định 3) |
| `--skip-service-check` | live: bỏ kiểm tra nginx/bind9 của lab đã chạy |
| `--no-report` | không tạo `report.html` |

Mã thoát: `0` mọi ca PASS; `1` có ca FAIL hoặc INVALID; `2` lỗi chạy (thiếu công cụ,
script thất bại, tham số sai). Kết quả nằm trong `results/suite_<mode>_<giờ>/`:

```text
results.csv  metrics.json  manifest.json  report.html     # tổng hợp
r1/T01/{input.pcap,eve.json,manifest.json}                 # bằng chứng từng ca/lượt
r1/run_offline.log  r1/git-commit.txt                      # offline
live_eve.json  r1/T01/traffic.log                          # live
```

Cách một ca được xét (đều dựa trên bằng chứng, không dựa vào mã thoát):

- `traffic_valid`: `pcap_check` đọc `input.pcap` và so với `input_spec`: số request
  HTTP, URI, User-Agent, truy vấn DNS, đúng số gói SYN, số cổng và cửa sổ thời gian.
- `engine_ok`: script Suricata thoát 0 và `eve.json` có sự kiện `stats` cuối phiên.
- `evidence_complete`: có `input.pcap` không rỗng và đọc được `eve.json`.
- Thiếu một điều kiện trên hoặc parser có lỗi → `INVALID`, không tính vào ma trận.
- Đủ điều kiện: SID quan sát bằng SID kỳ vọng → `PASS`, khác → `FAIL`.

## Luật và 14 ca thử

Luật mẫu: URI chính xác `/ids-demo-check` → **1000001**; User-Agent chính xác
`IDS-LAB-TEST` → **1000002**; DNS chính xác `alert.ids.test` (không phân biệt
hoa/thường) → **1000003**; ≥10 SYN khớp/10 giây theo nguồn, threshold `both`,
dải 8000–8019 → **1000004**. Ba marker không tự chứng minh tấn công; HTTP bản rõ
có giới hạn với HTTPS không giải mã. Luật SYN không đếm cổng duy nhất hoặc bao phủ
mọi kiểu quét. LAB_CLIENT/LAB_SERVER giúp hai máy cùng HOME_NET vẫn khớp.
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

Offline: **14 ca × 3 lượt = 42 lần thử**, engine mới cho mỗi ca/lượt để đặt lại
trạng thái. Không đưa cả thư mục PCAP vào một engine rồi coi các ca độc lập.
Live tối thiểu T01–T06 và T13–T14; tách kết quả/chỉ số live và offline.
PCAP phía Server cần xác nhận handshake/request HTTP, query DNS, T12 đúng 3
request, T13 đúng dải/tốc độ và T14 đúng một SYN. Mã thoát công cụ không đủ
xác nhận traffic. PCAP/video đã kiểm chứng là dự phòng demo, phải ghi rõ mode.

## Dữ liệu và đánh giá

`tests/tests.csv`: `test_id,description,protocol,target_ip,target_port,input_spec,expected_sids`.
`input_spec` là JSON object trong ô CSV, không được `eval` hoặc ghép thành lệnh shell.
Kỳ vọng chốt trước chạy; SID cách nhau bằng `;`, ô rỗng nghĩa là tập rỗng.

Mỗi ca/lượt có một dòng `results.csv`:

```text
run_id,test_id,expected_sids,observed_sids,traffic_valid,status,evidence_dir
```

`traffic_valid` ghi `true`/`false`, parse tường minh. Không trùng run_id/test_id.
Bằng chứng: `results/suite_<mode>_<giờ>/r<N>/<test_id>/{input.pcap,eve.json,manifest.json}`;
mỗi lần chạy có thêm `results.csv`, `metrics.json`, `report.html`. Không ghi đè run cũ.
PCAP chuẩn nằm ở `tests/pcaps/`; `input.pcap` là bản thực tế dùng trong lần chạy.
Manifest dự kiến ghi mode/run/test, phiên bản, Git commit, hash cấu hình/luật/danh
mục/PCAP, argv, thời gian có timezone, mã thoát, trạng thái đóng engine/capture/log,
số lỗi parser và bằng chứng xác minh traffic. Runner gắn run_id/test_id; EVE không
tự có chúng.

- **PASS:** traffic, engine, log và bằng chứng hợp lệ; hai tập SID bằng nhau.
- **FAIL:** lần chạy hợp lệ nhưng tập SID khác nhau, kể cả có SID ngoài nhóm.
- **INVALID:** traffic/engine/capture lỗi, log hỏng hoặc thiếu bằng chứng; loại khỏi ma trận.

Không alert chưa đủ kết luận ca âm PASS. Parser phải báo số dòng lỗi; lỗi parse,
I/O hoặc encoding không được biến thành tập alert rỗng. Hiện parser giữ timestamp
ở dạng chuỗi; kiểm tra thời gian/timezone/IP/phạm vi ca khi tích hợp còn TODO.
Evaluator hiện nhận các cờ đã xác minh từ caller, chưa tự kiểm chứng PCAP/manifest.

TP/FP/TN/FN tính theo từng **cặp ca–SID** trong 4 SID. Expected có/observed có → TP;
có/không → FN; không/có → FP; không/không → TN. Expected SID 1 nhưng thấy SID 2
là một FN, một FP và ca FAIL. SID ngoài nhóm vẫn gây FAIL, không thêm vào ma trận.
Precision = TP/(TP+FP), Recall = TP/(TP+FN); mẫu số 0 → **N/A** (`null` trong JSON).
Không đếm số alert thành số ca; không gọi thời gian xử lý cả PCAP là độ trễ từng gói.
Kết luận giới hạn trong dữ liệu lab.

`tests/fixtures/` chỉ chứa **mock để kiểm thử code**, không dùng làm số liệu thật.
`results/`, `.env` thật, key/token, cấu hình `*.local.*`, log, VM/video lớn bị ignore.
PCAP chuẩn được phép Git theo dõi: kiểm tra dữ liệu nhạy cảm và kích thước trước
commit. Không đưa thông tin VPS thật lên repository public.

## Việc còn lại và mốc hoàn thành

Chạy thử `src.main` trên Server lab (offline rồi live) và sửa lỗi phát sinh; chạy đủ 3 lượt. Viết báo cáo,
làm slide/video sau khi có dữ liệu. Dùng nhánh riêng, commit nhỏ, review trước merge;
không sửa expected sau khi thấy kết quả.

Năm 2026: bắt đầu 02/11; chốt tính năng 29/11; đủ số liệu và báo cáo đầy đủ 06/12;
đóng băng code 10/12; hoàn tất nội bộ 13/12; kiểm tra/diễn tập 14–18/12;
**hạn cuối 18/12**.

## Tham khảo chính thức

Tài liệu theo phiên bản đang dùng trên Server lab, Suricata 8.0.3:

- [Tùy chọn `-c`, `-T`, `--pcap`, `-r`, `-l`](https://docs.suricata.io/en/suricata-8.0.3/command-line-options.html)
- [Cấu hình `default-rule-path` và `rule-files`](https://docs.suricata.io/en/suricata-8.0.3/configuration/suricata-yaml.html#rule-files)
- [EVE JSON](https://docs.suricata.io/en/suricata-8.0.3/output/eve/eve-json-format.html)
- [HTTP](https://docs.suricata.io/en/suricata-8.0.3/rules/http-keywords.html), [DNS](https://docs.suricata.io/en/suricata-8.0.3/rules/dns-keywords.html)
- [Payload/bsize](https://docs.suricata.io/en/suricata-8.0.3/rules/payload-keywords.html), [threshold](https://docs.suricata.io/en/suricata-8.0.3/rules/thresholding.html)
- [Nmap SYN scan](https://nmap.org/book/man-port-scanning-techniques.html)
