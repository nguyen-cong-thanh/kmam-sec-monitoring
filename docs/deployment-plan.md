# Kế hoạch triển khai

Tài liệu này chi tiết hóa phần triển khai của [plan.md](plan.md): thứ tự thực hiện, sản phẩm trong repo, cách kiểm tra từng bước và quy ước ghi chú phục vụ viết báo cáo.

## 1. Bối cảnh và các quyết định đã chốt

| Hạng mục | Quyết định |
|---|---|
| Máy client | Máy Kali của nhóm: làm máy trạm và máy tấn công; LAN 192.168.1.183 |
| Máy server | Ubuntu 26.04.1 LTS, 4 CPU, 14 GiB RAM, 150 GB đĩa trống; LAN 192.168.1.142, nằm sau NAT của mạng gia đình; chạy Nginx, ứng dụng đăng nhập, Wazuh manager và Wazuh agent |
| Đường quản trị | SSH qua Tailscale, tách khỏi địa chỉ LAN dùng để tấn công |
| Ràng buộc | Máy chủ đang chạy container của các dự án khác (các port 1883, 3080, 8080, 8883, 32768); được phép dừng các container này khi cần tài nguyên hoặc port. Port 80 và 443 còn trống; ufw ở trạng thái inactive (kiểm tra ngày 2026-11-10) |
| Đồng bộ mã | Hai máy dùng chung repo git; server cập nhật bằng `git pull` |
| Reverse proxy | Nginx |
| Cloudflare | Zone `nguyencongthanh.io.vn`; lab chỉ dùng subdomain `monitor-lab.nguyencongthanh.io.vn`, vì zone còn phục vụ các dịch vụ khác |
| Phạm vi | Làm đầy đủ phần bắt buộc và các phần mở rộng E1–E5; không ràng buộc theo hạn nộp |

## 2. Kiến trúc triển khai

```
Client (Kali)                         Server
─────────────                         ──────────────────────────────────────────────
attack/*  ── nhánh 1: LAN ──────────────▶ Nginx :80 (direct) ─────┐
          ── nhánh 2: Internet          cloudflared ──▶ Nginx    ├─▶ app (Go) ── auth.json
             → Cloudflare ────────────▶ (tunnel)   :8081 (cf)│
                                      access-direct.log ◀──────┤
                                      access-cf.log     ◀──────┘
                                              │
                                      Wazuh agent (cài trên host)
                                              │            ▲
                                              ▼            │ Active Response
                                      Wazuh manager (Docker single-node)
                                              │
                                      ├─ firewall-drop  → iptables trên host (nhánh 1)
                                      └─ cloudflare-ban → Cloudflare API     (nhánh 2)
```

Các lựa chọn thiết kế:

1. **Tách hai nhánh bằng hai port và hai file log.**
   - Port 80 publish ra LAN, phục vụ nhánh direct.
   - Port 8081 chỉ publish trên `127.0.0.1`; `cloudflared` chạy như service trên host (quản lý riêng, ngoài repo) gọi tới, phục vụ nhánh cf.
   - Máy chủ nằm sau NAT, không có port forwarding, nên nhánh Cloudflare dùng Cloudflare Tunnel.

   Mỗi rule tương quan gắn với một file log qua thẻ `<location>`. Nhờ đó Active Response của nhánh nào chỉ chạy cho nhánh đó, và số liệu hai nhánh không lẫn vào nhau.
2. **Wazuh agent cài trực tiếp trên host, không chạy trong container.** `firewall-drop` phải thay đổi iptables của host. Nếu agent chạy trong container, lệnh chặn chỉ có tác dụng trong network namespace của container đó.
3. **Ứng dụng đăng nhập tự viết bằng Go.** Ứng dụng chỉ dùng thư viện chuẩn (`net/http`, `log/slog`) và được build thành một binary trong image Docker nhiều giai đoạn, nên máy chủ không cần cài Go. Ứng dụng trả về 401 khi đăng nhập sai và 200 khi đúng. Ngoài ra, ứng dụng ghi sự kiện đăng nhập dạng JSON (`msg` là `login_failed` hoặc `login_success`, `user`, `srcip`) ra `auth.json`, phục vụ phát hiện tấn công phân tán theo tài khoản (E2), vì access log của Nginx không chứa username.
4. **Bí mật không đưa vào repo.** Tài khoản ứng dụng để trong `.env` ở gốc repo; mật khẩu Wazuh để trong `infra/wazuh/.env`; API token Cloudflare để trong `/var/ossec/etc/` trên host (giai đoạn 5). Các file `.env` được khai báo trong `.gitignore`; repo chỉ chứa `.env.example`. Chứng chỉ và `internal_users.yml` (chứa hash mật khẩu) được sinh trên server, không commit.
5. **Tách phòng thủ và tấn công thành hai repo riêng.** Công cụ sinh tải tấn công đặt ở một repo độc lập, không nằm trong repo phòng thủ. Nhờ đó, phiên làm việc xây dựng phần phòng thủ không nạp nội dung tấn công và giữ nguyên năng lực mô hình. Hai repo trao đổi dữ liệu một chiều: repo tấn công sinh ra `attack.csv`, người thực hiện chép vào `experiments/results/` của repo phòng thủ để phân tích. Việc phân tích (`metrics.py`) thuộc repo phòng thủ, vì chỉ đọc số liệu, không sinh tải.

## 3. Cấu trúc hai repo

### Repo phòng thủ (`kmam-sec-monitoring`, repo hiện tại)

```
infra/
  docker-compose.yml        # nginx + app
  docker-compose.e3.yml     # E3: mount nginx/e3
  nginx/nginx.conf          # vhost direct và cf, real_ip, vùng limit_req (E3)
  nginx/e3/limit-req.conf    # áp dụng limit_req cho /login khi bật E3
  app/                      # ứng dụng đăng nhập Go: main.go, main_test.go, Dockerfile
  wazuh/                    # Wazuh single-node (dựa trên wazuh-docker v4.14.10): docker-compose.yml,
                            # config/wazuh_cluster/wazuh_manager.conf (ossec.conf của manager:
                            # command, active-response, white_list), set-passwords.sh
wazuh/
  rules/local_rules.xml
  decoders/local_decoder.xml   # chỉ tạo khi decoder có sẵn không đáp ứng
  agent.conf                   # localfile cho agent, manager đẩy xuống nhóm default
  integrations/                # custom-telegram (E4) và test
  tests/                       # log mẫu và script chạy wazuh-logtest
active-response/
  cloudflare-ban.py
  test_cloudflare_ban.py
experiments/
  metrics.py                # tính chỉ số từ attack.csv và alerts
  replay_auth.py            # phát lại sự kiện login_failed nhiều IP vào auth.json (S5, V3)
  results/                  # số liệu thô theo kịch bản và lần chạy
docs/
  plan.md, deployment-plan.md
  report.md                 # bản nháp báo cáo (giai đoạn 8)
  notes/                    # nhật ký triển khai (mục 5)
```

### Repo tấn công (độc lập)

Cấu trúc repo này được mô tả trong tài liệu riêng của nó. Repo phòng thủ chỉ nhận đầu ra `attack.csv` từ nó; mọi chi tiết về công cụ sinh tải nằm ngoài phạm vi repo phòng thủ.

## 4. Các giai đoạn triển khai

Mỗi giai đoạn chỉ kết thúc khi phần kiểm tra đạt và file ghi chú tương ứng (mục 5) đã được cập nhật.

### Giai đoạn 0. Chuẩn bị môi trường

- **Server:** đã có sẵn Docker Compose v5.7.0, git, chrony, cloudflared và Tailscale. Cần thêm:
  - clone repo;
  - tạo `.env` từ `.env.example`.
- **Client:** cài hydra, python3 (thư viện requests), chrony nếu chưa có.
- **Đồng bộ thời gian:** đồng bộ NTP trên cả hai máy. Các chỉ số thời gian được tính trên đồng hồ của cả hai máy, nên độ lệch đồng hồ ảnh hưởng trực tiếp đến số liệu.
- **Đường quản trị:** SSH qua Tailscale (alias `dell-server`). IP Tailscale của client được đưa vào `white_list`. IP LAN của client vẫn bị chặn bình thường khi tấn công.
- **Kiểm tra:**
  - `chronyc tracking` trên hai máy cho độ lệch dưới 50 ms;
  - SSH vào server qua đường quản trị.
- **Ghi chú:** `docs/notes/00-moi-truong.md`, phục vụ mục 3.1 của báo cáo.

### Giai đoạn 1. Ứng dụng web và Nginx

- **`infra/app`:** viết ứng dụng Go với `POST /login`, trả 401 khi sai và 200 khi đúng, đồng thời ghi `auth.json` bằng `slog.JSONHandler`.
  - IP client trong `auth.json` lấy từ header `X-Real-IP` do Nginx đặt. Ứng dụng chỉ nhận lưu lượng từ Nginx qua mạng nội bộ Docker, không publish port ra ngoài, nên client không giả mạo được header này.
  - `main_test.go` kiểm tra hai trường hợp 401/200 và nội dung dòng log JSON.
- **`infra/nginx/nginx.conf`:**
  - dùng log format `combined` để tận dụng decoder `web-accesslog` có sẵn;
  - vhost `direct` ghi `access-direct.log`;
  - vhost `cf` (port 8081) ghi `access-cf.log`, cấu hình `real_ip_header CF-Connecting-IP`. `set_real_ip_from` trỏ tới gateway `172.31.0.1` của mạng Docker. Vì lưu lượng đi qua tunnel và `cloudflared` chạy trên host, kết nối tới Nginx xuất phát từ gateway này, không phải từ dải IP của Cloudflare.
- **`infra/docker-compose.yml`:** chạy nginx và app.
  - Bind-mount thư mục log ra `/var/log/kmam/` trên host: `nginx/` chứa hai access log, `app/` chứa `auth.json` (thư mục `app/` thuộc uid 65532, là user chạy ứng dụng trong container).
  - Khai báo subnet cố định `172.31.0.0/24` cho mạng nội bộ (không trùng các mạng Docker có sẵn trên máy chủ).
  - Publish port 80 ra LAN và port 8081 chỉ trên `127.0.0.1`.
- **Cloudflare:** `cloudflared` trên host được người thực hiện cấu hình riêng, ngoài repo. Hostname `monitor-lab.nguyencongthanh.io.vn` trỏ tới `http://localhost:8081`.
- **Kiểm tra:**
  - `curl` với mật khẩu sai trả 401, mật khẩu đúng trả 200, qua cả hai nhánh;
  - trường IP trong log là IP thật của client, không phải IP gateway của Docker hay IP của Cloudflare.
- **Ghi chú:** `docs/notes/01-web-nginx.md`, phục vụ mục 2.3.1 và 3.2.1.

### Giai đoạn 2. Wazuh manager và agent

- **Manager:** dựng bản Docker single-node chính thức (manager, indexer, dashboard), ghim phiên bản 4.14.10, cấu hình tại `infra/wazuh/`. Khác với bản gốc:
  - port 1514, 1515 chỉ publish trên `127.0.0.1`, vì agent duy nhất chạy trên chính host; không publish 9200, 55000, 514/udp;
  - dashboard publish trên IP Tailscale của server (`100.109.212.65:8443`; port 443 trên IP này do `tailscale serve` của dịch vụ khác dùng), tức là chỉ truy cập qua đường quản trị;
  - đổi toàn bộ mật khẩu mặc định: `set-passwords.sh` sinh `internal_users.yml` từ template và bỏ các user demo; mật khẩu API truyền qua biến môi trường.
  - Việc mount `wazuh/rules` và `wazuh/decoders` chuyển sang giai đoạn 3, khi có rule đầu tiên.
- **Agent:** cài gói `wazuh-agent` 4.14.10 trên host (giữ phiên bản bằng `apt-mark hold`), đăng ký với manager qua `127.0.0.1`.
- **Nguồn log của agent:** khai báo trong `wazuh/agent.conf` (cấu hình tập trung), manager đẩy xuống agent thuộc nhóm `default`:
  - hai access log với `log_format` là `syslog`;
  - `auth.json` với `log_format` là `json`.
- **Kiểm tra:**
  - agent ở trạng thái active và đã nhận `agent.conf`;
  - request 401 trên hai access log sinh cảnh báo của rule web có sẵn và xuất hiện trên dashboard;
  - dòng `auth.json` được agent đọc và manager giải mã bằng decoder `json` (kiểm tra bằng `wazuh-logtest`). Chưa có rule nào cho sự kiện này nên nó chỉ xuất hiện trên dashboard từ giai đoạn 3 (rule 100120);
  - đo RAM/CPU của các container Wazuh bằng `docker stats` và lưu lại.
- **Ghi chú:** `docs/notes/02-wazuh.md`, phục vụ mục 1.2.2, 3.1.2 và 3.2.2.

### Giai đoạn 3. Decoder và rule phát hiện

Trong `wazuh/rules/local_rules.xml`, ID từ 100100. Thư mục `wazuh/rules` được mount read-only vào `/var/ossec/etc/rules` của manager. Không cần decoder riêng: access log dùng decoder `web-accesslog`, `auth.json` dùng decoder `json` có sẵn. Hai nhánh được phân biệt bằng `<location>` (tên file log).

| ID | Nội dung | Level | MITRE |
|---|---|---|---|
| 100100 / 100110 | Một request `/login` trả 401 (nhánh direct / cf); rule cha 31101 | 5 | – |
| 100101 / 100111 | 10 lần trong 60 giây, cùng IP nguồn (nhánh direct / cf) | 10 | T1110.001 |
| 100102 / 100112 | Một request `/login` trả 200 (nhánh direct / cf); rule cha 31100 và 31108; chỉ dùng làm điều kiện cho 100105 | 0 | – |
| 100105 | 200 trên `/login` trong 600 giây sau 100101 hoặc 100111, cùng IP (E1); cửa sổ bằng timeout của Active Response | 13 | T1110 |
| 100120 | Sự kiện `login_failed` từ `auth.json` | 3 | – |
| 100121 | 6 sự kiện 100120 trong 300 giây, cùng username (`same_user`), IP khác với sự kiện hiện tại (`different_srcip`) (E2) | 10 | T1110.003 |

- **Giới hạn của 100121:** Wazuh không có phép đếm số IP phân biệt. `different_srcip` chỉ yêu cầu mỗi sự kiện trước đó có IP khác với sự kiện hiện tại, nên hai IP là đủ để kích hoạt rule (ví dụ 5 lần từ IP A và 1 lần từ IP B).
- **Kiểm tra tự động:** `wazuh/tests/test_rules.py` chứa các dòng log mẫu và đưa chúng qua socket `wazuh-logtest` của manager, kèm `location` của từng file log. Mỗi tình huống chạy trong một session riêng; script xác nhận từng sự kiện khớp đúng rule ID mong đợi. Không dùng lệnh `wazuh-logtest` tương tác, vì lệnh này gán location là `stdin`, nên các rule có `<location>` không khớp.
- **Ngưỡng:** mỗi lần thay ngưỡng để thực nghiệm phải ứng với một commit riêng. Hash của commit đó được ghi vào kết quả lần chạy.
- **Ghi chú:** `docs/notes/03-rules.md`, phục vụ mục 2.4 và 3.2.2.

### Giai đoạn 4. Active Response bằng iptables

- **Cấu hình manager:**
  - `active-response` dùng lệnh `firewall-drop`, `location` là `local`, `rules_id` là 100101, timeout 600 giây;
  - `white_list` chứa IP Tailscale của Kali (`100.86.126.91`, đường SSH quản trị) và hai địa chỉ của máy chủ (`100.109.212.65`, `192.168.1.142`); IP LAN của Kali không nằm trong danh sách trắng.
- **Kiểm tra:**
  - client gửi một loạt request sai và sau đó bị chặn kết nối;
  - `iptables -S` trên host có luật DROP cho IP client;
  - luật tự gỡ sau khi hết timeout;
  - đối chiếu với `active-responses.log`.
- **Điểm cần xác minh bằng thực nghiệm:**
  - Lưu lượng tới port do Docker publish đi qua chuỗi FORWARD/DOCKER thay vì INPUT, và không chịu tác động của ufw. Cần kiểm tra luật của `firewall-drop` có chặn được lưu lượng này không.
  - Ubuntu 26.04 dùng iptables với backend nft. Cần kiểm tra luật do `firewall-drop` thêm vào có hiển thị và có hiệu lực cùng các luật của Docker không.
  - Kết quả của cả hai điểm, kể cả khi không chặn được, đều được ghi lại kèm cách xử lý.
- **Ảnh hưởng tới dịch vụ khác:** trong thời gian bị chặn, IP LAN của client cũng không truy cập được các dịch vụ khác trên máy chủ. Đây là hành vi mong đợi. Timeout giữ 600 giây, bằng nhánh cf, để hai nhánh so sánh được.
- **Kết quả (2026-12-05):** luật `DROP` được chèn lên đầu `INPUT` và `FORWARD`, trước bước nhảy vào `DOCKER-USER`, và chặn được lưu lượng tới container Nginx; không cần cấu hình bổ sung. Địa chỉ trong `white_list` không bị chặn.
- **Ghi chú:** `docs/notes/04-ar-iptables.md`, phục vụ mục 2.5.1, 2.5.3 và 3.2.3.

### Giai đoạn 5. Active Response bằng Cloudflare API

- **Cơ chế chặn:** dùng Custom List `kmam_banned` và một WAF custom rule. Rule có biểu thức `http.host eq "monitor-lab.nguyencongthanh.io.vn" and ip.src in $kmam_banned` và hành động Block. Rule được tạo một lần khi cấu hình; Active Response chỉ thay đổi nội dung list. Nhờ đó các subdomain khác của zone không bị ảnh hưởng.
- **API token:** script chỉ cần quyền Account / Account Filter Lists / Edit. Việc tạo list và WAF rule (một lần) cần thêm quyền Zone / WAF / Edit. Token lưu trên host tại `/var/ossec/etc/cloudflare-ban.json` (`root:wazuh`, 640, cùng account ID và list ID), không đưa vào repo.
- **Hạn mức (đã xác minh 2026-11-10):** gói Free cho phép 1 custom list và tối đa 10.000 phần tử trên mọi list; list IP được hỗ trợ. Tài khoản chưa có list nào trước khi tạo `kmam_banned`.
- **`active-response/cloudflare-ban.py`:**
  - đọc JSON từ stdin và thực hiện giao thức `check_keys`;
  - lệnh `add` thêm IP vào `kmam_banned`, ghi rule ID và thời điểm vào trường comment của phần tử;
  - lệnh `delete` tìm và xóa phần tử tương ứng;
  - thao tác phần tử của list là bất đồng bộ: script chờ bulk operation hoàn tất và ghi thời gian chờ;
  - kiểm tra `srcip` là địa chỉ IP hợp lệ trước khi gọi API;
  - ghi log vào `active-responses.log`.
- **Triển khai và cấu hình:**
  - script đặt tại `/var/ossec/active-response/bin/`, chủ sở hữu `root:wazuh`, quyền 750;
  - manager khai báo `command` và `active-response` cho `rules_id` 100111 (`location` là `local`, timeout 600 giây) trong `infra/wazuh/config/wazuh_cluster/wazuh_manager.conf`;
  - mỗi lần sửa file này phải tạo lại container (`docker compose up -d --force-recreate wazuh.manager`); `docker compose restart` không áp dụng thay đổi (xem `docs/notes/05-ar-cloudflare.md`).
- **Kiểm tra:**
  - `test_cloudflare_ban.py` kiểm tra phần phân tích thông điệp và tạo request khi gọi API giả lập;
  - kiểm tra thủ công bằng `echo '<json>' | cloudflare-ban.py`;
  - chạy đầy đủ một vòng: client qua `monitor-lab.nguyencongthanh.io.vn` nhận phản hồi chặn từ Cloudflare, IP xuất hiện trong list trên dashboard, IP tự được xóa khỏi list sau timeout;
  - đo độ trễ từ lúc gọi API đến lúc lệnh chặn có hiệu lực.
- **Ghi chú:** `docs/notes/05-ar-cloudflare.md`, phục vụ mục 2.5.2 và 3.2.3.

### Giai đoạn 6. Các phần mở rộng

- **E1, E2:** E1 đã được kiểm tra bằng lưu lượng thật ở giai đoạn 3, với rule 100105 trên cả hai nhánh ([ghi chú giai đoạn 3](notes/03-rules.md)). E2 đã được kiểm tra bằng phát lại log ([ghi chú giai đoạn 6](notes/06-mo-rong.md)).
- **E3:** Nginx luôn khai báo vùng giới hạn theo IP. Trên cả hai nhánh, `location = /login` nạp `/etc/nginx/e3/*.conf`. Tệp Compose bổ sung `infra/docker-compose.e3.yml` gắn thư mục chứa chỉ thị `limit_req` để bật giới hạn. Với `rate=5r/m` và `burst=5 nodelay`, một đợt 12 lần đăng nhập sai liên tiếp từ một IP chưa bị giới hạn dự kiến trả sáu mã 401 và sáu mã 429. Sáu mã 401 thấp hơn ngưỡng 10 trong 60 giây của rule. Kiểm tra chức năng ở giai đoạn 6 và chạy đầy đủ S1 ở giai đoạn 7.
- **E4:** Manager chạy `wazuh/integrations/custom-telegram` cho cảnh báo có level từ 10, kể cả cảnh báo từ rule có sẵn của Wazuh. Compose gắn script và tệp cấu hình `infra/wazuh/telegram.json` chỉ đọc vào `/var/ossec/integrations/custom-telegram` và `/var/ossec/etc/telegram.json`. Tạo tệp JSON trên máy chủ với chủ sở hữu `root:999` và quyền `640`, rồi chạy `docker compose up -d --force-recreate wazuh.manager` từ `infra/wazuh/` để áp dụng các mount mới. Script được mount dạng một file, nên mỗi lần sửa script cũng phải tạo lại manager. Python của manager không có kho CA mặc định; script dùng bundle hệ thống của image (`/etc/ssl/certs/ca-certificates.crt`).
- **E5:** thẻ `<mitre>` đã được gắn vào rule ở giai đoạn 3; giai đoạn này kiểm tra trên mô-đun MITRE ATT&CK của dashboard.
- **Ghi chú:** `docs/notes/06-mo-rong.md`, phục vụ mục 1.4, 2.4.4 và 3.4.

### Giai đoạn 7. Thực nghiệm và thu số liệu

- **Công cụ sinh tải:** thuộc repo tấn công độc lập (mục 2, lựa chọn 5). Công cụ nhận tham số kịch bản, URL, tốc độ request, danh sách mật khẩu, và phải ghi một dòng cho mỗi request trong `attack.csv` với header `t_utc,status,latency_ms,error`. `t_utc` là thời điểm nhận phản hồi hoặc lỗi, theo ISO 8601 UTC với hậu tố `Z`. `status` là mã HTTP, để trống nếu không có phản hồi. `latency_ms` là số thực tính bằng mili giây hoặc để trống. `error` để trống hoặc ghi `timeout`, `refused`, `reset` hay một chuỗi ngắn mô tả lỗi. Các cột bổ sung được bỏ qua. Hydra dùng song song để minh họa công cụ thực tế; số liệu định lượng lấy từ `attack.csv`.
- **Nguồn IP:** kịch bản S5 dùng IP giả lập theo V3 (mục 6): IP phụ của Kali trên nhánh direct, phát lại log bằng `experiments/replay_auth.py` cho E2. Khi phát lại, không gửi lưu lượng thật cho cùng username trong cửa sổ 300 giây của rule 100121, vì sự kiện thật cũng được đếm.
- **Luồng dữ liệu:** sau mỗi lần chạy, chép `attack.csv` từ repo tấn công vào `experiments/results/` của repo này để phân tích.
- **Kịch bản:** S1–S6 theo [plan.md](plan.md) mục 6. Mỗi kịch bản chạy 5 lần. Kịch bản S1 chạy thêm với các ngưỡng 5, 10 và 20 lần trong 60 giây.
- **Kết quả mỗi lần chạy:** lưu tại `experiments/results/<kich-ban>/<thoi-diem>/`, gồm:
  - `attack.csv`;
  - đoạn trích `alerts.json` và `active-responses.log`, nếu có;
  - `config.txt` gồm các dòng `key=value`, cho phép chú thích bằng `#`. Khóa `srcip` bắt buộc và ghi IP client theo phía máy chủ. Các khóa khác như `scenario`, `commit`, `threshold`, `timeout` được sao chép vào `metrics.json`;
  - `metrics.json`.
- Chạy `python3 experiments/metrics.py <run_dir>` để ghi và in `metrics.json`. Script đếm request theo mã HTTP và lỗi, ghi mốc 200 đầu tiên, tổng hợp cảnh báo theo rule cho `srcip` và lấy mốc cảnh báo đầu tiên có level từ 10. Các mốc Active Response là lần `add` đầu tiên và lần `delete` đầu tiên sau đó. Mốc chặn là 403 hoặc lỗi `timeout`, `refused`, `reset` đầu tiên. Mốc gỡ chặn quan sát được là request đầu tiên sau mốc chặn không thỏa điều kiện chặn. Script đếm request có mã HTTP khác 403 và 429 trước mốc chặn và từ cảnh báo đến mốc chặn, đồng thời tính độ trễ từ cảnh báo và `add` đến mốc chặn. Thời gian tính theo giây từ phản hồi hoặc lỗi đầu tiên, làm tròn đến ba chữ số thập phân. Báo cáo chỉ dùng số liệu có tệp nguồn. [Định nghĩa trong metrics.py](../experiments/metrics.py)
- **Ghi chú:** `docs/notes/07-thuc-nghiem.md`, phục vụ mục 3.3 và 3.4.

### Giai đoạn 8. Viết báo cáo

Viết từng mục theo đề cương, lấy nội dung từ `docs/notes/` và số liệu từ `experiments/results/`. Bước này được lập kế hoạch riêng khi bắt đầu. Bản nháp đầy đủ: [report.md](report.md) (2026-12-03), viết theo skill `write-academic-report`; các chỗ chờ số liệu được đánh dấu `[CHỜ GĐ7]` và hoàn thiện theo mục 7 "Việc còn lại". Các chỗ `[CHỜ GĐ4]` đã được điền ngày 2026-12-05.

## 5. Quy ước ghi chú triển khai

### 5.1. Nguyên tắc

1. Mỗi giai đoạn có một file `docs/notes/NN-<ten>.md`.
2. Ghi ngay khi làm xong từng bước, không ghi bù vào cuối giai đoạn.
3. File ghi chú được commit cùng mã nguồn và cấu hình của bước đó.
4. Không chép lại nội dung file cấu hình vào ghi chú. Ghi chú dẫn tới file trong repo và chỉ trích phần cần giải thích.
5. Ghi lại cả phương án đã thử nhưng bị loại, kèm lý do và số liệu. Báo cáo cần phần này để trình bày quá trình lựa chọn giải pháp.
6. Mọi con số phải dẫn được về một file thô trong `experiments/results/` hoặc một output đã lưu.
7. Ảnh chụp màn hình lưu tại `docs/notes/images/NN-<mo-ta>.png`. Thư mục `docs/images/` được dành cho công cụ build báo cáo.

### 5.2. Mẫu file ghi chú

```markdown
# NN. <Tên giai đoạn>

## Mục tiêu
<một đoạn ngắn>

## Môi trường và phiên bản
- <phần mềm>: <phiên bản chính xác>

## Các bước thực hiện
### <Bước> (YYYY-MM-DD, người thực hiện)
- Lệnh / cấu hình: <dẫn tới file trong repo, trích dòng cần giải thích>
- Lý do chọn cách này: <...>

## Kết quả kiểm tra
- <output đã trích, đường dẫn ảnh chụp, đường dẫn file kết quả>

## Sự cố và phương án bị loại
- Hiện tượng: <...> / Nguyên nhân: <...> / Cách xử lý: <...>

## Ghi chú cho báo cáo
- Mục <x.y.z>: <ý cần viết, hình hoặc bảng cần có>
```

### 5.3. Ảnh chụp cần thu thập

| Giai đoạn | Ảnh chụp |
|---|---|
| 1 | Dòng log 401/200 của hai nhánh; bản ghi DNS proxied trên Cloudflare |
| 2 | Agent active; sự kiện web trên dashboard |
| 3 | Output của `wazuh-logtest` cho rule 100101 và 100105 |
| 4 | Cảnh báo kích hoạt AR; `iptables -S` trước, trong và sau khi chặn; client bị hết thời gian chờ |
| 5 | Custom List và sự kiện của WAF custom rule trên Cloudflare dashboard; trang chặn của Cloudflare phía client |
| 6 | Tin nhắn Telegram; mô-đun MITRE ATT&CK trên dashboard |
| 7 | Dashboard trong lúc chạy kịch bản; biểu đồ tổng hợp được dựng từ số liệu |

## 6. Vấn đề còn mở

Đã giải quyết:

- **V1. IP quản trị trùng với IP tấn công.** Quản trị qua Tailscale; tấn công qua LAN (nhánh 1) và Internet (nhánh 2).
- **V2. Thông tin máy chủ.** Đã ghi ở mục 1.
- **V3. Nguồn nhiều IP cho kịch bản S5.** Giả lập IP; demo chỉ cần Kali và Dell server (quyết định ngày 2026-12-01):
  - nhánh direct: gán thêm IP phụ chưa dùng trong `192.168.1.0/24` cho Kali (`ip addr add`), gửi request thật từ các IP đó, nên kiểm tra được cả phát hiện lẫn chặn bằng iptables. Việc gán IP và sinh tải thuộc repo tấn công; repo này ghi danh sách IP vào `config.txt` của lần chạy. Phần này cần Kali ở trong LAN;
  - nhánh cf và E2: không thể có nhiều IP công khai, nên dùng [experiments/replay_auth.py](../experiments/replay_auth.py) ghi dòng `login_failed` tổng hợp (định dạng của ứng dụng, thêm `"replay": true`, IP thuộc `198.51.100.0/24`) vào `auth.json` trên server. Cách này chỉ đánh giá phần phát hiện (100121), không đánh giá phần chặn;
  - giả mạo header `X-Forwarded-For` hoặc `CF-Connecting-IP` không phải cách giả lập hợp lệ; Nginx chỉ tin `CF-Connecting-IP` khi kết nối đến từ gateway của mạng Docker, nơi lưu lượng của `cloudflared` đi vào. Có thể dùng việc giả mạo này làm một kịch bản kiểm chứng cấu hình real IP.
- **V4. Phạm vi chặn trên Cloudflare.** Dùng Custom List kết hợp một WAF custom rule giới hạn theo hostname của lab, vì tên miền còn phục vụ các dịch vụ khác. Không dùng IP Access Rule cấp zone.
- **V5. Tên miền.** Lab dùng `monitor-lab.nguyencongthanh.io.vn`, không thay đổi các bản ghi khác của zone.

Còn mở: không có.


## 7. Việc còn lại

- [x] Khi Kali ở cùng LAN với server (`192.168.1.0/24`), kiểm tra nhánh direct từ LAN của giai đoạn 1. Đã làm ngày 2026-12-05. [Ghi chú giai đoạn 1](notes/01-web-nginx.md#kiểm-tra-từ-lan-2026-12-05)
- [x] Trong cùng LAN, kiểm tra Active Response bằng iptables ở giai đoạn 4 với `white_list` chứa IP quản trị. Đã làm ngày 2026-12-05. [Ghi chú giai đoạn 4](notes/04-ar-iptables.md)
- [ ] Trong cùng LAN, chạy S1 và phần nhánh direct của S5. Phần S5 dùng IP phụ của Kali, do repo tấn công thiết lập.
- [x] S6 trên cả hai nhánh và S5 theo phương pháp phát lại, mỗi kịch bản 5 lần chạy (2026-12-05); không cần công cụ sinh tải. [Ghi chú giai đoạn 7](notes/07-thuc-nghiem.md)
- [x] Công cụ sinh tải `brute-load.sh` (kho tấn công riêng `kmam-brute-load`, ngoài repo này); chạy S1 với các ngưỡng 5/10/20, S2 nhánh cf, S3, S4, và S5 nhánh direct với 6 IP phụ trên Kali, mỗi kịch bản 5 lần (2026-12-05). Số liệu thô: `experiments/results/{s1,s2,s3,s4,s5-direct}/`, ghi chú `experiments/results/ATTACK-RUNS-NOTES.md`.
- [x] Bổ sung số liệu giai đoạn 4 vào báo cáo: mục 2.5.1, 2.5.3, 3.1.1 và phần iptables của mục 3.2.3 (2026-12-05).
- [x] Bổ sung kết quả S5 phát lại và S6 vào mục 3.3.5, 3.3.6, 3.4.3 và 3.5 của báo cáo (2026-12-05).
- [x] Điền các chỗ `[CHỜ GĐ7]` ở mục 3.3.1–3.3.5, Bảng 3.13–3.16 và Phụ lục D bằng kết quả 5 lần chạy của S1–S5 (2026-12-05).
