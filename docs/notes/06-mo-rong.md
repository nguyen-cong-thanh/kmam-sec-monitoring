# 06. Các phần mở rộng

## Mục tiêu
Kiểm thử E1, E2 bằng lưu lượng hoặc sự kiện thật; triển khai E3 (`limit_req`), E4 (Telegram), E5 (MITRE). File này được bổ sung dần theo từng phần.

## Môi trường và phiên bản
- Nginx 1.30.6-alpine
- Wazuh manager 4.14.10; rule E1 (100105), E2 (100121) từ giai đoạn 3

## Các bước thực hiện
### E2: giả lập nhiều IP bằng phát lại log (2026-12-01)
- Quyết định (V3 trong [deployment-plan.md](../deployment-plan.md)): demo chỉ dùng Kali và Dell server. Nhánh direct dùng IP phụ của Kali trong LAN; nhánh cf và E2 dùng phát lại log, vì không thể có nhiều IP công khai.
- Script: [experiments/replay_auth.py](../../experiments/replay_auth.py), chỉ dùng thư viện chuẩn. Script ghi dòng `login_failed` cùng khóa và thứ tự với `slog.JSONHandler` của ứng dụng (`time, level, msg, user, srcip`), thêm `"replay": true`, IP lần lượt từ `198.51.100.1` (dải dành cho tài liệu). Lịch phát lại (thời điểm UTC, IP) được in ra stdout dạng CSV.
- Chạy trên server dưới uid 65532, chủ của `/var/log/kmam/app`. Uid này không có tài khoản trên host, nên `sudo -u '#65532'` báo `user '#65532' not found`; dùng `sudo setpriv --reuid=65532 --regid=65532 --clear-groups python3 ...` thay thế. Uid này cũng không đọc được thư mục home, nên script được chép sang `/tmp` trước khi chạy và xóa sau đó.

### E3: limit_req cho /login (2026-12-03)
- [nginx.conf](../../infra/nginx/nginx.conf) khai báo vùng `login` theo IP và đặt mã từ chối là 429. Cả hai nhánh dùng `location = /login` để nạp cấu hình E3. Trên nhánh cf, Nginx xác định IP khách trước khi áp dụng giới hạn.
- [docker-compose.e3.yml](../../infra/docker-compose.e3.yml) gắn [limit-req.conf](../../infra/nginx/e3/limit-req.conf) để bật `burst=5 nodelay` với tốc độ 5 yêu cầu mỗi phút. Cấu hình tách riêng cho phép kiểm tra chức năng ở giai đoạn 6 và so sánh với cấu hình cơ sở khi chạy S1 ở giai đoạn 7.

### E4: integration custom-telegram (2026-12-03)
- [custom-telegram](../../wazuh/integrations/custom-telegram) đọc cảnh báo JSON do Wazuh chuyển vào, gửi nội dung dạng văn bản và ghi một dòng trạng thái vào `integrations.log`. [Cấu hình manager](../../infra/wazuh/config/wazuh_cluster/wazuh_manager.conf) đặt ngưỡng level 10, áp dụng cả cho rule có sẵn.
- [Compose của Wazuh](../../infra/wazuh/docker-compose.yml) gắn script và tệp thông tin xác thực ở chế độ chỉ đọc. Tạo `infra/wazuh/telegram.json` trên máy chủ với chủ sở hữu `root:999` và quyền `640` để giới hạn quyền đọc. Dùng `--force-recreate` cho `wazuh.manager` để áp dụng các mount mới.

## Kết quả kiểm tra
### E2 bằng phát lại log (2026-12-01, 07:22 UTC)
Số liệu thô: [experiments/results/verify-s5-replay/2026-12-01T072226Z/](../../experiments/results/verify-s5-replay/2026-12-01T072226Z/) gồm `replay.csv`, `alerts.json` (100120/100121 từ lúc bắt đầu phát lại), `alerts-prior-real.json`.

Tham số: `--user admin --ips 6 --count 12 --interval 1`.

- Cả 12 dòng được giải mã và khớp 100120 (level 3); trường `replay` có trong `data` của cảnh báo.
- 100121 (level 10, T1110.003) kích hoạt hai lần: lúc 07:22:34.107 với sự kiện từ `198.51.100.5` (sự kiện phát lại thứ 5), và lúc 07:22:38.110 với `198.51.100.4` (sự kiện thứ 10).
- Lần kích hoạt đầu ở sự kiện thứ 5, không phải thứ 6, vì trong cửa sổ 300 giây còn một sự kiện thật: lúc 07:22:20.822 có cảnh báo 100120 cho `admin` từ `HOME_PUBLIC_IP` (Kali), sinh ra bởi request kiểm tra `monitor-lab` ngay trước đó (`alerts-prior-real.json`). Rule đếm cả sự kiện thật lẫn sự kiện phát lại, đúng như thiết kế. Khi chạy S5, không gửi lưu lượng thật cho cùng username trong cửa sổ 300 giây.
- Logcollector đọc file theo đợt: cảnh báo xuất hiện theo cặp, cách nhau khoảng 2 giây (ví dụ 07:22:30.119 và 07:22:30.121), trong khi các dòng được ghi cách nhau 1 giây.

### E3: kiểm tra chức năng (2026-12-03, 02:01 UTC)
Số liệu thô: [experiments/results/verify-06-e3/2026-12-03T020118Z/](../../experiments/results/verify-06-e3/2026-12-03T020118Z/) gồm `client.csv` (mọi request từ Kali), `access.log` (dòng của hai access log trong khoảng kiểm tra), `alerts.json` (cảnh báo của rule lab).

- Cấu hình cơ sở (không mount `e3`): `nginx -t` đạt; glob `/etc/nginx/e3/*.conf` không khớp file nào nên Nginx chạy như trước. Bật E3 bằng `docker compose -f docker-compose.yml -f docker-compose.e3.yml up -d nginx`; `nginx -T` có `limit_req zone=login burst=5 nodelay`.
- Từ Kali, gửi liên tiếp 12 request `POST /login` sai mật khẩu qua nhánh direct (`http://100.109.212.65/login`, qua Tailscale), sau đó 12 request qua nhánh cf.

| Nhánh | 401 | 429 | Request 429 đầu tiên (UTC) | Cảnh báo |
|---|---|---|---|---|
| direct (`100.86.126.91`) | 6 | 6 | 02:01:19.105 (request thứ 7) | 100100 × 6, 31101 × 6 (dòng 429) |
| cf (`HOME_PUBLIC_IP`) | 6 | 6 | 02:01:25.728 (request thứ 7) | 100110 × 6, 31101 × 6 (dòng 429) |

- Kết quả khớp với `burst=5 nodelay`: request đầu và 5 request vượt mức được chuyển tới ứng dụng, các request sau nhận 429 mà không tới ứng dụng. Trên nhánh cf, giới hạn áp dụng theo IP khách (`HOME_PUBLIC_IP`) sau bước real_ip, không theo IP của cloudflared.
- 100101 và 100111 không kích hoạt: mỗi nhánh chỉ có 6 dòng 401, dưới ngưỡng 10 trong 60 giây. Active Response vì vậy cũng không chạy. Dòng 429 khớp rule có sẵn 31101 (level 5, mã 4xx), không khớp rule lab vì rule lab chỉ đếm 401.
- `auth.json` chỉ có 12 dòng `login_failed` (6 mỗi IP); các request 429 không tới ứng dụng nên không có dòng tương ứng. 100121 kích hoạt một lần (02:01:21.501), vì cùng user `admin` thất bại từ hai IP trong 300 giây, như giới hạn đã nêu ở giai đoạn 3.
- Sau kiểm tra, Nginx được đưa về cấu hình cơ sở (`docker compose up -d --force-recreate nginx`); `nginx -T` không còn `limit_req zone=login`.

### E4: gửi cảnh báo qua Telegram (2026-12-03, 02:09 UTC)
- Bot `@kmam_sec_monitoring_bot`; chat ID lấy bằng `getUpdates` sau khi người nhận gửi `/start`. Token và chat ID nằm trong `infra/wazuh/telegram.json` trên server; trong container file có quyền `root:wazuh 640`. Trên host, gid 999 là nhóm `systemd-journal`, nên thành viên nhóm này trên host cũng đọc được file.
- Sau khi tạo lại manager, `ossec.conf` có khối `<integration>` và tiến trình `wazuh-integratord` chạy.
- Kích hoạt 100121 bằng [replay_auth.py](../../experiments/replay_auth.py) với `--user e4check --ips 6 --count 6 --interval 1`. Dùng user riêng vì lần phát lại trước cho `admin` (02:07) còn trong cửa sổ 300 giây.
- Số liệu thô: [experiments/results/verify-06-e4/2026-12-03T020908Z/](../../experiments/results/verify-06-e4/2026-12-03T020908Z/) gồm `replay.csv`, `alerts.json`, `integrations.log`.

| Mốc | Thời điểm (UTC) | Nguồn |
|---|---|---|
| Sự kiện phát lại thứ 6 (`198.51.100.6`) | 02:09:15.357 | `replay.csv` |
| Cảnh báo 100121, user `e4check` | 02:09:15.592 | `alerts.json` |
| Script ghi `sent rule 100121` | 02:09:18 (độ phân giải 1 giây) | `integrations.log` |

- Từ cảnh báo tới lúc Telegram API trả `ok: true`: khoảng 2–3 giây. Thời điểm tin hiển thị trên điện thoại không được đo.

### E5: mô-đun MITRE ATT&CK (2026-12-03)
- Ảnh `images/06-mitre-dashboard.png`: MITRE ATT&CK > Dashboard, khoảng thời gian từ 2026-11-01, truy vấn `rule.id:100*`. Các cảnh báo của rule lab thuộc tactic Credential Access, với ba technique Brute Force (T1110), Password Guessing (T1110.001) và Password Spraying (T1110.003), đúng với thẻ `<mitre>` trong [local_rules.xml](../../wazuh/rules/local_rules.xml).
- Không lọc theo rule lab thì dashboard chủ yếu hiển thị cảnh báo của rule có sẵn trên host (Valid Accounts, Rootkit, Stored Data Manipulation), nên ảnh dùng bộ lọc trên.
- Tab Framework không mở được bằng tham số `tabView` trên URL khi chụp bằng `dashshot.mjs`, nên chỉ chụp tab Dashboard.

## Sự cố và phương án bị loại
- Hiện tượng: lúc chuẩn bị chạy thử (2026-12-01), mọi container trên server đã dừng từ khoảng 01:41 UTC ngày 2026-11-25, gồm cả lab kmam và các dự án khác; exit code 0/137/143, khớp với dừng bằng lệnh `docker stop`. Agent trên host vẫn active. / Cách xử lý: khởi động lại riêng các container của lab (`infra/` và `infra/wazuh/`), theo yêu cầu của người thực hiện.
- Hiện tượng: dashboard không khởi động được, `failed to bind host port 100.109.212.65:443/tcp: address already in use`. / Nguyên nhân: `tailscaled` đang dùng port 443 trên IP Tailscale cho `tailscale serve` (proxy tới `127.0.0.1:8080` của dịch vụ khác), cấu hình được thêm sau khi lab triển khai. / Cách xử lý: giữ nguyên `tailscale serve`, đổi port của dashboard sang `100.109.212.65:8443` trong [docker-compose.yml](../../infra/wazuh/docker-compose.yml) (2026-12-01).
- Hiện tượng (E4, lần chạy đầu 02:07, [verify-06-e4/2026-12-03T020728Z/](../../experiments/results/verify-06-e4/2026-12-03T020728Z/)): cảnh báo 100121 được sinh, nhưng `integrations.log` ghi `error sending Telegram message (URLError)`. / Nguyên nhân: Python của manager (`/var/ossec/framework/python`) không có kho CA mặc định (`/usr/local/ssl/cert.pem` không tồn tại); `urlopen` báo `CERTIFICATE_VERIFY_FAILED`. Với bundle hệ thống của image (`/etc/ssl/certs/ca-certificates.crt`), kết nối được xác thực. / Cách xử lý: script tạo `ssl.create_default_context(cafile=...)` với bundle hệ thống.
- Hiện tượng: sau khi chép script mới lên server, container vẫn chạy bản cũ. / Nguyên nhân: script được mount dạng một file; khi file trên host được thay (inode mới), bind mount vẫn trỏ tới inode cũ. / Cách xử lý: sau mỗi lần sửa script, tạo lại manager bằng `docker compose up -d --force-recreate wazuh.manager`, giống khi sửa `wazuh_manager.conf`.
- Phương án bị loại cho S5: dùng 3 máy hoặc điện thoại có IP công khai khác nhau (giả định ban đầu của V3), vì demo chỉ dùng Kali và Dell server; giả mạo header `CF-Connecting-IP`/`X-Forwarded-For`, vì Nginx chỉ tin IP thật.

## Ghi chú cho báo cáo
- Mục 2.4.4: E2 và giới hạn của `different_srcip` (giai đoạn 3); phương pháp giả lập IP cho S5 và phạm vi đánh giá của nó (chỉ phát hiện ở nhánh cf).
- Mục 3.4: kết quả phát lại log; ảnh hưởng của sự kiện thật trong cửa sổ thời gian tới thời điểm kích hoạt.
- Mục 3.4: bảng kiểm tra E3; 429 làm rule đếm 401 không đạt ngưỡng, nên chặn tại proxy thay cho chặn qua SIEM ở tải ngắn; so sánh đầy đủ bằng S1 ở giai đoạn 7.
- Mục 1.4, 3.4: ảnh `06-mitre-dashboard.png` cho E5.
- Mục 3.4: dòng thời gian E4 (cảnh báo tới gửi Telegram khoảng 2–3 giây); ngưỡng level 10 gồm cả rule có sẵn.
