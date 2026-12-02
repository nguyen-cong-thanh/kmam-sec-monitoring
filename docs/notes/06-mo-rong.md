# 06. Các phần mở rộng

## Mục tiêu
Kiểm thử E1, E2 bằng lưu lượng hoặc sự kiện thật; triển khai E3 (`limit_req`), E4 (Telegram), E5 (MITRE). File này được bổ sung dần theo từng phần.

## Môi trường và phiên bản
- Wazuh manager 4.14.10; rule E1 (100105), E2 (100121) từ giai đoạn 3

## Các bước thực hiện
### E2: giả lập nhiều IP bằng phát lại log (2026-12-01)
- Quyết định (V3 trong [deployment-plan.md](../deployment-plan.md)): demo chỉ dùng Kali và Dell server. Nhánh direct dùng IP phụ của Kali trong LAN; nhánh cf và E2 dùng phát lại log, vì không thể có nhiều IP công khai.
- Script: [experiments/replay_auth.py](../../experiments/replay_auth.py), chỉ dùng thư viện chuẩn. Script ghi dòng `login_failed` cùng khóa và thứ tự với `slog.JSONHandler` của ứng dụng (`time, level, msg, user, srcip`), thêm `"replay": true`, IP lần lượt từ `198.51.100.1` (dải dành cho tài liệu). Lịch phát lại (thời điểm UTC, IP) được in ra stdout dạng CSV.
- Chạy trên server dưới uid 65532, chủ của `/var/log/kmam/app`. Uid này không có tài khoản trên host, nên `sudo -u '#65532'` báo `user '#65532' not found`; dùng `sudo setpriv --reuid=65532 --regid=65532 --clear-groups python3 ...` thay thế.

## Kết quả kiểm tra
### E2 bằng phát lại log (2026-12-01, 07:22 UTC)
Số liệu thô: [experiments/results/verify-s5-replay/2026-12-01T072226Z/](../../experiments/results/verify-s5-replay/2026-12-01T072226Z/) gồm `replay.csv`, `alerts.json` (100120/100121 từ lúc bắt đầu phát lại), `alerts-prior-real.json`.

Tham số: `--user admin --ips 6 --count 12 --interval 1`.

- Cả 12 dòng được giải mã và khớp 100120 (level 3); trường `replay` có trong `data` của cảnh báo.
- 100121 (level 10, T1110.003) kích hoạt hai lần: lúc 07:22:34.107 với sự kiện từ `198.51.100.5` (sự kiện phát lại thứ 5), và lúc 07:22:38.110 với `198.51.100.4` (sự kiện thứ 10).
- Lần kích hoạt đầu ở sự kiện thứ 5, không phải thứ 6, vì trong cửa sổ 300 giây còn một sự kiện thật: lúc 07:22:20.822 có cảnh báo 100120 cho `admin` từ `HOME_PUBLIC_IP` (Kali), sinh ra bởi request kiểm tra `monitor-lab` ngay trước đó (`alerts-prior-real.json`). Rule đếm cả sự kiện thật lẫn sự kiện phát lại, đúng như thiết kế. Khi chạy S5, không gửi lưu lượng thật cho cùng username trong cửa sổ 300 giây.
- Logcollector đọc file theo đợt: cảnh báo xuất hiện theo cặp, cách nhau khoảng 2 giây (ví dụ 07:22:30.119 và 07:22:30.121), trong khi các dòng được ghi cách nhau 1 giây.

## Sự cố và phương án bị loại
- Hiện tượng: lúc chuẩn bị chạy thử (2026-12-01), mọi container trên server đã dừng từ khoảng 01:41 UTC ngày 2026-11-25, gồm cả lab kmam và các dự án khác; exit code 0/137/143, khớp với dừng bằng lệnh `docker stop`. Agent trên host vẫn active. / Cách xử lý: khởi động lại riêng các container của lab (`infra/` và `infra/wazuh/`), theo yêu cầu của người thực hiện.
- Hiện tượng: dashboard không khởi động được, `failed to bind host port 100.109.212.65:443/tcp: address already in use`. / Nguyên nhân: `tailscaled` đang dùng port 443 trên IP Tailscale cho `tailscale serve` (proxy tới `127.0.0.1:8080` của dịch vụ khác), cấu hình được thêm sau khi lab triển khai. / Cách xử lý: giữ nguyên `tailscale serve`, đổi port của dashboard sang `100.109.212.65:8443` trong [docker-compose.yml](../../infra/wazuh/docker-compose.yml) (2026-12-01).
- Phương án bị loại cho S5: dùng 3 máy hoặc điện thoại có IP công khai khác nhau (giả định ban đầu của V3), vì demo chỉ dùng Kali và Dell server; giả mạo header `CF-Connecting-IP`/`X-Forwarded-For`, vì Nginx chỉ tin IP thật.

## Ghi chú cho báo cáo
- Mục 2.4.4: E2 và giới hạn của `different_srcip` (giai đoạn 3); phương pháp giả lập IP cho S5 và phạm vi đánh giá của nó (chỉ phát hiện ở nhánh cf).
- Mục 3.4: kết quả phát lại log; ảnh hưởng của sự kiện thật trong cửa sổ thời gian tới thời điểm kích hoạt.
