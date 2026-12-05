# 04. Active Response bằng iptables

## Mục tiêu
Khi rule 100101 (brute force trên nhánh direct) kích hoạt, chặn IP nguồn bằng iptables trên máy chủ, rồi tự gỡ chặn sau timeout. Đồng thời kiểm chứng hai điểm nêu trong thiết kế: luật chặn có tác dụng với lưu lượng tới port do Docker publish hay không, và có hoạt động cùng các luật của Docker trên iptables backend nftables hay không. Kiểm tra thêm địa chỉ trong `white_list` không bị chặn.

## Môi trường và phiên bản
- Wazuh manager và agent 4.14.10; lệnh `firewall-drop` có sẵn của Wazuh, chạy trên agent của host.
- iptables v1.8.11 (nf_tables) trên Ubuntu 26.04.1.
- Kali ở LAN `192.168.1.183`; máy chủ LAN `192.168.1.142`, Tailscale `100.109.212.65`.
- Đồng bộ thời gian lúc bắt đầu: Kali lệch −3,4 ms (systemd-timesyncd), máy chủ lệch −1,5 ms (chrony) so với máy chủ NTP.

## Các bước thực hiện
### Kiểm tra nhánh direct từ LAN (2026-12-05)
- Phần còn lại của giai đoạn 1: từ Kali ở LAN gửi mật khẩu sai và đúng tới `http://192.168.1.142/login`. Kết quả và ảnh chụp ghi ở [01-web-nginx.md](01-web-nginx.md#kiểm-tra-từ-lan-2026-12-05).

### Cấu hình Active Response (2026-12-05, commit `92ca0ee`)
- File: [infra/wazuh/config/wazuh_cluster/wazuh_manager.conf](../../infra/wazuh/config/wazuh_cluster/wazuh_manager.conf). Phần sửa đổi do Codex thực hiện theo brief, đã được rà soát.
- Thêm khối `active-response`: lệnh `firewall-drop`, `location` là `local`, `rules_id` là 100101, `timeout` là 600 giây, bằng thời hạn của nhánh cf để hai nhánh so sánh được.
- Thêm ba mục `white_list` trong khối `<global>` của phần Active Response:
  - `100.86.126.91`: IP Tailscale của Kali, tức đường SSH quản trị;
  - `100.109.212.65`, `192.168.1.142`: hai địa chỉ của máy chủ.
- Không đưa `192.168.1.183` (IP LAN của Kali) vào danh sách trắng, vì đây là địa chỉ dùng để thử chặn.
- Lệnh `firewall-drop` đã được khai báo sẵn trong cấu hình mặc định, không cần thêm `<command>`.

### Triển khai (2026-12-05)
- Trên máy chủ: `git pull`, sau đó `docker compose up -d --force-recreate wazuh.manager` (dùng `--force-recreate` theo sự cố đã ghi ở [05-ar-cloudflare.md](05-ar-cloudflare.md#sự-cố-và-phương-án-bị-loại)).
- Sau khi tạo lại: `ossec.conf` trong container có khối mới và 5 mục `white_list`; `agent_control -l` báo agent 001 `Active`.

### Kiểm chứng vòng chặn (2026-12-05)
- Phía Kali (LAN): gửi 20 lần `POST /login` sai mật khẩu, cách nhau 0,5 giây, thời gian chờ tối đa mỗi request 2 giây (`curl -m 2`). Sau đó cứ 10 giây gửi một `GET /login` (nhận 405, không được rule 100100 đếm) cho tới khi hết bị chặn, rồi gửi thêm 3 request xác nhận. Mỗi request ghi một dòng vào `attack.csv` theo định dạng của `metrics.py`.
- Phía máy chủ: lấy `iptables -S INPUT` và `iptables -S FORWARD` trước, trong và sau thời gian chặn; trích các cảnh báo của IP `192.168.1.183` và nhật ký `active-responses.log`.
- Tính chỉ số bằng `python3 experiments/metrics.py <run_dir>`.

### Kiểm tra danh sách trắng (2026-12-05)
- Từ Kali gửi 12 lần `POST /login` sai mật khẩu qua IP Tailscale của máy chủ (`http://100.109.212.65/login`, cùng listener port 80 của nhánh direct), nên địa chỉ nguồn là `100.86.126.91`. Sau đó gửi 3 lần `GET /login`, cách nhau 5 giây.

## Kết quả kiểm tra
### Vòng chặn
Số liệu thô: [experiments/results/verify-04-iptables/2026-12-05T115948Z/](../../experiments/results/verify-04-iptables/2026-12-05T115948Z/) gồm `attack.csv`, `config.txt`, `alerts.json`, `active-responses.log`, `iptables.txt` và `metrics.json`.

| Mốc | Thời điểm, UTC | Nguồn |
|---|---|---|
| Phản hồi 401 đầu tiên | 11:59:48.877 | `attack.csv` |
| Phản hồi 401 thứ 10 | 11:59:53.565 | `attack.csv` |
| Cảnh báo 100101 | 11:59:53.712 | `alerts.json` |
| `firewall-drop` nhận lệnh `add` | 11:59:53, độ phân giải 1 giây | `active-responses.log` |
| Request thứ 11 được gửi và không nhận phản hồi | khoảng 11:59:54.08 | `attack.csv`, thời điểm báo lỗi trừ 2 giây chờ |
| Lỗi `timeout` đầu tiên được ghi nhận | 11:59:56.083 | `attack.csv` |
| Cảnh báo 651 "Host Blocked by firewall-drop" | 11:59:55.720 | `alerts.json` |
| `firewall-drop` nhận lệnh `delete` | 12:09:54 | `active-responses.log` |
| Cảnh báo 652 "Host Unblocked by firewall-drop" | 12:09:55.879 | `alerts.json` |
| Lỗi `timeout` cuối cùng được ghi nhận | 12:09:46.029 | `attack.csv` |
| Phản hồi đầu tiên sau khi gỡ chặn (405) | 12:09:56.058 | `attack.csv` |

- Cảnh báo 100101 xuất hiện 0,147 giây sau phản hồi 401 thứ 10.
- Từ request thứ 11, tất cả request đều hết thời gian chờ: 10 request `POST` còn lại và các `GET` thăm dò, tổng cộng 58 lỗi `timeout`. Luật `DROP` loại bỏ gói tin mà không gửi phản hồi, nên client chỉ thấy `timeout`, không thấy `refused`.
- Request thứ 11 được gửi khoảng 0,37 giây sau cảnh báo và đã bị chặn. Do đó luật chặn có hiệu lực không quá 0,37 giây sau cảnh báo. Mốc `alert_to_block_s = 2.371` trong `metrics.json` tính theo thời điểm client ghi nhận lỗi, nên bao gồm 2 giây chờ của `curl`.
- Số request tới ứng dụng: 10 trước mốc chặn, đúng bằng ngưỡng của rule; 0 request sau cảnh báo (`reached_before_block = 10`, `reached_after_alert = 0`).
- Lệnh `delete` chạy 601 giây sau lệnh `add` (mỗi mốc có độ phân giải 1 giây). Trên nhánh cf, khoảng này là 623 giây.
- Mốc gỡ chặn quan sát được nằm giữa 12:09:44 (lúc gửi request cuối cùng còn bị chặn) và 12:09:56.058, phù hợp với lệnh `delete` lúc 12:09:54. Độ chính xác của mốc này bị giới hạn bởi chu kỳ thăm dò 10 giây cộng 2 giây chờ.
- 4 request `GET` sau khi gỡ chặn sinh rule có sẵn 31101 (mã lỗi 4xx của web server, level 5), không sinh rule của đề tài.

### Hai điểm cần kiểm chứng của thiết kế
Trạng thái tường lửa: [iptables.txt](../../experiments/results/verify-04-iptables/2026-12-05T115948Z/iptables.txt).

- Trước khi chặn, chuỗi `FORWARD` có policy `DROP` và lần lượt nhảy tới `DOCKER-USER`, `DOCKER-FORWARD`, `ts-forward`; chuỗi `INPUT` chỉ nhảy tới `ts-input` của Tailscale.
- Trong thời gian chặn, `firewall-drop` chèn `-s 192.168.1.183/32 -j DROP` lên vị trí đầu của cả `INPUT` và `FORWARD`, tức là trước bước nhảy vào `DOCKER-USER`. Lưu lượng tới port 80 do Docker publish được DNAT sang container và đi qua `FORWARD`, nên bị luật này chặn. Kết quả `timeout` phía client xác nhận việc chặn có hiệu lực với container Nginx; không cần cấu hình bổ sung trong `DOCKER-USER`.
- Luật do `firewall-drop` thêm và các luật của Docker cùng hiển thị trong `iptables -S` với backend nf_tables, và luật chặn có hiệu lực như trên. Không có luật IPv6 nào được thêm, vì client dùng IPv4.
- Sau khi gỡ chặn, hai chuỗi trở về đúng trạng thái ban đầu.
- Không đo bộ đếm gói tin theo từng chuỗi, nên việc gói tin bị chặn tại `FORWARD` được suy ra từ đường đi của lưu lượng DNAT và vị trí của luật, chưa đo trực tiếp.

### Đường quản trị trong thời gian chặn
- Lệnh lấy `iptables` lúc 12:00:30, trong thời gian `192.168.1.183` bị chặn, chạy qua SSH tới `100.109.212.65` từ `100.86.126.91` và thành công. Đường quản trị qua Tailscale không bị ảnh hưởng.

### Danh sách trắng
Số liệu thô: [experiments/results/verify-04-whitelist/2026-12-05T121126Z/](../../experiments/results/verify-04-whitelist/2026-12-05T121126Z/) gồm `attack.csv`, `config.txt`, `alerts.json`, `server-check.txt` và `metrics.json`.

- Cả 12 request `POST` nhận 401 và 3 request `GET` nhận 405; không có `timeout`.
- Rule 100101 vẫn kích hoạt lúc 12:11:31.862 với `srcip` là `100.86.126.91`, cùng 11 sự kiện 100100.
- `active-responses.log` không có dòng nào trong khoảng thời gian kiểm tra, không có cảnh báo 651, và `iptables -S` không có luật mới. Như vậy manager không gửi lệnh Active Response cho địa chỉ trong danh sách trắng.

### Ảnh chụp
- [images/04-alerts-dashboard.png](images/04-alerts-dashboard.png): Discover với truy vấn `rule.id:100101 or rule.id:651 or rule.id:652`; dashboard hiển thị giờ địa phương UTC+7. Hai cảnh báo 100101 ứng với hai lần chạy; chỉ lần chạy từ `192.168.1.183` có 651 và 652.
- [images/04-iptables.png](images/04-iptables.png): `iptables -S` trong và sau thời gian chặn, kèm các dòng `attack.csv` quanh mốc chặn và gỡ chặn. Ảnh được dựng lại từ output đã lưu.

## Sự cố và phương án bị loại
- Không phát sinh sự cố trong giai đoạn này. Phương án thêm luật vào chuỗi `DOCKER-USER` (cách Docker khuyến nghị để lọc lưu lượng tới container) không cần dùng, vì `firewall-drop` chèn luật lên đầu `FORWARD`, trước bước nhảy vào `DOCKER-USER`.

## Ghi chú cho báo cáo
- Mục 2.5.1: kết quả kiểm chứng hai điểm, vị trí luật trong `INPUT` và `FORWARD`, không cần điều chỉnh cấu hình.
- Mục 2.5.3: ba địa chỉ được thêm vào `white_list`; kết quả kiểm tra danh sách trắng.
- Mục 3.1.1: kết quả kiểm tra nhánh direct từ LAN.
- Mục 3.2.3: cấu hình `firewall-drop`, bảng dòng thời gian của vòng chặn, Hình `04-alerts-dashboard.png` và `04-iptables.png`.
- Mục 3.4.1, 3.4.2, 3.4.4: so sánh với nhánh cf trên một lần chạy mỗi nhánh. Nêu rõ cách đọc mốc chặn với iptables (client chỉ thấy `timeout`, mốc ghi nhận bao gồm thời gian chờ của client).
