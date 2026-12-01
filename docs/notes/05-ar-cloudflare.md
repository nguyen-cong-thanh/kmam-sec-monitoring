# 05. Active Response bằng Cloudflare API

## Mục tiêu
Khi rule 100111 (brute force trên nhánh cf) kích hoạt, chặn IP nguồn tại Cloudflare chỉ cho hostname của lab, rồi tự gỡ chặn sau timeout.

## Môi trường và phiên bản
- Zone `nguyencongthanh.io.vn` (ID `9d47ae4e4ce342855e4ac99f576b84da`), gói Free Website
- Custom List `kmam_banned` (kind `ip`, ID `c86f01c369c44ea0854b89c98d1f692a`)
- WAF custom rule ID `746e71a6793848aaa81b04c0bd4a65dc`, trong ruleset entrypoint `d68a53a2bf0d4e1da08110de307acf6b` (phase `http_request_firewall_custom`)
- Wazuh manager và agent 4.14.10; script chạy bằng `python3` của host (Ubuntu 26.04)

## Các bước thực hiện
### Kiểm tra token và hạn mức (2026-11-10)
- `GET /accounts/{account}/tokens/verify`: token `active`.
- `GET /accounts/{account}/rules/lists`: tài khoản chưa có list nào.
- Hạn mức theo tài liệu Cloudflare (trang WAF > Lists, mục Availability): gói Free có 1 custom list, tối đa 10.000 phần tử trên mọi list, hỗ trợ list IP.
- `GET /zones/{zone}/rulesets/phases/http_request_firewall_custom/entrypoint`: lỗi 10003, tức là zone chưa có WAF custom rule nào.

### Tạo list và WAF rule (2026-11-10, qua API, một lần)
- `POST /accounts/{account}/rules/lists` với `{"name": "kmam_banned", "kind": "ip"}`.
- `PUT /zones/{zone}/rulesets/phases/http_request_firewall_custom/entrypoint` với một rule:
  `(http.host eq "monitor-lab.nguyencongthanh.io.vn" and ip.src in $kmam_banned)`, hành động `block`. Lệnh `PUT` thay toàn bộ ruleset; điều này chỉ an toàn vì zone chưa có rule nào trước đó. Khi cần thêm rule khác, dùng `POST /zones/{zone}/rulesets/{ruleset}/rules`.
- Điều kiện `http.host` giới hạn việc chặn trong hostname của lab; các subdomain khác của zone không bị ảnh hưởng.

### Script Active Response (2026-11-10)
- [active-response/cloudflare-ban.py](../../active-response/cloudflare-ban.py), chỉ dùng thư viện chuẩn:
  - đọc thông điệp JSON của `wazuh-execd` từ stdin, lấy `srcip` và rule ID;
  - kiểm tra `srcip` bằng `ipaddress.ip_address`; IP không hợp lệ thì ghi log và không gọi API;
  - lệnh `add`: gửi `check_keys` với khóa là IP; nếu nhận `continue` thì thêm phần tử vào list với comment `wazuh rule <id> at <UTC>`; nếu nhận `abort` thì dừng;
  - lệnh `delete`: tìm phần tử bằng `?search=<ip>`, lọc đúng IP, xóa theo ID;
  - thao tác phần tử của list là bất đồng bộ (trả về `operation_id`); script hỏi `bulk_operations/{id}` mỗi 0,5 giây cho tới khi `completed` hoặc `failed`, và ghi thời gian chờ vào `active-responses.log`.
- Cài trên host: `install -o root -g wazuh -m 750 cloudflare-ban.py /var/ossec/active-response/bin/`. Cấu hình `/var/ossec/etc/cloudflare-ban.json` (`root:wazuh`, 640) chứa account ID, list ID và token; file tạm dùng để chép lên server được xóa bằng `shred -u`.
- Manager ([wazuh_manager.conf](../../infra/wazuh/config/wazuh_cluster/wazuh_manager.conf)): `command` `cloudflare-ban` (`timeout_allowed`), `active-response` cho `rules_id` 100111, `location` `local` (chạy trên agent báo sự kiện, tức là host), `timeout` 600 giây. Sau khi tạo lại container manager, `shared/ar.conf` có dòng `cloudflare-ban600 - cloudflare-ban.py - 600`, và agent nhận được dòng này.

## Kết quả kiểm tra
### Unit test
`python3 -W error -m unittest active-response/test_cloudflare_ban.py`: 6/6 đạt, gồm `add` với `check_keys` rồi thêm phần tử, `add` bị `abort`, `delete` chỉ xóa phần tử khớp đúng IP (bỏ qua `203.0.113.70` khi tìm `203.0.113.7`), `delete` khi IP không có trong list, `srcip` không hợp lệ, lỗi API.

### Kiểm tra thủ công trên host
Gọi trực tiếp script với `198.51.100.99` (dải dành cho tài liệu):
```
2026/11/10 06:51:21 active-response/bin/cloudflare-ban.py: add 198.51.100.99 (rule 100111): operation completed after 0.54s
2026/11/10 06:51:24 active-response/bin/cloudflare-ban.py: delete 198.51.100.99 (rule 100111): operation completed after 0.48s
```
Giữa hai lệnh, list có phần tử `('198.51.100.99', 'wazuh rule 100111 at 2026-11-10T06:51:19Z')`; sau `delete` list rỗng.

### Vòng đầy đủ
Số liệu thô: [experiments/results/verify-05-cloudflare/2026-11-10T065151Z/](../../experiments/results/verify-05-cloudflare/2026-11-10T065151Z/) gồm `client.csv` (mọi request từ Kali), `alerts.json` (cảnh báo 100110/100111 trên manager), `active-responses.log`, `list-items-during-ban.json`, `list-items-after-timeout.json`, `waf-events.json` (GraphQL `firewallEventsAdaptive`).

Kali (IP công khai `HOME_PUBLIC_IP`) gửi 10 lần mật khẩu sai tới `https://monitor-lab.nguyencongthanh.io.vn/login`, rồi gửi `GET /login` mỗi khoảng 0,5 giây tới khi nhận 403.

| Mốc | Thời điểm (UTC) | Nguồn |
|---|---|---|
| Phản hồi request sai đầu tiên | 06:51:52.307 | `client.csv` |
| Phản hồi request sai thứ 10 | 06:51:57.110 | `client.csv` |
| Cảnh báo 100111, srcip `HOME_PUBLIC_IP` | 06:51:58.638 | `alerts.json` |
| Script ghi `add HOME_PUBLIC_IP (rule 100111): operation completed after 0.51s` | 06:51:59 (độ phân giải 1 giây) | `active-responses.log` |
| Phần tử được tạo trong list (`created_on`) | 06:51:59 | `list-items-during-ban.json` |
| Request đầu tiên nhận 403 | 06:52:00.786 | `client.csv` |

- Từ phản hồi request sai thứ 10 tới 403 đầu tiên: 3,68 giây. Từ cảnh báo tới 403 đầu tiên: 2,15 giây. Trong khoảng này có 4 request `GET /login` vẫn tới được ứng dụng (trả 405).
- Thời gian đo trên hai đồng hồ: `chronyc tracking` cho Kali chậm 2,1 ms và server chậm 2,1 ms so với NTP, nên sai lệch giữa hai đồng hồ không đáng kể ở thang giây.
- Trang chặn ("Sorry, you have been blocked", tiêu đề "Attention Required! | Cloudflare"): `images/05-cf-block-page.png`.
- Sự kiện WAF (GraphQL): `action: block`, `source: firewallCustom`, `ruleId: 746e71a6793848aaa81b04c0bd4a65dc`, `clientIP: HOME_PUBLIC_IP`, path `/login`.
- Gỡ chặn sau timeout:

  | Mốc | Thời điểm (UTC) | Nguồn |
  |---|---|---|
  | Script ghi `delete HOME_PUBLIC_IP (rule 100111): operation completed after 0.59s` | 07:02:22 | `active-responses.log` |
  | Request cuối còn nhận 403 | 07:02:19.322 | `client.csv` |
  | Request đầu tiên không còn bị chặn (405 từ ứng dụng) | 07:02:30.095 | `client.csv` |

  Từ `add` (06:51:59) tới `delete` (07:02:22): 623 giây, dài hơn timeout 600 giây khoảng 23 giây; nguyên nhân chưa xác minh. Khi chờ gỡ chặn, Kali hỏi mỗi 10 giây (60 request nhận 403), nên thời điểm hết chặn chỉ chính xác ở mức 10 giây. List rỗng sau khi gỡ (`list-items-after-timeout.json`).

## Sự cố và phương án bị loại
- Hiện tượng: sau `docker compose restart wazuh.manager`, `ossec.conf` trong container không có khai báo mới, dù file mount `/wazuh-config-mount/etc/ossec.conf` đã là bản mới. / Nguyên nhân: script khởi tạo `0-wazuh-init` của image xóa `data_tmp` ở lần chạy đầu; khi container khởi động lại, lệnh `cp -ar /var/ossec/data_tmp/permanent/...` thất bại (`Error executing command`), và script dừng trước bước sao chép `/wazuh-config-mount`. / Cách xử lý: `docker compose up -d --force-recreate wazuh.manager`. Cấu hình và khóa agent nằm trong named volume nên không mất; agent vẫn `Active` sau khi tạo lại.
- Ghi chú: sự kiện WAF lấy qua GraphQL `firewallEventsAdaptive` là dữ liệu lấy mẫu; truy vấn trả 2 sự kiện, ít hơn số request nhận 403 trong `client.csv`.

## Ghi chú cho báo cáo
- Mục 2.5.2: cơ chế Custom List cộng WAF custom rule theo hostname; lý do không dùng IP Access Rule cấp zone; giao thức `check_keys`; thao tác bất đồng bộ của list.
- Mục 3.2.3: bảng dòng thời gian của vòng đầy đủ, ảnh `05-cf-block-page.png`, kết quả gỡ chặn sau timeout.
