# Ghi chú các lần chạy kịch bản tấn công (S1–S5)

Dữ liệu thô do công cụ sinh tải `kmam-brute-load/brute-load.sh` (ngoài repo) tạo
ra; thu thập cảnh báo bằng `experiments/metrics.py`. Mỗi thư mục run có
`attack.csv`, `config.txt`, `alerts.json`, `active-responses.log`, `metrics.json`.

## Phương pháp chung

- Mỗi run gửi các POST đăng nhập sai từ Kali (192.168.1.183) tới nhánh tương ứng.
- Cửa sổ thu thập cảnh báo của mỗi run được giới hạn tới thời điểm bắt đầu của
  run kế tiếp để tránh lẫn cảnh báo giữa các run gần nhau.
- Tên tài khoản dùng để brute là tài khoản giả (s1t5, s2fast, s3fail…), không
  phải tài khoản thật trong `.env`, nên không ghi giá trị `.env` vào tệp kết quả.

## Cách lặp lại (spacing)

- run1 của S1 (direct) và run1 của S2 (cf) chạy trọn chu kỳ: chặn rồi chờ AR tự
  gỡ sau 600 s (ghi được `ar_delete_s` ≈ 606–612 s, `unblock_s` ≈ 618–620 s) —
  bằng chứng timeout 600 s của cả hai nhánh.
- Các run còn lại dùng đường nhanh (phương án b của đề bài): sau khi xác nhận bị
  chặn, khởi động lại `wazuh-agent` trên máy chủ. Việc này vừa gỡ luật
  iptables/mục trong danh sách Cloudflare, vừa xóa trạng thái chống chặn lặp của
  execd, nên run kế tiếp chặn lại được ngay. Vì vậy các run đường nhanh không có
  `ar_delete_s`/`unblock_s` tự nhiên.

## S2 (cf): che thông tin

Mọi tệp của nhánh cf đã thay IP công cộng nhà bằng nhãn `HOME_PUBLIC_IP`
(`config.txt`, `alerts.json`, `active-responses.log`). Đã quét toàn bộ
`experiments/results/`: không còn IP thật.

## Loại trừ

- Một request thử nghiệm với tài khoản `xfftest` (kiểm tra ứng dụng có đọc header
  X-Forwarded-For không — kết luận: không, ứng dụng ghi IP kết nối thật) rơi vào
  khoảng thời gian của S4; nó dùng tài khoản khác nên là nhiễu không đáng kể
  (tối đa +1 vào 100100/100120 của một run S4).
- Các lần chạy kiểm thử đường ống (validate, bantest) nằm ngoài repo (scratchpad),
  không commit.

## S5

Không chạy được bản "đa IP thật" như đề bài (thêm IP phụ bằng `sudo ip addr add`
trên Kali) vì máy Kali không có quyền sudo khả dụng cho phiên này. Ứng dụng cũng
không đọc X-Forwarded-For nên không thể giả IP ở tầng header. Bằng chứng cho luật
100121 hiện có ở `experiments/results/s5-replay/` (phương pháp chèn log tổng hợp).
