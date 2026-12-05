# 07. Thực nghiệm và thu số liệu

## Mục tiêu

Tính các chỉ số của từng lần chạy từ dữ liệu phía client, cảnh báo Wazuh và nhật ký Active Response.

## Môi trường và phiên bản

- Python 3.14.8 khi kiểm tra, chỉ dùng thư viện chuẩn.

## Các bước thực hiện

### metrics.py (2026-12-03, Codex)

- Chạy `python3 experiments/metrics.py <run_dir>` để ghi `metrics.json` vào thư mục lần chạy và in kết quả. `attack.csv` có header `t_utc,status,latency_ms,error`. Thời điểm nhận phản hồi hoặc lỗi ghi theo ISO 8601 UTC với hậu tố `Z`. Mã HTTP và độ trễ tính bằng mili giây có thể để trống khi thiếu dữ liệu. `error` ghi chuỗi lỗi ngắn hoặc để trống. `config.txt` dùng các dòng `key=value`, cho phép chú thích bằng `#` và yêu cầu `srcip` theo phía máy chủ. Hai tệp log là tùy chọn. [Mã nguồn metrics.py](../../experiments/metrics.py)
- Mốc thời gian tính từ `t_utc` của dòng đầu tiên, theo giây và làm tròn đến ba chữ số thập phân. Script ghi mốc 200 đầu tiên, đếm theo mã HTTP và lỗi, tổng hợp cảnh báo theo rule cho `srcip` và chọn cảnh báo đầu tiên có level từ 10. Nhật ký Active Response có độ phân giải một giây theo UTC. Script lấy lần `add` đầu tiên và lần `delete` đầu tiên sau đó.
- Cloudflare trả 403 khi chặn. Với iptables DROP, client có thể chỉ quan sát được lỗi kết nối. Phép đo dùng 403 hoặc lỗi `timeout`, `refused`, `reset` làm dấu hiệu chặn. Mốc gỡ chặn quan sát được là lần đầu sau mốc chặn mà request không có các dấu hiệu này.
- Request được tính tới ứng dụng khi có mã HTTP khác 403 và 429. Script đếm từ đầu lần chạy và từ mốc cảnh báo đến trước mốc chặn, hoặc đến hết lần chạy nếu không có mốc chặn. Khi thiếu cảnh báo, bộ đếm từ mốc cảnh báo bằng 0.

## Kết quả kiểm tra

- `python3 -W error -m unittest experiments/test_metrics.py` đạt 6/6. [Mã kiểm thử](../../experiments/test_metrics.py)
- Đối chiếu giai đoạn 5 cho thấy cảnh báo 100111 lúc 06:51:58.638 UTC và 403 đầu tiên lúc 06:52:00.786 UTC, cách nhau 2,148 giây. Phản hồi 401 thứ mười lúc 06:51:57.110 UTC đi trước mốc chặn 3,676 giây, làm tròn thành 3,68 giây. Có 2 phản hồi 405 sau cảnh báo và trước mốc chặn (06:51:59.138 và 06:52:00.038). Hai phản hồi 405 còn lại xảy ra trước cảnh báo. Phản hồi đầu tiên không còn bị chặn lúc 07:02:30.095 UTC, tương ứng `unblock_s = 637.788`. [Dữ liệu gốc](../../experiments/results/verify-05-cloudflare/2026-11-10T065151Z/) · [Bảng thời gian giai đoạn 5](05-ar-cloudflare.md#vòng-đầy-đủ)

## Ghi chú cho báo cáo

- Mục 3.3 trình bày định dạng dữ liệu và quy trình thu số liệu của từng kịch bản.
- Mục 3.4 dùng các mốc phát hiện, chặn và số request tới ứng dụng để đối chiếu các lần chạy. Khi diễn giải mốc gỡ chặn, ghi rõ chu kỳ gửi request thăm dò và độ phân giải của nhật ký Active Response.
