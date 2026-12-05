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

### S5 theo phương pháp phát lại, 5 lần chạy (2026-12-05)

- Chạy [replay_auth.py](../../experiments/replay_auth.py) trên server theo quy trình trong docstring (chép vào `/tmp`, chạy bằng `setpriv` với uid 65532, xóa sau khi chạy), mỗi lần `--ips 6 --count 6 --interval 1`.
- Mỗi lần dùng một tài khoản riêng `s5run1` … `s5run5`, nên các lần chạy độc lập với nhau và với lưu lượng thật của `admin`, không cần chờ hết cửa sổ 300 giây của rule 100121. Các lần chạy cách nhau khoảng 26 giây.
- Trích cảnh báo theo tên tài khoản. Mỗi lần còn có một cảnh báo 5402 (sudo) do dòng lệnh khởi chạy script chứa tên tài khoản; cảnh báo này không thuộc kịch bản và được loại khỏi `alerts.json`.

### S6, 5 lần chạy trên mỗi nhánh (2026-12-05)

- Từ Kali, mỗi lần chạy gồm 3 lần `POST /login` với mật khẩu sai (dạng gõ nhầm), cách nhau 5 giây, rồi một lần với mật khẩu đúng. Tài khoản hợp lệ được đọc từ `.env` trên server vào biến shell, không in ra.
- Các lần chạy cách nhau 70 giây, để trong mọi cửa sổ 60 giây không có quá 3 lần thất bại.
- Nhánh direct qua `http://192.168.1.142/login` từ `192.168.1.183`; nhánh cf qua `https://monitor-lab.nguyencongthanh.io.vn/login`. Giữa hai nhánh chờ 310 giây để rule 100121 không gộp địa chỉ của hai nhánh cho cùng tài khoản `admin`.
- IP công khai của mạng gia đình (địa chỉ Cloudflare thấy) được thay bằng nhãn `HOME_PUBLIC_IP` trong mọi tệp của các lần chạy nhánh cf. `metrics.py` so khớp `srcip` theo chuỗi, nên kết quả trước và sau khi thay nhãn giống nhau (đã kiểm tra bằng `diff`).

## Kết quả kiểm tra

- `python3 -W error -m unittest experiments/test_metrics.py` đạt 6/6. [Mã kiểm thử](../../experiments/test_metrics.py)
- Đối chiếu giai đoạn 5 cho thấy cảnh báo 100111 lúc 06:51:58.638 UTC và 403 đầu tiên lúc 06:52:00.786 UTC, cách nhau 2,148 giây. Phản hồi 401 thứ mười lúc 06:51:57.110 UTC đi trước mốc chặn 3,676 giây, làm tròn thành 3,68 giây. Có 2 phản hồi 405 sau cảnh báo và trước mốc chặn (06:51:59.138 và 06:52:00.038). Hai phản hồi 405 còn lại xảy ra trước cảnh báo. Phản hồi đầu tiên không còn bị chặn lúc 07:02:30.095 UTC, tương ứng `unblock_s = 637.788`. [Dữ liệu gốc](../../experiments/results/verify-05-cloudflare/2026-11-10T065151Z/) · [Bảng thời gian giai đoạn 5](05-ar-cloudflare.md#vòng-đầy-đủ)

### S5 phát lại

Số liệu thô: [experiments/results/s5-replay/](../../experiments/results/s5-replay/), mỗi lần chạy gồm `replay.csv`, `config.txt`, `alerts.json`.

| Lần | Tài khoản | 100120 | 100121 | 100121 sau sự kiện thứ 6, giây |
|---|---|---|---|---|
| 1 | `s5run1` | 5 | 1 | 0,616 |
| 2 | `s5run2` | 5 | 1 | 0,957 |
| 3 | `s5run3` | 5 | 1 | 1,079 |
| 4 | `s5run4` | 5 | 1 | 1,323 |
| 5 | `s5run5` | 5 | 1 | 1,530 |

- Rule 100121 kích hoạt đúng một lần ở sự kiện thứ 6 trong cả 5 lần; trung bình 1,10 giây sau sự kiện thứ 6. Cảnh báo 100121 mang `srcip` của sự kiện thứ 6 (`198.51.100.6`).

### S6

Số liệu thô: [experiments/results/s6/](../../experiments/results/s6/), mỗi lần chạy gồm `attack.csv`, `config.txt`, `alerts.json`, `metrics.json`.

- Cả 10 lần chạy: 3 phản hồi 401 rồi 1 phản hồi 200, không có lỗi kết nối, `block_s` rỗng.
- Mỗi lần có đúng 3 cảnh báo rule cơ sở (100100 trên direct, 100110 trên cf) và 3 cảnh báo 100120, đều level dưới 10.
- Trong khoảng 12:20–12:39 UTC: không có cảnh báo level từ 10 nào của hai địa chỉ hoặc của tài khoản `admin`, và `active-responses.log` không có dòng nào. Một cảnh báo 31101 lúc 12:21:11 là request `GET /login` kiểm tra nhánh cf trước khi chạy, không thuộc kịch bản.
- Tỷ lệ cảnh báo sai với ngưỡng 10: 0/10.

### S1–S4 và S5 nhánh direct bằng công cụ sinh tải (2026-12-05)

Chạy bằng `brute-load.sh` ở kho tấn công riêng `kmam-brute-load` (ngoài repo này). Phương pháp chi tiết, cách giãn cách giữa các lần chạy (đường nhanh bằng restart `wazuh-agent`), che IP và các điểm loại trừ: [experiments/results/ATTACK-RUNS-NOTES.md](../../experiments/results/ATTACK-RUNS-NOTES.md). Ngưỡng của rule 100101 được đổi theo từng commit (`a402188` ngưỡng 5, `d51f70e` ngưỡng 20, `f2701af` khôi phục 10) và khôi phục về 10 khi xong.

- **S1** (direct, iptables), 15 lần = 5 × ba ngưỡng. Chặn 100% cả 15 lần. Thời gian tới cảnh báo trung bình: ngưỡng 5 là 2,88 s, ngưỡng 10 là 5,48 s, ngưỡng 20 là 10,51 s. Số request tới ứng dụng trước khi chặn: 6,0 / 11,0 / 20,4; sau cảnh báo luôn 0. Dirs: `experiments/results/s1/`.
- **S2** (cf, Cloudflare), 5 lần. Chặn 100% (403). Tới cảnh báo 7,97 s, tới 403 là 10,48 s; trung bình 2,4 request tới ứng dụng sau cảnh báo. Dirs: `experiments/results/s2/`.
- **S3** (direct, 401 rồi 200), 5 lần. 3/5 lần login đúng kịp hoàn tất → 100105 mức 13; 2/5 lần bị chặn trước khi login đúng. Dirs: `experiments/results/s3/`.
- **S4** (direct, dưới ngưỡng, 1 request/10 s), 5 lần. Chỉ 100100/100120, không 100101, không chặn — giới hạn phát hiện. Dirs: `experiments/results/s4/`.
- **S5 nhánh direct** (6 IP phụ `192.168.1.201`–`.206` trên wlan0), 5 lần, mỗi lần một tài khoản `s5dir1`–`s5dir5`. Rule 100121 kích hoạt 5/5, trung bình 6,31 s sau request đầu, mang srcip của IP thứ 6; không có AR. IP phụ đã gỡ sau khi chạy. Dirs: `experiments/results/s5-direct/`.

## Ghi chú cho báo cáo

- Mục 3.3 trình bày định dạng dữ liệu và quy trình thu số liệu của từng kịch bản.
- Mục 3.4 dùng các mốc phát hiện, chặn và số request tới ứng dụng để đối chiếu các lần chạy. Khi diễn giải mốc gỡ chặn, ghi rõ chu kỳ gửi request thăm dò và độ phân giải của nhật ký Active Response.
