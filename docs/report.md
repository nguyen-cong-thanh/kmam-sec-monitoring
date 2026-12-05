# LỜI NÓI ĐẦU

Chức năng đăng nhập là điểm tiếp xúc trực tiếp giữa ứng dụng web và Internet, và là mục tiêu thường xuyên của tấn công brute force. Kẻ tấn công dùng công cụ tự động để thử hàng loạt mật khẩu, rải một mật khẩu trên nhiều tài khoản hoặc dùng lại thông tin xác thực bị lộ từ dịch vụ khác. Các biện pháp tại ứng dụng như khóa tài khoản hay giới hạn số lần thử cần sửa từng ứng dụng và không chặn được kẻ tấn công ở tầng mạng. Trong khi đó, nhật ký truy cập của reverse proxy đã chứa phần lớn dấu hiệu của tấn công, nhưng cần được thu thập tập trung, phân tích tương quan và gắn với cơ chế phản ứng tự động. Hệ thống quản lý sự kiện và thông tin an ninh đáp ứng được yêu cầu này, và việc ứng dụng nó cho bài toán brute force đăng nhập là nội dung của đề tài "Giám sát và ngăn chặn tấn công Brute Force Web Login".

Đề tài xây dựng một hệ thống thực nghiệm gồm ứng dụng đăng nhập viết bằng Go, reverse proxy Nginx, Wazuh SIEM và Cloudflare. Ứng dụng được truy cập qua hai đường: trực tiếp tới máy chủ và qua Cloudflare Tunnel. Nhật ký truy cập của từng đường và nhật ký sự kiện đăng nhập của ứng dụng được thu thập về Wazuh. Bộ luật của đề tài đếm phản hồi 401 theo địa chỉ nguồn, phát hiện đăng nhập thành công sau chuỗi thất bại và phát hiện một tài khoản bị thử từ nhiều địa chỉ. Khi phát hiện brute force, Wazuh Active Response chặn địa chỉ tấn công bằng iptables với truy cập trực tiếp, hoặc bằng danh sách IP và WAF custom rule của Cloudflare với truy cập qua CDN. Đề tài còn triển khai giới hạn tốc độ tại Nginx để so sánh, gửi cảnh báo qua Telegram và ánh xạ cảnh báo sang các kỹ thuật T1110 của MITRE ATT&CK.

Kết quả chính gồm bốn điểm. Thứ nhất, địa chỉ thật của máy khách được xác định đúng trên cả hai đường, và máy khách từ xa không giả mạo được địa chỉ này bằng các trường tiêu đề đã kiểm thử. Thứ hai, bộ luật đạt 16 trên 16 tình huống kiểm thử tự động và hoạt động đúng với lưu lượng thật. Thứ ba, sáu kịch bản thực nghiệm được chạy với tổng cộng 50 lần, mỗi kịch bản ít nhất 5 lần, trong đó luật chặn của iptables có hiệu lực trong vòng 0,37 giây sau cảnh báo ở lần kiểm tra khi triển khai và không cho yêu cầu nào tới ứng dụng sau cảnh báo, vòng chặn qua Cloudflare mất trung bình 2,50 giây từ cảnh báo tới khi máy khách nhận phản hồi 403 đầu tiên, và cả hai tự gỡ chặn sau thời hạn. Thứ tư, đề tài xác định các giới hạn của phương pháp, trong đó có sự phụ thuộc vào mã trạng thái 401 và ngữ nghĩa của phép so sánh địa chỉ khác nhau trong luật tương quan của Wazuh.

Báo cáo gồm ba chương. Chương I trình bày tổng quan về tấn công brute force vào chức năng đăng nhập web, hệ thống SIEM và Wazuh, các thành phần Nginx, iptables, Cloudflare, cùng các giải pháp liên quan. Chương II phân tích yêu cầu và trình bày thiết kế kiến trúc, thu thập nhật ký, luật phát hiện và cơ chế phản ứng tự động. Chương III trình bày môi trường thực nghiệm, quá trình triển khai, các kịch bản thực nghiệm, kết quả và đánh giá. Phần kết luận tổng kết kết quả đạt được, các hạn chế và hướng phát triển.

# CHƯƠNG I. TỔNG QUAN VỀ TẤN CÔNG BRUTE FORCE VÀ GIÁM SÁT AN TOÀN THÔNG TIN

Chương này trình bày cơ sở lý thuyết cho toàn bộ đề tài. Nội dung gồm bốn phần: đặc điểm của tấn công brute force nhắm vào chức năng đăng nhập web, hệ thống quản lý sự kiện và thông tin an ninh với Wazuh làm đại diện, các thành phần hạ tầng tham gia vào việc giám sát và ngăn chặn, và một số giải pháp liên quan. Các khái niệm được giới thiệu ở đây là nền tảng cho phần thiết kế và phần thực nghiệm ở các chương sau.

## 1.1. Tấn công Brute Force vào chức năng đăng nhập web

### 1.1.1. Khái niệm và cơ chế hoạt động

Tấn công brute force là việc thử lần lượt nhiều mật khẩu, lấy từ từ điển hoặc từ một nguồn khác, đối với một tài khoản [1]. Trong mô hình ATT&CK của MITRE, hành vi này được xếp vào kỹ thuật T1110 Brute Force thuộc nhóm chiến thuật Credential Access, tức là nhóm hành vi nhằm chiếm đoạt thông tin xác thực [2]. Mục tiêu của kẻ tấn công là tìm được một cặp tên đăng nhập và mật khẩu hợp lệ để truy cập trái phép vào hệ thống.

Đối với ứng dụng web, chức năng đăng nhập là điểm tiếp xúc trực tiếp với Internet và có thể được gọi tự động với số lượng lớn. Mỗi lần thử là một yêu cầu HTTP, thường là `POST` tới một đường dẫn cố định như `/login`, mang theo tên đăng nhập và mật khẩu ứng viên. Máy chủ xử lý yêu cầu và trả về một phản hồi. Kẻ tấn công phân biệt lần thử thành công với lần thử thất bại dựa trên đặc điểm của phản hồi, chẳng hạn mã trạng thái HTTP, độ dài nội dung hoặc chuyển hướng.

Quá trình tấn công có thể mô tả qua ba bước lặp lại. Bước thứ nhất là chọn cặp thông tin xác thực tiếp theo từ danh sách ứng viên. Bước thứ hai là gửi yêu cầu đăng nhập tới máy chủ. Bước thứ ba là phân loại phản hồi. Nếu phản hồi cho thấy đăng nhập thành công, quá trình dừng lại, nếu không thì quay lại bước thứ nhất. Do các bước được tự động hóa, tốc độ tấn công chỉ bị giới hạn bởi băng thông, độ trễ mạng và khả năng xử lý của máy chủ, trừ khi hệ thống có cơ chế hạn chế số lần thử.

Hệ quả của tấn công brute force không chỉ là nguy cơ lộ tài khoản. MITRE ghi nhận rằng việc dò mật khẩu có thể gây ra nhiều lần xác thực thất bại và dẫn tới khóa tài khoản [3]. Ngoài ra, lưu lượng đăng nhập lớn làm tăng tải cho máy chủ ứng dụng và làm nhiễu nhật ký, gây khó khăn cho việc phân tích các sự kiện khác.

### 1.1.2. Phân loại theo kỹ thuật T1110 của MITRE: dò mật khẩu, rải mật khẩu và nhồi thông tin đăng nhập

MITRE ATT&CK chia kỹ thuật T1110 thành các kỹ thuật con theo cách kẻ tấn công kết hợp tài khoản và mật khẩu. Đề tài quan tâm tới ba kỹ thuật con áp dụng cho đăng nhập trực tuyến, được tóm tắt trong Bảng 1.1.

<div align="center"><em>Bảng 1.1. Ba kỹ thuật con của T1110 liên quan đến đăng nhập web</em></div>

| Mã | Tên | Cách kết hợp tài khoản và mật khẩu | Dấu hiệu phát hiện theo MITRE |
|---|---|---|---|
| T1110.001 | Password Guessing | Nhiều mật khẩu cho một tài khoản | Nhiều lần thất bại trên nhật ký đăng nhập của ứng dụng web |
| T1110.003 | Password Spraying | Một hoặc một số ít mật khẩu cho nhiều tài khoản | Nhiều lần thất bại với cùng một mật khẩu trên nhiều tài khoản trong một khoảng thời gian |
| T1110.004 | Credential Stuffing | Các cặp thông tin xác thực bị lộ từ dịch vụ khác | Nhiều cặp tên đăng nhập và mật khẩu khác nhau từ một IP trong thời gian ngắn |

Dò mật khẩu (T1110.001) là dạng trực tiếp nhất. Kẻ tấn công chọn một tài khoản và thử lần lượt các mật khẩu. Kỹ thuật này có thể tính hoặc không tính đến chính sách khóa tài khoản sau một số lần thất bại của mục tiêu [3]. Do tập trung vào một tài khoản, dạng tấn công này tạo ra chuỗi thất bại dày đặc gắn với một tài khoản và thường với một địa chỉ nguồn.

Rải mật khẩu (T1110.003) đảo ngược cách tiếp cận trên. Kẻ tấn công dùng một mật khẩu phổ biến cho nhiều tài khoản khác nhau nhằm tránh việc khóa tài khoản, vốn thường xảy ra khi thử nhiều lần trên một tài khoản [4]. MITRE cũng ghi nhận rằng kẻ tấn công có thể chủ động giảm tốc độ rải mật khẩu để không vượt qua ngưỡng cảnh báo [4]. Đặc điểm này cho thấy giới hạn của các luật phát hiện dựa trên tần suất cố định.

Nhồi thông tin đăng nhập (T1110.004) dựa vào thói quen dùng lại mật khẩu. Kẻ tấn công sử dụng các cặp thông tin xác thực lấy từ dữ liệu bị lộ của những dịch vụ không liên quan [5]. Mỗi cặp chỉ được thử một vài lần, nhưng tổng số lần thử từ một nguồn trong thời gian ngắn vẫn lớn. OWASP đánh giá xác thực đa yếu tố là biện pháp phòng vệ hiệu quả nhất trước phần lớn các tấn công liên quan đến mật khẩu, kể cả nhồi thông tin đăng nhập và rải mật khẩu [6].

Ba kỹ thuật con khác nhau ở thực thể bị tấn công tập trung. Dò mật khẩu và nhồi thông tin đăng nhập từ một nguồn tạo ra nhiều lần thất bại gắn với một địa chỉ IP. Rải mật khẩu và các biến thể phân tán tạo ra lần thất bại trải trên nhiều tài khoản hoặc nhiều địa chỉ IP. Vì vậy, một hệ thống giám sát cần đếm sự kiện theo cả địa chỉ nguồn lẫn theo tài khoản. Đây là cơ sở cho việc thiết kế hai nhóm luật phát hiện, một nhóm đếm theo địa chỉ nguồn và một nhóm đếm theo tài khoản.

### 1.1.3. Công cụ tấn công phổ biến

Các công cụ tấn công brute force tự động hóa vòng lặp chọn thông tin xác thực, gửi yêu cầu và phân loại phản hồi. Một công cụ được sử dụng rộng rãi là THC-Hydra. Đây là công cụ dò đăng nhập qua mạng, hỗ trợ nhiều giao thức như SSH, FTP, RDP, SMB, MySQL và biểu mẫu HTTP gửi bằng phương thức `POST` [7]. Với biểu mẫu web, người dùng công cụ khai báo đường dẫn, tên các trường và chuỗi đặc trưng của phản hồi thất bại, và công cụ dựa vào đó để xác định lần thử thành công.

Bên cạnh các công cụ có sẵn, kẻ tấn công có thể tự viết script bằng các ngôn ngữ như Python để điều chỉnh tốc độ gửi, thứ tự thử hoặc cách phân bổ yêu cầu giữa các địa chỉ nguồn. Cách làm này cho phép mô phỏng các hành vi khó phát hiện hơn, chẳng hạn tấn công tốc độ thấp hoặc tấn công phân tán. Trong đề tài, công cụ sinh tải phục vụ thực nghiệm được đặt trong một kho mã riêng và chỉ dùng trong môi trường thí nghiệm của nhóm. Mỗi yêu cầu do công cụ gửi được ghi lại kèm thời điểm, mã trạng thái, độ trễ và lỗi kết nối, làm dữ liệu đối chiếu cho các chỉ số đánh giá.

### 1.1.4. Dấu hiệu nhận biết trong nhật ký HTTP

Nhật ký truy cập của máy chủ web là nguồn dữ liệu chính để nhận biết tấn công brute force. Định dạng `combined` của Nginx ghi cho mỗi yêu cầu các trường: địa chỉ máy khách, người dùng xác thực HTTP, thời điểm, dòng yêu cầu, mã trạng thái, số byte gửi đi, trường Referer và trường User-Agent [8]. Một dòng nhật ký của yêu cầu đăng nhập thất bại trong hệ thống thực nghiệm có dạng sau:

```
HOME_PUBLIC_IP - - [10/Nov/2026:02:04:44 +0000] "POST /login HTTP/1.1" 401 20 "-" "curl/8.22.0"
```

Từ các trường này, có thể nhận diện bốn dấu hiệu của tấn công brute force. Dấu hiệu thứ nhất là số lượng lớn yêu cầu `POST` tới đường dẫn đăng nhập từ cùng một địa chỉ IP trong thời gian ngắn. Dấu hiệu thứ hai là tỷ lệ cao các phản hồi biểu thị đăng nhập thất bại. Dấu hiệu thứ ba là một phản hồi thành công xuất hiện ngay sau chuỗi thất bại, phù hợp với mô tả "nhiều lần đăng nhập thất bại rồi một lần thành công" trong chiến lược phát hiện của MITRE cho T1110 [2]. Dấu hiệu thứ tư là trường User-Agent mang giá trị của công cụ tự động thay vì trình duyệt. Tuy nhiên, dấu hiệu này dễ bị giả mạo nên chỉ có giá trị tham khảo.

Khả năng nhận biết lần thử thất bại phụ thuộc vào cách ứng dụng phản hồi. Nhiều biểu mẫu đăng nhập trả về mã 200 kèm thông báo lỗi trong nội dung, hoặc mã 302 chuyển hướng, cho cả trường hợp đúng lẫn sai. Khi đó nhật ký truy cập không phân biệt được hai trường hợp nếu chỉ dựa vào mã trạng thái. Đề tài giải quyết vấn đề này bằng một ứng dụng đăng nhập trả về mã 401 khi sai và 200 khi đúng. Đây là một giả định của phương pháp phát hiện dựa trên mã trạng thái, và được nêu lại trong phần đánh giá hạn chế của giải pháp.

Nhật ký truy cập còn thiếu một thông tin quan trọng: tên tài khoản được thử. Tên đăng nhập nằm trong thân yêu cầu `POST`, không xuất hiện trong định dạng `combined`. Do đó, để phát hiện rải mật khẩu hoặc tấn công phân tán nhắm vào một tài khoản, cần một nguồn nhật ký bổ sung từ phía ứng dụng, ghi lại tên tài khoản cùng kết quả đăng nhập. Hệ thống trong đề tài dùng nhật ký sự kiện đăng nhập dạng JSON do ứng dụng ghi ra cho mục đích này.

## 1.2. Hệ thống quản lý sự kiện và thông tin an ninh SIEM

### 1.2.1. Khái niệm và chức năng

Hệ thống quản lý sự kiện và thông tin an ninh, viết tắt là SIEM, được NIST định nghĩa là chương trình cung cấp khả năng ghi nhật ký tập trung cho nhiều loại nhật ký khác nhau [9]. Trong thực tế vận hành, khái niệm SIEM bao gồm cả các chức năng xử lý trên dữ liệu đã thu thập. Có thể tóm tắt các chức năng đó thành năm nhóm.

Nhóm chức năng thứ nhất là thu thập. Hệ thống nhận nhật ký từ máy chủ, thiết bị mạng và ứng dụng, thường thông qua agent cài trên máy nguồn hoặc qua giao thức syslog. Nhóm thứ hai là chuẩn hóa. Mỗi nguồn có định dạng riêng, nên hệ thống phải tách các trường như địa chỉ nguồn, tên người dùng hay mã trạng thái về một tập tên thống nhất. Nhóm thứ ba là phân tích và tương quan. Hệ thống áp dụng các luật lên từng sự kiện và lên chuỗi sự kiện theo thời gian để sinh cảnh báo. Nhóm thứ tư là lưu trữ và tra cứu, phục vụ điều tra sau sự cố. Nhóm thứ năm là phản ứng, gồm thông báo cho người vận hành và thực thi hành động tự động.

Đối với tấn công brute force, chức năng tương quan có vai trò quyết định. Một lần đăng nhập thất bại riêng lẻ là sự kiện bình thường, có thể do người dùng gõ nhầm. Chỉ khi nhiều lần thất bại được gom lại theo cùng địa chỉ nguồn hoặc cùng tài khoản trong một cửa sổ thời gian, chuỗi sự kiện mới mang ý nghĩa tấn công. Do đó, chất lượng phát hiện phụ thuộc vào cách chọn khóa gom nhóm, độ dài cửa sổ và ngưỡng số lần.

### 1.2.2. Kiến trúc và thành phần của Wazuh

Wazuh là nền tảng giám sát an ninh mã nguồn mở, gồm một agent (tác tử) chạy trên các điểm cuối và ba thành phần trung tâm là Wazuh manager (máy chủ Wazuh), Wazuh indexer và Wazuh dashboard [10]. Kiến trúc này được minh họa ở Hình 1.1.

```mermaid
flowchart LR
    A[Wazuh agent<br/>trên điểm cuối] -->|sự kiện, TCP 1514| S[Wazuh manager<br/>analysisd, execd, integratord]
    S -->|cảnh báo qua Filebeat, TLS| I[Wazuh indexer]
    D[Wazuh dashboard] -->|truy vấn| I
    D -->|Wazuh API, TCP 55000| S
    S -.->|lệnh Active Response| A
```

<div align="center"><em>Hình 1.1. Các thành phần của Wazuh và luồng dữ liệu giữa chúng</em></div>

Agent chạy trên máy cần giám sát, đọc các tệp nhật ký được cấu hình và gửi sự kiện về manager. Theo mặc định, dịch vụ tiếp nhận kết nối của agent lắng nghe trên cổng TCP 1514 [10]. Ngoài thu thập, agent còn thực thi các lệnh phản ứng do manager gửi xuống. Agent có thể được quản lý cấu hình từ xa thông qua manager [11].

Wazuh manager là nơi phân tích dữ liệu. Manager giải mã sự kiện nhận được, áp dụng luật và sinh cảnh báo [11]. Các cảnh báo được chuyển sang indexer qua Filebeat với kết nối mã hóa TLS [10]. Manager cũng cung cấp Wazuh API, mặc định trên cổng TCP 55000, cho dashboard và các công cụ quản trị [10].

Wazuh indexer là công cụ tìm kiếm và phân tích, lưu trữ các cảnh báo do manager sinh ra [11]. Wazuh dashboard là giao diện web để trực quan hóa, tra cứu dữ liệu và quản lý cấu hình Wazuh [11]. Dashboard truy vấn cả indexer và API của manager [10].

Trong đề tài, manager, indexer và dashboard được triển khai trên một máy bằng Docker theo mô hình một nút. Agent được cài trực tiếp trên hệ điều hành của máy chủ web chứ không chạy trong container. Lý do là script chặn của Wazuh phải thay đổi iptables của chính máy chủ, điều mà một agent chạy trong container không thực hiện được.

### 1.2.3. Cơ chế decoder, luật và tương quan sự kiện

Mỗi sự kiện tới manager đi qua hai giai đoạn: giải mã bằng decoder và đánh giá bằng luật. Decoder trích xuất thông tin từ sự kiện và tách thành các trường phục vụ phân tích. Quá trình giải mã gồm bước tiền giải mã, lấy các trường đầu dòng như thời điểm, tên máy và tên chương trình khi sự kiện có phần đầu kiểu syslog, và bước giải mã phần còn lại của thông điệp [12]. Decoder có thể tổ chức theo quan hệ cha con, trong đó decoder con chỉ chạy khi decoder cha đã khớp [12]. Wazuh có sẵn decoder `web-accesslog` cho nhật ký truy cập dạng `combined` và decoder `json` cho nhật ký dạng JSON. Hệ thống thực nghiệm dùng lại cả hai decoder này.

Luật là phần quyết định sự kiện nào trở thành cảnh báo. Mỗi luật có một mã định danh, một mức độ từ 0 đến 16 và tập điều kiện trên các trường đã giải mã. Luật mức 0 dùng để lọc, không sinh cảnh báo. Với cấu hình mặc định, chỉ các luật từ mức 3 trở lên mới được ghi thành cảnh báo. Luật có thể kế thừa luật khác thông qua điều kiện `if_sid`, tạo thành cây luật mà ở đó luật con chỉ được xét khi luật cha đã khớp.

Tương quan sự kiện trong Wazuh được thực hiện bằng các luật có trạng thái. Thuộc tính `frequency` quy định số lần khớp cần đạt trước khi luật kích hoạt, nhận giá trị từ 2 đến 9999, còn thuộc tính `timeframe` là cửa sổ thời gian tính bằng giây [13]. Điều kiện `if_matched_sid` khớp khi một luật có mã cho trước đã kích hoạt trong khoảng thời gian quy định, còn điều kiện `if_matched_group` hoạt động tương tự nhưng theo tên nhóm luật [13]. Các tùy chọn `same_srcip` và `different_srcip` yêu cầu địa chỉ nguồn đã giải mã giống nhau hoặc khác nhau giữa các sự kiện, và `same_user` cùng `different_user` áp dụng tương tự cho trường người dùng [13]. Tổ hợp các điều kiện này cho phép diễn đạt các mẫu như "10 lần thất bại trong 60 giây từ cùng một IP" hoặc "một lần thành công sau cảnh báo brute force từ cùng một IP".

Để kiểm tra decoder và luật trước khi triển khai, Wazuh cung cấp công cụ `wazuh-logtest`. Công cụ này dùng chung tập luật với bộ máy phân tích, và mỗi phiên kiểm tra nạp tập luật riêng, theo dõi số lần một luật đã khớp trong phiên [14]. Nhờ đó, các luật tương quan có thể được kiểm thử bằng cách gửi một chuỗi sự kiện mẫu vào cùng một phiên.

Luật còn có thể gắn với kỹ thuật trong MITRE ATT&CK thông qua khối `mitre`. Khi luật kích hoạt, cảnh báo mang theo mã kỹ thuật cùng chiến thuật tương ứng, và dashboard tổng hợp các cảnh báo theo ma trận ATT&CK [15].

### 1.2.4. Cơ chế Active Response

Active Response là cơ chế thực thi script trên các điểm cuối khi một cảnh báo khớp với mã luật, mức độ hoặc nhóm luật được cấu hình [16]. Phản ứng được chia thành hai loại. Phản ứng không trạng thái là hành động một lần, không có bước hoàn tác. Phản ứng có trạng thái thực hiện hành động và hoàn tác sau một khoảng thời gian [16]. Chặn địa chỉ IP trong một khoảng thời gian rồi tự gỡ là ví dụ điển hình của phản ứng có trạng thái.

Script Active Response được đặt trong thư mục `/var/ossec/active-response/bin` trên máy Linux. Script nhận qua đầu vào chuẩn một thông điệp JSON chứa toàn bộ cảnh báo, danh sách tham số bổ sung và đường dẫn chương trình [17]. Với phản ứng có trạng thái, khối `active-response` trong tệp cấu hình của manager phải khai báo giá trị `timeout` [17]. Khi hết thời gian này, agent gọi lại script với lệnh hoàn tác. Thuộc tính `location` xác định nơi thực thi, trong đó giá trị `local` nghĩa là script chạy trên chính agent đã gửi sự kiện.

Wazuh có sẵn một số script phản ứng, trong đó có các script chặn truy cập mạng từ địa chỉ độc hại [16]. Script `firewall-drop` thêm luật loại bỏ gói tin vào iptables của máy chạy agent. Ngoài các script có sẵn, người quản trị có thể viết script riêng theo cùng giao thức. Đề tài sử dụng cả hai: `firewall-drop` cho nhánh truy cập trực tiếp và một script tự viết gọi API của Cloudflare cho nhánh đi qua Cloudflare.

Bên cạnh Active Response, Wazuh còn có mô-đun tích hợp với dịch vụ bên ngoài. Mô-đun này gửi các cảnh báo từ một mức độ cho trước trở lên tới script tích hợp. Script tích hợp tự viết phải có tên bắt đầu bằng `custom-` và đặt trong `/var/ossec/integrations/`. Script nhận ba tham số là đường dẫn tệp JSON chứa cảnh báo, giá trị `api_key` và giá trị `hook_url` [18]. Đề tài dùng mô-đun này để gửi cảnh báo qua Telegram.

## 1.3. Các thành phần hỗ trợ giám sát và ngăn chặn

### 1.3.1. Reverse proxy Nginx và định dạng nhật ký truy cập

Reverse proxy là máy chủ trung gian nhận yêu cầu từ máy khách và chuyển tiếp tới máy chủ ứng dụng phía sau. Đặt reverse proxy trước ứng dụng đăng nhập mang lại hai lợi ích cho bài toán giám sát. Thứ nhất, mọi yêu cầu đều đi qua một điểm, nên nhật ký truy cập phản ánh đầy đủ lưu lượng tới ứng dụng. Thứ hai, proxy có thể áp dụng các biện pháp kiểm soát như giới hạn tốc độ mà không cần sửa ứng dụng. Đề tài sử dụng Nginx cho vai trò này.

Nginx ghi nhật ký truy cập bằng mô-đun `ngx_http_log_module`. Định dạng `combined` được định nghĩa sẵn bằng chuỗi `'$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"'`, và được dùng khi chỉ thị `access_log` không chỉ định định dạng [8]. Một biến không có giá trị được ghi thành dấu gạch ngang [8]. Việc giữ nguyên định dạng chuẩn này cho phép dùng decoder có sẵn của Wazuh mà không phải viết decoder riêng.

Trường `$remote_addr` là địa chỉ của bên kết nối TCP tới Nginx. Khi giữa máy khách và Nginx có thêm một tầng trung gian như CDN hay đường hầm, trường này chứa địa chỉ của tầng trung gian chứ không phải của máy khách. Mô-đun `ngx_http_realip_module` giải quyết vấn đề bằng cách thay địa chỉ máy khách bằng giá trị lấy từ một trường tiêu đề. Chỉ thị `set_real_ip_from` khai báo các địa chỉ đáng tin cậy được phép gửi địa chỉ thay thế, còn chỉ thị `real_ip_header` chỉ định trường tiêu đề chứa địa chỉ đó [19]. Nếu không giới hạn nguồn tin cậy, một máy khách bất kỳ có thể tự đặt trường tiêu đề để giả mạo địa chỉ, làm sai lệch cả luật phát hiện lẫn hành động chặn.

Nginx còn có mô-đun `ngx_http_limit_req_module` để giới hạn tốc độ yêu cầu theo một khóa, thường là địa chỉ IP, theo phương pháp thùng rò (leaky bucket) [20]. Chỉ thị `limit_req_zone` khai báo vùng nhớ dùng chung, khóa và tốc độ, tính theo số yêu cầu mỗi giây hoặc mỗi phút. Chỉ thị `limit_req` áp dụng vùng đó cho một ngữ cảnh, với tham số `burst` cho phép một số yêu cầu vượt mức và tham số `nodelay` để không trì hoãn các yêu cầu vượt mức nằm trong `burst` [20]. Yêu cầu vượt quá `burst` bị từ chối với mã trạng thái do `limit_req_status` quy định, mặc định là 503 [20]. Đề tài dùng cơ chế này như một phần mở rộng để so sánh việc chặn sớm tại proxy với việc chặn thông qua SIEM.

### 1.3.2. Tường lửa iptables

iptables là công cụ thiết lập, duy trì và kiểm tra các luật lọc gói tin IPv4 trong nhân Linux [21]. Luật được tổ chức thành các bảng, mỗi bảng có các chuỗi dựng sẵn và có thể có chuỗi do người dùng định nghĩa. Bảng `filter` là bảng mặc định, gồm ba chuỗi dựng sẵn: `INPUT` cho gói tin gửi tới tiến trình trên máy, `FORWARD` cho gói tin được định tuyến qua máy và `OUTPUT` cho gói tin do máy tạo ra [21]. Mỗi luật gồm điều kiện khớp và đích xử lý, trong đó đích `DROP` loại bỏ gói tin, còn `ACCEPT` cho gói tin đi qua [21].

Chặn một địa chỉ IP bằng iptables có ưu điểm là thực hiện ngay trên máy chủ, có hiệu lực tức thì và không phụ thuộc vào dịch vụ bên ngoài. Tuy nhiên, phương pháp này có hai giới hạn liên quan trực tiếp đến kiến trúc của đề tài. Giới hạn thứ nhất là iptables chỉ thấy địa chỉ của bên kết nối trực tiếp. Khi lưu lượng đi qua Cloudflare, kết nối tới máy chủ xuất phát từ hạ tầng của Cloudflare hoặc từ tiến trình đường hầm trên chính máy chủ, nên chặn địa chỉ của kẻ tấn công ở iptables không có tác dụng. Giới hạn thứ hai liên quan đến Docker. Docker tự tạo luật tường lửa để cách ly mạng và công bố cổng cho container, và lưu lượng tới cổng đã công bố được định tuyến trong bảng `nat` trước khi tới các chuỗi `INPUT` và `OUTPUT` mà các công cụ như ufw sử dụng [22]. Do đó, một luật chặn đặt ở chuỗi `INPUT` có thể không áp dụng cho dịch vụ chạy trong container. Điểm này được kiểm chứng bằng thực nghiệm trong đề tài.

### 1.3.3. Cloudflare, Custom List và WAF custom rule

Cloudflare là dịch vụ mạng phân phối nội dung và bảo mật, hoạt động như một reverse proxy đặt trước máy chủ gốc. Khi tên miền được proxy qua Cloudflare, máy khách kết nối tới hạ tầng của Cloudflare, và Cloudflare chuyển yêu cầu tới máy chủ gốc. Địa chỉ của máy khách được truyền tới máy chủ gốc qua trường tiêu đề `CF-Connecting-IP`. Cloudflare khuyến nghị nhật ký và ứng dụng đọc trường này thay vì `X-Forwarded-For`, vì trường này chỉ chứa một địa chỉ [23].

Cloudflare Tunnel cho phép đưa dịch vụ ra Internet mà máy chủ gốc không cần địa chỉ IP công khai. Tiến trình `cloudflared` chạy trên máy chủ gốc và tạo các kết nối chỉ theo chiều đi ra tới mạng của Cloudflare [24]. Vì không có cổng lắng nghe từ bên ngoài, máy chủ có thể nằm sau NAT và tường lửa có thể chặn mọi kết nối đi vào [24]. Đây là cách máy chủ thực nghiệm của đề tài, đặt trong mạng gia đình, được công bố qua tên miền con `monitor-lab.nguyencongthanh.io.vn`.

Để chặn kẻ tấn công ở biên Cloudflare, đề tài dùng kết hợp hai tính năng của Cloudflare WAF. Tính năng thứ nhất là List, cho phép gom các địa chỉ IP, tên máy chủ hoặc số hiệu mạng thành danh sách để biểu thức của custom rule tham chiếu theo tên, và khi danh sách thay đổi, mọi custom rule dùng danh sách đều được cập nhật [25]. Gói Free cho phép một danh sách tùy chỉnh với tổng cộng tối đa 10.000 phần tử, và danh sách IP được hỗ trợ ở mọi gói [25]. Tính năng thứ hai là custom rule, gồm một biểu thức viết bằng ngôn ngữ Rules và một hành động như Block hoặc Managed Challenge [26]. Các custom rule được đánh giá theo thứ tự, và hành động Block dừng việc đánh giá các custom rule còn lại [26]. Gói Free cho phép 5 custom rule [26].

Cách kết hợp này tách việc định nghĩa chính sách chặn khỏi việc cập nhật danh sách bị chặn. Custom rule chặn được tạo một lần, với biểu thức giới hạn trong tên miền con của thực nghiệm và kiểm tra địa chỉ nguồn có thuộc danh sách hay không. Sau đó, cơ chế phản ứng tự động chỉ cần thêm hoặc xóa phần tử trong danh sách. Nhờ vậy, việc chặn không ảnh hưởng tới các tên miền con khác dùng chung vùng tên miền.

## 1.4. Các nghiên cứu và giải pháp liên quan

Phòng chống tấn công brute force vào chức năng đăng nhập đã được đề cập trong nhiều tiêu chuẩn và công cụ. Các giải pháp có thể chia thành bốn nhóm theo vị trí áp dụng: tại ứng dụng, tại máy chủ dựa trên nhật ký, tại proxy và tại biên mạng. Mục này tóm tắt từng nhóm và nêu điểm khác biệt của hướng tiếp cận dựa trên SIEM trong đề tài.

Nhóm thứ nhất là các biện pháp tại ứng dụng. Hướng dẫn xác thực của NIST SP 800-63B yêu cầu bên xác minh phải có cơ chế giới hạn tốc độ, hạn chế số lần xác thực thất bại có thể thực hiện trên một tài khoản [27]. OWASP mô tả hai biện pháp tương ứng là giới hạn tần suất đăng nhập và khóa tài khoản sau một số lần thất bại, đồng thời khuyến nghị gắn bộ đếm thất bại với tài khoản chứ không chỉ với địa chỉ nguồn [1]. MITRE cũng liệt kê chính sách khóa tài khoản là biện pháp giảm thiểu cho T1110, kèm lưu ý rằng chính sách quá chặt có thể tạo ra tình trạng từ chối dịch vụ đối với người dùng hợp lệ [2]. Ưu điểm của nhóm này là có đầy đủ ngữ cảnh về tài khoản, còn nhược điểm là phải sửa từng ứng dụng và không chặn được kẻ tấn công ở tầng mạng.

Nhóm thứ hai là các công cụ đọc nhật ký trên máy chủ và chặn ở tường lửa. Fail2ban là đại diện tiêu biểu. Công cụ quét các tệp nhật ký, cấm địa chỉ IP có quá nhiều lần đăng nhập thất bại bằng cách cập nhật luật tường lửa để từ chối kết nối mới trong một khoảng thời gian cấu hình được [28]. Fail2ban hoạt động với các nhật ký chuẩn của sshd hay Apache và có thể cấu hình cho tệp nhật ký bất kỳ [28]. Chính tài liệu của Fail2ban lưu ý rằng công cụ chỉ giảm tần suất thử xác thực sai chứ không loại bỏ rủi ro của cơ chế xác thực yếu [28]. Fail2ban xử lý cục bộ trên từng máy, không có kho lưu trữ tập trung và không có khả năng tương quan sự kiện giữa nhiều nguồn.

Nhóm thứ ba là giới hạn tốc độ tại reverse proxy, ví dụ mô-đun `limit_req` của Nginx [20]. Biện pháp này phản ứng ngay trên từng yêu cầu, không phụ thuộc vào độ trễ của hệ thống phân tích. Tuy nhiên, proxy chỉ đếm số yêu cầu, không phân biệt đăng nhập đúng hay sai, và không lưu lại cảnh báo phục vụ điều tra. OWASP lưu ý thêm rằng biện pháp giảm thiểu không nên dựa vào một ngưỡng khối lượng cố định có thể dự đoán, và việc chặn địa chỉ IP không nên là lớp phòng vệ duy nhất hoặc chính [6].

Nhóm thứ tư là tường lửa ứng dụng web ở biên mạng, như custom rule và danh sách IP của Cloudflare [25], [26]. Chặn ở biên giúp lưu lượng của kẻ tấn công không tới được máy chủ gốc. Tuy vậy, quyết định chặn cần có nguồn phát hiện. Nếu không có tích hợp, danh sách chặn phải được cập nhật thủ công.

Hướng tiếp cận của đề tài kết hợp các nhóm trên thông qua SIEM. Wazuh thu thập tập trung nhật ký của proxy và ứng dụng, áp dụng luật tương quan theo địa chỉ IP lẫn theo tài khoản, lưu trữ cảnh báo, và kích hoạt hành động chặn ở đúng tầng phù hợp với đường đi của lưu lượng: iptables cho truy cập trực tiếp, Cloudflare cho truy cập qua CDN. Giới hạn tốc độ tại proxy được triển khai như một cấu hình tùy chọn để so sánh. Bảng 1.2 tóm tắt sự khác biệt giữa các nhóm.

<div align="center"><em>Bảng 1.2. So sánh các nhóm giải pháp chống brute force đăng nhập</em></div>

| Tiêu chí | Tại ứng dụng | Fail2ban | Giới hạn tốc độ tại proxy | WAF ở biên | SIEM và Active Response |
|---|---|---|---|---|---|
| Biết kết quả đăng nhập | Có | Có, qua nhật ký | Không | Không | Có, qua nhật ký |
| Đếm theo tài khoản | Có | Hạn chế | Không | Không | Có, khi ứng dụng ghi tên tài khoản |
| Tương quan nhiều nguồn | Không | Không | Không | Không | Có |
| Lưu trữ cảnh báo tập trung | Không | Không | Không | Có, trong nhật ký sự kiện của WAF | Có |
| Chặn trước khi tới máy chủ | Không | Không | Không | Có | Có, khi kết hợp với WAF |
| Độ trễ phản ứng | Tức thì | Phụ thuộc chu kỳ đọc nhật ký | Tức thì | Tức thì sau khi có luật | Phụ thuộc chu kỳ thu thập và phân tích |

## 1.5. Kết luận chương 1

Chương I đã trình bày khái niệm, cơ chế và phân loại tấn công brute force vào chức năng đăng nhập web theo kỹ thuật T1110 của MITRE ATT&CK. Ba kỹ thuật con dò mật khẩu, rải mật khẩu và nhồi thông tin đăng nhập khác nhau ở thực thể bị tấn công tập trung, nên việc phát hiện cần đếm sự kiện theo cả địa chỉ IP và tài khoản. Nhật ký truy cập dạng `combined` cung cấp địa chỉ nguồn và mã trạng thái nhưng không chứa tên tài khoản, do đó cần nhật ký bổ sung từ ứng dụng.

Chương cũng đã giới thiệu kiến trúc Wazuh, cơ chế decoder, luật tương quan và Active Response, cùng các thành phần hỗ trợ gồm Nginx, iptables và Cloudflare. Hai vấn đề kỹ thuật được xác định cho phần thiết kế: xác định đúng địa chỉ thật của máy khách khi đi qua proxy hoặc CDN, và chọn tầng chặn phù hợp với đường đi của lưu lượng. Chương tiếp theo trình bày thiết kế hệ thống giải quyết các vấn đề này.

# CHƯƠNG II. PHÂN TÍCH VÀ THIẾT KẾ GIẢI PHÁP

Chương này phân tích yêu cầu của đề tài và trình bày thiết kế của hệ thống giám sát và ngăn chặn tấn công brute force. Thiết kế đi theo luồng dữ liệu: thu thập nhật ký từ proxy và ứng dụng, phát hiện bằng luật tương quan trên Wazuh, và phản ứng tự động bằng iptables hoặc Cloudflare. Mỗi lựa chọn thiết kế được nêu kèm lý do và các phương án đã cân nhắc.

## 2.1. Phân tích yêu cầu

### 2.1.1. Yêu cầu chức năng

Đề bài đặt ra ba yêu cầu bắt buộc. Yêu cầu thứ nhất là thu thập nhật ký truy cập của reverse proxy về Wazuh SIEM. Yêu cầu thứ hai là cấu hình luật đếm phản hồi HTTP 401 và 200 theo địa chỉ IP nguồn. Yêu cầu thứ ba là tự động chặn địa chỉ IP tấn công thông qua Cloudflare API hoặc iptables. Đề tài thực hiện cả hai phương thức chặn, mỗi phương thức áp dụng cho một đường truy cập.

Ngoài phần bắt buộc, đề tài thực hiện năm phần mở rộng, được liệt kê trong Bảng 2.1.

<div align="center"><em>Bảng 2.1. Các phần mở rộng của đề tài</em></div>

| Mã | Nội dung |
|---|---|
| E1 | Phát hiện brute force thành công: một IP có chuỗi phản hồi 401 rồi đến 200 thì sinh cảnh báo mức cao |
| E2 | Phát hiện tấn công phân tán: nhiều IP cùng nhắm vào một tài khoản |
| E3 | Chặn sớm tại proxy bằng `limit_req` của Nginx và so sánh với chặn qua SIEM |
| E4 | Gửi cảnh báo qua Telegram bằng cơ chế tích hợp của Wazuh |
| E5 | Ánh xạ cảnh báo sang các kỹ thuật T1110 của MITRE ATT&CK |

Từ các yêu cầu trên, hệ thống cần có các chức năng sau:

- cung cấp một chức năng đăng nhập web phản hồi mã 401 khi sai và 200 khi đúng, đồng thời ghi lại tên tài khoản, kết quả và địa chỉ nguồn của mỗi lần đăng nhập
- cho phép truy cập chức năng đăng nhập qua hai đường là trực tiếp tới máy chủ và qua Cloudflare
- ghi nhật ký truy cập riêng cho từng đường, với địa chỉ IP thật của máy khách
- thu thập nhật ký về Wazuh, sinh cảnh báo khi số lần thất bại từ một IP đạt ngưỡng, khi có đăng nhập thành công sau cảnh báo brute force, và khi một tài khoản bị thử từ nhiều IP
- chặn địa chỉ IP tấn công ở tầng phù hợp với đường truy cập và tự gỡ chặn sau một thời gian
- gửi thông báo cảnh báo mức cao tới người vận hành

### 2.1.2. Yêu cầu phi chức năng

Hệ thống thực nghiệm cần đáp ứng các yêu cầu phi chức năng sau. Về độ chính xác, địa chỉ IP dùng để đếm và để chặn phải là địa chỉ thật của máy khách, và máy khách không được phép tự khai báo địa chỉ qua trường tiêu đề. Về độ trễ, thời gian từ khi kẻ tấn công đạt ngưỡng đến khi bị chặn cần được đo được, và đủ ngắn để số yêu cầu lọt qua là nhỏ. Về phạm vi tác động, việc chặn không được ảnh hưởng tới các dịch vụ khác dùng chung máy chủ hoặc dùng chung vùng tên miền. Về khả năng khôi phục, mọi lệnh chặn đều phải tự gỡ sau thời gian cấu hình, và địa chỉ quản trị phải nằm trong danh sách trắng.

Về bảo mật của chính hệ thống, các thông tin bí mật như mật khẩu ứng dụng, mật khẩu Wazuh, khóa API của Cloudflare và Telegram không được đưa vào kho mã. Các mật khẩu mặc định của Wazuh phải được thay đổi. Giao diện quản trị chỉ được truy cập qua đường quản trị riêng.

Về khả năng lặp lại, cấu hình của mọi thành phần được quản lý trong kho mã, triển khai bằng Docker Compose và có thể dựng lại từ đầu. Mỗi con số trong báo cáo phải truy được về một tệp dữ liệu thô.

## 2.2. Kiến trúc tổng thể hệ thống

### 2.2.1. Mô hình triển khai

Hệ thống thực nghiệm gồm hai máy. Máy khách chạy Kali Linux, đóng vai trò máy trạm của người vận hành và máy sinh tải tấn công. Máy chủ chạy Ubuntu 26.04.1 LTS với 4 CPU và 14 GiB RAM, đặt trong mạng gia đình phía sau NAT. Máy chủ chạy đồng thời ứng dụng đăng nhập, Nginx, Wazuh manager, indexer, dashboard và Wazuh agent. Mô hình triển khai được minh họa ở Hình 2.1.

```mermaid
flowchart TB
    K[Máy khách Kali]
    CF[Cloudflare<br/>proxy, WAF, danh sách kmam_banned]
    subgraph SV[Máy chủ Ubuntu]
        direction TB
        T[cloudflared]
        N80[Nginx cổng 80<br/>nhánh direct]
        N81[Nginx cổng 8081<br/>nhánh cf]
        APP[Ứng dụng đăng nhập Go]
        LOG[access-direct.log<br/>access-cf.log<br/>auth.json]
        AG[Wazuh agent trên máy chủ]
        IPT[iptables của máy chủ]
        WZ[Wazuh manager, indexer, dashboard<br/>Docker]
    end
    K -->|nhánh 1: truy cập trực tiếp| N80
    K -->|nhánh 2: HTTPS| CF
    CF -->|đường hầm| T --> N81
    N80 --> APP
    N81 --> APP
    N80 --> LOG
    N81 --> LOG
    APP --> LOG
    LOG --> AG --> WZ
    WZ -->|firewall-drop| IPT
    WZ -->|cloudflare-ban qua API| CF
```

<div align="center"><em>Hình 2.1. Mô hình triển khai của hệ thống thực nghiệm</em></div>

Có hai đường truy cập tới chức năng đăng nhập. Nhánh direct đi từ máy khách tới cổng 80 của máy chủ qua mạng nội bộ. Trên nhánh này, địa chỉ nguồn của kết nối TCP chính là địa chỉ của máy khách, nên iptables có thể chặn trực tiếp. Nhánh cf đi qua Cloudflare: máy khách kết nối tới tên miền `monitor-lab.nguyencongthanh.io.vn`, Cloudflare chuyển yêu cầu qua đường hầm tới tiến trình `cloudflared` trên máy chủ, và `cloudflared` gọi tới cổng 8081 của Nginx. Trên nhánh này, kết nối tới Nginx xuất phát từ chính máy chủ, nên việc chặn phải thực hiện ở Cloudflare.

Việc tách hai nhánh bằng hai cổng và hai tệp nhật ký là lựa chọn thiết kế trung tâm. Mỗi luật tương quan chỉ xét sự kiện của một tệp nhật ký, nên phản ứng của nhánh nào chỉ chạy cho nhánh đó, và số liệu của hai nhánh không lẫn vào nhau. Cổng 8081 chỉ được công bố trên địa chỉ vòng lặp `127.0.0.1`, nên chỉ tiến trình trên máy chủ truy cập được, còn máy khác trong mạng nội bộ không vào được nhánh cf để bỏ qua Cloudflare.

Máy chủ có thêm một đường quản trị riêng qua mạng riêng ảo Tailscale. Kết nối SSH và giao diện dashboard của Wazuh chỉ đi qua đường này. Việc tách đường quản trị khỏi địa chỉ dùng để tấn công bảo đảm người vận hành không tự khóa mình khi địa chỉ thử nghiệm bị chặn.

Wazuh agent được cài trực tiếp trên hệ điều hành của máy chủ thay vì chạy trong container. Lý do là script `firewall-drop` phải thay đổi iptables của máy chủ, và nếu agent chạy trong container, lệnh chặn chỉ có tác dụng trong không gian mạng riêng của container đó. Các thành phần còn lại chạy trong Docker: ứng dụng và Nginx trong một tệp Compose, bộ ba Wazuh trong một tệp Compose khác dựa trên bản triển khai một nút chính thức của Wazuh.

### 2.2.2. Luồng thu thập và xử lý nhật ký

Luồng dữ liệu của hệ thống đi qua năm bước, được minh họa ở Hình 2.2.

```mermaid
flowchart TB
    R[Yêu cầu POST /login] --> NG[Nginx ghi nhật ký truy cập<br/>định dạng combined]
    R --> AP[Ứng dụng ghi auth.json<br/>login_failed hoặc login_success]
    NG --> LC[Agent: logcollector đọc tệp]
    AP --> LC
    LC --> AN[Manager: decoder web-accesslog hoặc json]
    AN --> RU[Manager: luật 1001xx<br/>đếm theo IP hoặc theo tài khoản]
    RU --> AL[Cảnh báo trong alerts.json<br/>và indexer]
    RU --> AR[Active Response:<br/>firewall-drop hoặc cloudflare-ban]
    RU --> TG[Tích hợp custom-telegram<br/>cảnh báo từ mức 10]
```

<div align="center"><em>Hình 2.2. Luồng thu thập, phân tích và phản ứng</em></div>

Ở bước thứ nhất, mỗi yêu cầu đăng nhập sinh ra hai bản ghi: một dòng nhật ký truy cập do Nginx ghi, chứa địa chỉ nguồn và mã trạng thái, và một dòng JSON do ứng dụng ghi, chứa thêm tên tài khoản. Ở bước thứ hai, thành phần logcollector của agent theo dõi ba tệp nhật ký và gửi các dòng mới về manager. Ở bước thứ ba, manager giải mã dòng nhật ký truy cập bằng decoder `web-accesslog` và dòng JSON bằng decoder `json`. Ở bước thứ tư, các luật của đề tài, với mã từ 100100, đếm sự kiện theo địa chỉ IP hoặc theo tài khoản và sinh cảnh báo khi đạt ngưỡng. Ở bước thứ năm, cảnh báo được lưu vào indexer, và với các luật được cấu hình, manager kích hoạt Active Response hoặc gửi thông báo qua Telegram.

Các tệp nhật ký được ghi ra thư mục `/var/log/kmam/` trên máy chủ thông qua thư mục gắn từ container. Cách làm này cho phép agent trên máy chủ đọc nhật ký của các dịch vụ chạy trong container mà không cần thay đổi cấu hình ghi nhật ký của chúng.

## 2.3. Thiết kế thu thập nhật ký

### 2.3.1. Định dạng nhật ký và xác định IP thật của máy khách sau proxy/CDN

Hệ thống dùng ba nguồn nhật ký, được mô tả ở Bảng 2.2.

<div align="center"><em>Bảng 2.2. Các nguồn nhật ký của hệ thống</em></div>

| Tệp | Nguồn ghi | Định dạng | Thông tin chính | Dùng cho |
|---|---|---|---|---|
| `/var/log/kmam/nginx/access-direct.log` | Nginx, nhánh direct | `combined` | IP nguồn, đường dẫn, mã trạng thái | Phát hiện theo IP, chặn bằng iptables |
| `/var/log/kmam/nginx/access-cf.log` | Nginx, nhánh cf | `combined` | IP thật lấy từ `CF-Connecting-IP`, đường dẫn, mã trạng thái | Phát hiện theo IP, chặn bằng Cloudflare |
| `/var/log/kmam/app/auth.json` | Ứng dụng đăng nhập | JSON, mỗi dòng một sự kiện | Kết quả, tên tài khoản, IP nguồn | Phát hiện theo tài khoản |

Ứng dụng đăng nhập được viết bằng Go, chỉ dùng thư viện chuẩn. Ứng dụng xử lý yêu cầu `POST /login`, đọc hai trường `username` và `password`, so sánh với tài khoản hợp lệ và trả về 401 hoặc 200. Phép so sánh dùng hàm so sánh thời gian hằng của gói `crypto/subtle`, để thời gian phản hồi không phụ thuộc vào số ký tự khớp. Mỗi lần đăng nhập, ứng dụng ghi một dòng JSON gồm các trường `time`, `level`, `msg`, `user` và `srcip`, trong đó `msg` nhận giá trị `login_failed` hoặc `login_success`. Tên trường `srcip` được chọn trùng với trường tĩnh của Wazuh để các tùy chọn so sánh địa chỉ nguồn trong luật hoạt động trực tiếp. Ứng dụng lấy địa chỉ nguồn từ trường tiêu đề `X-Real-IP` do Nginx đặt. Ứng dụng không công bố cổng ra ngoài mạng nội bộ của Docker, nên máy khách không thể gửi trường này trực tiếp tới ứng dụng.

Vấn đề trọng tâm của thu thập nhật ký là xác định đúng địa chỉ thật của máy khách trên từng nhánh. Hai nhánh được cấu hình theo hai cách khác nhau, minh họa ở Hình 2.3.

```mermaid
flowchart TB
    subgraph D[Nhánh direct, cổng 80]
        D1[Máy khách] -->|TCP, địa chỉ nguồn thật| D2[Nginx<br/>không bật real_ip]
        D2 --> D3[remote_addr là địa chỉ máy khách]
    end
    subgraph C[Nhánh cf, cổng 8081]
        C1[Máy khách] --> C2[Cloudflare<br/>đặt CF-Connecting-IP]
        C2 --> C3[cloudflared trên máy chủ]
        C3 -->|qua gateway 172.31.0.1| C4[Nginx<br/>set_real_ip_from 172.31.0.1<br/>real_ip_header CF-Connecting-IP]
        C4 --> C5[remote_addr là địa chỉ máy khách]
    end
```

<div align="center"><em>Hình 2.3. Xác định địa chỉ thật của máy khách trên hai nhánh</em></div>

Trên nhánh direct, Nginx không bật mô-đun real IP. Biến `$remote_addr` là địa chỉ của kết nối TCP, vốn không thể giả mạo khi cần hoàn tất bắt tay TCP. Mọi trường tiêu đề do máy khách gửi, như `CF-Connecting-IP`, `X-Real-IP` hay `X-Forwarded-For`, đều bị bỏ qua khi xác định địa chỉ nguồn.

Trên nhánh cf, kết nối tới Nginx đến từ `cloudflared` chạy trên máy chủ. Vì `cloudflared` gọi cổng 8081 thông qua cổng do Docker công bố, Nginx thấy địa chỉ nguồn là gateway của mạng Docker, `172.31.0.1`. Nginx được cấu hình chỉ tin trường `CF-Connecting-IP` khi kết nối đến từ đúng địa chỉ này. Mạng Docker của hệ thống dùng dải cố định `172.31.0.0/24` để địa chỉ gateway không thay đổi giữa các lần khởi động. Kết hợp với việc cổng 8081 chỉ công bố trên `127.0.0.1`, máy khách từ xa không thể đưa giá trị `CF-Connecting-IP` vào nhật ký. Chỉ tiến trình chạy trên chính máy chủ mới gọi được cổng 8081 qua địa chỉ gateway, nên khả năng đưa trường này vào nhật ký giới hạn ở tiến trình trên máy chủ, nằm ngoài mô hình kẻ tấn công từ xa.

Vì `cloudflared` trên máy chủ được vận hành độc lập như một dịch vụ của hệ điều hành, ngoài phạm vi kho mã của đề tài, hệ thống chỉ tin đúng địa chỉ gateway `172.31.0.1` thay vì cả dải `172.31.0.0/24`, giữ cho phạm vi tin cậy hẹp nhất có thể.

Cả hai nhánh đều giữ nguyên định dạng `combined`. Lựa chọn này cho phép dùng decoder `web-accesslog` có sẵn của Wazuh, tránh phải viết và bảo trì decoder riêng. Thông tin phân biệt hai nhánh nằm ở tên tệp nhật ký, không cần thêm trường vào dòng nhật ký.

### 2.3.2. Cấu hình Wazuh agent

Agent được cài từ kho gói chính thức của Wazuh, cùng phiên bản 4.14.10 với manager, và được cố định phiên bản để tránh nâng cấp ngoài ý muốn. Agent kết nối tới manager qua địa chỉ `127.0.0.1`, vì các cổng 1514 và 1515 của manager chỉ được công bố trên địa chỉ vòng lặp của máy chủ.

Cấu hình các tệp nhật ký cần đọc không được ghi vào tệp cấu hình cục bộ của agent mà được quản lý tập trung. Tệp `agent.conf` trong kho mã được gắn vào thư mục cấu hình dùng chung của nhóm `default` trên manager. Manager tự đẩy tệp này xuống các agent thuộc nhóm, và agent tự nạp lại cấu hình. Nhờ vậy, mọi thay đổi về nguồn nhật ký đều nằm trong kho mã và không cần sửa tệp trên máy chủ.

Tệp `agent.conf` khai báo ba khối `localfile`. Hai tệp nhật ký truy cập dùng `log_format` là `syslog`, tức là mỗi dòng là một sự kiện, để decoder `web-accesslog` xử lý. Tệp `auth.json` dùng `log_format` là `json`. Khi giải mã sự kiện JSON, decoder `json` ánh xạ khóa `user` sang trường tĩnh `dstuser` và giữ nguyên trường `srcip`. Ánh xạ này được xác nhận bằng `wazuh-logtest` và là cơ sở để luật theo tài khoản dùng tùy chọn `same_user`.

## 2.4. Thiết kế luật phát hiện

Các luật của đề tài nằm trong tệp `local_rules.xml`, với mã từ 100100 đến 100199, được chia thành ba khoảng theo nguồn nhật ký: 100100 đến 100109 cho nhánh direct, 100110 đến 100119 cho nhánh cf và 100120 đến 100129 cho nhật ký ứng dụng. Các luật kế thừa luật có sẵn của Wazuh cho nhật ký web thay vì xây dựng cây luật mới. Bảng 2.3 liệt kê toàn bộ luật, và Hình 2.4 minh họa quan hệ kế thừa.

<div align="center"><em>Bảng 2.3. Các luật phát hiện của hệ thống</em></div>

| Mã | Mức | Nguồn | Điều kiện | MITRE | Vai trò |
|---|---|---|---|---|---|
| 100100 | 5 | access-direct.log | Con của 31101, mã 401, đường dẫn `/login` | | Một lần đăng nhập thất bại |
| 100110 | 5 | access-cf.log | Như 100100 | | Một lần đăng nhập thất bại |
| 100101 | 10 | access-direct.log | 10 lần 100100 trong 60 giây, cùng IP | T1110.001 | Brute force, kích hoạt iptables |
| 100111 | 10 | access-cf.log | 10 lần 100110 trong 60 giây, cùng IP | T1110.001 | Brute force, kích hoạt Cloudflare |
| 100102 | 0 | access-direct.log | Con của 31100 hoặc 31108, mã 200, đường dẫn `/login` | | Đăng nhập thành công, không sinh cảnh báo |
| 100112 | 0 | access-cf.log | Như 100102 | | Đăng nhập thành công, không sinh cảnh báo |
| 100105 | 13 | Cả hai nhánh | Đăng nhập thành công từ IP đã có cảnh báo brute force trong 600 giây | T1110 | Brute force thành công |
| 100120 | 3 | auth.json | Decoder `json`, `msg` là `login_failed` | | Một lần thất bại theo tài khoản |
| 100121 | 10 | auth.json | 6 lần 100120 trong 300 giây, cùng tài khoản, khác IP | T1110.003 | Tấn công phân tán theo tài khoản |

```mermaid
flowchart TB
    R31100[31100 có sẵn<br/>mọi dòng nhật ký truy cập, mức 0]
    R31101[31101 có sẵn<br/>mã 4xx, mức 5]
    R31108[31108 có sẵn<br/>yêu cầu 2xx, 3xx đơn giản, mức 0]
    R100100[100100, 100110<br/>401 trên /login, mức 5]
    R100101[100101, 100111<br/>10 lần trong 60 giây cùng IP, mức 10]
    R100102[100102, 100112<br/>200 trên /login, mức 0]
    R100105[100105<br/>thành công sau brute force, mức 13]
    J[json decoder] --> R100120[100120<br/>login_failed, mức 3]
    R100120 --> R100121[100121<br/>6 lần, cùng tài khoản, khác IP, mức 10]
    R31100 --> R31101 --> R100100 --> R100101
    R31100 --> R31108
    R31100 --> R100102
    R31108 --> R100102
    R100102 --> R100105
    R100101 -.->|nhóm kmam_bruteforce| R100105
```

<div align="center"><em>Hình 2.4. Quan hệ giữa luật có sẵn và luật của đề tài</em></div>

Các luật tách hai nhánh bằng điều kiện `location`, so khớp với tên tệp nhật ký. Mỗi nhánh có bộ luật riêng với nội dung giống nhau, chỉ khác điều kiện `location` và mã luật. Cách làm này lặp lại một phần cấu hình nhưng cho phép gắn Active Response với đúng mã luật của từng nhánh.

### 2.4.1. Luật phát hiện đăng nhập thất bại với mã HTTP 401

Luật 100100 và 100110 nhận diện một lần đăng nhập thất bại trên nhật ký truy cập. Luật kế thừa luật có sẵn 31101, vốn khớp mọi phản hồi có mã 4xx, và thu hẹp điều kiện bằng hai trường đã giải mã: mã trạng thái đúng bằng 401 và đường dẫn bắt đầu bằng `/login`. Mức 5 đủ để sự kiện được ghi thành cảnh báo, phục vụ thống kê và điều tra, nhưng không kích hoạt phản ứng.

Việc chỉ đếm mã 401 trên `/login` loại bỏ các phản hồi lỗi không liên quan đến đăng nhập, như 404 khi quét đường dẫn hay 405 khi dùng sai phương thức. Điều kiện này cũng có nghĩa là các yêu cầu bị proxy từ chối với mã 429, trong cấu hình có giới hạn tốc độ, không được tính là lần đăng nhập thất bại. Hệ quả của điểm này khi bật giới hạn tốc độ tại proxy được phân tích ở phần thực nghiệm.

### 2.4.2. Luật tương quan theo tần suất và IP nguồn

Luật 100101 và 100111 là luật tương quan chính. Luật kích hoạt khi luật 100100 hoặc 100110 đã khớp 10 lần trong 60 giây với cùng địa chỉ nguồn, thông qua các thuộc tính `frequency="10"`, `timeframe="60"`, điều kiện `if_matched_sid` và tùy chọn `same_srcip`. Luật có mức 10 và được gắn kỹ thuật T1110.001 Password Guessing. Đây là các luật kích hoạt Active Response.

Ngưỡng 10 lần trong 60 giây được chọn làm giá trị cơ sở. Với người dùng hợp lệ, số lần gõ sai trong một phút thường nhỏ hơn nhiều so với 10, còn với công cụ tự động, 10 yêu cầu được gửi trong vài giây. Ngưỡng là tham số thực nghiệm: kịch bản brute force trên nhánh direct được thiết kế để chạy với các ngưỡng 5, 10 và 20 lần trong 60 giây nhằm đánh giá ảnh hưởng của ngưỡng tới thời gian phát hiện và số yêu cầu lọt qua. Cảnh báo sai được đánh giá ở ngưỡng cơ sở bằng kịch bản người dùng hợp lệ nhập sai mật khẩu. Mỗi thay đổi ngưỡng được thực hiện trong một commit riêng, và mã commit được ghi cùng kết quả của lần chạy.

Tùy chọn `same_srcip` bảo đảm luật đếm theo từng địa chỉ. Nếu hai địa chỉ cùng gửi 5 lần thất bại xen kẽ nhau, luật không kích hoạt. Hành vi này được kiểm thử tự động và là điều kiện để Active Response chặn đúng địa chỉ.

Wazuh có sẵn luật 31151, mức 10, kích hoạt khi một địa chỉ có 14 phản hồi 4xx trong 90 giây. Luật này cũng có thể kích hoạt khi có tải brute force đủ dài. Tuy nhiên, luật không phân biệt đường dẫn đăng nhập với các đường dẫn khác và không phân biệt hai nhánh, nên Active Response của đề tài chỉ gắn với luật 100101 và 100111.

### 2.4.3. Luật phát hiện đăng nhập thành công sau chuỗi thất bại

Phần mở rộng phát hiện brute force thành công yêu cầu sinh cảnh báo mức cao khi một địa chỉ đã có hành vi brute force và sau đó đăng nhập thành công, vì đây là dấu hiệu tài khoản có thể đã bị chiếm. Thiết kế dùng hai lớp luật.

Lớp thứ nhất gồm luật 100102 và 100112, mức 0, nhận diện phản hồi 200 trên `/login`. Luật mức 0 không sinh cảnh báo, chỉ đánh dấu sự kiện thuộc nhóm `kmam_login_success`. Luật kế thừa cả 31100 và 31108. Điều kiện kế thừa từ 31108 là cần thiết, vì luật có sẵn này nhận các yêu cầu có mã 2xx và 3xx được coi là đơn giản, bao gồm cả `POST /login` thành công, trước khi các luật con khác của 31100 được xét.

Lớp thứ hai là luật 100105, mức 13, gắn kỹ thuật T1110. Luật kích hoạt khi một sự kiện thuộc nhóm `kmam_login_success` xuất hiện, trong 600 giây trước đó đã có cảnh báo thuộc nhóm `kmam_bruteforce`, và hai sự kiện có cùng địa chỉ nguồn. Thiết kế dùng `if_group` và `if_matched_group` theo mẫu của luật có sẵn 40112 cho chuỗi xác thực thất bại rồi thành công. Do dùng nhóm thay vì mã luật, một luật 100105 phục vụ cả hai nhánh. Cửa sổ 600 giây được chọn theo thời hạn chặn của Active Response, để một lần đăng nhập thành công trong thời gian chặn vẫn được gắn với cảnh báo brute force trước đó. Vì cửa sổ tính từ cảnh báo chứ không từ thời điểm gỡ chặn, việc phát hiện một lần thành công ngay sau khi hết hạn chặn phụ thuộc vào khoảng cách giữa cảnh báo và thời điểm gỡ chặn.

### 2.4.4. Luật phát hiện tấn công phân tán theo tài khoản

Phần mở rộng phát hiện tấn công phân tán nhắm tới tấn công trong đó nhiều địa chỉ cùng thử một tài khoản. Với dạng tấn công này, mỗi địa chỉ có thể gửi ít yêu cầu hơn ngưỡng của luật theo IP, nên luật 100101 và 100111 không phát hiện được. Thiết kế dựa trên nhật ký ứng dụng vì đây là nguồn duy nhất có tên tài khoản.

Luật 100120, mức 3, nhận diện một sự kiện `login_failed` trong `auth.json` đã được giải mã bằng decoder `json`. Luật 100121, mức 10, gắn kỹ thuật T1110.003, kích hoạt khi luật 100120 đã khớp 6 lần trong 300 giây với cùng tài khoản và khác địa chỉ nguồn, thông qua `same_user` và `different_srcip`. Cửa sổ 300 giây dài hơn cửa sổ của luật theo IP, vì tấn công phân tán thường có tốc độ trên mỗi địa chỉ thấp hơn.

Thiết kế này có một giới hạn xuất phát từ ngữ nghĩa của Wazuh. Wazuh không có phép đếm số giá trị phân biệt. Tùy chọn `different_srcip` chỉ yêu cầu các sự kiện trước đó có địa chỉ khác với sự kiện hiện tại, không yêu cầu mọi địa chỉ khác nhau từng đôi một. Do đó, 5 lần thất bại từ địa chỉ A rồi 1 lần từ địa chỉ B, cùng một tài khoản, cũng đủ để luật kích hoạt. Nói cách khác, luật bảo đảm có ít nhất hai địa chỉ, không bảo đảm có 6 địa chỉ. Hành vi này được ghi lại trong bộ kiểm thử và được thảo luận cùng kết quả thực nghiệm.

Về thực thể được đếm, luật 100121 nhắm tới mô hình nhiều địa chỉ cùng thử một tài khoản. Dạng rải mật khẩu một mật khẩu cho nhiều tài khoản từ một địa chỉ tạo ra nhiều lần thất bại từ một IP, nên được luật 100101 và 100111 phát hiện nếu đạt ngưỡng. Mô hình một tài khoản bị thử từ nhiều địa chỉ không trùng khít với một kỹ thuật con cụ thể của T1110: rải mật khẩu (T1110.003) nhắm nhiều tài khoản, còn dò mật khẩu (T1110.001) không ràng buộc số địa chỉ nguồn. Luật gắn kỹ thuật T1110.003 để xếp cảnh báo vào nhóm truy cập thông tin xác thực phân tán trên dashboard, nhưng hành vi mà luật thực sự phát hiện là dò mật khẩu phân tán vào một tài khoản.

## 2.5. Thiết kế cơ chế phản ứng tự động

Cơ chế phản ứng tự động gắn mỗi nhánh truy cập với một phương thức chặn phù hợp với đường đi của lưu lượng. Bảng 2.4 tóm tắt cấu hình Active Response của hai nhánh.

<div align="center"><em>Bảng 2.4. Cấu hình Active Response của hai nhánh</em></div>

| Thuộc tính | Nhánh direct | Nhánh cf |
|---|---|---|
| Luật kích hoạt | 100101 | 100111 |
| Lệnh | `firewall-drop`, có sẵn | `cloudflare-ban`, script tự viết |
| Nơi thực thi | Agent trên máy chủ, `location` là `local` | Agent trên máy chủ, `location` là `local` |
| Đối tượng bị thay đổi | iptables của máy chủ | Danh sách `kmam_banned` trên Cloudflare |
| Thời gian chặn | 600 giây | 600 giây |
| Phạm vi ảnh hưởng | Mọi dịch vụ của máy chủ đối với IP bị chặn | Chỉ tên miền con `monitor-lab` |

### 2.5.1. Chặn IP bằng iptables

Trên nhánh direct, luật 100101 kích hoạt lệnh `firewall-drop` có sẵn của Wazuh. Khối `active-response` trên manager khai báo `location` là `local` để script chạy trên agent đã gửi sự kiện, tức là chính máy chủ web, và `timeout` là 600 giây để luật chặn tự được gỡ. Script nhận địa chỉ nguồn từ trường `srcip` của cảnh báo và thêm luật `DROP` cho địa chỉ đó vào iptables của máy chủ.

Việc cài agent trực tiếp trên máy chủ thay vì trong container xuất phát từ yêu cầu này. Nếu agent chạy trong container, luật `DROP` chỉ có tác dụng trong không gian mạng của container agent, không ảnh hưởng tới lưu lượng vào Nginx.

Việc chặn bằng iptables trên máy chủ chạy Docker liên quan tới hai điểm. Điểm thứ nhất là lưu lượng tới cổng do Docker công bố được định tuyến qua bảng `nat` rồi đi qua chuỗi `FORWARD` thay vì `INPUT` [22]. Điểm thứ hai là máy chủ Ubuntu 26.04 dùng iptables với phần phụ trợ nftables, nên luật của `firewall-drop` phải cùng tồn tại với các luật do Docker tạo ra.

Lệnh `firewall-drop` chèn luật `DROP` cho địa chỉ nguồn vào vị trí đầu của cả chuỗi `INPUT` và chuỗi `FORWARD`. Ở chuỗi `FORWARD`, luật này đứng trước bước nhảy vào chuỗi `DOCKER-USER`, nên gói tin tới container Nginx sau khi được chuyển đổi địa chỉ ở bảng `nat` bị loại bỏ trước khi tới các luật của Docker. Với phần phụ trợ nftables, luật của `firewall-drop` và các luật của Docker cùng hiển thị trong kết quả của `iptables -S`, và luật chặn có hiệu lực: máy khách bị chặn không còn nhận được phản hồi. Vì vậy hệ thống không cần thêm luật vào chuỗi `DOCKER-USER`.

Việc chặn bằng iptables có tác động toàn máy chủ: trong thời gian bị chặn, địa chỉ bị chặn không truy cập được bất kỳ dịch vụ nào trên máy chủ. Đây là hành vi chấp nhận được với kẻ tấn công, nhưng là lý do hệ thống cần danh sách trắng và thời gian chặn hữu hạn.

### 2.5.2. Chặn IP bằng Cloudflare API

Trên nhánh cf, iptables không có tác dụng vì kết nối tới Nginx xuất phát từ `cloudflared` trên chính máy chủ. Việc chặn phải thực hiện ở biên Cloudflare. Thiết kế dùng một danh sách IP tùy chỉnh tên `kmam_banned` và một WAF custom rule với biểu thức:

```
(http.host eq "monitor-lab.nguyencongthanh.io.vn" and ip.src in $kmam_banned)
```

và hành động Block. Danh sách và custom rule được tạo một lần qua API khi cấu hình. Điều kiện `http.host` giới hạn việc chặn trong tên miền con của thực nghiệm, nên các tên miền con khác của vùng `nguyencongthanh.io.vn` không bị ảnh hưởng. Phương án dùng IP Access Rule ở cấp vùng bị loại vì quy tắc này áp dụng cho toàn bộ vùng tên miền.

Luật 100111 kích hoạt script `cloudflare-ban.py`, viết bằng Python và chỉ dùng thư viện chuẩn. Script được đặt trong thư mục Active Response của agent với chủ sở hữu `root:wazuh` và quyền 750. Thông tin cấu hình gồm mã tài khoản, mã danh sách và khóa API được đọc từ tệp `/var/ossec/etc/cloudflare-ban.json`, quyền 640, chỉ tồn tại trên máy chủ. Khóa API chỉ cần quyền chỉnh sửa danh sách lọc của tài khoản, còn quyền chỉnh sửa WAF chỉ cần cho lần tạo custom rule ban đầu.

Script tuân theo giao thức của Active Response có trạng thái, được minh họa ở Hình 2.5.

```mermaid
sequenceDiagram
    participant M as Wazuh manager
    participant E as wazuh-execd trên agent
    participant S as cloudflare-ban.py
    participant C as Cloudflare API
    M->>E: cảnh báo 100111, lệnh add
    E->>S: JSON qua stdin, command add, srcip
    S->>E: check_keys với khóa là srcip
    E->>S: continue, hoặc abort nếu đã chặn
    S->>C: POST phần tử vào kmam_banned
    C-->>S: operation_id
    loop mỗi 0,5 giây
        S->>C: GET bulk_operations
    end
    Note over S: ghi active-responses.log
    E->>S: sau 600 giây, command delete
    S->>C: tìm phần tử theo IP rồi DELETE
```

<div align="center"><em>Hình 2.5. Trình tự chặn và gỡ chặn qua Cloudflare API</em></div>

Khi nhận lệnh `add`, script kiểm tra trường `srcip` là một địa chỉ IP hợp lệ trước khi gọi API, nhằm tránh đưa dữ liệu không hợp lệ từ nhật ký vào lời gọi API. Sau đó script gửi thông điệp `check_keys` với khóa là địa chỉ IP. Nếu nhận `continue`, script thêm phần tử vào danh sách với ghi chú gồm mã luật và thời điểm. Nếu nhận `abort`, tức là địa chỉ đang bị chặn, script dừng. Khi hết thời gian chặn, agent gọi lại script với lệnh `delete`. Script tìm phần tử theo địa chỉ, lọc đúng địa chỉ để tránh xóa nhầm các địa chỉ có chuỗi con trùng, rồi xóa theo mã phần tử.

Các thao tác trên phần tử của danh sách Cloudflare là bất đồng bộ: API trả về mã thao tác thay vì kết quả ngay. Script hỏi trạng thái thao tác mỗi 0,5 giây cho tới khi thao tác hoàn tất hoặc thất bại, và ghi thời gian chờ vào nhật ký `active-responses.log`. Giá trị này cho phép tách độ trễ của Cloudflare khỏi độ trễ của Wazuh khi phân tích kết quả.

Script được kiểm thử bằng bộ kiểm thử đơn vị giả lập API, gồm sáu trường hợp: thêm sau `check_keys`, thêm bị `abort`, xóa chỉ phần tử khớp đúng địa chỉ, xóa khi địa chỉ không có trong danh sách, `srcip` không hợp lệ và lỗi API.

### 2.5.3. Danh sách trắng và thời gian tự gỡ chặn

Mọi lệnh chặn đều có thời hạn 600 giây. Sau thời hạn này, agent tự gọi lệnh hoàn tác. Thời hạn hữu hạn giới hạn tác động của một cảnh báo sai: một người dùng hợp lệ bị chặn nhầm chỉ mất quyền truy cập trong 10 phút. Thời hạn cũng giữ cho danh sách trên Cloudflare không tăng mãi, phù hợp với giới hạn 10.000 phần tử của gói Free [25]. Trong thực nghiệm, thời hạn được giữ ở 600 giây. Để không phải chờ giữa các lần chạy liên tiếp, lệnh chặn có thể được kết thúc sớm bằng cách khởi động lại agent, thao tác này gỡ luật chặn và xóa trạng thái chống chặn lặp của agent.

Danh sách trắng của manager được khai báo bằng các mục `white_list` trong phần cấu hình chung, và Active Response không chạy cho các địa chỉ trong danh sách này. Ngoài các mục mặc định `127.0.0.1` và `localhost`, danh sách trắng chứa địa chỉ Tailscale của máy khách, là địa chỉ dùng cho kết nối SSH quản trị, và hai địa chỉ của máy chủ trên Tailscale và trong mạng nội bộ. Địa chỉ quản trị còn được bảo vệ bằng cách tách đường quản trị: kết nối SSH và dashboard đi qua địa chỉ Tailscale của máy chủ, khác với địa chỉ mạng nội bộ dùng cho nhánh direct. Địa chỉ mạng nội bộ của máy khách không nằm trong danh sách trắng, vì đây là địa chỉ dùng để kiểm chứng việc chặn.

Danh sách trắng được kiểm tra bằng cách gửi 12 yêu cầu đăng nhập sai từ địa chỉ Tailscale của máy khách tới nhánh direct. Luật 100101 vẫn kích hoạt, nhưng không có lệnh Active Response nào được thực thi trên agent, iptables không có luật mới, và mọi yêu cầu sau đó vẫn nhận phản hồi của ứng dụng. Như vậy danh sách trắng không làm mất cảnh báo mà chỉ ngăn phản ứng tự động đối với các địa chỉ được liệt kê.

Ngoài danh sách trắng, cơ chế `check_keys` ngăn việc chặn lặp. Khi một địa chỉ tiếp tục gửi yêu cầu trong thời gian bị chặn trên nhánh cf, yêu cầu bị Cloudflare chặn trước khi tới Nginx, nên không sinh thêm cảnh báo. Nếu luật kích hoạt lại trước khi hết hạn, `wazuh-execd` trả về `abort` và script không gọi API lần nữa.

### 2.5.4. Giới hạn tốc độ tại proxy và thông báo cảnh báo

Hai phần mở rộng bổ sung cho cơ chế phản ứng chính là giới hạn tốc độ tại proxy và gửi cảnh báo qua Telegram. Giới hạn tốc độ được triển khai tại Nginx dưới dạng một cấu hình tùy chọn để so sánh. Tệp cấu hình Nginx luôn khai báo vùng `login` với khóa là địa chỉ nguồn, tốc độ 5 yêu cầu mỗi phút và mã từ chối 429. Mỗi nhánh có một khối `location = /login` nạp các tệp trong thư mục `/etc/nginx/e3/`. Ở cấu hình cơ sở, thư mục này không tồn tại nên không có giới hạn nào được áp dụng. Khi bật giới hạn tốc độ, một tệp Compose bổ sung gắn thư mục chứa chỉ thị `limit_req zone=login burst=5 nodelay`. Với tham số này, một đợt yêu cầu liên tiếp từ một địa chỉ được chuyển tới ứng dụng 6 yêu cầu đầu, các yêu cầu sau nhận 429 cho tới khi thùng rò giải phóng chỗ. Trên nhánh cf, mô-đun real IP chạy trước, nên giới hạn áp dụng theo địa chỉ thật của máy khách.

Thiết kế giới hạn tốc độ có một hệ quả cần lưu ý. Luật 100101 và 100111 chỉ đếm mã 401, nên khi proxy trả 429, số sự kiện mà luật đếm được giảm xuống. Với một đợt yêu cầu nhanh, chỉ 6 yêu cầu tới ứng dụng, thấp hơn ngưỡng 10 của luật, nên SIEM không phát hiện và không chặn. Nói cách khác, giới hạn tốc độ tại proxy thay thế chứ không bổ sung cho cơ chế phát hiện qua SIEM ở các đợt tấn công ngắn. Phần thực nghiệm đo hành vi này.

Phần mở rộng gửi cảnh báo qua Telegram chuyển các cảnh báo từ mức 10 trở lên tới người vận hành. Script tích hợp `custom-telegram` được viết bằng Python, chạy bằng trình thông dịch Python đi kèm manager. Script đọc tệp cảnh báo JSON, tạo nội dung văn bản gồm mức, mô tả, mã luật, địa chỉ nguồn, tài khoản, mã kỹ thuật MITRE, tên agent và thời điểm, rồi gọi phương thức `sendMessage` của Telegram Bot API. Khóa của bot và mã cuộc trò chuyện được đọc từ một tệp cấu hình chỉ tồn tại trên máy chủ. Ngưỡng mức 10 bao gồm cả các luật có sẵn của Wazuh, nên người vận hành có thể nhận thêm thông báo ngoài các luật của đề tài.

## 2.6. Kết luận chương 2

Chương II đã phân tích yêu cầu và trình bày thiết kế của hệ thống. Kiến trúc tách hai nhánh truy cập bằng hai cổng và hai tệp nhật ký, giúp gắn mỗi nhánh với một phương thức chặn phù hợp: iptables cho truy cập trực tiếp và danh sách IP trên Cloudflare cho truy cập qua CDN. Địa chỉ thật của máy khách được xác định bằng địa chỉ kết nối TCP trên nhánh direct và bằng trường `CF-Connecting-IP` chỉ khi đến từ một địa chỉ tin cậy trên nhánh cf.

Bộ luật gồm luật đếm 401 theo IP, luật phát hiện đăng nhập thành công sau brute force và luật phát hiện tấn công phân tán theo tài khoản, với các giới hạn đã được xác định, trong đó đáng chú ý là ngữ nghĩa của `different_srcip`. Cơ chế phản ứng có thời hạn, có danh sách trắng và tránh chặn lặp. Chương tiếp theo trình bày việc triển khai thiết kế này và kết quả thực nghiệm.

# CHƯƠNG III. TRIỂN KHAI THỰC NGHIỆM VÀ ĐÁNH GIÁ

Chương này trình bày môi trường thực nghiệm, quá trình triển khai từng thành phần theo thiết kế đã trình bày, các kịch bản thực nghiệm và kết quả đo được. Mọi con số trong chương được lấy từ các tệp dữ liệu thô trong thư mục `experiments/results/` của kho mã hoặc từ đầu ra đã lưu của lệnh kiểm tra.

## 3.1. Môi trường thực nghiệm

### 3.1.1. Mô hình mạng và cấu hình máy

Môi trường thực nghiệm gồm hai máy và hai dịch vụ mạng bên ngoài, được mô tả ở Bảng 3.1.

<div align="center"><em>Bảng 3.1. Các thành phần của môi trường thực nghiệm</em></div>

| Thành phần | Cấu hình | Địa chỉ | Vai trò |
|---|---|---|---|
| Máy chủ | Ubuntu 26.04.1 LTS, 4 CPU, 14 GiB RAM, 150 GB đĩa trống | LAN `192.168.1.142`, Tailscale `100.109.212.65` | Ứng dụng, Nginx, Wazuh, agent |
| Máy khách | Kali Linux | LAN `192.168.1.183` khi ở mạng nội bộ, Tailscale `100.86.126.91`, IP công khai `HOME_PUBLIC_IP` khi ở mạng ngoài | Máy trạm và máy sinh tải |
| Cloudflare | Gói Free, vùng `nguyencongthanh.io.vn` | Tên miền con `monitor-lab.nguyencongthanh.io.vn` | Proxy, đường hầm, WAF |
| Tailscale | Mạng riêng ảo | Dải `100.64.0.0/10` | Đường quản trị |

Máy chủ đặt trong mạng gia đình, phía sau NAT, không mở cổng chuyển tiếp từ Internet. Nhánh cf vì vậy dùng Cloudflare Tunnel. Máy chủ đồng thời chạy container của các dự án khác, còn lab chỉ dùng các cổng 80, 8081 trên `127.0.0.1`, 1514 và 1515 trên `127.0.0.1`, và cổng 8443 trên địa chỉ Tailscale cho dashboard. Tường lửa ufw ở trạng thái không hoạt động tại thời điểm triển khai.

Máy khách truy cập nhánh direct theo hai đường. Khi không ở cùng mạng nội bộ với máy chủ, máy khách đi qua địa chỉ Tailscale của máy chủ tới cùng tiến trình Nginx trên cổng 80, như ở lần kiểm tra luật bằng lưu lượng thật. Việc kiểm tra nhánh direct từ mạng nội bộ và các thực nghiệm chặn bằng iptables được thực hiện khi máy khách ở cùng mạng nội bộ, vì qua Tailscale địa chỉ của máy khách trùng với địa chỉ dùng cho SSH quản trị, vốn nằm trong danh sách trắng.

Từ mạng nội bộ, nhánh direct được kiểm tra với yêu cầu đi từ địa chỉ `192.168.1.183` tới `http://192.168.1.142/login`. Hai yêu cầu với mật khẩu sai và đúng nhận 401 và 200, và `access-direct.log` cùng `auth.json` đều ghi địa chỉ `192.168.1.183`. Hình 3.1 là kết quả của lần kiểm tra này.

### 3.1.2. Phần mềm và phiên bản sử dụng

Bảng 3.2 liệt kê phiên bản của các phần mềm được sử dụng. Wazuh 4.14.10 là bản ổn định mới nhất tại thời điểm triển khai, còn bản 5.0 khi đó còn ở giai đoạn thử nghiệm nên không được dùng.

<div align="center"><em>Bảng 3.2. Phần mềm và phiên bản</em></div>

| Phần mềm | Phiên bản | Ghi chú |
|---|---|---|
| Wazuh manager, indexer, dashboard | 4.14.10 | Image Docker chính thức, bản triển khai một nút |
| Wazuh agent | 4.14.10-1 | Gói apt, cài trực tiếp trên máy chủ, cố định phiên bản |
| Nginx | 1.30.6, image `nginx:1.30.6-alpine` | Nhánh stable |
| Go | 1.27 | Build trong image nhiều giai đoạn, image cuối dựa trên `scratch` |
| cloudflared | 2026.3.0 | Dịch vụ của hệ điều hành trên máy chủ |
| Docker Compose | v5.7.0 | Trên máy chủ |
| Python | 3.14.8 trên máy khách, và trình thông dịch đi kèm Wazuh trên manager | Script Active Response, tích hợp, kiểm thử, phân tích |

So với bản triển khai một nút chính thức của Wazuh, cấu hình của đề tài có bốn thay đổi. Thứ nhất, các cổng 1514 và 1515 chỉ được công bố trên `127.0.0.1`, vì agent duy nhất chạy trên chính máy chủ, và các cổng 9200 của indexer, 55000 của API và 514/udp không được công bố. Thứ hai, dashboard chỉ được công bố trên địa chỉ Tailscale của máy chủ. Thứ ba, toàn bộ mật khẩu mặc định được thay bằng mật khẩu ngẫu nhiên, và các tài khoản mẫu của bản gốc bị loại bỏ vì mật khẩu của chúng được công bố công khai. Thứ tư, cấu hình nguồn nhật ký của agent và tệp luật được gắn từ kho mã vào container của manager.

Mức sử dụng tài nguyên ngay sau khi khởi động, khi chưa có tải, được đo bằng `docker stats` và trình bày ở Bảng 3.3. Ba thành phần của Wazuh dùng khoảng 2,5 GiB bộ nhớ, trong đó indexer chiếm phần lớn. Bộ nhớ đã dùng của toàn máy chủ là 5,0 GiB trên 14 GiB.

<div align="center"><em>Bảng 3.3. Tài nguyên sử dụng của các container khi chưa có tải</em></div>

| Container | CPU | Bộ nhớ |
|---|---|---|
| Wazuh manager | 5,38% | 837,1 MiB |
| Wazuh indexer | 3,20% | 1,476 GiB |
| Wazuh dashboard | 0,11% | 193,9 MiB |
| Nginx | 0,00% | 4,031 MiB |
| Ứng dụng đăng nhập | 0,00% | 2,984 MiB |

## 3.2. Triển khai hệ thống

### 3.2.1. Triển khai ứng dụng web và reverse proxy

Ứng dụng đăng nhập và Nginx được triển khai bằng một tệp Docker Compose với mạng riêng có dải cố định `172.31.0.0/24`. Dải này được chọn sau khi liệt kê các mạng Docker đã có trên máy chủ để tránh trùng lặp. Ứng dụng không công bố cổng, còn Nginx công bố cổng 80 ra mạng và cổng 8081 chỉ trên `127.0.0.1`. Tài khoản hợp lệ của ứng dụng được nạp từ tệp `.env` có quyền 600, không nằm trong kho mã. Image của ứng dụng chạy với người dùng không phải root.

Trước khi triển khai, ứng dụng được kiểm thử bằng `go vet` và `go test`, cấu hình Compose được kiểm tra bằng `docker compose config` và cấu hình Nginx được kiểm tra bằng `nginx -t`. Sau khi triển khai, hai nhánh được kiểm tra theo Bảng 3.4.

<div align="center"><em>Bảng 3.4. Kết quả kiểm tra ứng dụng và Nginx</em></div>

| Kiểm tra | Kết quả |
|---|---|
| Nhánh direct, mật khẩu sai và đúng | 401 và 200 |
| Nhánh direct, gửi kèm `CF-Connecting-IP`, `X-Real-IP`, `X-Forwarded-For` giả | 401, nhật ký ghi địa chỉ thật của máy khách |
| Nhánh direct, `GET /login` | 405 |
| Cổng 8081 từ máy khác | Không kết nối được |
| Cổng 8081 tại máy chủ, có `CF-Connecting-IP` | Nhật ký ghi địa chỉ trong trường tiêu đề |
| Cổng 8081 tại máy chủ, không có trường tiêu đề | Nhật ký ghi `172.31.0.1`, xác nhận địa chỉ trong `set_real_ip_from` |
| Nhánh cf qua tên miền, mật khẩu sai và đúng | 401 và 200, nhật ký ghi IP công khai của máy khách |
| Nhánh cf, máy khách tự gửi `CF-Connecting-IP` giả | 403 do Cloudflare trả về, yêu cầu không tới Nginx |
| Phân giải tên miền `monitor-lab` | Địa chỉ của Cloudflare, tiêu đề `server: cloudflare` |

Kết quả cho thấy địa chỉ trong nhật ký là địa chỉ thật trên cả hai nhánh. Với các trường tiêu đề đã kiểm thử, máy khách từ xa không thay đổi được địa chỉ này, theo hai cơ chế khác nhau. Trên nhánh direct, Nginx bỏ qua các trường giả và ghi địa chỉ của kết nối. Trên nhánh cf, Cloudflare từ chối yêu cầu mang `CF-Connecting-IP` giả với mã 403 trước khi yêu cầu tới Nginx. Yêu cầu gửi từ chính máy chủ tới cổng 8081 có thể đưa giá trị tiêu đề vào nhật ký, nhưng đòi hỏi quyền truy cập máy chủ. Trên nhánh cf, địa chỉ công khai ghi trong nhật ký trùng với địa chỉ mà dịch vụ kiểm tra của Cloudflare báo cho máy khách. Ba dòng nhật ký tương ứng với một lần thất bại trên mỗi nguồn như sau, trong đó dòng của nhánh direct lấy từ lần kiểm tra trong mạng nội bộ:

```
access-direct.log: 192.168.1.183 - - [05/Dec/2026:11:55:55 +0000] "POST /login HTTP/1.1" 401 20 "-" "curl/8.22.0"
access-cf.log:     HOME_PUBLIC_IP - - [10/Nov/2026:02:04:44 +0000] "POST /login HTTP/1.1" 401 20 "-" "curl/8.22.0"
auth.json:         {"time":"2026-11-10T02:04:44.984069337Z","level":"INFO","msg":"login_failed","user":"admin","srcip":"HOME_PUBLIC_IP"}
```

![Kết quả 401 và 200 cùng dòng nhật ký trên nhánh direct](docs/notes/images/01-log-direct.png)

<div align="center"><em>Hình 3.1. Kiểm tra nhánh direct từ mạng nội bộ: phản hồi 401, 200 và dòng nhật ký tương ứng</em></div>

![Kết quả 401 và 200 cùng dòng nhật ký trên nhánh cf](docs/notes/images/01-log-cf.png)

<div align="center"><em>Hình 3.2. Kiểm tra nhánh cf: phản hồi 401, 200 và dòng nhật ký ghi địa chỉ công khai của máy khách</em></div>

### 3.2.2. Triển khai Wazuh và cấu hình luật

Wazuh được triển khai theo bốn bước: sinh mật khẩu ngẫu nhiên vào tệp `.env` của Wazuh, sinh tệp người dùng nội bộ của indexer từ mẫu bằng script `set-passwords.sh`, sinh chứng chỉ TLS cho các thành phần, và khởi động bằng Docker Compose. Script `set-passwords.sh` truyền biến môi trường `JAVA_HOME` cho container sinh băm và kiểm tra giá trị băm có tiền tố `$2y$` trước khi ghi, dừng với lỗi nếu giá trị không hợp lệ.

Sau khi khởi động, các mật khẩu được kiểm tra theo Bảng 3.5.

<div align="center"><em>Bảng 3.5. Kiểm tra thay đổi mật khẩu mặc định của Wazuh</em></div>

| Kiểm tra | Kết quả |
|---|---|
| Indexer, tài khoản `admin` với mật khẩu mới | 200 |
| Indexer, `admin` với mật khẩu mặc định | 401 |
| Indexer, tài khoản mẫu `kibanaro` | 401 |
| API, `wazuh-wui` với mật khẩu mới và mật khẩu mặc định | 200 và 401 |
| Dashboard qua Tailscale, đăng nhập `admin` với mật khẩu mới | 200 |

Agent được cài từ kho apt của Wazuh và đăng ký với tên `dell-server`, mã 001. Manager đẩy `agent.conf` xuống agent, và nhật ký của agent ghi nhận ba tệp được theo dõi: `access-direct.log`, `access-cf.log` và `auth.json`.

![Agent dell-server ở trạng thái active trên dashboard](docs/notes/images/02-agent-active.png)

<div align="center"><em>Hình 3.3. Agent của máy chủ ở trạng thái hoạt động trên Wazuh dashboard</em></div>

Luồng nhật ký được kiểm tra bằng cách gửi một yêu cầu sai qua mỗi nhánh. Trước khi có luật của đề tài, cả hai yêu cầu đều sinh cảnh báo của luật có sẵn 31101 với decoder `web-accesslog` và địa chỉ nguồn đúng. Dòng của `auth.json` được giải mã bằng decoder `json`, với `user` ánh xạ sang `dstuser`, nhưng chỉ khớp luật chung mức 2 nên chưa thành cảnh báo.

Luật của đề tài được kiểm thử bằng một bộ kiểm thử tự động. Bộ kiểm thử gửi từng dòng nhật ký mẫu tới socket của `wazuh-logtest` trên manager, kèm đúng `location` và `log_format` của tệp nhật ký tương ứng, và kiểm tra mã luật được kích hoạt. Lệnh `wazuh-logtest` tương tác không được dùng vì lệnh này gán nguồn là `stdin`, khiến các luật có điều kiện `location` không khớp. Mỗi tình huống dùng một phiên riêng để bộ đếm tần suất bắt đầu từ 0. Kết quả là 16 trên 16 tình huống đạt, gồm các nhóm sau:

- 9 lần 401 sinh 100100, lần thứ 10 sinh 100101, tương tự 100110 và 100111 trên nhánh cf
- 5 lần 401 từ mỗi địa chỉ trong hai địa chỉ xen kẽ không sinh 100101
- 401 trên đường dẫn khác `/login` dừng ở 31101
- 10 lần 401 rồi 200 từ cùng địa chỉ sinh 100105 trên cả hai nhánh, còn 200 từ địa chỉ khác chỉ khớp 100102
- `login_failed` sinh 100120, `login_success` không sinh 100120
- 6 lần thất bại cùng tài khoản từ 6 địa chỉ sinh 100121 ở lần thứ 6, còn cùng tài khoản một địa chỉ hoặc 6 tài khoản khác nhau thì không sinh 100121
- 5 lần từ địa chỉ A rồi 1 lần từ địa chỉ B cùng tài khoản sinh 100121, ghi lại giới hạn của `different_srcip`

![Kết quả bộ kiểm thử luật qua wazuh-logtest](docs/notes/images/03-logtest.png)

<div align="center"><em>Hình 3.4. Kết quả 16 tình huống kiểm thử luật</em></div>

Sau bộ kiểm thử, các luật được kiểm tra với lưu lượng thật: từ máy khách gửi 10 lần mật khẩu sai rồi 1 lần đúng qua nhánh direct, sau đó lặp lại qua nhánh cf. Cảnh báo ghi nhận trên manager được trình bày ở Bảng 3.6.

<div align="center"><em>Bảng 3.6. Cảnh báo khi kiểm tra luật bằng lưu lượng thật</em></div>

| Luật | Mức | Nguồn | Địa chỉ | Số lần | Thời điểm đầu, UTC |
|---|---|---|---|---|---|
| 100100 | 5 | access-direct.log | 100.86.126.91 | 9 | 03:53:08,761 |
| 100101 | 10 | access-direct.log | 100.86.126.91 | 1 | 03:53:11,330 |
| 100105 | 13 | access-direct.log | 100.86.126.91 | 1 | 03:53:11,698 |
| 100110 | 5 | access-cf.log | HOME_PUBLIC_IP | 9 | 03:53:12,760 |
| 100111 | 10 | access-cf.log | HOME_PUBLIC_IP | 1 | 03:53:18,764 |
| 100105 | 13 | access-cf.log | HOME_PUBLIC_IP | 1 | 03:53:19,332 |
| 100120 | 3 | auth.json | 100.86.126.91 | 10 | 03:53:08,765 |
| 100120 | 3 | auth.json | HOME_PUBLIC_IP | 9 | 03:53:14,763 |
| 100121 | 10 | auth.json | HOME_PUBLIC_IP | 1 | 03:53:12,762 |

Lần thất bại thứ 10 sinh luật tương quan thay cho luật cơ sở, nên luật cơ sở có 9 lần. Luật 100105 kích hoạt ngay sau lần đăng nhập đúng trên cả hai nhánh. Luật 100121 kích hoạt vì cùng tài khoản `admin` thất bại từ hai địa chỉ: địa chỉ Tailscale qua nhánh direct và địa chỉ công khai qua nhánh cf. Đây chính là trường hợp giới hạn của `different_srcip` đã nêu trong phần thiết kế luật, xuất hiện trong lưu lượng thật.

![Cảnh báo của các luật đề tài trên dashboard](docs/notes/images/03-alerts-dashboard.png)

<div align="center"><em>Hình 3.5. Cảnh báo 100101, 100105, 100111 và 100121 trên Wazuh dashboard</em></div>

### 3.2.3. Triển khai Active Response

Trên nhánh cf, danh sách `kmam_banned` và WAF custom rule được tạo một lần qua API của Cloudflare. Trước khi tạo, khóa API được kiểm tra ở trạng thái hoạt động, tài khoản chưa có danh sách nào và vùng tên miền chưa có custom rule nào. Lệnh tạo bộ custom rule của vùng thay thế toàn bộ bộ custom rule hiện có, nên chỉ an toàn trong trường hợp vùng chưa có custom rule. Khi cần thêm custom rule khác về sau, phải dùng lệnh thêm từng custom rule vào bộ đã có.

Script `cloudflare-ban.py` được cài vào thư mục Active Response của agent, và tệp cấu hình chứa khóa API được tạo với quyền 640. Trên manager, lệnh `cloudflare-ban` và khối `active-response` cho luật 100111 được khai báo trong tệp cấu hình gắn từ kho mã. Khi manager khởi động, tệp `ar.conf` dùng chung có dòng khai báo lệnh với thời hạn 600 giây, và agent nhận được dòng này.

Script được kiểm tra thủ công bằng cách gọi trực tiếp với địa chỉ thử nghiệm `198.51.100.99`, thuộc dải dành cho tài liệu. Lệnh thêm hoàn tất sau 0,54 giây và lệnh xóa hoàn tất sau 0,48 giây. Giữa hai lệnh, danh sách chứa đúng phần tử với ghi chú mã luật và thời điểm, và sau lệnh xóa danh sách rỗng.

Vòng chặn đầy đủ được kiểm tra với lưu lượng thật. Từ máy khách có địa chỉ công khai `HOME_PUBLIC_IP`, gửi 10 lần mật khẩu sai tới nhánh cf, sau đó gửi `GET /login` khoảng mỗi 0,5 giây cho tới khi nhận phản hồi 403. Các mốc thời gian được trình bày ở Bảng 3.7.

<div align="center"><em>Bảng 3.7. Dòng thời gian của vòng chặn qua Cloudflare</em></div>

| Mốc | Thời điểm, UTC | Nguồn dữ liệu |
|---|---|---|
| Phản hồi của yêu cầu sai đầu tiên | 06:51:52,307 | Nhật ký phía máy khách |
| Phản hồi của yêu cầu sai thứ 10 | 06:51:57,110 | Nhật ký phía máy khách |
| Cảnh báo 100111 | 06:51:58,638 | `alerts.json` |
| Script ghi lệnh thêm hoàn tất sau 0,51 giây | 06:51:59, độ phân giải 1 giây | `active-responses.log` |
| Phần tử được tạo trong danh sách | 06:51:59 | Danh sách trên Cloudflare |
| Yêu cầu đầu tiên nhận 403 | 06:52:00,786 | Nhật ký phía máy khách |

Từ phản hồi của yêu cầu sai thứ 10 tới phản hồi 403 đầu tiên mất 3,68 giây. Từ cảnh báo tới phản hồi 403 đầu tiên mất 2,15 giây. Trong khoảng từ yêu cầu sai thứ 10 tới khi bị chặn, có 4 yêu cầu `GET /login` vẫn tới được ứng dụng và nhận mã 405, trong đó phản hồi của 2 yêu cầu được máy khách ghi nhận sau thời điểm cảnh báo. Đồng hồ của hai máy được kiểm tra bằng `chronyc tracking`, mỗi máy lệch khoảng 2,1 ms so với máy chủ thời gian, nên sai lệch giữa hai đồng hồ ở mức mili giây, nhỏ hơn độ phân giải của các mốc được so sánh.

![Trang chặn của Cloudflare phía máy khách](docs/notes/images/05-cf-block-page.png)

<div align="center"><em>Hình 3.6. Trang chặn của Cloudflare khi địa chỉ máy khách nằm trong danh sách kmam_banned</em></div>

Sự kiện chặn trên Cloudflare được truy vấn qua API GraphQL, với hành động `block`, nguồn `firewallCustom`, mã trùng với custom rule đã tạo, địa chỉ `HOME_PUBLIC_IP` và đường dẫn `/login`. Dữ liệu sự kiện của Cloudflare là dữ liệu lấy mẫu: truy vấn trả về 2 sự kiện, ít hơn số yêu cầu nhận 403 phía máy khách.

Việc gỡ chặn sau thời hạn cũng được kiểm tra. Script ghi lệnh xóa hoàn tất sau 0,59 giây lúc 07:02:22. Yêu cầu cuối cùng còn nhận 403 lúc 07:02:19,322 và yêu cầu đầu tiên không bị chặn, nhận 405 từ ứng dụng, lúc 07:02:30,095. Từ lệnh thêm tới lệnh xóa là 623 giây, dài hơn thời hạn 600 giây khoảng 23 giây. Trong giai đoạn chờ gỡ chặn, máy khách gửi yêu cầu thăm dò mỗi 10 giây, nên thời điểm hết chặn chỉ chính xác ở mức 10 giây. Sau khi gỡ, danh sách rỗng.

Trên nhánh direct, lệnh `firewall-drop` được gắn với luật 100101 bằng một khối `active-response` với `location` là `local` và thời hạn 600 giây, bằng thời hạn của nhánh cf để hai nhánh so sánh được. Lệnh này đã có trong cấu hình mặc định của manager, nên không cần khai báo lệnh mới. Danh sách trắng được bổ sung theo thiết kế, gồm địa chỉ quản trị. Cấu hình của manager có khối `active-response` mới và agent vẫn ở trạng thái hoạt động.

Vòng chặn được kiểm tra khi máy khách ở cùng mạng nội bộ với máy chủ. Từ địa chỉ `192.168.1.183`, máy khách gửi 20 yêu cầu đăng nhập sai cách nhau 0,5 giây, với thời gian chờ tối đa 2 giây cho mỗi yêu cầu, sau đó gửi `GET /login` mỗi 10 giây cho tới khi hết bị chặn. Trạng thái iptables được lấy qua đường quản trị Tailscale trước, trong và sau thời gian chặn. Đồng hồ của máy khách và máy chủ lệch lần lượt 3,4 ms và 1,5 ms so với máy chủ thời gian. Các mốc thời gian được trình bày ở Bảng 3.8.

<div align="center"><em>Bảng 3.8. Dòng thời gian của vòng chặn bằng iptables</em></div>

| Mốc | Thời điểm, UTC | Nguồn dữ liệu |
|---|---|---|
| Phản hồi của yêu cầu sai đầu tiên | 11:59:48,877 | Nhật ký phía máy khách |
| Phản hồi của yêu cầu sai thứ 10 | 11:59:53,565 | Nhật ký phía máy khách |
| Cảnh báo 100101 | 11:59:53,712 | `alerts.json` |
| `firewall-drop` nhận lệnh thêm | 11:59:53, độ phân giải 1 giây | `active-responses.log` |
| Yêu cầu thứ 11 được gửi và không nhận được phản hồi | khoảng 11:59:54,08 | Nhật ký phía máy khách |
| Máy khách ghi nhận lỗi hết thời gian chờ đầu tiên | 11:59:56,083 | Nhật ký phía máy khách |
| `firewall-drop` nhận lệnh xóa | 12:09:54, độ phân giải 1 giây | `active-responses.log` |
| Phản hồi đầu tiên sau khi gỡ chặn | 12:09:56,058 | Nhật ký phía máy khách |

Cảnh báo 100101 xuất hiện 0,15 giây sau phản hồi của yêu cầu sai thứ 10. Yêu cầu thứ 11 được gửi khoảng 0,37 giây sau cảnh báo và không nhận được phản hồi, nên luật chặn có hiệu lực trong vòng 0,37 giây kể từ cảnh báo. Luật `DROP` loại bỏ gói tin mà không phản hồi, nên máy khách chỉ ghi nhận lỗi khi hết thời gian chờ 2 giây. Nếu lấy mốc bị chặn là thời điểm máy khách ghi nhận lỗi, như cách đo ở các kịch bản thực nghiệm, mốc này là 11:59:56,083. Khoảng 2,37 giây từ cảnh báo tới mốc này vì vậy bao gồm thời gian chờ của máy khách. Ngoài 10 yêu cầu sai tạo nên điều kiện của luật, không có yêu cầu nào tới được ứng dụng, và 10 yêu cầu sai còn lại cùng mọi yêu cầu thăm dò trong thời gian chặn đều hết thời gian chờ.

Nhật ký Active Response của agent cũng được Wazuh theo dõi, nên việc thêm và gỡ luật sinh các cảnh báo có sẵn 651 lúc 11:59:55,720 và 652 lúc 12:09:55,879. Lệnh xóa chạy 601 giây sau lệnh thêm, với độ phân giải 1 giây của nhật ký. Yêu cầu cuối cùng còn bị chặn được gửi khoảng 12:09:44 và phản hồi đầu tiên sau khi gỡ chặn được nhận lúc 12:09:56,058, phù hợp với thời điểm của lệnh xóa. Hình 3.7 cho thấy cảnh báo 100101 của lần chạy này cùng hai cảnh báo 651 và 652. Cảnh báo 100101 còn lại thuộc một lần kiểm tra danh sách trắng và không đi kèm cảnh báo 651. Dashboard hiển thị thời gian theo giờ địa phương, lệch 7 giờ so với UTC.

![Cảnh báo 100101, 651 và 652 trên Wazuh dashboard](docs/notes/images/04-alerts-dashboard.png)

<div align="center"><em>Hình 3.7. Cảnh báo brute force và cảnh báo thêm, gỡ luật chặn của firewall-drop trên Wazuh dashboard</em></div>

Trạng thái iptables ở Hình 3.8 xác nhận phân tích về chuỗi `INPUT` và `FORWARD` trong phần thiết kế. Trong thời gian chặn, luật `-s 192.168.1.183/32 -j DROP` đứng đầu chuỗi `INPUT` và chuỗi `FORWARD`, trước bước nhảy vào `DOCKER-USER`, và sau khi gỡ chặn, hai chuỗi trở về trạng thái ban đầu. Lệnh lấy trạng thái iptables trong thời gian chặn chạy qua SSH trên Tailscale và thành công, nên đường quản trị không bị ảnh hưởng. Bộ đếm gói tin của từng chuỗi không được đo. Việc gói tin bị loại tại chuỗi `FORWARD` được suy ra từ đường đi của lưu lượng đã chuyển đổi địa chỉ và vị trí của luật.

![Trạng thái iptables trong và sau thời gian chặn](docs/notes/images/04-iptables.png)

<div align="center"><em>Hình 3.8. Trạng thái iptables trong và sau thời gian chặn cùng nhật ký phía máy khách</em></div>

### 3.2.4. Triển khai các phần mở rộng

Hai phần mở rộng phát hiện brute force thành công và phát hiện tấn công phân tán được triển khai cùng bộ luật. Luật 100105 đã được kiểm tra bằng lưu lượng thật trên cả hai nhánh, như ở Bảng 3.6, còn luật 100121 được kiểm tra thêm trong kịch bản tấn công phân tán.

Giới hạn tốc độ tại proxy được kiểm tra chức năng bằng cách bật cấu hình tương ứng rồi gửi liên tiếp 12 yêu cầu đăng nhập sai qua mỗi nhánh. Ở cấu hình cơ sở, khi thư mục `e3` không được gắn, Nginx vẫn qua bước kiểm tra cú pháp và không áp dụng giới hạn nào. Kết quả khi bật giới hạn tốc độ được trình bày ở Bảng 3.9.

<div align="center"><em>Bảng 3.9. Kiểm tra chức năng giới hạn tốc độ tại Nginx</em></div>

| Nhánh | Số phản hồi 401 | Số phản hồi 429 | Yêu cầu 429 đầu tiên | Cảnh báo của đề tài |
|---|---|---|---|---|
| direct | 6 | 6 | Yêu cầu thứ 7 | 100100, 6 lần |
| cf | 6 | 6 | Yêu cầu thứ 7 | 100110, 6 lần |

Kết quả khớp với tham số `burst=5 nodelay`: yêu cầu đầu và 5 yêu cầu vượt mức được chuyển tới ứng dụng, các yêu cầu sau nhận 429 mà không tới ứng dụng. Trên nhánh cf, giới hạn áp dụng theo địa chỉ thật của máy khách sau bước real IP. Luật 100101 và 100111 không kích hoạt vì mỗi nhánh chỉ có 6 dòng 401, dưới ngưỡng 10, nên Active Response cũng không chạy. Các dòng 429 chỉ khớp luật có sẵn 31101. Nhật ký ứng dụng chỉ có 12 dòng thất bại, 6 cho mỗi địa chỉ, vì yêu cầu bị từ chối ở proxy không tới ứng dụng.

Phần mở rộng gửi cảnh báo qua Telegram được triển khai bằng script tích hợp gắn vào container manager. Script dùng kho chứng chỉ gốc của hệ điều hành trong image để xác thực chứng chỉ TLS của máy chủ Telegram.

Để kiểm tra việc gửi tin, một cảnh báo 100121 được tạo bằng cách phát lại 6 sự kiện thất bại từ 6 địa chỉ cho một tài khoản thử nghiệm. Các mốc thời gian được trình bày ở Bảng 3.10.

<div align="center"><em>Bảng 3.10. Dòng thời gian gửi cảnh báo qua Telegram</em></div>

| Mốc | Thời điểm, UTC | Nguồn dữ liệu |
|---|---|---|
| Sự kiện phát lại thứ 6 | 02:09:15,357 | `replay.csv` |
| Cảnh báo 100121 | 02:09:15,592 | `alerts.json` |
| Script ghi đã gửi thành công | 02:09:18, độ phân giải 1 giây | `integrations.log` |

Từ cảnh báo tới khi Telegram Bot API xác nhận đã nhận tin mất khoảng 2 đến 3 giây. Thời điểm tin nhắn hiển thị trên thiết bị của người nhận không được đo.

Việc ánh xạ cảnh báo sang MITRE ATT&CK được kiểm tra trên mô-đun tương ứng của dashboard, với bộ lọc chỉ lấy luật của đề tài. Các cảnh báo thuộc chiến thuật Credential Access với ba kỹ thuật Brute Force T1110, Password Guessing T1110.001 và Password Spraying T1110.003, đúng với khối `mitre` khai báo trong luật. Khi không lọc, dashboard chủ yếu hiển thị cảnh báo của các luật có sẵn trên máy chủ, như Valid Accounts hay Rootkit.

![Mô-đun MITRE ATT&CK lọc theo luật của đề tài](docs/notes/images/06-mitre-dashboard.png)

<div align="center"><em>Hình 3.9. Cảnh báo của đề tài trên mô-đun MITRE của Wazuh dashboard</em></div>

## 3.3. Kịch bản thực nghiệm

Thực nghiệm gồm sáu kịch bản, được tóm tắt ở Bảng 3.11. Mỗi kịch bản kiểm tra một khả năng của hệ thống hoặc xác định một giới hạn của nó.

<div align="center"><em>Bảng 3.11. Các kịch bản thực nghiệm</em></div>

| Mã | Kịch bản | Nhánh | Kết quả mong đợi |
|---|---|---|---|
| S1 | Brute force từ một địa chỉ, truy cập trực tiếp | direct | Bị chặn bằng iptables |
| S2 | Brute force qua Cloudflare | cf | Bị chặn tại Cloudflare, iptables không có tác dụng |
| S3 | Brute force thành công, chuỗi 401 rồi 200 | direct | Có cảnh báo mức cao 100105 |
| S4 | Tấn công tốc độ thấp, tần suất dưới ngưỡng | direct | Xác định giới hạn phát hiện |
| S5 | Tấn công phân tán từ nhiều địa chỉ vào một tài khoản | direct, và phát lại nhật ký ứng dụng | Có cảnh báo theo tài khoản 100121 |
| S6 | Người dùng hợp lệ nhập sai mật khẩu 2 đến 3 lần | Cả hai | Không có cảnh báo brute force, không bị chặn |

Các kịch bản gửi yêu cầu HTTP dùng chung một phương pháp thu số liệu. Công cụ sinh tải, đặt trong kho mã tấn công riêng của nhóm, nhận các tham số kịch bản, địa chỉ đích, tài khoản, mật khẩu sai và khoảng cách giữa các yêu cầu. Với mỗi yêu cầu, công cụ ghi một dòng vào tệp `attack.csv` gồm bốn cột: thời điểm nhận phản hồi hoặc lỗi theo giờ UTC, mã trạng thái HTTP, độ trễ tính bằng mili giây và loại lỗi kết nối nếu có. Các số đo phía máy khách chỉ lấy từ `attack.csv`, còn các mốc phía máy chủ lấy từ cảnh báo và nhật ký Active Response. Riêng các lần phát lại nhật ký của kịch bản tấn công phân tán không gửi yêu cầu HTTP, nên ghi thời điểm của từng sự kiện phát lại vào `replay.csv` và chỉ được đối chiếu với cảnh báo.

Sau mỗi lần chạy gửi yêu cầu HTTP, thư mục kết quả của lần chạy chứa `attack.csv`, đoạn trích `alerts.json` của manager, đoạn trích `active-responses.log` của agent, và tệp `config.txt` ghi địa chỉ nguồn theo phía máy chủ, mã commit, ngưỡng và thời hạn chặn. Script `metrics.py` đọc các tệp này và tính các chỉ số ở Bảng 3.12. Mỗi kịch bản được chạy ít nhất 5 lần. Một số kịch bản có thêm biến thể làm tăng tổng số lần chạy: brute force trên nhánh direct chạy ba ngưỡng với 15 lần, tấn công phân tán dùng hai cách giả lập địa chỉ với 5 lần mỗi cách, và kịch bản người dùng hợp lệ chạy trên hai nhánh với 10 lần.

Trong các loạt chạy dẫn tới chặn, chỉ lần chạy đầu tiên của brute force trên nhánh direct ở ngưỡng 10 và lần chạy đầu tiên của brute force qua Cloudflare chờ hết thời hạn chặn 600 giây, để ghi nhận việc tự gỡ chặn. Ở hai lần này, lệnh xóa chạy 607 và 612 giây sau mốc 0 của lần chạy. Các lần chạy còn lại gỡ chặn sớm bằng cách khởi động lại agent trên máy chủ, nên các lần chạy liên tiếp có thể cách nhau dưới 60 giây.

<div align="center"><em>Bảng 3.12. Các chỉ số đánh giá</em></div>

| Chỉ số | Định nghĩa |
|---|---|
| Thời gian tới cảnh báo | Từ mốc 0, là thời điểm máy khách ghi nhận phản hồi hoặc lỗi của yêu cầu đầu tiên, tới cảnh báo đầu tiên có mức từ 10 trở lên của địa chỉ nguồn |
| Thời gian tới khi bị chặn | Từ mốc 0 tới khi máy khách ghi nhận phản hồi 403 đầu tiên hoặc lỗi kết nối đầu tiên do hết thời gian chờ, bị từ chối hay bị ngắt |
| Thời gian từ cảnh báo tới khi bị chặn | Hiệu của hai mốc trên, là độ trễ của cơ chế phản ứng như máy khách quan sát được, phụ thuộc cả thời điểm gửi yêu cầu kế tiếp |
| Số yêu cầu lọt qua | Số yêu cầu có mã trạng thái khác 403 và 429 trước mốc bị chặn, đếm gián tiếp theo mã trạng thái phía máy khách, tính từ đầu và tính từ cảnh báo |
| Thời điểm gỡ chặn quan sát được | Yêu cầu đầu tiên sau mốc bị chặn không còn dấu hiệu bị chặn |
| Tỷ lệ cảnh báo sai | Số lần chạy có cảnh báo brute force trong kịch bản người dùng hợp lệ nhập sai mật khẩu trên tổng số lần chạy |

Định nghĩa mốc bị chặn dùng hai dấu hiệu vì hai phương thức chặn biểu hiện khác nhau phía máy khách. Cloudflare trả về phản hồi 403 kèm trang chặn, còn luật `DROP` của iptables loại bỏ gói tin nên máy khách chỉ quan sát được lỗi kết nối. Script `metrics.py` được kiểm thử bằng dữ liệu tổng hợp và bằng dữ liệu thật của lần kiểm tra vòng chặn qua Cloudflare khi triển khai, và kết quả tính lại khớp với Bảng 3.7, gồm 2,148 giây từ cảnh báo tới khi bị chặn, 3,676 giây từ yêu cầu sai thứ 10 tới khi bị chặn và 2 yêu cầu lọt qua sau cảnh báo.

### 3.3.1. Brute force từ một IP, truy cập trực tiếp

Kịch bản S1 mô phỏng dò mật khẩu T1110.001 từ một địa chỉ trong mạng nội bộ tới nhánh direct. Công cụ gửi liên tục các yêu cầu đăng nhập sai cho một tài khoản cho tới khi bị chặn, sau đó tiếp tục thăm dò định kỳ để quan sát thời điểm gỡ chặn. Kết quả mong đợi là luật 100101 kích hoạt sau 10 lần thất bại, `firewall-drop` thêm luật chặn, và máy khách gặp lỗi kết nối cho tới khi hết thời hạn.

Kịch bản được chạy với ba ngưỡng 5, 10 và 20 lần trong 60 giây để đánh giá ảnh hưởng của ngưỡng tới thời gian phát hiện và số yêu cầu lọt qua. Lần kiểm tra vòng chặn bằng iptables khi triển khai là một lần chạy đơn lẻ của kịch bản này với 20 yêu cầu sai và ngưỡng 10.

Công cụ sinh tải gửi yêu cầu đăng nhập sai với tốc độ khoảng 1,9 yêu cầu mỗi giây, sau đó thăm dò định kỳ bằng `GET /login`. Mỗi ngưỡng được chạy 5 lần, với mã commit của lần đổi ngưỡng ghi trong `config.txt` của các lần chạy tương ứng. Cả 15 lần chạy đều dẫn tới chặn: luật 100101 kích hoạt, `firewall-drop` thêm luật `DROP`, và các yêu cầu sau đó gặp lỗi kết nối. Trong mọi lần chạy, không có yêu cầu nào tới ứng dụng sau thời điểm cảnh báo. Số liệu theo ngưỡng được trình bày và phân tích cùng Bảng 3.15.

### 3.3.2. Brute force qua Cloudflare

Kịch bản S2 thực hiện cùng hành vi dò mật khẩu từ một địa chỉ nhưng qua tên miền `monitor-lab.nguyencongthanh.io.vn`. Kết quả mong đợi là luật 100111 kích hoạt, địa chỉ công khai của máy khách được thêm vào danh sách `kmam_banned`, và máy khách nhận phản hồi 403 của Cloudflare. Kịch bản cũng kiểm chứng rằng iptables không có tác dụng trên nhánh này: địa chỉ của kẻ tấn công không xuất hiện ở tầng kết nối TCP của máy chủ. Lần kiểm tra vòng chặn qua Cloudflare khi triển khai là một lần chạy đơn lẻ của kịch bản này với 10 yêu cầu sai.

Kịch bản được chạy 5 lần qua nhánh cf với tốc độ khoảng 1,1 yêu cầu mỗi giây. Cả 5 lần đều dẫn tới chặn tại Cloudflare: luật 100111 kích hoạt, địa chỉ công khai được thêm vào danh sách `kmam_banned`, và máy khách nhận phản hồi 403. Khác với nhánh direct, ở mọi lần chạy vẫn có yêu cầu tới ứng dụng sau thời điểm cảnh báo, do thay đổi của danh sách Cloudflare có hiệu lực sau một khoảng trễ. Thời gian phát hiện và chặn được trình bày ở Bảng 3.13, số yêu cầu lọt qua ở Bảng 3.14. Địa chỉ công khai trong mọi tệp kết quả của nhánh cf được thay bằng nhãn `HOME_PUBLIC_IP`.

### 3.3.3. Brute force thành công

Kịch bản S3 mô phỏng trường hợp kẻ tấn công tìm được mật khẩu: danh sách thử chứa mật khẩu đúng ở vị trí sau ngưỡng phát hiện. Kết quả mong đợi là luật 100105 mức 13 kích hoạt khi phản hồi 200 xuất hiện. Nếu địa chỉ đã bị chặn trước khi tới mật khẩu đúng, yêu cầu thành công không tới được ứng dụng, nên kịch bản đo cả trường hợp mật khẩu đúng nằm trước và sau mốc bị chặn. Lần kiểm tra bằng lưu lượng thật ở Bảng 3.6 cho thấy luật 100105 kích hoạt trên cả hai nhánh.

Kịch bản được chạy 5 lần trên nhánh direct với tốc độ cao, khoảng 4,45 yêu cầu mỗi giây, nhằm tăng khả năng gửi được yêu cầu đúng trước khi địa chỉ bị chặn. Trong 3 trên 5 lần, yêu cầu với mật khẩu đúng nhận phản hồi 200 khoảng 2,69 đến 2,71 giây sau yêu cầu đầu, và luật 100105 mức 13 kích hoạt sau đó, khoảng 2,87 đến 3,93 giây sau yêu cầu đầu. Ở ba lần này, phản hồi 200 được máy khách ghi nhận trước cảnh báo 100101, và lần đăng nhập thành công được phát hiện qua luật 100105. Trong 2 lần còn lại, máy khách chỉ nhận 9 phản hồi 401, thấp hơn ngưỡng 10. Các yêu cầu từ thứ 10 trở đi, gồm cả yêu cầu thứ 13 là vị trí của mật khẩu đúng ở ba lần thành công, đều gặp lỗi kết nối. Hai lần này không có phản hồi 200 và luật 100105 không kích hoạt, nhưng vẫn có cảnh báo 100101 và lệnh thêm chặn. Hiện tượng bị chặn khi chưa đủ ngưỡng được phân tích cùng Bảng 3.15. Cả 5 lần đều kích hoạt luật 100101, trung bình 2,72 giây sau yêu cầu đầu, và đều dẫn tới chặn.

### 3.3.4. Tấn công tốc độ thấp

Kịch bản S4 mô phỏng kẻ tấn công chủ động giảm tốc độ để không đạt ngưỡng cảnh báo, hành vi được MITRE ghi nhận cho rải mật khẩu [4]. Công cụ gửi yêu cầu với khoảng cách lớn hơn 6 giây, sao cho số lần thất bại trong mọi cửa sổ 60 giây nhỏ hơn 10. Kết quả mong đợi là luật 100101 không kích hoạt dù tổng số lần thử lớn, qua đó xác định giới hạn của phát hiện theo tần suất cố định.

Kịch bản được chạy 5 lần trên nhánh direct với một yêu cầu mỗi 10 giây, tức 0,1 yêu cầu mỗi giây, tổng 12 yêu cầu trong khoảng 120 giây cho mỗi lần. Mỗi cửa sổ 60 giây chứa tối đa 6 lần thất bại, nhỏ hơn ngưỡng 10. Cả 5 lần cho kết quả giống nhau: mỗi yêu cầu sai sinh cảnh báo mức thấp 100100 và 100120, nhưng luật 100101 không kích hoạt, không có Active Response và không có chặn, nên cả 12 yêu cầu đều tới ứng dụng. Lần chạy đầu có thêm một cảnh báo 100100 và một cảnh báo 100120 từ một yêu cầu kiểm tra ngoài kịch bản, dùng tài khoản khác và rơi vào cùng khoảng thời gian. Kết quả xác nhận giới hạn của phát hiện theo tần suất cố định: trong 5 lần chạy, tấn công với tốc độ dưới ngưỡng không làm luật 100101 kích hoạt.

### 3.3.5. Tấn công phân tán

Kịch bản S5 cần nhiều địa chỉ nguồn khác nhau cùng thử một tài khoản. Môi trường thực nghiệm chỉ có một máy khách với một địa chỉ công khai, nên các địa chỉ được giả lập theo hai cách. Trên nhánh direct, máy khách gán thêm các địa chỉ phụ trong mạng nội bộ và gửi yêu cầu từ từng địa chỉ. Cách này không áp dụng được cho đường qua Cloudflare, vì mọi yêu cầu đi qua Cloudflare đều mang cùng một địa chỉ công khai. Cách thứ hai vì vậy phát lại các sự kiện thất bại trực tiếp vào nhật ký ứng dụng `auth.json` bằng script `replay_auth.py`, và các sự kiện này không đi qua Cloudflare hay Nginx. Script ghi các dòng cùng định dạng và thứ tự trường với ứng dụng, thêm trường `"replay": true` để phân biệt, và dùng địa chỉ trong dải `198.51.100.0/24` dành cho tài liệu. Phương án giả mạo trường tiêu đề `CF-Connecting-IP` hay `X-Forwarded-For` bị loại, vì theo kết quả ở Bảng 3.4, Nginx bỏ qua các trường này trên nhánh direct, còn trên nhánh cf, Cloudflare từ chối yêu cầu mang `CF-Connecting-IP` giả.

Phương pháp phát lại chỉ đánh giá được khả năng phát hiện, không đánh giá được việc chặn, vì không có lưu lượng thật đi qua Cloudflare.

Luật 100121 đếm chung sự kiện thất bại thật và sự kiện phát lại của cùng tài khoản trong cửa sổ 300 giây, đúng với thiết kế. Các cảnh báo xuất hiện theo cặp cách nhau khoảng 2 giây dù các dòng được ghi cách nhau 1 giây, cho thấy logcollector đọc tệp theo đợt.

Theo phương pháp phát lại, kịch bản được chạy 5 lần. Để các lần chạy độc lập với nhau và với lưu lượng thật, không phải chờ hết cửa sổ 300 giây của luật 100121, mỗi lần dùng một tài khoản riêng, từ `s5run1` tới `s5run5`, với 6 sự kiện thất bại từ 6 địa chỉ, cách nhau 1 giây. Trong cả 5 lần, luật 100121 kích hoạt đúng một lần, tại sự kiện thứ 6, còn năm sự kiện đầu chỉ khớp luật 100120. Cảnh báo 100121 xuất hiện sau sự kiện thứ 6 từ 0,62 đến 1,53 giây, trung bình 1,10 giây. Khoảng dao động này nằm trong một chu kỳ đọc tệp của logcollector. Tỷ lệ phát hiện của phương pháp phát lại là 5 trên 5 lần chạy.

Trên nhánh direct, kịch bản được chạy 5 lần với các địa chỉ phụ thật. Máy khách gán sáu địa chỉ phụ trong mạng nội bộ, từ `192.168.1.201` tới `192.168.1.206`, sau khi kiểm tra từng địa chỉ còn trống, và ứng dụng ghi đúng địa chỉ nguồn của từng kết nối. Mỗi lần dùng một tài khoản riêng, từ `s5dir1` tới `s5dir5`, nên các lần chạy độc lập và không phải chờ hết cửa sổ 300 giây của luật 100121. Mỗi lần gửi sáu yêu cầu đăng nhập sai cho cùng một tài khoản, mỗi yêu cầu đi từ một địa chỉ phụ, cách nhau khoảng 1 giây. Trong cả 5 lần, luật 100121 kích hoạt đúng một lần, tại yêu cầu thứ sáu là yêu cầu đạt tần suất, và cảnh báo mang địa chỉ `192.168.1.206` của yêu cầu cuối. Thời gian từ yêu cầu đầu tới cảnh báo trung bình 6,31 giây, dao động 5,23 đến 6,84 giây. Vì không có Active Response gắn với luật 100121, nhật ký Active Response trống trong mọi lần chạy. Tỷ lệ phát hiện tấn công phân tán trên nhánh direct là 5 trên 5 lần chạy. Sau khi chạy, toàn bộ địa chỉ phụ được gỡ khỏi máy khách.

### 3.3.6. Người dùng hợp lệ nhập sai mật khẩu

Kịch bản S6 kiểm tra cảnh báo sai. Một người dùng hợp lệ nhập sai mật khẩu 2 đến 3 lần với khoảng cách như thao tác thủ công, rồi nhập đúng. Kết quả mong đợi là chỉ có cảnh báo mức thấp của luật 100100 hoặc 100110, không có cảnh báo 100101, 100111 hay 100105, và người dùng không bị chặn.

Kịch bản được chạy 5 lần trên mỗi nhánh với tài khoản hợp lệ. Mỗi lần gồm 3 lần nhập sai cách nhau 5 giây, rồi một lần nhập đúng. Các lần chạy cách nhau 70 giây, để trong mọi cửa sổ 60 giây không có quá 3 lần thất bại. Hai nhánh được chạy cách nhau hơn 300 giây, để luật 100121 không gộp địa chỉ của hai nhánh cho cùng một tài khoản, tình huống đã quan sát được ở Bảng 3.6.

Trong cả 10 lần chạy, lần đăng nhập đúng đều nhận 200 và không có yêu cầu nào bị chặn. Mỗi lần chạy sinh đúng 3 cảnh báo của luật cơ sở, 100100 trên nhánh direct hoặc 100110 trên nhánh cf, và 3 cảnh báo 100120 từ nhật ký ứng dụng, đều ở mức dưới 10. Không có cảnh báo 100101, 100111, 100105 hay 100121, và nhật ký Active Response không có dòng nào trong thời gian chạy. Tỷ lệ cảnh báo sai của kịch bản với ngưỡng 10 vì vậy là 0 trên 10 lần chạy.

Kết quả này phụ thuộc vào khoảng cách giữa các lần thất bại. Một người dùng nhập sai liên tục nhiều lần trong một phút, hoặc nhiều người dùng chung một địa chỉ NAT, có thể làm số lần thất bại theo địa chỉ đạt ngưỡng, nhưng các trường hợp này không nằm trong phạm vi của kịch bản này.

## 3.4. Kết quả và đánh giá

Mục này tổng hợp kết quả theo các chỉ số ở Bảng 3.12. Số liệu gồm kết quả các lần chạy của từng kịch bản và các lần kiểm tra trong quá trình triển khai. Cỡ mẫu của từng giá trị được ghi ở chú thích bảng hoặc ngay trong ô, và giá trị trung bình được ghi kèm khoảng dao động.

### 3.4.1. Thời gian phát hiện và thời gian ngăn chặn

Lần chạy đơn lẻ của vòng chặn qua Cloudflare cho các khoảng thời gian sau, tính lại bằng `metrics.py` từ dữ liệu thô. Từ yêu cầu sai thứ 10, tức thời điểm điều kiện của luật được thỏa mãn phía máy khách, tới cảnh báo 100111 mất 1,53 giây. Từ cảnh báo tới khi máy khách nhận 403 mất 2,15 giây. Tổng thời gian từ yêu cầu sai thứ 10 tới khi bị chặn là 3,68 giây.

Lần chạy đơn lẻ của vòng chặn bằng iptables ở Bảng 3.8 cho các khoảng tương ứng như sau. Từ yêu cầu sai thứ 10 tới cảnh báo 100101 mất 0,15 giây, và luật chặn có hiệu lực trong vòng 0,37 giây sau cảnh báo. Theo định nghĩa mốc bị chặn ở Bảng 3.12, khoảng từ cảnh báo tới khi bị chặn là 2,37 giây, trong đó 2 giây là thời gian chờ của máy khách. Khi so sánh hai nhánh, chênh lệch này cần được tách ra, vì nó phát sinh từ cách đo phía máy khách chứ không từ cơ chế chặn. Thời gian tới cảnh báo của hai lần chạy, 1,53 giây trên nhánh cf và 0,15 giây trên nhánh direct, cũng khác nhau, và chênh lệch này phù hợp với nhận xét về chu kỳ đọc tệp của logcollector ở đoạn dưới.

Thời gian từ cảnh báo tới khi bị chặn có thể được phân tách thêm. Theo nhật ký của script, thao tác thêm phần tử trên Cloudflare hoàn tất sau 0,51 giây kể từ khi gửi, và phần tử được tạo trong cùng giây với dòng nhật ký của script. Phần còn lại gồm thời gian manager chuyển lệnh xuống agent, thời gian thực thi giao thức `check_keys`, và thời gian để thay đổi của danh sách có hiệu lực trên hạ tầng của Cloudflare. Độ phân giải 1 giây của nhật ký Active Response không cho phép tách chính xác các thành phần này.

Thời gian từ sự kiện tới cảnh báo có nguồn gốc chủ yếu từ chu kỳ đọc tệp của logcollector. Các lần phát lại của kịch bản tấn công phân tán cho thấy các sự kiện được đọc theo đợt khoảng 2 giây. Trong lần kiểm tra gửi cảnh báo qua Telegram, cảnh báo 100121 xuất hiện 0,24 giây sau sự kiện cuối, cho thấy độ trễ này dao động tùy thời điểm sự kiện rơi vào chu kỳ đọc.

<div align="center"><em>Bảng 3.13. Thời gian phát hiện và ngăn chặn theo kịch bản, trung bình 5 lần chạy</em></div>

| Kịch bản | Thời gian tới cảnh báo, giây | Thời gian tới khi bị chặn, giây | Cảnh báo tới khi bị chặn, giây |
|---|---|---|---|
| Brute force trên nhánh direct (S1), ngưỡng 10 | 5,48 (4,92–6,21) | 10,77 (10,23–11,33) † | 5,29 (5,12–5,39) † |
| Brute force qua Cloudflare (S2) | 7,97 (6,27–9,83) | 10,48 (8,14–12,68) | 2,50 (1,62–4,51) |
| Brute force thành công (S3) | 2,72 (1,90–3,89) | 7,86 (7,01–8,99) † | 5,14 (5,08–5,25) † |

Thời gian tính từ mốc 0 của mỗi lần chạy, là thời điểm máy khách ghi nhận phản hồi của yêu cầu sai đầu tiên. Dấu † đánh dấu hai cột trên nhánh direct, nơi máy khách chỉ quan sát được việc chặn qua lỗi kết nối ở lần thăm dò kế tiếp, nên hai cột này phụ thuộc chu kỳ thăm dò, khoảng vài giây trong các lần chạy này, và là cận trên. Độ trễ chặn phía máy chủ nhỏ hơn nhiều, không quá 0,37 giây sau cảnh báo theo lần kiểm tra vòng chặn bằng iptables khi triển khai. Trên nhánh cf, việc chặn được quan sát qua phản hồi 403 đầu tiên. Giá trị này gồm cả khoảng chờ tới yêu cầu kế tiếp, với chu kỳ gửi khoảng 0,9 giây trong các lần chạy này, nên cũng phụ thuộc cách đo, dù khoảng chờ này ngắn hơn chu kỳ thăm dò trên nhánh direct.

### 3.4.2. Số yêu cầu lọt qua trước khi bị chặn

Trong lần chạy đơn lẻ qua Cloudflare, ngoài 10 yêu cầu sai tạo nên điều kiện của luật, có 4 yêu cầu tới được ứng dụng trong khoảng từ yêu cầu sai thứ 10 tới khi bị chặn, trong đó phản hồi của 2 yêu cầu được máy khách ghi nhận sau thời điểm cảnh báo. Lần chạy này gửi yêu cầu thăm dò khoảng mỗi 0,5 giây. Với một công cụ gửi nhanh hơn, số yêu cầu lọt qua trong cùng khoảng 3,68 giây sẽ tăng tương ứng với tốc độ gửi. Do đó, chỉ số này cần được đánh giá cùng với tốc độ của công cụ trong từng lần chạy.

Trong lần chạy đơn lẻ bằng iptables, số yêu cầu tới ứng dụng đúng bằng ngưỡng 10, và không có yêu cầu nào tới ứng dụng sau cảnh báo. Yêu cầu thứ 11, gửi khoảng 0,52 giây sau phản hồi của yêu cầu sai thứ 10, đã bị chặn. Với tốc độ gửi này, độ trễ dưới 0,37 giây của cơ chế chặn tại máy chủ nhỏ hơn khoảng cách giữa hai yêu cầu.

Khi bật giới hạn tốc độ tại proxy, mỗi đợt 12 yêu cầu chỉ có 6 yêu cầu tới ứng dụng, theo Bảng 3.9. Giới hạn tốc độ vì vậy làm giảm số yêu cầu lọt qua ngay từ đợt đầu mà không cần chờ SIEM. Đổi lại, SIEM không phát hiện được đợt tấn công này.

<div align="center"><em>Bảng 3.14. Số yêu cầu tới ứng dụng trước khi bị chặn, trung bình 5 lần chạy</em></div>

| Kịch bản | Tốc độ gửi, yêu cầu mỗi giây | Tính từ đầu | Tính từ cảnh báo |
|---|---|---|---|
| Brute force trên nhánh direct (S1), ngưỡng 10 | 1,9 | 11,0 (10–12) | 0 |
| Brute force qua Cloudflare (S2) | 1,1 | 11,4 (9–13) | 2,4 (1–4) |

### 3.4.3. Cảnh báo sai và ảnh hưởng của ngưỡng phát hiện

Hai hiện tượng liên quan đến độ chính xác đã quan sát được trong quá trình triển khai. Hiện tượng thứ nhất thuộc luật 100121. Trong lần kiểm tra bằng lưu lượng thật ở Bảng 3.6, luật kích hoạt khi cùng tài khoản thất bại từ chỉ hai địa chỉ, cả hai đều của cùng một máy khách qua hai nhánh. Đây là hệ quả trực tiếp của ngữ nghĩa `different_srcip`: luật bảo đảm có ít nhất hai địa chỉ chứ không bảo đảm 6 địa chỉ phân biệt. Trong môi trường thật, một người dùng đăng nhập sai từ điện thoại và máy tính có thể gây ra cảnh báo tương tự. Mức 10 của luật vì vậy cần được cân nhắc lại khi áp dụng ngoài môi trường thực nghiệm, hoặc luật cần một nguồn dữ liệu có khả năng đếm số địa chỉ phân biệt.

Hiện tượng thứ hai thuộc tương tác giữa giới hạn tốc độ tại proxy và luật theo IP. Khi bật giới hạn tốc độ, 6 yêu cầu bị từ chối với mã 429 không được luật 100101 và 100111 đếm, nên luật không đạt ngưỡng và không có cảnh báo brute force. Điều này không phải cảnh báo sai mà là bỏ sót có chủ đích theo thiết kế: proxy đã chặn đợt tấn công, nhưng SIEM không ghi nhận nó như một cuộc tấn công. Nếu muốn SIEM vẫn phát hiện, luật có thể đếm cả mã 429 trên `/login`, nhưng thay đổi này chưa được thực hiện.

Ảnh hưởng của ngưỡng tới thời gian phát hiện và số yêu cầu lọt qua được đánh giá bằng kịch bản brute force trên nhánh direct với ba ngưỡng. Về lý thuyết, với tốc độ gửi không đổi, thời gian tới cảnh báo tỷ lệ thuận với ngưỡng, còn khả năng cảnh báo sai giảm khi ngưỡng tăng. Kết quả ở Bảng 3.15 phù hợp với dự đoán này: khi ngưỡng tăng từ 5 lên 10 rồi 20, thời gian trung bình tới cảnh báo tăng từ 2,88 lên 5,48 rồi 10,51 giây, và số yêu cầu lọt qua ứng dụng trước khi bị chặn tăng từ 6,0 lên 11,0 rồi 20,4. Ngưỡng cao hơn vì vậy đổi độ nhạy phát hiện lấy khả năng chịu được nhiễu lớn hơn. Về cảnh báo sai, kịch bản người dùng hợp lệ được chạy ở ngưỡng 10 và không sinh cảnh báo brute force trong 10 lần chạy. Vì mỗi lần chạy của kịch bản này có tối đa 3 lần thất bại trong một cửa sổ 60 giây, nhỏ hơn cả ba ngưỡng, nên cảnh báo sai không được kỳ vọng ở bất kỳ ngưỡng nào trong ba ngưỡng này.

<div align="center"><em>Bảng 3.15. Ảnh hưởng của ngưỡng phát hiện với brute force trên nhánh direct, trung bình 5 lần chạy mỗi ngưỡng</em></div>

| Ngưỡng trong 60 giây | Thời gian tới cảnh báo, giây | Số yêu cầu lọt qua | Cảnh báo sai với người dùng hợp lệ |
|---|---|---|---|
| 5 | 2,88 (1,85–3,88) | 6,0 (4–8) | không chạy |
| 10 | 5,48 (4,92–6,21) | 11,0 (10–12) | 0 trên 10 lần chạy |
| 20 | 10,51 (8,85–11,86) | 20,4 (17–23) | không chạy |

Cột số yêu cầu lọt qua tính từ yêu cầu đầu của mỗi lần chạy với tốc độ gửi khoảng 1,9 yêu cầu mỗi giây. Trong cả ba ngưỡng, không có yêu cầu nào tới ứng dụng sau thời điểm cảnh báo.

Trong các kịch bản brute force, sáu lần chạy có số yêu cầu tới ứng dụng trước khi bị chặn thấp hơn ngưỡng. Trên nhánh direct, đó là hai lần ở ngưỡng 5 với 4 yêu cầu, một lần ở ngưỡng 20 với 17 yêu cầu, và hai lần của kịch bản brute force thành công ở ngưỡng 10 với 9 yêu cầu. Trên nhánh cf, đó là một lần ở ngưỡng 10 với 9 yêu cầu. Cả sáu lần đều có cảnh báo tương quan 100101 hoặc 100111, và đều bắt đầu chưa tới 60 giây sau lần chạy liền trước, với khoảng cách từ 30,1 đến 58,5 giây, trong khi mọi lần chạy cách lần trước từ 60 giây trở lên đều đạt đủ ngưỡng. Dữ liệu này phù hợp với giả thuyết cửa sổ 60 giây của luật trên manager còn chứa sự kiện của lần chạy trước, vì việc khởi động lại agent không đặt lại trạng thái tương quan trên manager. Tuy nhiên, một số lần chạy khác cũng cách lần trước dưới 60 giây mà vẫn đạt đủ ngưỡng, nên cơ chế chưa được xác định đầy đủ. Hiện tượng này không làm mất lần chặn nào: brute force trên nhánh direct dẫn tới chặn trong 15 trên 15 lần, brute force qua Cloudflare trong 5 trên 5 lần và brute force thành công trong 5 trên 5 lần. Riêng ở kịch bản brute force thành công, hai lần chạy có hiện tượng này cũng là hai lần không có phản hồi 200. Kết luận về ảnh hưởng của ngưỡng vì vậy chỉ dựa trên xu hướng của giá trị trung bình.

### 3.4.4. So sánh hai cơ chế chặn iptables và Cloudflare

Hai cơ chế chặn khác nhau ở vị trí, phạm vi và cách biểu hiện, được so sánh ở Bảng 3.16. Các đặc điểm định tính dựa trên thiết kế và kết quả triển khai. Các dòng số liệu định lượng lấy từ trung bình 5 lần chạy của mỗi nhánh, brute force trên nhánh direct ở ngưỡng 10 cho iptables và brute force trên nhánh cf cho Cloudflare, với hai ngoại lệ. Giá trị cảnh báo tới khi bị chặn của iptables lấy từ lần kiểm tra vòng chặn bằng iptables khi triển khai, và dòng từ lệnh thêm tới lệnh xóa lấy từ các lần kiểm tra có đủ chu kỳ tự gỡ chặn khi triển khai.

<div align="center"><em>Bảng 3.16. So sánh chặn bằng iptables và Cloudflare</em></div>

| Tiêu chí | iptables | Cloudflare |
|---|---|---|
| Vị trí chặn | Máy chủ, tầng mạng | Biên của Cloudflare, tầng HTTP |
| Áp dụng cho | Nhánh direct | Nhánh cf |
| Phạm vi | Mọi dịch vụ trên máy chủ đối với địa chỉ bị chặn | Chỉ tên miền con của thực nghiệm |
| Biểu hiện phía máy khách | Lỗi kết nối | Phản hồi 403 và trang chặn |
| Phụ thuộc bên ngoài | Không | API của Cloudflare, khóa API |
| Lưu lượng tới máy chủ khi bị chặn | Gói tin vẫn tới máy chủ nhưng bị loại bỏ | Không tới máy chủ |
| Giới hạn số địa chỉ | Không có giới hạn cố định | 10.000 phần tử trên gói Free |
| Cảnh báo tới khi bị chặn | Không quá 0,37 giây, cận trên đo ở một lần kiểm tra khi triển khai, theo yêu cầu đầu tiên không nhận phản hồi | 2,50 giây tới phản hồi 403 đầu tiên phía máy khách, trung bình 5 lần chạy (1,62–4,51) |
| Yêu cầu tới ứng dụng sau cảnh báo | 0, trung bình 5 lần chạy | 2,4, trung bình 5 lần chạy (1–4) |
| Từ lệnh thêm tới lệnh xóa | 601 giây | 623 giây |

Hai giá trị độ trễ chặn ở Bảng 3.16 được đo theo hai cách khác nhau, nên không đủ để xác định cơ chế nào có hiệu lực sớm hơn. Về cơ chế, luật `DROP` của iptables được thêm cục bộ trên máy chủ, còn thay đổi danh sách trên Cloudflare đi qua một API bất đồng bộ và cần thời gian để có hiệu lực trên hạ tầng của Cloudflare. Một phép so sánh định lượng cần đo cả hai nhánh theo cùng một cách. Ở hai lần kiểm tra có đủ chu kỳ tự gỡ chặn, khoảng từ lệnh thêm tới lệnh xóa trên nhánh direct sát với thời hạn 600 giây, trong khi trên nhánh cf dài hơn khoảng 23 giây.

Ưu điểm của chặn qua Cloudflare là lưu lượng của kẻ tấn công không tới máy chủ gốc và phạm vi chặn được giới hạn trong một tên miền con. Nhược điểm là phụ thuộc vào API bên ngoài, với thao tác danh sách bất đồng bộ và giới hạn số phần tử. Chặn bằng iptables không phụ thuộc bên ngoài nhưng ảnh hưởng mọi dịch vụ trên máy chủ và không áp dụng được khi lưu lượng đi qua CDN.

### 3.4.5. Hạn chế của giải pháp

Giải pháp có các hạn chế sau, rút ra từ thiết kế và quá trình triển khai.

Thứ nhất, phương pháp phát hiện dựa trên mã trạng thái 401 và 200. Ứng dụng của đề tài được viết để trả các mã này, nhưng nhiều ứng dụng thực tế trả 200 hoặc 302 cho cả đăng nhập đúng và sai. Khi đó cần nguồn nhật ký từ ứng dụng, như `auth.json`, hoặc decoder phân tích nội dung khác.

Thứ hai, luật theo tài khoản 100121 không đếm được số địa chỉ phân biệt. Luật chỉ phát hiện mô hình nhiều địa chỉ thử một tài khoản, còn rải mật khẩu một mật khẩu cho nhiều tài khoản từ nhiều địa chỉ, mỗi địa chỉ dưới ngưỡng, không được phát hiện bởi bộ luật hiện tại.

Thứ ba, ngưỡng cố định có thể bị né bằng tấn công tốc độ thấp, như kịch bản tấn công tốc độ thấp đã cho thấy. Ngược lại, luật theo địa chỉ có thể gây cảnh báo sai và chặn nhầm khi nhiều người dùng hợp lệ dùng chung một địa chỉ công khai qua NAT.

Thứ tư, độ trễ của chuỗi thu thập, phân tích và phản ứng để một số yêu cầu lọt qua sau khi điều kiện của luật đã thỏa mãn. Số yêu cầu này tăng theo tốc độ của công cụ tấn công.

Thứ năm, phương pháp phát lại nhật ký ứng dụng, dùng thay cho nhánh cf khi giả lập tấn công phân tán, chỉ đánh giá được khả năng phát hiện, không đánh giá được việc chặn. Ngoài ra, sự kiện thật và sự kiện phát lại được đếm chung, nên kết quả phát lại phụ thuộc vào lưu lượng thật trong cùng cửa sổ thời gian.

Thứ sáu, môi trường thực nghiệm gồm một máy chủ chạy cả ứng dụng và SIEM, với một máy khách. Kết quả về độ trễ phản ánh môi trường này và có thể khác trong hệ thống có nhiều agent, tải cao hoặc manager đặt ở máy riêng.

## 3.5. Kết luận chương 3

Chương III đã trình bày việc triển khai hệ thống theo thiết kế và các kết quả kiểm tra. Ứng dụng đăng nhập và Nginx ghi đúng địa chỉ thật của máy khách trên cả hai nhánh, và máy khách từ xa không thể thay đổi địa chỉ này bằng các trường tiêu đề đã kiểm thử. Bộ luật đạt 16 trên 16 tình huống kiểm thử và hoạt động đúng với lưu lượng thật, kể cả luật phát hiện đăng nhập thành công sau brute force. Vòng chặn qua Cloudflare hoạt động đầy đủ từ phát hiện tới chặn và tự gỡ chặn, với trung bình 2,50 giây từ cảnh báo tới khi máy khách nhận phản hồi 403 đầu tiên qua 5 lần chạy. Vòng chặn bằng iptables trên nhánh direct cũng hoạt động đầy đủ: luật chặn có hiệu lực trong vòng 0,37 giây sau cảnh báo ở lần kiểm tra khi triển khai, không có yêu cầu nào tới ứng dụng sau cảnh báo, và luật được gỡ sau thời hạn. Luật do `firewall-drop` thêm vào chặn được lưu lượng tới container mà không cần cấu hình bổ sung, và danh sách trắng ngăn phản ứng tự động với địa chỉ quản trị mà vẫn giữ cảnh báo. Các phần mở rộng giới hạn tốc độ tại proxy, gửi cảnh báo qua Telegram và ánh xạ MITRE ATT&CK đã được triển khai và kiểm tra chức năng.

Sáu kịch bản thực nghiệm đã được chạy bằng công cụ sinh tải, mỗi kịch bản ít nhất 5 lần và tổng cộng 50 lần chạy do các biến thể ngưỡng và nhánh. Brute force trên nhánh direct dẫn tới chặn bằng iptables trong cả 15 lần chạy theo ba ngưỡng, với thời gian trung bình tới cảnh báo tăng theo ngưỡng. Brute force qua Cloudflare dẫn tới chặn tại Cloudflare trong cả 5 lần. Kịch bản brute force thành công sinh cảnh báo 100105 ở 3 trên 5 lần, còn 2 lần không ghi nhận phản hồi 200 hay cảnh báo 100105. Kịch bản tấn công tốc độ thấp xác nhận giới hạn của phát hiện theo tần suất cố định. Tấn công phân tán theo tài khoản được phát hiện trong 5 trên 5 lần chạy ở cả nhánh direct với địa chỉ phụ thật và phương pháp phát lại nhật ký ứng dụng. Người dùng hợp lệ nhập sai mật khẩu không gây cảnh báo brute force trong 10 lần chạy trên hai nhánh. Các hạn chế chính đã được xác định gồm sự phụ thuộc vào mã trạng thái, ngữ nghĩa của `different_srcip` và khả năng né ngưỡng cố định.

# KẾT LUẬN VÀ HƯỚNG PHÁT TRIỂN

## Kết quả đạt được

Đề tài đã xây dựng một hệ thống giám sát và ngăn chặn tấn công brute force vào chức năng đăng nhập web dựa trên Wazuh SIEM. Hệ thống đáp ứng ba yêu cầu bắt buộc của đề bài: nhật ký truy cập của Nginx được thu thập về Wazuh, các luật đếm phản hồi 401 và 200 theo địa chỉ nguồn, và địa chỉ tấn công được chặn tự động. Trong bộ luật, phản hồi 401 được đếm để sinh cảnh báo brute force khi một địa chỉ đạt 10 lần thất bại trong 60 giây. Phần mở rộng của đề tài sinh cảnh báo đăng nhập thành công sau brute force khi Wazuh xử lý một sự kiện phản hồi 200 của cùng địa chỉ trong vòng 600 giây sau cảnh báo brute force. Hai phương thức chặn được gắn với hai đường truy cập: iptables cho truy cập trực tiếp và danh sách IP trên Cloudflare cho truy cập qua CDN.

Về thu thập dữ liệu, hệ thống xác định đúng địa chỉ thật của máy khách trên cả hai nhánh, kể cả khi đi qua Cloudflare Tunnel, và từ chối địa chỉ do máy khách từ xa tự khai báo qua các trường tiêu đề đã kiểm thử. Nhật ký sự kiện của ứng dụng bổ sung tên tài khoản, cho phép phát hiện theo tài khoản bên cạnh phát hiện theo địa chỉ.

Về phát hiện, bộ luật kế thừa luật có sẵn của Wazuh và đạt 16 trên 16 tình huống kiểm thử tự động. Ngoài luật bắt buộc, đề tài triển khai luật phát hiện đăng nhập thành công sau brute force và luật phát hiện tấn công phân tán theo tài khoản, cùng ánh xạ sang các kỹ thuật T1110 của MITRE ATT&CK.

Về phản ứng, cả hai vòng chặn hoạt động đầy đủ và tự gỡ chặn sau thời hạn. Trên nhánh direct, luật iptables có hiệu lực trong vòng 0,37 giây sau cảnh báo ở lần kiểm tra khi triển khai và, trong cả 5 lần chạy brute force ở ngưỡng 10, không có yêu cầu nào tới ứng dụng sau cảnh báo. Trên nhánh cf, từ cảnh báo tới khi máy khách nhận phản hồi 403 đầu tiên mất trung bình 2,50 giây qua 5 lần chạy, và việc chặn chỉ áp dụng cho tên miền con của thực nghiệm. Các phần mở rộng giới hạn tốc độ tại proxy và gửi cảnh báo qua Telegram đã được triển khai và kiểm tra chức năng.

Toàn bộ cấu hình được quản lý trong kho mã, không chứa thông tin bí mật, và có thể dựng lại bằng Docker Compose. Mỗi con số trong báo cáo truy được về một tệp dữ liệu thô.

## Hạn chế

Hệ thống còn các hạn chế sau. Phương pháp phát hiện phụ thuộc vào việc ứng dụng trả mã 401 khi đăng nhập sai. Luật theo tài khoản không đếm được số địa chỉ phân biệt, nên có thể kích hoạt với chỉ hai địa chỉ. Ngưỡng cố định có thể bị né bằng tấn công tốc độ thấp và có thể gây chặn nhầm khi nhiều người dùng chung một địa chỉ NAT. Giới hạn tốc độ tại proxy làm SIEM không ghi nhận các đợt tấn công ngắn. Đánh giá định lượng được thực hiện trong một môi trường thực nghiệm gồm một máy khách và một máy chủ, nên các số liệu về độ trễ phản ánh môi trường này và có thể khác trong hệ thống có nhiều agent hoặc tải cao.

## Hướng phát triển

Từ các hạn chế trên, có thể phát triển hệ thống theo bốn hướng. Hướng thứ nhất là bổ sung phát hiện theo mật khẩu hoặc theo số tài khoản bị thử từ một địa chỉ, nhằm bao phủ đầy đủ dạng rải mật khẩu. Việc đếm số giá trị phân biệt có thể thực hiện bằng truy vấn định kỳ trên indexer thay vì luật tương quan. Hướng thứ hai là phản ứng theo mức độ: lần vi phạm đầu nhận thử thách Managed Challenge của Cloudflare thay vì Block, và thời gian chặn tăng dần với kẻ tấn công lặp lại. Hướng thứ ba là kết hợp giới hạn tốc độ tại proxy với SIEM, cho luật đếm cả phản hồi 429 để proxy chặn sớm mà SIEM vẫn ghi nhận cuộc tấn công. Hướng thứ tư là mở rộng nguồn dữ liệu sang các ứng dụng đăng nhập thực tế trả 200 hoặc 302, bằng decoder phân tích nội dung hoặc nhật ký ứng dụng chuẩn hóa.

# TÀI LIỆU THAM KHẢO

[1] OWASP Cheat Sheet Series, "Authentication Cheat Sheet." [Online]. Available: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html (truy cập ngày 03/12/2026).

[2] The MITRE Corporation, "Brute Force, Technique T1110 - Enterprise," MITRE ATT&CK, phiên bản 2.8, cập nhật ngày 03/11/2026. [Online]. Available: https://attack.mitre.org/techniques/T1110/ (truy cập ngày 03/12/2026).

[3] The MITRE Corporation, "Brute Force: Password Guessing, Sub-technique T1110.001 - Enterprise," MITRE ATT&CK, phiên bản 1.7. [Online]. Available: https://attack.mitre.org/techniques/T1110/001/ (truy cập ngày 03/12/2026).

[4] The MITRE Corporation, "Brute Force: Password Spraying, Sub-technique T1110.003 - Enterprise," MITRE ATT&CK, phiên bản 1.8. [Online]. Available: https://attack.mitre.org/techniques/T1110/003/ (truy cập ngày 03/12/2026).

[5] The MITRE Corporation, "Brute Force: Credential Stuffing, Sub-technique T1110.004 - Enterprise," MITRE ATT&CK, phiên bản 1.7. [Online]. Available: https://attack.mitre.org/techniques/T1110/004/ (truy cập ngày 03/12/2026).

[6] OWASP Cheat Sheet Series, "Credential Stuffing Prevention Cheat Sheet." [Online]. Available: https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html (truy cập ngày 03/12/2026).

[7] van Hauser, THC, "THC-Hydra," GitHub. [Online]. Available: https://github.com/vanhauser-thc/thc-hydra (truy cập ngày 03/12/2026).

[8] F5, Inc., "Module ngx_http_log_module," nginx documentation. [Online]. Available: https://nginx.org/en/docs/http/ngx_http_log_module.html (truy cập ngày 03/12/2026).

[9] NIST Computer Security Resource Center, "Security Information and Event Management," Glossary, theo NIST SP 800-92. [Online]. Available: https://csrc.nist.gov/glossary/term/security_information_and_event_management (truy cập ngày 03/12/2026).

[10] Wazuh Inc., "Architecture," Wazuh documentation. [Online]. Available: https://documentation.wazuh.com/current/getting-started/architecture.html (truy cập ngày 03/12/2026).

[11] Wazuh Inc., "Components," Wazuh documentation. [Online]. Available: https://documentation.wazuh.com/current/getting-started/components/index.html (truy cập ngày 03/12/2026).

[12] Wazuh Inc., "Decoders Syntax," Wazuh documentation. [Online]. Available: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html (truy cập ngày 03/12/2026).

[13] Wazuh Inc., "Rules Syntax," Wazuh documentation. [Online]. Available: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html (truy cập ngày 03/12/2026).

[14] Wazuh Inc., "Testing decoders and rules," Wazuh documentation. [Online]. Available: https://documentation.wazuh.com/current/user-manual/ruleset/testing.html (truy cập ngày 03/12/2026).

[15] Wazuh Inc., "MITRE ATT&CK framework," Wazuh documentation. [Online]. Available: https://documentation.wazuh.com/current/user-manual/ruleset/mitre.html (truy cập ngày 03/12/2026).

[16] Wazuh Inc., "Active Response," Wazuh documentation. [Online]. Available: https://documentation.wazuh.com/current/user-manual/capabilities/active-response/index.html (truy cập ngày 03/12/2026).

[17] Wazuh Inc., "Custom active response scripts," Wazuh documentation. [Online]. Available: https://documentation.wazuh.com/current/user-manual/capabilities/active-response/custom-active-response-scripts.html (truy cập ngày 03/12/2026).

[18] Wazuh Inc., "External API integration," Wazuh documentation. [Online]. Available: https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html (truy cập ngày 03/12/2026).

[19] F5, Inc., "Module ngx_http_realip_module," nginx documentation. [Online]. Available: https://nginx.org/en/docs/http/ngx_http_realip_module.html (truy cập ngày 03/12/2026).

[20] F5, Inc., "Module ngx_http_limit_req_module," nginx documentation. [Online]. Available: https://nginx.org/en/docs/http/ngx_http_limit_req_module.html (truy cập ngày 03/12/2026).

[21] The netfilter project, "iptables(8) - Linux manual page," man7.org, iptables 1.8.13. [Online]. Available: https://man7.org/linux/man-pages/man8/iptables.8.html (truy cập ngày 03/12/2026).

[22] Docker Inc., "Packet filtering and firewalls," Docker documentation. [Online]. Available: https://docs.docker.com/engine/network/packet-filtering-firewalls/ (truy cập ngày 03/12/2026).

[23] Cloudflare, "Cloudflare HTTP headers," Cloudflare Docs, cập nhật ngày 15/11/2026. [Online]. Available: https://developers.cloudflare.com/fundamentals/reference/http-headers/ (truy cập ngày 03/12/2026).

[24] Cloudflare, "Cloudflare Tunnel," Cloudflare Docs, cập nhật ngày 18/11/2026. [Online]. Available: https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/ (truy cập ngày 03/12/2026).

[25] Cloudflare, "Lists," Cloudflare Docs, cập nhật ngày 14/08/2026. [Online]. Available: https://developers.cloudflare.com/waf/tools/lists/ (truy cập ngày 03/12/2026).

[26] Cloudflare, "Custom rules," Cloudflare Docs, cập nhật ngày 16/10/2026. [Online]. Available: https://developers.cloudflare.com/waf/custom-rules/ (truy cập ngày 03/12/2026).

[27] NIST, "NIST Special Publication 800-63B," SP 800-63B-4, mục 3.2.2 Rate Limiting. [Online]. Available: https://pages.nist.gov/800-63-4/sp800-63b.html (truy cập ngày 03/12/2026).

[28] The Fail2ban project, "fail2ban: Daemon to ban hosts that cause multiple authentication errors," GitHub. [Online]. Available: https://github.com/fail2ban/fail2ban (truy cập ngày 03/12/2026).

# PHỤ LỤC

## Phụ lục A. Cấu hình Nginx

Tệp `infra/nginx/nginx.conf` định nghĩa hai nhánh truy cập, cấu hình real IP cho nhánh cf và vùng giới hạn tốc độ dùng khi bật giới hạn tốc độ tại proxy.

```nginx
worker_processes auto;
error_log /dev/stderr warn;

events {}

http {
    # E3: the shared zone is used only when the optional include enables it.
    limit_req_zone $binary_remote_addr zone=login:1m rate=5r/m;
    limit_req_status 429;

    # Both vhosts use the built-in "combined" format so that Wazuh's
    # stock web-accesslog decoder can parse them.

    # Branch 1: direct LAN access. No real_ip: $remote_addr is the TCP peer.
    server {
        listen 80 default_server;
        access_log /var/log/kmam/nginx/access-direct.log combined;

        location = /login {
            include /etc/nginx/e3/*.conf;   # E3: empty unless docker-compose.e3.yml mounts it
            proxy_pass http://app:8080;
            proxy_set_header X-Real-IP $remote_addr;
        }

        location / {
            proxy_pass http://app:8080;
            proxy_set_header X-Real-IP $remote_addr;
        }
    }

    # Branch 2: via Cloudflare Tunnel. Published on 127.0.0.1 only; cloudflared
    # on the host connects through the Docker gateway, so CF-Connecting-IP is
    # trusted from that address only.
    server {
        listen 8081;
        server_name monitor-lab.nguyencongthanh.io.vn;
        access_log /var/log/kmam/nginx/access-cf.log combined;

        set_real_ip_from 172.31.0.1;
        real_ip_header CF-Connecting-IP;

        location = /login {
            include /etc/nginx/e3/*.conf;   # E3: empty unless docker-compose.e3.yml mounts it
            proxy_pass http://app:8080;
            proxy_set_header X-Real-IP $remote_addr;
        }

        location / {
            proxy_pass http://app:8080;
            proxy_set_header X-Real-IP $remote_addr;
        }
    }
}
```

Tệp `infra/nginx/e3/limit-req.conf`, chỉ được gắn khi bật giới hạn tốc độ:

```nginx
# Allow five excess login requests without delay.
limit_req zone=login burst=5 nodelay;
```

## Phụ lục B. Decoder và luật Wazuh

Hệ thống dùng decoder có sẵn `web-accesslog` và `json`, không có decoder riêng. Tệp `wazuh/agent.conf` khai báo các nguồn nhật ký:

```xml
<!-- Centralized config for agents in group "default", mounted into the
     manager at /var/ossec/etc/shared/default/agent.conf. -->
<agent_config>
  <!-- Nginx access logs, "combined" format, parsed by the stock web-accesslog decoder. -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/kmam/nginx/access-direct.log</location>
  </localfile>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/kmam/nginx/access-cf.log</location>
  </localfile>

  <!-- Login events written by the Go app, one JSON object per line. -->
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/kmam/app/auth.json</location>
  </localfile>
</agent_config>
```

Tệp `wazuh/rules/local_rules.xml` chứa toàn bộ luật của đề tài:

```xml
<!--
  Brute-force detection rules for the lab (IDs 100100-100199).
  Mounted into the manager at /var/ossec/etc/rules/ (replaces the default local_rules.xml).

  Branches are told apart by the log file (<location>):
    direct: /var/log/kmam/nginx/access-direct.log   -> 100100-100109
    cf:     /var/log/kmam/nginx/access-cf.log       -> 100110-100119
    app:    /var/log/kmam/app/auth.json             -> 100120-100129
  Thresholds are experiment parameters: change them in a separate commit
  and record that commit hash with the run results.
-->

<group name="kmam,web,">

  <!-- Single failed login (401 on /login). Parent 31101 = stock "Web server 400 error code". -->
  <rule id="100100" level="5">
    <if_sid>31101</if_sid>
    <location>access-direct.log</location>
    <id>^401$</id>
    <url>^/login</url>
    <description>kmam direct: failed login (401 on /login) from $(srcip).</description>
    <group>kmam_login_failed,</group>
  </rule>

  <rule id="100110" level="5">
    <if_sid>31101</if_sid>
    <location>access-cf.log</location>
    <id>^401$</id>
    <url>^/login</url>
    <description>kmam cf: failed login (401 on /login) from $(srcip).</description>
    <group>kmam_login_failed,</group>
  </rule>

  <!-- Brute force: 10 failed logins within 60 s from the same source IP. -->
  <rule id="100101" level="10" frequency="10" timeframe="60">
    <if_matched_sid>100100</if_matched_sid>
    <same_srcip />
    <description>kmam direct: brute force on /login, 10 failures in 60 s from $(srcip).</description>
    <mitre>
      <id>T1110.001</id>
    </mitre>
    <group>kmam_bruteforce,</group>
  </rule>

  <rule id="100111" level="10" frequency="10" timeframe="60">
    <if_matched_sid>100110</if_matched_sid>
    <same_srcip />
    <description>kmam cf: brute force on /login, 10 failures in 60 s from $(srcip).</description>
    <mitre>
      <id>T1110.001</id>
    </mitre>
    <group>kmam_bruteforce,</group>
  </rule>

  <!-- Successful login (200 on /login). Level 0: no alert by itself, used by 100105.
       Parent 31108 as well: the stock rule claims 2xx/3xx "simple" requests, which
       includes POST /login, before children of 31100 are evaluated. -->
  <rule id="100102" level="0">
    <if_sid>31100, 31108</if_sid>
    <location>access-direct.log</location>
    <id>^200$</id>
    <url>^/login</url>
    <description>kmam direct: successful login (200 on /login) from $(srcip).</description>
    <group>kmam_login_success,</group>
  </rule>

  <rule id="100112" level="0">
    <if_sid>31100, 31108</if_sid>
    <location>access-cf.log</location>
    <id>^200$</id>
    <url>^/login</url>
    <description>kmam cf: successful login (200 on /login) from $(srcip).</description>
    <group>kmam_login_success,</group>
  </rule>

  <!-- E1: successful login from an IP that triggered a brute-force alert in the
       last 600 s (same window as the Active Response timeout). -->
  <rule id="100105" level="13" timeframe="600">
    <if_group>kmam_login_success</if_group>
    <if_matched_group>kmam_bruteforce</if_matched_group>
    <same_srcip />
    <description>kmam: successful login on /login from $(srcip) after a brute-force alert.</description>
    <mitre>
      <id>T1110</id>
    </mitre>
    <group>kmam_compromise,</group>
  </rule>

</group>

<group name="kmam,authentication,">

  <!-- Login events from the Go app (auth.json, decoded by the stock json decoder;
       the "user" key is mapped to the static field dstuser). -->
  <rule id="100120" level="3">
    <decoded_as>json</decoded_as>
    <location>auth.json</location>
    <field name="msg">^login_failed$</field>
    <description>kmam app: failed login for user $(dstuser) from $(srcip).</description>
    <group>kmam_app_login_failed,</group>
  </rule>

  <!-- E2: failed logins for the same user from different source IPs.
       Wazuh has no distinct-count operator: different_srcip requires each of the
       previous matched events to have a source IP different from the current one,
       not that all IPs are pairwise distinct. -->
  <rule id="100121" level="10" frequency="6" timeframe="300">
    <if_matched_sid>100120</if_matched_sid>
    <same_user />
    <different_srcip />
    <description>kmam app: failed logins for user $(dstuser) from multiple source IPs (6 in 300 s).</description>
    <mitre>
      <id>T1110.003</id>
    </mitre>
    <group>kmam_distributed,</group>
  </rule>

</group>
```

## Phụ lục C. Script Active Response

Tệp `active-response/cloudflare-ban.py` thêm và xóa địa chỉ trong danh sách `kmam_banned` của Cloudflare:

```python
#!/usr/bin/env python3
"""Wazuh Active Response: add/remove the alert's srcip in a Cloudflare IP list.

A WAF custom rule on the zone blocks `ip.src in $kmam_banned` for the lab
hostname, so this script only changes list items.

Install on the agent host:
    install -o root -g wazuh -m 750 cloudflare-ban.py /var/ossec/active-response/bin/
Config (root:wazuh 640), /var/ossec/etc/cloudflare-ban.json:
    {"account_id": "...", "list_id": "...", "api_token": "..."}
"""
import datetime
import ipaddress
import json
import sys
import time
import urllib.error
import urllib.request

CONFIG = "/var/ossec/etc/cloudflare-ban.json"
LOG = "/var/ossec/logs/active-responses.log"
API = "https://api.cloudflare.com/client/v4"
NAME = "active-response/bin/cloudflare-ban.py"


def log(msg):
    with open(LOG, "a") as f:
        f.write(f"{datetime.datetime.now():%Y/%m/%d %H:%M:%S} {NAME}: {msg}\n")


def api(cfg, method, path, body=None):
    req = urllib.request.Request(
        f"{API}/accounts/{cfg['account_id']}/rules/lists{path}",
        data=None if body is None else json.dumps(body).encode(),
        method=method,
        headers={"Authorization": f"Bearer {cfg['api_token']}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as e:
        return json.load(e)


def wait_operation(cfg, op_id, limit=30.0):
    """Poll a bulk list operation; return (status, seconds waited)."""
    start = time.monotonic()
    while True:
        r = api(cfg, "GET", f"/bulk_operations/{op_id}")
        status = (r.get("result") or {}).get("status", "unknown")
        waited = time.monotonic() - start
        if status in ("completed", "failed") or waited > limit:
            return status, waited
        time.sleep(0.5)


def find_items(cfg, ip):
    r = api(cfg, "GET", f"/{cfg['list_id']}/items?search={ip}")
    return [i["id"] for i in r.get("result") or [] if i.get("ip") == ip]


def parse(line):
    """Return (command, srcip, rule_id) from an execd message."""
    msg = json.loads(line)
    alert = msg["parameters"]["alert"]
    return msg["command"], alert.get("data", {}).get("srcip"), alert.get("rule", {}).get("id")


def send(command, parameters):
    print(json.dumps({"version": 1, "origin": {"name": NAME, "module": "active-response"},
                      "command": command, "parameters": parameters}), flush=True)


def run(stdin, cfg):
    command, ip, rule_id = parse(stdin.readline())
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        log(f"invalid srcip {ip!r} (rule {rule_id}), nothing done")
        return 1

    if command == "add":
        # Stateful AR: let execd decide whether this key is already being handled.
        send("check_keys", {"keys": [ip]})
        if json.loads(stdin.readline()).get("command") != "continue":
            log(f"add {ip}: aborted by execd (already banned)")
            return 0
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        r = api(cfg, "POST", f"/{cfg['list_id']}/items",
                [{"ip": ip, "comment": f"wazuh rule {rule_id} at {stamp}"}])
    elif command == "delete":
        ids = find_items(cfg, ip)
        if not ids:
            log(f"delete {ip}: not in list")
            return 0
        r = api(cfg, "DELETE", f"/{cfg['list_id']}/items", {"items": [{"id": i} for i in ids]})
    else:
        log(f"unknown command {command!r}")
        return 1

    if not r.get("success"):
        log(f"{command} {ip}: API error {r.get('errors')}")
        return 1
    status, waited = wait_operation(cfg, r["result"]["operation_id"])
    log(f"{command} {ip} (rule {rule_id}): operation {status} after {waited:.2f}s")
    return 0 if status == "completed" else 1


if __name__ == "__main__":
    with open(CONFIG) as f:
        sys.exit(run(sys.stdin, json.load(f)))
```

Khai báo lệnh và Active Response tương ứng trong cấu hình manager:

```xml
<command>
  <name>cloudflare-ban</name>
  <executable>cloudflare-ban.py</executable>
  <timeout_allowed>yes</timeout_allowed>
</command>

<active-response>
  <command>cloudflare-ban</command>
  <location>local</location>
  <rules_id>100111</rules_id>
  <timeout>600</timeout>
</active-response>
```

Tệp `wazuh/integrations/custom-telegram` gửi cảnh báo từ mức 10 qua Telegram:

```python
#!/var/ossec/framework/python/bin/python3
"""Send Wazuh alerts to Telegram.

Install or mount this executable at /var/ossec/integrations/custom-telegram.
Config at /var/ossec/etc/telegram.json:
    {"bot_token": "<bot_token>", "chat_id": "<chat_id>"}
"""
import datetime
import json
import ssl
import sys
import urllib.error
import urllib.request

CONFIG = "/var/ossec/etc/telegram.json"
LOG = "/var/ossec/logs/integrations.log"
# The manager's framework Python has no default CA store; use the image's system bundle.
CAFILE = "/etc/ssl/certs/ca-certificates.crt"


def message(alert):
    rule = alert["rule"]
    data = alert.get("data", {})
    lines = [
        f"[kmam] Wazuh level {rule['level']}: {rule['description']}",
        f"rule {rule['id']}",
    ]
    if srcip := data.get("srcip"):
        lines.append(f"srcip {srcip}")
    if user := data.get("dstuser") or data.get("user"):
        lines.append(f"user {user}")
    if mitre := rule.get("mitre", {}).get("id"):
        lines.append("mitre " + ",".join(mitre))
    lines.extend([
        f"agent {alert['agent']['name']}",
        f"location {alert['location']}",
        f"time {alert['timestamp']}",
    ])
    return "\n".join(lines)[:4096]


def run(argv):
    token = ""
    stage = "loading configuration"
    status = 1
    try:
        with open(CONFIG, encoding="utf-8") as f:
            config = json.load(f)
        token = config["bot_token"]
        chat_id = config["chat_id"]
        if not isinstance(token, str) or not token or not chat_id:
            raise ValueError("Missing Telegram credentials")

        stage = "reading alert"
        with open(argv[1], encoding="utf-8") as f:
            alert = json.load(f)
        body = json.dumps({"chat_id": chat_id, "text": message(alert)}).encode()

        stage = "sending Telegram message"
        request = urllib.request.Request(
            f"https://api.telegram.org/bot{token}/sendMessage",
            data=body,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(
            request, timeout=10, context=ssl.create_default_context(cafile=CAFILE)) as response:
            result = json.load(response)
        if result.get("ok") is True:
            entry = f"sent rule {alert['rule']['id']}"
            status = 0
        else:
            entry = "Telegram returned a failure"
    except urllib.error.HTTPError as error:
        error.close()
        entry = f"Telegram HTTP error {error.code}"
    except (OSError, ValueError, TypeError, IndexError, KeyError, AttributeError) as error:
        # Exception details may contain the request URL or the response body.
        entry = f"error {stage} ({type(error).__name__})"

    if isinstance(token, str) and token:
        entry = entry.replace(token, "[redacted]")
    entry = " ".join(entry.splitlines())
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(f"{datetime.datetime.now():%Y/%m/%d %H:%M:%S} custom-telegram: {entry}\n")
    return status


if __name__ == "__main__":
    sys.exit(run(sys.argv))
```

Khai báo Active Response `firewall-drop` cho luật 100101 và danh sách trắng trong cấu hình manager. Lệnh `firewall-drop` có sẵn trong cấu hình mặc định của Wazuh nên không được khai báo lại:

```xml
<global>
  <white_list>127.0.0.1</white_list>
  <white_list>^localhost.localdomain$</white_list>
  <!-- kmam: Exempt the administrator's Tailscale SSH address and both server addresses. -->
  <white_list>100.86.126.91</white_list>
  <white_list>100.109.212.65</white_list>
  <white_list>192.168.1.142</white_list>
</global>

<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>100101</rules_id>
  <timeout>600</timeout>
</active-response>
```

## Phụ lục D. Script tấn công thử nghiệm

Công cụ sinh tải được đặt trong kho mã tấn công riêng của nhóm và chỉ dùng trong môi trường thực nghiệm. Việc tách kho giữ cho phiên xây dựng phòng thủ và phiên sinh tải tấn công không lẫn vào nhau. Luồng dữ liệu một chiều: công cụ chỉ sinh `attack.csv` và `config.txt`, hai tệp được chép sang `experiments/results/` của kho phòng thủ để `metrics.py` phân tích.

Công cụ là một script shell tham số hóa, `brute-load.sh`. Một lần gọi thực hiện một lần chạy và ghi `attack.csv` cùng `config.txt` vào thư mục đích. Các tham số chính được liệt kê ở Bảng D.1.

<div align="center"><em>Bảng D.1. Tham số của công cụ sinh tải</em></div>

| Tham số | Ý nghĩa |
|---|---|
| `--dir`, `--url`, `--srcip` | Thư mục kết quả, URL `/login` của nhánh, và địa chỉ nguồn theo phía máy chủ, đều bắt buộc |
| `--scenario`, `--branch`, `--run`, `--commit`, `--threshold`, `--timeout` | Các giá trị ghi vào `config.txt` |
| `--username`, `--password` | Tài khoản và mật khẩu sai dùng để dò |
| `--count`, `--interval` | Số lần đăng nhập sai và khoảng cách giữa các yêu cầu |
| `--interfaces` | Danh sách địa chỉ nguồn, mỗi địa chỉ gửi một lần đăng nhập sai cho cùng tài khoản, dùng cho kịch bản tấn công phân tán |
| `--success-password`, `--success-username` | Nếu đặt, gửi đăng nhập đúng ba lần nhanh sau khi dò, để đo cạnh tranh với Active Response trong kịch bản brute force thành công, trong đó tên tài khoản đúng không ghi vào `config.txt` |
| `--watch`, `--stop-on-block` | Sau khi dò, gửi `GET /login` định kỳ để quan sát mốc bị chặn và mốc gỡ chặn |

Hàm `req()` gửi một yêu cầu, ghi một dòng vào `attack.csv`, và trả về dấu hiệu bị chặn là lỗi kết nối hoặc mã 403. Trích đoạn dưới đây là hàm này và phần gửi theo nhiều địa chỉ nguồn của kịch bản tấn công phân tán.

```bash
req() {  # curl options; appends one CSV row; echoes the block signal
  local res rc code t ms err=""
  res=$(curl -s -o /dev/null -m 5 -w '%{http_code} %{time_total}' "$@" "$url")
  rc=$?
  t=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
  code=${res%% *}; ms=$(awk -v s="${res##* }" 'BEGIN{printf "%.1f", s*1000}')
  case $rc in 0) ;; 28) err=timeout ;; 7) err=refused ;; 56) err=reset ;; *) err="curl-$rc" ;; esac
  [ "$code" = "000" ] && { code=""; ms=""; }
  echo "$t,$code,$ms,$err" >> "$csv"
  if [ -n "$err" ]; then echo "$err"; elif [ "$code" = "403" ]; then echo "403"; else echo ""; fi
}

# Multi-IP mode: one failed login sourced from each listed interface IP (rule 100121).
if [ -n "$interfaces" ]; then
  for ip in $interfaces; do
    post "$password" --interface "$ip" > /dev/null
    sleep "$interval"
  done
fi
```
