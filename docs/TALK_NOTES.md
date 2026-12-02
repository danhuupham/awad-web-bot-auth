# Kịch bản quay video thuyết trình (Tiếng Việt) — Trần Đại Hiệp (`23120256`)

- **Mục tiêu thời lượng:** `07:20` (giới hạn tối đa của rubric là `08:00` cho video quay nộp).
- **Slide sử dụng:** [`slides.pdf`](../slides.pdf) (mở từ [`slides/slides.html`](../slides/slides.html) ở chế độ toàn màn hình `F11`).
- **Quy tắc khi quay:** Nói rõ ràng các con số kèm **đơn vị** và **khoảng dao động (spread/IQR)**; chuyển sang cửa sổ terminal ở **Slide 04** để minh họa phép đo chạy thật.

---

## 1. Kịch bản chi tiết theo từng Slide (10 Slide)

### Slide 01 (`00:00 – 00:40`) — Tiêu đề & Câu hỏi nghiên cứu

> "Chào thầy và các bạn. Mình là Trần Đại Hiệp, đại diện nhóm gồm Đan, Vinh và Hiệp trình bày Seminar chủ đề **E1: Web Bot Auth** theo chuẩn **RFC 9421 HTTP Message Signatures**.
>
> Câu hỏi nghiên cứu của nhóm là: _So với kiểm tra `User-Agent` và IP allowlist truyền thống, việc xác thực chữ ký RFC 9421 dùng thuật toán `Ed25519` chặn được bao nhiêu phần trăm request bot giả mạo trên tập `1,000` request hỗn hợp mà vẫn chấp nhận các bot hợp lệ có ký số, đồng thời làm tăng thêm bao nhiêu độ trễ `p95` (`ms`) và chi phí CPU (`%`) trên mỗi request?_
>
> Kết quả chính qua 7 lần chạy độc lập có reset cache: tỷ lệ chặn bot giả mạo tăng từ **20.0% lên 100.0%** (+80.0 điểm phần trăm) và chấp nhận **100.0%** bot hợp lệ; đánh đổi là độ trễ xác thực `p95` tăng **+0.380 ms**, CPU hoạt động tại Origin tăng **+69.7%**, và kích thước header tăng thêm **457 bytes** mỗi request có ký."

### Slide 02 (`00:40 – 01:30`) — Động lực & Đặc tả Wire Format

> "Vì sao cách làm cũ thất bại? Thứ nhất, `User-Agent` chỉ là chuỗi văn bản thuần, công cụ cào dữ liệu nào cũng giả mạo được. Thứ hai, các AI crawler hiện đại chạy trên cloud dùng chung dải IP như AWS, GCP hay Cloudflare Workers — nghĩa là bất kỳ tenant nào dùng chung subnet `203.0.113.0/24` đều nghiễm nhiên vượt qua IP allowlist.
>
> Thay đổi duy nhất nhóm đưa vào là **RFC 9421** kết hợp bản nháp IETF Working Group **`draft-ietf-webbotauth-httpsig-protocol-01`** ngày 29/10/2026. Bot ký số từng request bằng khóa riêng tư `Ed25519`, gắn header `Signature-Agent` (kiểu Dictionary) trỏ tới URL HTTPS `/.well-known/http-message-signatures-directory`, cùng `Signature-Input` và `Signature`. Phía Origin sẽ lấy khóa công khai, xác minh chữ ký, ràng buộc `(URL, keyid)`, khung thời gian hợp lệ và `nonce`."

### Slide 03 (`01:30 – 02:15`) — Thực nghiệm kiểm soát

> "Để đảm bảo công bằng, mọi yếu tố giữa Baseline và Change đều được giữ cố định tuyệt đối trên cùng máy Ryzen 7 4800H, Node.js `v26.13.1` LTS:
>
> - Origin server chạy trong một tiến trình OS cô lập (`src/origin-worker.js`) qua TLS 1.3 keep-alive với `concurrency = 16`.
> - Tập workload cố định `1,000` request (`seed = 20261118`): `300` người dùng thật, `300` bot hợp lệ có ký số, và `400` request tấn công chia đều cho 5 nhóm (`80` request/nhóm): giả UA từ IP ngoài, giả UA không ký từ IP cloud dùng chung, ký bằng khóa từ directory giả mạo, đánh tráo đường dẫn `@path`, và chữ ký hết hạn kèm phát lại `nonce`.
> - Cả hai chế độ đều được warm-up V8 JIT `1,000` request đều nhau, đảo thứ tự chạy `AB/BA`, và xóa sạch cache JWKS lẫn bảng `nonce` trước mỗi lần trong **7 runs**."

### Slide 04 (`02:15 – 03:05`) — Chạy lại phép đo offline (`npm test && npm run measure`)

> **[Thao tác quay: Chuyển sang Terminal / VS Code đã mở sẵn thư mục `awad-web-bot-auth`, chạy lệnh `npm test && npm run measure` hoặc hiển thị trực tiếp log chạy xong.]**
>
> "Toàn bộ thí nghiệm không dùng thư viện runtime bên ngoài và không tốn phí API (`$0`), chạy hoàn toàn offline trên `127.0.0.1`.
>
> Khi chạy `npm test`, tất cả 10 bài test đều pass — bao gồm khớp từng byte với 3 test vector chính thức ở Phụ lục E.2.1, E.2.2 và E.2.3 của đặc tả IETF. Sau đó `npm run measure` chạy đủ 7 lần, xuất kết quả từng lần vào `results/run-01.json` đến `run-07.json` và tổng hợp trung vị vào `results/summary.json`. Mọi con số trên slide đều được cổng `npm run verify:claims` đối chiếu tự động với file log này."
>
> **[Chuyển lại về Slide 05.]**

### Slide 05 (`03:05 – 03:50`) — Kết quả 1: Độ chính xác bảo mật

> "Về độ chính xác bảo mật: cả Baseline và Web Bot Auth đều chấp nhận **100.0%** (`300/300`) bot hợp lệ và phục vụ **100.0%** (`300/300`) người dùng thật, không chặn nhầm request nào.
>
> Nhưng với `400` request giả mạo: Baseline chỉ chặn được **20.0%** (`80/400` ở nhóm 1 đến từ IP ngoài), còn **4 nhóm tấn công còn lại từ IP cloud dùng chung `203.0.113.0/24` thì Baseline bỏ lọt 100% (`0/320`)**. Ngược lại, Web Bot Auth chặn sạch **100.0%** (`400/400`) trên cả 5 nhóm tấn công với độ lệch `IQR = 0.0%` trên cả 7 runs, trả về `403` hoặc `429` cho phát lại nonce."

### Slide 06 (`03:50 – 04:35`) — Kết quả 2: Độ trễ xác thực & Tra cứu khóa JWKS

> "Về độ trễ ở middleware xác thực: trên `700` request mang danh bot, độ trễ trung vị `p50` tăng từ `0.017 ms` lên **`0.221 ms`**, còn `p95` tăng từ **`0.046 ms` lên `0.421 ms`** — tức chênh lệch cặp trung vị là **`+0.380 ms`** (`IQR 0.080 ms`, dao động `[0.349..0.468] ms`).
>
> Điểm đáng chú ý là nhờ cơ chế **gộp truy vấn đồng thời (in-flight request coalescing)** trong `DirectoryResolver` theo Phụ lục C.3: khi `16` request đồng thời gặp cache trống ở đầu mỗi run, hệ thống gộp thành đúng **1 request HTTPS tải JWKS** mất **`2.822 ms`** (`[2.139..4.248] ms`), toàn bộ `299` request bot hợp lệ còn lại cùng các kiểm tra chữ ký khác (đạt `413+` cache hits mỗi run) đều đọc khóa từ RAM. Tính độ trễ HTTPS end-to-end trên toàn tải, `p95` tăng từ `4.600 ms` lên `6.043 ms` (trung vị chênh lệch cặp `+1.794 ms`)."

### Slide 07 (`04:35 – 05:20`) — Kết quả 3: Chi phí CPU & Băng thông Header

> "Tuy độ trễ dưới `0.5 ms`, mật mã bất đối xứng không hề miễn phí cho CPU:
>
> - Đo bằng `performance.eventLoopUtilization()` trên tiến trình Origin độc lập, CPU hoạt động cho `1,000` request tăng từ **`170.27 ms` lên `291.27 ms`**, tương đương tăng **`+69.7%`** (`+127.0 µs/req` theo chênh lệch cặp trung vị, khoảng `[+58.7%..+109.6%]`, `IQR 9.7%`). Hệ quả là thông lượng đỉnh trên 1 nhân CPU giảm **37.0%**, từ `5,432` xuống **`3,422 req/s`**.
> - Trên đường truyền, 3 header `Signature`, `Signature-Input` và `Signature-Agent` cộng thêm **`457 bytes`** mỗi request có ký. Vì chữ ký thay đổi theo từng URL và `nonce`, bảng động **HPACK / QPACK** của HTTP/2 và HTTP/3 không thể nén giá trị `Signature` — phải truyền nguyên bản (`literal bytes`) trên mỗi request."

### Slide 08 (`05:20 – 06:05`) — Khi nào KHÔNG NÊN bật Web Bot Auth trực tiếp tại Origin

> "Từ đặc tả và số đo, nhóm chỉ ra **4 trường hợp không nên bật Web Bot Auth trực tiếp tại Origin**:
>
> 1. **Tài nguyên tĩnh công khai hoặc đang chịu L7 DDoS:** Kẻ tấn công bắn chữ ký rác sẽ ép Origin tốn **`0.221 ms` (`p50`)** xử lý CPU mỗi request trước khi từ chối — cần đẩy xác thực ra **CDN Edge Proxy** hoặc cấp session token ngắn hạn sau request hợp lệ đầu tiên.
> 2. **Cần thu hồi khóa tức thì:** Giao thức chưa có kênh thu hồi khóa; khóa bị lộ vẫn dùng được đến khi hết hạn `expires` hoặc hết TTL `max-age` của cache JWKS tại các server xác thực.
> 3. **Agent cá nhân cần ẩn danh:** URL `Signature-Agent` cho phép đối chiếu và theo dõi request xuyên trang (`cross-origin`) kể cả khi đã xoay vòng khóa — nên không dùng cho AI agent duyệt web của người dùng cá nhân.
> 4. **Chưa có bộ lọc chống SSRF:** Vì client tự truyền URL `Signature-Agent`, nếu server tự động gọi URL này mà không chặn IP nội bộ/cloud metadata (`169.254.169.254`, `127.0.0.1`), không tắt redirect và không giới hạn kích thước JWKS thì sẽ mở ra lỗ hổng SSRF."

### Slide 09 (`06:05 – 06:45`) — Giới hạn phép đo & Lỗi kỹ thuật phát hiện trong `AI-LOG.md`

> "Về giới hạn thực nghiệm: khi đưa lên production, tải JWKS lần đầu (`cache miss`) qua mạng WAN liên lục địa sẽ tốn `50–250 ms` thay vì `2.822 ms` trên loopback; cụm nhiều server phải dùng Redis để kiểm tra trùng lặp nonce đồng bộ (`atomic`) giữa các node (thêm `~0.3–1.5 ms` RTT); và thuật toán `rsa-pss-sha512` hay `POST` có `Content-Digest` sẽ tốn CPU hơn `GET` + `Ed25519`.
>
> Trong quá trình làm việc với trợ lý AI (`AI-LOG.md`), nhóm đã tự kiểm chứng và sửa lại nhiều lỗi thực tế: cập nhật `Signature-Agent` từ chuỗi đơn (`bare string`) cũ sang Dictionary chuẩn bản nháp tháng 10/2026; phát hiện `process.cpuUsage()` trên Windows bị lượng tử hóa theo bước nhảy `15.625 ms` khiến số đo nhảy `[0%..118%]` rồi thay bằng `eventLoopUtilization()`; bắt buộc ký đủ `@method`, `@path`, `@query` để chống đánh tráo đường dẫn; và kiểm tra lại toàn bộ thuật ngữ dịch thuật trên slide."

### Slide 10 (`06:45 – 07:20`) — Khuyến nghị triển khai & Kết thúc

> "Tóm lại, nhóm khuyến nghị **chỉ bật Web Bot Auth ở nơi danh tính bot mở khóa đặc quyền**:
>
> - Với **AI crawler hoặc API đối tác chạy trên dải IP Cloud**: dùng Web Bot Auth `Ed25519`, ký đủ 4 thành phần mục tiêu, đặt `expires <= 300s`, gộp truy vấn JWKS và chặn SSRF.
> - Với **Origin tải cao (`> 3,400 req/s/nhân`) hoặc chịu L7 DDoS**: xác thực tại CDN Edge rồi đổi lấy session token ngắn hạn để tách gánh nặng CPU khỏi Origin.
> - Với **tài nguyên tĩnh và trang công khai**: giữ nguyên không ký kết hợp rate limit để tránh `+0.380 ms` độ trễ và `457 bytes` header không cần thiết.
>
> Toàn bộ tài liệu trích dẫn chuẩn IETF (RFC 9421, draft `-01`, RFC 9651/7638/8037) đã kiểm chứng ngày `2026-11-18`. Cảm ơn thầy và các bạn đã lắng nghe."

---

## 2. Mẫu bài đăng Facebook Group (`AWAD FIT HCMUS`)

```text
#AWADSeminar23_3
Web Bot Auth at the Origin: Measuring RFC 9421 HTTP Message Signatures Against User-Agent and IP Allowlists

Question: Compared with User-Agent and IP allowlist checks, what percentage of spoofed bot requests (%) does RFC 9421 HTTP Message Signature verification (Ed25519) reject on a 1,000-request mixed workload while accepting valid signed bots, and how much p95 verification latency (ms) and CPU overhead (%) does it add per request?

Headline number: Web Bot Auth raises spoofed-bot rejection from 20.0% to 100.0% (+80.0 pp across 7 cold-reset runs; 100.0% valid bots accepted) while adding +0.380 ms to p95 verification latency (0.046 ms -> 0.421 ms, IQR 0.080 ms), +69.7% origin active CPU (+127.0 us/req, IQR 9.7%), and +457 bytes of HTTP headers per signed request.

Talk video: <PASTE_UNLISTED_YOUTUBE_OR_GOOGLE_DRIVE_LINK_HERE>
GitHub repo: https://github.com/danhuupham/awad-web-bot-auth
Team: 20120450 - 21120595 - 23120256
```
