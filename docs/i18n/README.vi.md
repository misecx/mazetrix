<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>Nền tảng <strong>Phòng thủ Chủ động &amp; Mê Trận Chống AI Agent</strong> tự vận hành viết bằng Go thuần không phụ thuộc ngoài: phát hiện tức thì tấn công và tác nhân AI trong vài micro-giây, xóa bỏ tín hiệu dò quét <code>HTTP 403</code> miễn phí, khiến tấn công không còn dễ và rẻ, và dẫn kẻ xâm nhập lạc sâu vào mê trận doanh nghiệp ảo 16 dịch vụ × 66.304 host (Sidecar <code>0.04–0.17 ms</code> p50, Fail-Open dưới 10 ms, một tệp thực thi tĩnh ~12 MB cho Linux, macOS, Windows/IIS và Docker).</p>
  <p><a href="https://mazetrix.pages.dev/vi/">Trang chủ</a> | <a href="#khởi-động-nhanh-và-vòng-đời-vận-hành">Khởi động nhanh</a> | <a href="#video-demo-minh-họa-từng-bước">Demo</a> | <a href="../OPERATIONS-GUIDE.md">Tài liệu Vận hành</a> | <a href="../WINDOWS-IIS.md">Windows IIS</a> | <a href="#tác-giả-và-ủng-hộ-tự-nguyện">Ủng hộ tác giả</a></p>
  <p><a href="./README.ar.md">Arabic (العربية)</a> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <a href="./README.fr.md">Français</a> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <strong>Tiếng Việt</strong></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#5-trụ-cột-chống-ai) [![Sidecar p50](https://img.shields.io/badge/Sidecar%20p50-0.05%E2%80%930.17%20ms-informational?style=flat-square)](#kết-quả-đo-kiểm-hiệu-năng-thực-tế) [![Zero-Tell Stealth](https://img.shields.io/badge/Zero--Tell-42%2F42-success?style=flat-square)](#khởi-động-nhanh-và-vòng-đời-vận-hành) [![Suspect Audit](https://img.shields.io/badge/Suspect%20Audit-24%2F24-success?style=flat-square)](#khởi-động-nhanh-và-vòng-đời-vận-hành) [![Agentic Defense](https://img.shields.io/badge/Pentest%20Agents-CyberStrike%20%7C%20Decepticon%20%7C%20HexStrike%20%7C%20Cairn%20%7C%20XBOW%20%7C%20Strix%20%7C%20Artex-critical?style=flat-square)](#5-trụ-cột-chống-ai)

Các tác nhân pentest/red-team AI tự hành (`CyberStrike`, `Decepticon`, `HexStrike`, `Cairn`, `XBOW`, `Strix`, `Artex`, `PentAGI`, `Schemathesis`) cùng chuỗi công cụ giả mạo vân tay TLS trình duyệt (`curl_cffi`, `tls-client`, `undici`) đã kéo chi phí dò quét và khai thác tự động xuống gần bằng không — phớt lờ `robots.txt`, vượt cổng JS sơ sài và xoay vòng proxy nhanh hơn mọi bộ luật WAF tĩnh. Tệ hơn, việc trả mã chặn bị động `HTTP 403` / `429` thực chất lại là **"tín hiệu chỉ đường miễn phí"** dạy cho AI biết ngay quy tắc chặn nằm ở đâu để biến đổi payload và thử lại chỉ trong vài mili-giây.

**Mazetrix** đảo ngược hoàn toàn bất đối xứng đó bằng tư duy **Phòng thủ Chủ động**: cho người dùng thật, mạng CGNAT văn phòng và máy tìm kiếm hợp lệ đi thẳng tới ứng dụng gốc chỉ mất `0.04–0.17 ms` trung vị ở chế độ Sidecar (`0.014 ms` / `14.0 µs` kiểm tra nội tiến trình ở `575,988 rps`, `189 B/op`, `2 allocs/op` trên Apple M3 Max 14 nhân, `0.00%` chặn nhầm, `<= 10 ms` Fail-Open), đồng thời phát hiện hành vi trinh sát và AI Agent ngay từ chạm đầu tiên để âm thầm dẫn dắt chúng vào **Mê Trận Doanh nghiệp Ảo 16 Dịch vụ × `66,304` Host** (`/_gw/*` Zero-DNS & Wildcard `*.domain` gồm cả `llm-gw` và `rag-kb` MCP). Nhờ độ tàng hình `42/42` bài tự kiểm không dấu vết (`mazetrix selftest -tells`), `24/24` kiểm toán thống kê chống nhận diện (`mazetrix selftest -suspect`, trung vị `3–4 µs` trên `1,034` truy vấn × `665` máy chủ), **ghi-đọc nhân quả có trạng thái `POST/PUT/PATCH/DELETE -> GET` (`4 MiB`) & lọc PII `[MARK:<8hex>]`**, **8 chuỗi câu đố mật mã Shamir `GF(256)` & nhận thức Turing `< 5 µs`**, Bandit `< 50 ns`, Causal Mirage, HoneyGraph và Anti-`tmux` Tarpit, Mazetrix khiến tấn công tự động **không còn dễ và rẻ** — đốt cạn ngân sách token LLM của đối phương và dựng lại từng bước đi trên Console `:9090` (Bản đồ Đồng tâm Tua ngược Thời gian, `Animated SVG`, OCSF v1.3, STIX 2.1 & Defensive SOC MCP `/api/v1/soc/mcp`) trên Linux, macOS, Windows/IIS và Docker mà không ảnh hưởng SEO.

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-labyrinth-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-labyrinth-light.jpg" />
    <img alt="Mazetrix Zero-FPR Fast Path and Polymorphic Deception Labyrinth Architecture" src="../../assets/mazetrix-labyrinth-light.jpg" width="920" />
  </picture>
  <p><sub><strong>Luồng Nhanh Zero-FPR &amp; Mê Trận Đánh Lừa Đa Hình:</strong> Trình duyệt thật, mạng CGNAT văn phòng &amp; bot RFC 9421 đi thẳng tới máy chủ gốc trong <code>0.04–0.17 ms</code> (<code>&lt;= 10 ms</code> Fail-Open, <code>0.00%</code> chặn nhầm), trong khi tác nhân pentest AI &amp; bầy proxy xoay vòng bị hút vào mê trận đa hình (<code>0</code> truy vấn chạm DB thật) và ghi nhận từng bước trên Console <code>:9090</code>.</sub></p>
</div>

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console Overview" src="../../assets/screenshots/console-overview-light.png" width="920" />
  </picture>
</div>

| Điều tra phiên AI &amp; tiêu hao token | Trình kết nối máy chủ Web &amp; Proxy |
| :---: | :---: |
| ![Forensics](../../assets/screenshots/console-forensics-dark.png) | ![Web Connectors](../../assets/screenshots/console-iis-connectors-light.png) |
| **AI Prompt Shield &amp; Kiểm thử Policy Dry-Run** | **Tổng quan Cụm trên Giao diện Tối** |
| ![Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Console Dark](../../assets/screenshots/console-overview-dark.png) |

---

## Khởi động nhanh và Vòng đời Vận hành

Xem sổ tay vận hành đầy đủ cho mọi hệ điều hành tại [Tài liệu Vận hành Toàn diện (Linux, macOS, Windows, Docker, Proxy)](../OPERATIONS-GUIDE.md) và [Hướng dẫn Windows Server &amp; IIS 10+](../WINDOWS-IIS.md).

### Cách 1: Docker Compose (Linux / macOS / Windows)

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

- Cổng ứng dụng được bảo vệ: `http://127.0.0.1:8080` (ánh xạ `-p 80:8080 -p 443:8443` khi chạy TLS công khai)
- Giao diện Command Console (`127.0.0.1` loopback): `http://127.0.0.1:9090`
- Kiểm thử bẫy rò rỉ thông tin xác thực an toàn: `curl -i http://127.0.0.1:8080/.env`

### Cách 2: Gói Cài đặt Linux Bản địa (`.deb`, `.rpm`, `.apk`) &amp; Tệp Thực thi Tĩnh

Mỗi bản phát hành trên GitHub Releases đều đi kèm gói cài đặt tối ưu bằng PGO (`LimitNOFILE=1048576`, tinh chỉnh sysctl `99-mazetrix.conf`, tài khoản `mazetrix` phi đặc quyền, tích hợp sẵn UFW/Firewalld/SELinux/OpenRC):

```bash
# Debian / Ubuntu (.deb — amd64 hoặc arm64)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_amd64.deb
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo dpkg -i mazetrix_1.8.1_linux_amd64.deb

# RHEL 9 / Rocky 9 / AlmaLinux 9 / Oracle Linux 9 / CentOS Stream 9 (.el9.rpm, GOAMD64=v2)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el9.x86_64.rpm

# RHEL 8 / Rocky 8 / AlmaLinux 8 / Oracle Linux 8 / CentOS 7-8 (.el8.rpm, GOAMD64=v1)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el8.x86_64.rpm

# Alpine Linux (.apk — x86_64 hoặc aarch64, kèm dịch vụ OpenRC /etc/init.d/mazetrix)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_x86_64.apk
sudo apk add --allow-untrusted mazetrix_1.8.1_linux_x86_64.apk
```

Hoặc tải trực tiếp tệp thực thi tĩnh độc lập (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`):

```bash
# Ví dụ: Linux x86_64 (đổi sang mazetrix-linux-arm64 hoặc mazetrix-darwin-arm64 trên ARM/Apple Silicon)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-linux-amd64
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo install -m 0755 mazetrix-linux-amd64 /usr/local/bin/mazetrix
mazetrix selftest -tells
```

### Cách 3: Biên dịch hoặc Cài đặt trực tiếp bằng Go 1.27+

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
```

Chạy bộ kiểm chứng `42/42` hạng mục tàng hình không dấu vết bất kỳ lúc nào:

```bash
mazetrix selftest -tells
```

### Cách 4: Tiện ích Bản địa cho Windows Server &amp; IIS 10+ (PowerShell Admin)

Tải tệp biên dịch sẵn `mazetrix-windows-amd64.exe` ngay trong PowerShell mà không cần cài Go, Visual Studio hay SDK ngoài (`Install-MazetrixIIS.ps1` tự biên dịch `MazetrixHttpModule.cs` bằng trình biên dịch `.NET Framework 4.x csc.exe /langversion:5` có sẵn trong Windows và bật `<httpErrors existingResponse="PassThrough" />`):

```powershell
# 1. Tải tệp thực thi Windows x86_64 biên dịch sẵn và đối chiếu băm SHA-256 (Server 2016–2025)
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-windows-amd64.exe" -OutFile .\mazetrix-windows-amd64.exe
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS" -OutFile .\SHA256SUMS
$expected = ((Select-String -Path .\SHA256SUMS -Pattern "mazetrix-windows-amd64\.exe$").Line -split '\s+')[0]
if ((Get-FileHash .\mazetrix-windows-amd64.exe -Algorithm SHA256).Hash.ToLower() -ne $expected.ToLower()) { throw "SHA256 mismatch" }

# 2. Cài đặt dịch vụ Win32 SCM bản địa và khởi tạo khóa bảo mật cấp máy
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield

# 3. Biên dịch MazetrixHttpModule và gắn vào IIS (Fail-Open <=10 ms)
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```

- **Windows Server 2016 / 2019 / 2022 / 2025:** Hỗ trợ dịch vụ Win32 SCM `mazetrix.exe` bản địa kết hợp `MazetrixHttpModule` trên IIS 10.0 (hoặc chạy Gateway tại vùng DMZ).
- **Windows Server 2012 / 2012 R2 (IIS 8.0 / 8.5):** Chạy `Install-MazetrixIIS.ps1` (`csc.exe /langversion:5`, `.NET 4.5+`) và trỏ `-SidecarUrl` sang nút Sidecar Mazetrix trên Linux hoặc Windows Server 2016+. Cách tự biên dịch từ nguồn Go 1.27+, cấu hình ARR, đường dẫn an toàn ASP.NET và gỡ cài đặt 1 lệnh (`-Uninstall`) có trong [Hướng dẫn Windows Server &amp; IIS 10+](../WINDOWS-IIS.md).

### Đăng nhập Console (`:9090`) &amp; Nâng cấp Không Gián đoạn

- Mở `http://127.0.0.1:9090/` trong lần chạy đầu tiên (hoặc qua đường hầm SSH: `ssh -N -L 9090:127.0.0.1:9090 ops@host`) để tạo tài khoản Super Admin đầu tiên (Tên đăng nhập, Mật khẩu và mã OTP 2FA 6 số tùy chọn). Quản lý hoặc đặt lại mật khẩu qua SSH bất kỳ lúc nào bằng `mazetrix user set -config mazetrix.json -user admin -password '...'`.
- Khi đưa lên môi trường sản xuất ở cổng `80` / `443`, giữ nguyên Nginx/Apache/IIS lắng nghe `80`/`443` ở chế độ Sidecar (`127.0.0.1:9081`) hoặc chạy Gateway độc lập kèm chứng chỉ TLS (`-p 80:8080 -p 443:8443`).
- Nạp lại cấu hình không rớt kết nối qua `mazetrix check-config` và `systemctl reload mazetrix` (`SIGHUP`), hoặc nâng cấp gói `.deb`/`.rpm`/`.apk` và hoán đổi tệp thực thi nguyên tử theo [Tài liệu Vận hành](../OPERATIONS-GUIDE.md).

---

## 5 Trụ cột Chống AI

| Trụ cột | Đối tượng phòng thủ | Cơ chế hoạt động |
| :--- | :--- | :--- |
| 1. Xác thực Web Bot Auth RFC 9421 &amp; Bảo vệ SEO | Chặn nhầm Googlebot/Bingbot hoặc bot giả mạo User-Agent | Xác thực chữ ký HTTP `Signature` / `Signature-Input` (Ed25519) kết hợp kiểm tra ngược rDNS/ASN cho công cụ tìm kiếm và chứng chỉ ACME. |
| 2. Mê cung Mục tiêu Di động Đa hình, Bẫy A2A/JWKS &amp; HTTP Tarpit | Trình cào LLM mù (`Bytespider`, `CCBot`, `GPTBot`) &amp; tác nhân dò tìm A2A/MCP/OIDC | Xoay vòng ngữ pháp đường dẫn theo chu kỳ `12h`/`6h` (`InfraSeed` MTD), thẻ tác nhân `/.well-known/agent.json`, bẫy nhầm khóa OIDC/JWKS `kid` bọc SIV 80-bit, hố lún quorum `/labyrinth/` và thẻ truy vết `X-Cursor-Lease`. |
| 3. Chống Giả mạo JA4 + Chữ ký Tác nhân Tự hành + 8 Hồ sơ CMS | Tác nhân pentest &amp; fuzzer tự hành (`CyberStrike`, `Decepticon`, `HexStrike`, `Cairn`, `XBOW`, `Strix`, `Artex`, `PentAGI`, `Schemathesis`, `curl_cffi`) | Bắt lỗi mâu thuẫn TLS/Fetch-Metadata của `curl_cffi`, SSRF IMDSv2 DNS-rebinding, giả mạo JOSE `jwk`/`kid`/`x5c` theo chuẩn RFC 8259, khuếch đại độ sâu/bí danh GraphQL ngoài luồng hoặc multipart, kèm 8 hồ sơ CMS dựng sẵn. |
| 4. PoW Thích ứng trên Web Worker &amp; Bí mật Giả Tier-128 Không Vết Nối | Trình quét thông tin nhạy cảm dò `/.env`, `/.git/config`, `/backup.sql` | Trình duyệt thật không bao giờ gặp màn hình chờ; phiên đáng ngờ tự giải SHA-256 trong Web Worker; các lượt dò `.env` nhận khóa Base62 Tier-128 (`sk_live_51...`) mang dấu vết `(SessionID, Epoch, Slot, HopDepth)` giải mã phi trạng thái khi bị tái sử dụng. |
| 5. Đấu trường Hành trình Không Con trỏ, Console 4 Lá chắn &amp; SSH Tarpit | Trinh sát đa bước, xoay trục chéo IP &amp; bot rà quét cổng 22 | Vùng nhớ hành trình `13.5 MiB` `0` con trỏ GC vận hành Bảng 4 Lá chắn Chống AI, đồ thị DAG 6 giai đoạn Kill-Chain, biểu đồ dòng chảy Sankey, Radar 3 vòng, nút tác chiến/xoay Epoch 1 chạm và SSH slow-banner tarpit trên `:9090`. |

---

## Video Demo Minh họa Từng bước

Luồng ghi hình trực tiếp: cho lưu lượng sạch đi qua Sidecar trong `0.04–0.17 ms` &rarr; `curl /.env` cấp chứng thực giả Tier-128 AES-128 / CRC32 hợp lệ định dạng &rarr; mê cung Markov đa hình &rarr; điều tra trên Console `:9090`.

<details>
<summary><strong>Xem video demo 27 giây (nhịp chậm dễ theo dõi &mdash; bấm để mở)</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## Hai Mô hình Triển khai

1. Mô hình 1 (Sidecar gắn kèm, `mode: sidecar`): chạy song hành cùng Nginx, Apache, IIS, Envoy, HAProxy hoặc Traefik qua lệnh `mazetrix attach -stack nginx -target /etc/nginx/conf.d/app.conf`. Tiền tố nội bộ `internal_prefix` được dẫn xuất từ `MAZETRIX_SECRET` (`MAZETRIX_INTERNAL_PREFIX` trong `mazetrix.env`) và tự động Fail-Open dưới `10 ms` nếu quá tải hoặc khởi động lại.
2. Mô hình 2 (Gateway độc lập, `mode: gateway`): vận hành như reverse proxy TLS 1.2+ HTTP/2 thu nhận trực tiếp vân tay ClientHello `JA4` (`internal/fingerprint`), hỗ trợ `PROXY protocol v2` và nạp nóng cấu hình không rớt kết nối qua `SIGHUP`.

Kiểm tra chẩn đoán trước khi chuyển lưu lượng thực tế:

```bash
mazetrix profiles list
mazetrix doctor -config mazetrix.json
```

---

## So sánh với các Công cụ Liên quan

| Năng lực | Mazetrix | Anubis | Endlessh | Fail2ban | CrowdSec |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Ngôn ngữ &amp; Phụ thuộc Runtime | Go 1.27 (0 phụ thuộc ngoài) | Go | C | Python | Go + SQLite/Hub |
| Xác thực Bot hợp lệ RFC 9421 + rDNS | Tích hợp sẵn | Một phần / thủ công | Không | Không | AppSec / Bouncer |
| Mê cung AI Đa hình + Bẫy A2A/JWKS | Tích hợp sẵn | Không (chỉ PoW) | Chỉ SSH | Không | Không |
| PoW Thích ứng trên Web Worker | Tích hợp sẵn | Có | Không | Không | Bouncer gắn thêm |
| Chống Giả mạo JA4 + Fetch-Metadata (`curl_cffi`) | Tích hợp sẵn | Không | Không | Không | Một phần |
| Phòng thủ Tác nhân Pentest &amp; Fuzzer (`XBOW`/`Strix`/`Artex`/`PentAGI`/`Schemathesis`) | Tích hợp sẵn | Không | Không | Regex tệp log | Theo mẫu |
| Chế độ Sidecar Fail-Open dưới 10 ms | Tích hợp sẵn | Reverse proxy | Cổng độc lập | Đọc tệp log | Bouncer |
| SSH Slow-Banner Tarpit | Tích hợp sẵn | Không | Có | Chỉ cấm IP | Chỉ cấm IP |

---

## Kết quả Đo kiểm Hiệu năng Thực tế

Đo trên Apple M3 Max (14 nhân ARM64, Go 1.27 bật PGO, `profile=balanced`, `enforce=full`, bật `X-Mazetrix-Connector-Token`, `0` module Go bên ngoài):

| Tải kiểm thử / Benchmark | Trước tối ưu (Mutex đơn + Cổng quét lùi) | Sau tối ưu (64-Shard Store + Hot Path 0-Alloc + PGO) | Mức cải thiện |
| :--- | :--- | :--- | :--- |
| `BenchmarkGatewayMixedHistogram-14` (nội tiến trình) | `8,335–8,545 ns/op` · `89–91 µs` p50 · `450–494 µs` p99 · `117k–120k rps` · `14,546 B/op` (`168 allocs`) | **`1,736 ns/op`** · **`14.0 µs` p50** · **`173 µs` p99** · **`575,988 rps`** · **`188 B/op`** (`2 allocs`) | **Thông lượng gấp 4.8×**, **giảm 98.7% cấp phát RAM** |
| `BenchmarkPassThrough` (`/` chèn bẫy HTML + gzip) | `72,013 B/op` (`483 allocs`) | **`27,082 B/op`** (`318 allocs`) | **Giảm 62% cấp phát bộ nhớ** |
| Sidecar thực tế qua Unix Socket (`c=1` / `c=16` / `c=64`) | `c=1: 15,440 rps (p50 0.061 ms)` · `c=64: 134,120 rps (p50 0.399 ms, p99 1.854 ms)` | **`c=1: 16,751 rps (p50 0.057 ms)`** · **`c=16: 84,360 rps (p50 0.166 ms)`** · **`c=64: 141,552 rps (p50 0.400 ms, p99 1.447 ms)`** | **+8.5% kết nối đơn**, **-22% độ trễ p99 ở c=64** |
| Sidecar thực tế qua Loopback TCP (`c=1` / `c=16` / `c=64`) | `c=1: 11,535 rps (p50 0.078 ms, p99 0.195 ms)` · `c=64: 105,287 rps (p50 0.463 ms)` | **`c=1: 21,496 rps (p50 0.041 ms, p99 0.128 ms)`** · **`c=16: 76,683 rps (p50 0.194 ms)`** · **`c=64: 113,546 rps (p50 0.434 ms)`** | **+59% kết nối đơn**, **41 µs p50**, **0 nhiễu thăm dò** |

**Đo lường &amp; Prometheus `/metrics`:** `:9090/api/summary` và `:9090/metrics` xuất biểu đồ tần suất trượt 60 giây không khóa gồm 281 mức cho `inspect_latency` và `sidecar_latency` (`p50`/`p95`/`p99`/`max`), `process_cpu_sec` thực của hệ điều hành, chuỗi thời gian 16 dải bước 5 giây và trạng thái trực tiếp của các cổng lắng nghe Ring 1/2/3.

**Vì sao chọn Go 1.27 thuần (thay vì viết lại bằng Rust):** Với `0.014 ms` (`14.0 µs`) kiểm tra nội tiến trình (`BenchmarkGatewayMixedHistogram-14`, `575,988 rps`, `188 B/op`) và `0.041–0.17 ms` khứ hồi Sidecar qua Loopback/Unix (`c=1..16`), chi phí lập lịch socket của nhân hệ điều hành lớn hơn rất nhiều so với thời gian tính toán của ngôn ngữ. Duy trì thư viện chuẩn Go 1.27 thuần giúp giữ trọn 0 phụ thuộc ngoài, biên dịch chéo một tệp thực thi duy nhất (`linux`/`darwin`/`windows`), Green Tea GC, tự động nhận diện cgroup `GOMAXPROCS`/`GOMEMLIMIT` và TLS 1.3 lai hậu lượng tử (`X25519MLKEM768`) mà không tốn chi phí CGo FFI.

---

## Thiết kế Bảo mật theo Nguyên lý Kerckhoffs

Mọi đường dẫn bẫy (`internal_prefix`), hạt giống cấu trúc mục tiêu di động đa hình (`InfraSeed`), phong bì khóa giả Base62 Tier-128 (`internal/token`) và tiêu đề HTTP nội bộ trong Mazetrix đều được dẫn xuất từ `HMAC-SHA256(MAZETRIX_SECRET, ...)` thay vì chuỗi tĩnh gắn cứng trong mã nguồn công khai. Đầu cuối `/healthz` chỉ trả về `{"status":"ok"}` không kèm bất kỳ dấu hiệu nhận diện sản phẩm nào (`42/42` bài kiểm tra `mazetrix selftest -tells`).

---

## Tác giả và Ủng hộ Tự nguyện

Mazetrix là phần mềm nguồn mở miễn phí phát hành theo giấy phép GNU AGPL-3.0 bởi PhuongNA (`@misecx`). Toàn bộ tính năng trong kho mã này đều mở hoàn toàn, không yêu cầu khóa bản quyền hay cổng thu phí.

Nếu Mazetrix giúp tiết kiệm băng thông hoặc chặn nhiễu tự động trên máy chủ của bạn, khoản ủng hộ cá nhân tự nguyện qua [GitHub Sponsors](https://github.com/sponsors/misecx) hoặc [mazetrix.pages.dev/vi/#donate](https://mazetrix.pages.dev/vi/#donate) sẽ giúp duy trì phát triển các hồ sơ ngăn xếp mở mới. Việc ủng hộ hoàn toàn tự nguyện và không đi kèm điều kiện giới hạn tính năng hay ràng buộc dịch vụ.

## Đóng góp Mã nguồn

Rất hoan nghênh các Pull Request bổ sung hồ sơ CMS, trình kết nối mỏng và bài kiểm tra tàng hình. Xem chi tiết tại [CONTRIBUTING.md](../../CONTRIBUTING.md) và [SECURITY.md](../../SECURITY.md).
