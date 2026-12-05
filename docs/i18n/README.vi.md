<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>Proxy phòng thủ đánh lừa bằng Go không phụ thuộc ngoài, xác thực RFC 9421, mê cung AI và lá chắn PoW trên Web Worker (Sidecar <code>0.06-0.17 ms p50</code>, Fail-Open dưới 10 ms, một tệp thực thi tĩnh).</p>
  <p><a href="https://mazetrix.pages.dev/vi/">Trang chủ</a> | <a href="#chạy-thử-trong-30-giây">Chạy nhanh</a> | <a href="#tác-giả-và-ủng-hộ-tự-nguyện">Ủng hộ tác giả</a></p>
  <p><a href="./README.ar.md">Arabic (العربية)</a> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <a href="./README.fr.md">Français</a> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <strong>Tiếng Việt</strong></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#5-trụ-cột-chống-ai) [![Sidecar RTT](https://img.shields.io/badge/Sidecar%20p50-0.06-0.17%20ms-informational?style=flat-square)](#hai-mô-hình-triển-khai)

Các trình thu thập AI và công cụ kiểm thử tự hành (`Artex`, `Strix`, `PentAGI`, `Shannon`) thường bỏ qua `robots.txt`, tự giải cổng JS sơ sài và đổi địa chỉ proxy liên tục. Nếu máy chủ chỉ trả mã `403`, trình cào sẽ đổi IP ngay lập tức hoặc hệ thống vô tình chặn nhầm máy tìm kiếm làm tụt thứ hạng SEO.

Mazetrix cho người dùng thật và bot tìm kiếm hợp lệ đi thẳng tới ứng dụng gốc chỉ mất `0.06-0.17 ms p50`, đồng thời dẫn trình cào AI trái phép và công cụ quét lỗ hổng vào mê cung văn bản Markov, tarpit nhỏ giọt và chứng thực giả đa hình nhằm tiêu hao thời gian lẫn ngân sách token của bên tấn công.


<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console" src="../../assets/screenshots/console-overview-light.png" width="900" />
  </picture>
</div>

| Điều tra phiên AI & tiêu hao token | Trình kết nối Windows Server & IIS 10+ |
| :---: | :---: |
| ![Forensics](../../assets/screenshots/console-forensics-dark.png) | ![Windows IIS](../../assets/screenshots/console-iis-connectors-light.png) |
| **AI Prompt Shield & Kiểm thử Policy Dry-Run** | **Tổng quan Giao diện Tối** |
| ![Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Console Dark](../../assets/screenshots/console-overview-dark.png) |

---

## Chạy thử trong 30 giây

### Cách 1: Docker Compose (Gateway + Ứng dụng mẫu)

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

- Cổng ứng dụng được bảo vệ: `http://127.0.0.1:8080`
- Giao diện Console cục bộ (`127.0.0.1`): `http://127.0.0.1:9090`
- Kiểm thử bẫy tệp bí mật: `curl -i http://127.0.0.1:8080/.env`

### Cách 2: Cài đặt trực tiếp bằng Go 1.27+

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
```

Chạy bộ tự kiểm tra 28 hạng mục tàng hình bất kỳ lúc nào:

```bash
mazetrix selftest -tells
```


### Windows IIS, Đăng nhập Console (:9090) & Nâng cấp

Xem trọn bộ hướng dẫn vòng đời: [Tài liệu Vận hành (Cài đặt, Đăng nhập :9090, Nâng cấp)](../OPERATIONS-GUIDE.md) và [Hướng dẫn Windows Server & IIS 10+](../WINDOWS-IIS.md):

```powershell
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\dist\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```
### Đăng nhập Console (:9090), cổng thực tế `80`/`443` & Tệp cài đặt

- Khởi tạo tài khoản quản trị lần đầu (`:9090`): Mở `http://127.0.0.1:9090/` (hoặc qua đường hầm SSH `ssh -N -L 9090:127.0.0.1:9090 ops@host`) để tạo `super_admin` bằng Tên đăng nhập, Mật khẩu và OTP 2FA 6 số tùy chọn (không dùng admin token tĩnh trên web). Quản trị hoặc khôi phục qua CLI bất kỳ lúc nào với `mazetrix user set -config mazetrix.json -user admin -password '...'`.
- Triển khai thực tế trên cổng `80` / `443`: Giữ nguyên Nginx/Apache/IIS lắng nghe `80`/`443` theo chế độ Sidecar (`127.0.0.1:9081`), hoặc chạy Gateway độc lập kèm chứng chỉ TLS (`-p 80:8080 -p 443:8443`).
- Tệp biên dịch sẵn & gói Linux trên GitHub Releases: `mazetrix-linux-amd64`, `mazetrix-linux-arm64`, `mazetrix-darwin-arm64`, `mazetrix-windows-amd64.exe`, gói tối ưu theo distro (`.deb`, `.el9.rpm`, `.el8.rpm`, `.apk`) và `SHA256SUMS`.

---

## 5 Trụ cột Chống AI

| Trụ cột | Vấn đề xử lý | Cơ chế hoạt động |
| :--- | :--- | :--- |
| 1. Xác thực Bot hợp lệ RFC 9421 & Bảo vệ SEO | Chặn nhầm Googlebot/Bingbot hoặc bot giả danh User-Agent | Xác thực chữ ký HTTP `Signature` / `Signature-Input` (Ed25519) kèm rDNS/ASN ngược cho công cụ tìm kiếm và Let's Encrypt ACME. |
| 2. Mê cung AI & Nhả gói tin nhỏ giọt | Trình cào LLM bất tuân `robots.txt` | Gắn liên kết bẫy vô hình chuẩn CSP trong HTML; trình cào tự động đi vào mê cung văn bản Markov vô tận kèm cơ chế nhỏ giọt tiết kiệm RAM. |
| 3. JA4 + Nhận diện Artex/Strix/PentAGI + 8 hồ sơ CMS | Tác nhân pentest tự hành và quét lỗ hổng diện rộng | Phát hiện lệch pha TLS `JA4` với `User-Agent`, phát hiện callback OAST, IMDS SSRF, JWT `alg:none`, GraphQL alias và tích hợp 8 hồ sơ ngăn xếp (`generic`, `wordpress`, `joomla`, `drupal`, `ghost`, `strapi`, `laravel`, `nextjs-spa`). |
| 4. PoW trên Web Worker & Bí mật giả đa hình | Công cụ rà quét `/.env`, `/.git/config`, `/backup.sql` | Trình duyệt thật đi qua trực tiếp; phiên nghi vấn giải SHA-256 trong Web Worker; khóa giả sinh từ HMAC theo từng khóa bí mật sẽ báo động nếu bị đem đi gọi API. |
| 5. SSH Slow-Banner Tarpit & Thước đo tiêu hao | Rà quét SSH cổng 22 | Giữ kết nối SSH bằng banner nhỏ giọt trên `internal/tcpdecoy` và thống kê số giờ giam giữ cùng lượng token tiêu hao trên Console `:9090`. |

---

## Video Demo Minh họa Từng bước

Luồng hoạt động thực tế: cho người dùng thật đi qua trong `0.06-0.17 ms p50` &rarr; `curl /.env` trả chứng thực giả chuẩn AES-128 / CRC32 &rarr; mê cung Markov &rarr; giám sát trên Console `:9090`.

<details>
<summary><strong>Xem video demo 27 giây (nhịp chậm dễ đọc &mdash; bấm để mở)</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## Hai Mô hình Triển khai

1. Mô hình 1 (Sidecar gắn kèm, `mode: sidecar`): đứng cạnh Nginx, Apache, IIS, Envoy, HAProxy hoặc Traefik qua lệnh `mazetrix attach -stack nginx -target /etc/nginx/conf.d/app.conf`. Đường dẫn nội bộ sinh động từ `MAZETRIX_SECRET` và lưu trong `MAZETRIX_INTERNAL_PREFIX`, bảo đảm Fail-Open dưới `10 ms` nếu Sidecar khởi động lại.
2. Mô hình 2 (Gateway độc lập, `mode: gateway`): hoạt động như reverse proxy TLS 1.2+/HTTP/2 ghi nhận trực tiếp vân tay TLS `JA4`, hỗ trợ `PROXY protocol v2` và nạp lại cấu hình không rớt kết nối qua `SIGHUP`.

```bash
mazetrix profiles list
mazetrix doctor -config mazetrix.json
```

---

## So sánh với các Công cụ Phổ biến

| Tính năng | Mazetrix | Anubis | Endlessh | Fail2ban | CrowdSec |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Ngôn ngữ & Thư viện ngoài | Go 1.27 (0 ngoài) | Go | C | Python | Go + SQLite/Hub |
| RFC 9421 + Kiểm tra ngược DNS | Sẵn có | Thủ công | Không | Không | Bouncer riêng |
| Mê cung Markov + HTTP Tarpit | Sẵn có | Không | Chỉ SSH | Không | Không |
| PoW thích ứng trên Web Worker | Sẵn có | Có | Không | Không | Bouncer riêng |
| Phát hiện lệch vân tay JA4 | Sẵn có | Không | Không | Không | Một phần |
| Phát hiện `Artex`/`Strix`/`PentAGI` | Sẵn có | Không | Không | Regex log | Theo mẫu |
| Chế độ Sidecar Fail-Open dưới 10 ms | Sẵn có | Chỉ proxy | Cổng riêng | Đọc tệp log | Bouncer |
| SSH Slow-Banner Tarpit | Sẵn có | Không | Có | Cấm IP | Cấm IP |

---

## Tác giả và Ủng hộ Tự nguyện

Mazetrix được phát hành miễn phí theo giấy phép GNU AGPL-3.0 bởi PhuongNA (`@misecx`). Toàn bộ tính năng đều mở sẵn, không có khóa bản quyền hay rào cản thương mại.

Nếu Mazetrix giúp giảm tải cho máy chủ của bạn, tác giả trân trọng mọi khoản ủng hộ cá nhân hoàn toàn tự nguyện qua [GitHub Sponsors](https://github.com/sponsors/misecx) hoặc [mazetrix.pages.dev/vi/#donate](https://mazetrix.pages.dev/vi/#donate). Việc ủng hộ không kèm theo cam kết dịch vụ hay ràng buộc thương mại.

## Đóng góp mã nguồn

Xem quy trình kiểm thử và hướng dẫn gửi Pull Request tại [CONTRIBUTING.md](../../CONTRIBUTING.md) cùng chính sách báo lỗi bảo mật tại [SECURITY.md](../../SECURITY.md).
