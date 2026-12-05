<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>零外部依赖的 Go 主动网络欺骗代理、RFC 9421 爬虫签名验证、AI 迷宫与 Web-Worker PoW 防护网关（Sidecar <code>0.06-0.17 ms p50</code>，Fail-Open &lt;= 10 ms，单静态二进制）。</p>
  <p><a href="https://mazetrix.pages.dev">官方网站</a> | <a href="#30-秒快速启动">快速开始</a> | <a href="#作者与自愿赞助">赞助支持</a></p>
  <p><a href="./README.ar.md">Arabic (العربية)</a> &middot; <strong>Chinese (简体中文)</strong> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <a href="./README.fr.md">Français</a> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#五大反-ai-防线)

AI 爬虫与自动化渗透代理（`Artex`、`Strix`、`PentAGI`）会无视 `robots.txt`、绕过基础 JS 检测并频繁轮换代理 IP。直接返回 `403` 容易误伤搜索引擎抓取（影响 SEO），或者促使爬虫立刻更换 IP 继续扫描。

Mazetrix 让验证通过的搜索引擎与真实访客在 `0.06-0.17 ms p50` 内直达源站，同时将未经授权的 AI 爬虫和自动化攻击代理引导至无限 Markov 文本迷宫、慢速滴流 Tarpit 与多态蜜罐凭据中，持续消耗攻击者的时间与 Token 预算。


<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console" src="../../assets/screenshots/console-overview-light.png" width="900" />
  </picture>
</div>

| AI 会话取证与 Token 消耗 | Windows Server 与 IIS 10+ 连接器 |
| :---: | :---: |
| ![Forensics](../../assets/screenshots/console-forensics-dark.png) | ![Windows IIS](../../assets/screenshots/console-iis-connectors-light.png) |
| **AI Prompt Shield 与策略演练** | **深色模式控制台总览** |
| ![Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Console Dark](../../assets/screenshots/console-overview-dark.png) |

---

## 30 秒快速启动

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

- 受保护的应用端口：`http://127.0.0.1:8080`
- 本地控制台（`127.0.0.1` 回环）：`http://127.0.0.1:9090`
- 测试敏感文件诱饵：`curl -i http://127.0.0.1:8080/.env`

或使用 Go 1.27+ 直接安装并运行：

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
mazetrix selftest -tells
```


### Windows IIS、控制台登录与零中断升级

完整生命周期请参阅 [运维操作指南（安装、登录 :9090、热重载升级）](../OPERATIONS-GUIDE.md) 与 [Windows Server & IIS 10+ 指南](../WINDOWS-IIS.md)：

```powershell
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\dist\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```
### 控制台首登 (:9090)、生产端口 `80`/`443` 与预编译二进制

- 首次运行管理员向导 (`:9090`)：打开 `http://127.0.0.1:9090/`（或通过 SSH 隧道 `ssh -N -L 9090:127.0.0.1:9090 ops@host`）创建首个 `super_admin`（用户名、密码及可选 6 位 TOTP 动态口令；Web 端禁用静态令牌）。随时通过 `mazetrix user set -config mazetrix.json -user admin -password '...'` 重置或新增账号。
- 线上公网 `80` / `443` 部署：Sidecar 模式让 Nginx/Apache/IIS 继续监听 `80`/`443` 并转发校验至 `127.0.0.1:9081`；独立网关模式配合 TLS 证书挂载 `-p 80:8080 -p 443:8443`。
- GitHub Releases 预编译包：直接下载 `mazetrix-linux-amd64`、`mazetrix-linux-arm64`、`mazetrix-darwin-arm64`、`mazetrix-windows-amd64.exe` 及校验文件 `SHA256SUMS`。

---

## 五大反 AI 防线

| 防线模块 | 防护目标 | 实现原理 |
| :--- | :--- | :--- |
| 1. RFC 9421 认证与 SEO 保护 | 避免误封 Googlebot/Bingbot 或识别伪造 UA | 校验 Ed25519 HTTP 签名（`Signature` / `Signature-Input`）并结合 rDNS/ASN 反向核验。 |
| 2. AI 迷宫与低内存 HTTP Tarpit | 无视 `robots.txt` 的 LLM 爬虫（`Bytespider`、`CCBot`） | 注入符合 CSP 的隐形诱饵链接，将未授权爬虫引入极低内存占用的无限 Markov 迷宫。 |
| 3. JA4 指纹 + Artex/Strix/PentAGI 识别 + 8 种 CMS 模板 | 自动化渗透代理与扫描器噪音 | 检测 `JA4` 与 UA 不一致、OAST 外带、IMDS SSRF，并内置 `wordpress`、`joomla`、`drupal`、`ghost`、`strapi`、`laravel`、`nextjs-spa`、`generic`。 |
| 4. 自适应 Web-Worker PoW 与多态蜜罐凭据 | 探测 `/.env`、`/.git/config`、`/backup.sql` 的扫描器 | 真实浏览器零等待；高风险会话需在 Web Worker 中计算 SHA-256；伪造凭据基于 `MAZETRIX_SECRET` 动态派生并在回放时精确告警。 |
| 5. SSH 慢速横幅 Tarpit 与消耗统计 | 22 端口暴力破解与扫描器 | 内置持久 SSH 拖延监听器，并在 `:9090` 控制台统计拦截耗时与消耗的 AI Token 规模。 |

## 交互演示（Walkthrough Demo）

四步实战流程：`0.06-0.17 ms p50` 合法放行 &rarr; `curl /.env` 签发合规格式的 AES-128 / CRC32 诱饵密钥 &rarr; Markov 文本迷宫 &rarr; `:9090` 控制台实时取证。

<details>
<summary><strong>观看 27 秒完整演示（舒缓节奏，点击展开）</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## 部署模式与 Kerckhoffs 安全原则

- **Sidecar 模式 (`mode: sidecar`)**：通过 `mazetrix attach` 挂接在 Nginx、Apache、IIS、Envoy、HAProxy 或 Traefik 旁路，故障时 `<= 10 ms` Fail-Open 直通。
- **Gateway 模式 (`mode: gateway`)**：作为独立 TLS 1.2+/HTTP/2 反向代理运行，原生采集 `JA4` 指纹并支持 `SIGHUP` 热重载。
- 所有内部路径前缀（`MAZETRIX_INTERNAL_PREFIX`）与蜜罐密码前缀均由 `HMAC-SHA256(MAZETRIX_SECRET, ...)` 动态生成，`/healthz` 仅输出 `{"status":"ok"}`。

## 作者与自愿赞助

Mazetrix 为 PhuongNA（`@misecx`）以 GNU AGPL-3.0 协议发布的完全免费开源软件，所有功能均无任何商业许可限制。您可通过 [GitHub Sponsors](https://github.com/sponsors/misecx) 或 [mazetrix.pages.dev/#donate](https://mazetrix.pages.dev/#donate) 进行纯粹自愿的非商业赞助。

## 参与贡献

欢迎提交 PR 新增 CMS 配置文件与连接器，详见 [CONTRIBUTING.md](../../CONTRIBUTING.md) 与 [SECURITY.md](../../SECURITY.md)。
