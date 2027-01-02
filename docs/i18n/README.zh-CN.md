<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>自托管、零外部依赖的纯 Go <strong>主动网络防御与反 AI 迷阵</strong>平台：微秒级即时识别攻击与自主 AI 代理，消除免费的 <code>HTTP 403</code> 探测回显，让自动化攻击既不轻松也不廉价，并将入侵者引入 16 项服务 × 66,304 台主机的虚拟企业迷阵（Sidecar <code>0.04–0.17 ms</code> p50，10 ms 内 Fail-Open，约 ~12 MB 单静态二进制支持 Linux、macOS、Windows/IIS 与 Docker）。</p>
  <p><a href="https://mazetrix.pages.dev/zh-cn/">官方网站</a> | <a href="#快速启动与全生命周期部署">快速开始</a> | <a href="#实战交互演示">演示</a> | <a href="../OPERATIONS-GUIDE.md">全平台运维指南</a> | <a href="../WINDOWS-IIS.md">Windows IIS</a> | <a href="#作者与自愿赞助">赞助支持</a></p>
  <p><a href="./README.ar.md">Arabic (العربية)</a> &middot; <strong>Chinese (简体中文)</strong> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <a href="./README.fr.md">Français</a> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#五大反-ai-核心防线) [![Sidecar p50](https://img.shields.io/badge/Sidecar%20p50-0.05%E2%80%930.17%20ms-informational?style=flat-square)](#实测性能基准) [![Zero-Tell Stealth](https://img.shields.io/badge/Zero--Tell-42%2F42-success?style=flat-square)](#快速启动与全生命周期部署) [![Suspect Audit](https://img.shields.io/badge/Suspect%20Audit-24%2F24-success?style=flat-square)](#快速启动与全生命周期部署) [![Agentic Defense](https://img.shields.io/badge/Pentest%20Agents-CyberStrike%20%7C%20Decepticon%20%7C%20HexStrike%20%7C%20Cairn%20%7C%20XBOW%20%7C%20Strix%20%7C%20Artex-critical?style=flat-square)](#五大反-ai-核心防线)

自主 AI 渗透/红队代理（`CyberStrike`、`Decepticon`、`HexStrike`、`Cairn`、`XBOW`、`Strix`、`Artex`、`PentAGI`、`Schemathesis`）与 TLS 指纹伪装工具链（`curl_cffi`、`tls-client`、`undici`）已将自动化侦察与利用的边际成本压至趋近于零——它们无视 `robots.txt`、绕过基础 JS 校验并高频轮换出口代理。更糟的是，被动返回 `HTTP 403` / `429` 拦截码无异于向 AI 提供**免费的二元校准信号**，使其在毫秒内变异载荷并切换 IP 重试。

**Mazetrix** 将防御范式从被动封堵升级为**主动防御**：让通过验签的搜索引擎、CGNAT 办公网与真实访客以 `0.04–0.17 ms` Sidecar 中位延迟直达源站（进程内 `Inspect` 仅 `0.014 ms` / `14.0 µs`，峰值吞吐 `575,988 rps`，`189 B/op`、`2 allocs/op`，误拦率 `0.00%`，`<= 10 ms` Fail-Open），同时在首次触碰时即时识别恶意侦察与 AI 代理，将其静默导入 **16 项服务 × `66,304` 台主机的双拓扑虚拟企业迷阵（“迷阵”）**（`/_gw/*` Zero-DNS + Wildcard `*.domain`，含 `llm-gw` 与 `rag-kb` MCP）。依托 `42/42` 项零破绽自检（`mazetrix selftest -tells`）、`24/24` 项反指纹统计审计（`mazetrix selftest -suspect`，中位 `3–4 µs`）、**`4 MiB` 有状态因果读写与 `[MARK:<8hex>]` PII 脱敏**、**8 组 `< 5 µs` Shamir `GF(256)` 与 Turing 认知谜题链**以及 `< 50 ns` 无锁 Bandit（`aidirector`），Mazetrix 让自动化攻击**既不轻松也不廉价**——持续燃烧攻击者 LLM 上下文 Token 预算，并在 `:9090` 控制台逐跳回放完整攻击路径（同心圆时间旅行回放、原生动画 SVG、OCSF v1.3、STIX 2.1 与受控只读 SOC MCP `/api/v1/soc/mcp`），支持 Linux、macOS、Windows/IIS 与 Docker 且不伤及 SEO。

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-labyrinth-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-labyrinth-light.jpg" />
    <img alt="Mazetrix Zero-FPR Fast Path and Polymorphic Deception Labyrinth Architecture" src="../../assets/mazetrix-labyrinth-light.jpg" width="920" />
  </picture>
  <p><sub><strong>零误报快速通道与多态欺骗迷阵（Active Deception Labyrinth）：</strong>真实浏览器、CGNAT 办公网与 RFC 9421 合规爬虫以 <code>0.04–0.17 ms</code> 直达源站（<code>&lt;= 10 ms</code> Fail-Open，<code>0.00%</code> 误报），而 AI 渗透代理与无 Cookie 代理集群被静默引流至多态迷阵（<code>0</code> 源站数据库命中），并在 <code>:9090</code> 控制台逐跳溯源。</sub></p>
</div>

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console Overview" src="../../assets/screenshots/console-overview-light.png" width="920" />
  </picture>
</div>

| AI 会话取证与 Token 消耗追踪 | Web 服务器与反向代理连接器 |
| :---: | :---: |
| ![Forensics](../../assets/screenshots/console-forensics-dark.png) | ![Web Connectors](../../assets/screenshots/console-iis-connectors-light.png) |
| **AI Prompt Shield 与策略 Dry-Run 演练** | **深色主题集群实时遥测** |
| ![Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Console Dark](../../assets/screenshots/console-overview-dark.png) |

---

## 快速启动与全生命周期部署

各平台完整运维手册请参阅：[全平台端到端运维指南（Linux、macOS、Windows、Docker、反向代理）](../OPERATIONS-GUIDE.md) 与 [Windows Server &amp; IIS 10+ 部署指南](../WINDOWS-IIS.md)。

### 方式一：Docker Compose（Linux / macOS / Windows）

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

- 受保护源站入口：`http://127.0.0.1:8080`（公网 TLS 部署可映射 `-p 80:8080 -p 443:8443`）
- 本地指挥控制台（`127.0.0.1` 回环）：`http://127.0.0.1:9090`
- 零风险测试敏感凭据诱饵：`curl -i http://127.0.0.1:8080/.env`

### 方式二：原生 Linux 发行版安装包（`.deb`、`.rpm`、`.apk`）与预编译静态二进制

每个 GitHub Release 均附带开启 PGO 优化与内核加固的原生安装包（内置 `LimitNOFILE=1048576`、`99-mazetrix.conf` sysctl 网络调优、非特权 `mazetrix` 运行账户及 UFW/Firewalld/SELinux/OpenRC 钩子）：

```bash
# Debian / Ubuntu（.deb — 支持 amd64 或 arm64）
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_amd64.deb
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo dpkg -i mazetrix_1.8.1_linux_amd64.deb

# RHEL 9 / Rocky 9 / AlmaLinux 9 / Oracle Linux 9 / CentOS Stream 9（.el9.rpm，GOAMD64=v2）
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el9.x86_64.rpm

# RHEL 8 / Rocky 8 / AlmaLinux 8 / Oracle Linux 8 / CentOS 7-8（.el8.rpm，GOAMD64=v1）
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el8.x86_64.rpm

# Alpine Linux（.apk — x86_64 或 aarch64，含 OpenRC /etc/init.d/mazetrix）
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_x86_64.apk
sudo apk add --allow-untrusted mazetrix_1.8.1_linux_x86_64.apk
```

也可以直接下载独立静态二进制文件（提供 `linux/amd64`、`linux/arm64`、`darwin/arm64`、`windows/amd64`）：

```bash
# 示例：Linux x86_64（ARM 服务器或 Apple Silicon 请替换为 mazetrix-linux-arm64 或 mazetrix-darwin-arm64）
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-linux-amd64
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo install -m 0755 mazetrix-linux-amd64 /usr/local/bin/mazetrix
mazetrix selftest -tells
mazetrix selftest -suspect
```

### 方式三：使用 Go 1.27+ 从源码编译或一键安装

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
```

随时运行全部 `42/42` 项蜜罐零破绽自动化自检：

```bash
mazetrix selftest -tells
mazetrix selftest -suspect
```

### 方式四：原生 Windows Server &amp; IIS 10+ 插件（管理员 PowerShell）

直接在 PowerShell 中下载预编译的 `mazetrix-windows-amd64.exe` 二进制文件，无需安装 Go、Visual Studio 或任何外部 SDK（`Install-MazetrixIIS.ps1` 直接调用系统自带 `.NET Framework 4.x csc.exe /langversion:5` 编译 `MazetrixHttpModule.cs`，并自动配置 `<httpErrors existingResponse="PassThrough" />`）：

```powershell
# 1. 下载预编译 Windows x86_64 二进制并校验 SHA-256（适用于 Server 2016–2025）
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-windows-amd64.exe" -OutFile .\mazetrix-windows-amd64.exe
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS" -OutFile .\SHA256SUMS
$expected = ((Select-String -Path .\SHA256SUMS -Pattern "mazetrix-windows-amd64\.exe$").Line -split '\s+')[0]
if ((Get-FileHash .\mazetrix-windows-amd64.exe -Algorithm SHA256).Hash.ToLower() -ne $expected.ToLower()) { throw "SHA256 mismatch" }

# 2. 注册原生 Win32 SCM 系统服务并自动生成机器级安全密钥
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield

# 3. 编译 MazetrixHttpModule 并挂载至 IIS 站点（<=10 ms Fail-Open 故障直通）
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```

- **Windows Server 2016 / 2019 / 2022 / 2025**：完整支持原生 Win32 SCM `mazetrix.exe` 本地服务 + IIS 10.0 `MazetrixHttpModule`（或独立 DMZ Gateway）。
- **旧版 Windows Server 2012 / 2012 R2（IIS 8.0 / 8.5）**：在 IIS 主机上运行 `Install-MazetrixIIS.ps1`（`csc.exe /langversion:5`，`.NET 4.5+`），将 `-SidecarUrl` 指向邻近的 Linux 或 Windows Server 2016+ Mazetrix 节点即可。Go 1.27+ 源码构建备选方案、ARR 反向代理、ASP.NET 安全路由与一键回滚（`-Uninstall`）详见 [Windows Server &amp; IIS 10+ 部署指南](../WINDOWS-IIS.md)。

### 控制台登录（`:9090`）与零中断热升级

- 首次启动后访问 `http://127.0.0.1:9090/`（远程服务器请通过 SSH 隧道转发：`ssh -N -L 9090:127.0.0.1:9090 ops@host`），通过首次运行向导创建首个 Super Admin 管理员账号（用户名、强密码及可选 6 位 TOTP 双因素动态口令）。也可随时在 SSH 终端使用 `mazetrix user set -config mazetrix.json -user admin -password '...'` 创建或重置账号。
- 生产环境接入 `80` / `443` 流量时，可保持 Nginx/Apache/IIS 监听 `80`/`443` 并以 Sidecar 模式（`127.0.0.1:9081`）旁路接入，或以自带 TLS 证书的独立 Gateway 模式运行（`-p 80:8080 -p 443:8443`）。
- 修改策略后执行 `mazetrix check-config` 与 `systemctl reload mazetrix`（`SIGHUP`）即可零丢包热重载；`.deb`/`.rpm`/`.apk` 包升级与原子二进制替换步骤详见 [全平台运维指南](../OPERATIONS-GUIDE.md)。

---

## 五大反 AI 核心防线

| 防线模块 | 防御目标 | 核心工作机制 |
| :--- | :--- | :--- |
| 1. RFC 9421 Web Bot Auth 与 SEO 保护 | 避免误拦 Googlebot/Bingbot 或放过伪造搜索 UA 的爬虫 | 校验 Ed25519 HTTP 消息签名（`Signature` / `Signature-Input`），并结合搜索引擎与 ACME 验证节点的反向 DNS/ASN 核验。 |
| 2. 多态移动目标 AI 迷宫、A2A/JWKS 陷阱与 HTTP Tarpit | 盲扫型 LLM 爬虫（`Bytespider`、`CCBot`、`GPTBot`）与 A2A/MCP/OIDC 侦察代理 | 按 `12h`/`6h` 周期轮换路由语法（`InfraSeed` MTD），部署 `/.well-known/agent.json` 与 80 位 SIV 封装的 OIDC/JWKS `kid` 密钥混淆诱饵、`/labyrinth/` 法定人数陷阱及 `X-Cursor-Lease` 游标溯源租约。 |
| 3. JA4 伪装识别 + 智能体特征库 + 8 套 CMS 栈模板 | 自动化渗透与 API 模糊测试工具（`XBOW`、`Strix`、`Artex`、`PentAGI`、`Schemathesis`、`curl_cffi`） | 精准识别 `curl_cffi` 浏览器 JA4 与 Fetch-Metadata 协议矛盾、DNS 重绑定 IMDSv2 SSRF、流式 RFC 8259 JOSE `jwk`/`kid`/`x5c` 篡改、自定义路径与 multipart GraphQL 深度/别名放大攻击，内置 8 套主流 CMS 保护模板。 |
| 4. 自适应 Web-Worker PoW 与 Tier-128 无缝蜜罐凭据 | 探测 `/.env`、`/.git/config`、`/backup.sql` 的凭据扫描器 | 正常浏览器零拦截弹窗；可疑客户端在 Web Worker 内完成内联 SHA-256 工作量证明；敏感路径探针会收到无拼接痕迹的 Tier-128 Base62 诱饵密钥（`sk_live_51...`），一旦跨 IP 回放即可无状态还原 `(SessionID, Epoch, Slot, HopDepth)` 完整血统。 |
| 5. 零指针攻击旅程竞技场、四重护盾控制台与 SSH Tarpit | 多阶段侦察、跨 IP 横向跳转及 22 端口暴力喷洒 | `13.5 MiB` 零 GC 指针旅程竞技场驱动 `:9090` 控制台的四重反 AI 态势矩阵、6 阶段杀伤链泳道 DAG、Sankey 流量图、三环拓扑雷达、一键战术封控/Epoch 轮换以及慢速横幅 SSH Tarpit。 |

---

## 实战交互演示

端到端实录：`0.04–0.17 ms` Sidecar 正常流量直通 &rarr; `curl /.env` 签发格式合规的 Tier-128 AES-128 / CRC32 诱饵密钥 &rarr; 多态 Markov 迷宫慢速拖延 &rarr; `:9090` 控制台实时攻击链取证。

<details>
<summary><strong>观看 27 秒实战演示（舒缓节奏 &mdash; 点击展开）</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## 两种部署架构

1. 模式一（旁路插件 Sidecar，`mode: sidecar`）：通过 `mazetrix attach -stack nginx -target /etc/nginx/conf.d/app.conf` 挂载在 Nginx、Apache、IIS、Envoy、HAProxy 或 Traefik 旁路。内部路由前缀由 `MAZETRIX_SECRET` 动态派生（保存在 `mazetrix.env` 的 `MAZETRIX_INTERNAL_PREFIX` 中），即使过载或重启也能在 `10 ms` 内自动 Fail-Open 放行。
2. 模式二（独立反向代理网关，`mode: gateway`）：直接作为 TLS 1.2+ HTTP/2 反向代理运行，原生捕获 TLS ClientHello `JA4` 指纹（`internal/fingerprint`），支持 `PROXY protocol v2` 与 `SIGHUP` 零断连热重载。

切换生产流量前可运行预检命令：

```bash
mazetrix profiles list
mazetrix doctor -config mazetrix.json
```

---

## 与同类工具对比

| 能力项 | Mazetrix | Anubis | Endlessh | Fail2ban | CrowdSec |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 语言与外部运行时依赖 | Go 1.27（0 外部依赖） | Go | C | Python | Go + SQLite/Hub |
| RFC 9421 + rDNS 搜索引擎白名单保护 | 原生内置 | 部分 / 手动配置 | 无 | 无 | AppSec / Bouncer |
| 多态 AI 迷宫 + A2A/JWKS 协议诱饵 | 原生内置 | 无（仅 PoW） | 仅 SSH | 无 | 无 |
| 自适应 Web-Worker PoW | 原生内置 | 支持 | 无 | 无 | 附加 Bouncer |
| JA4 + Fetch-Metadata 伪装检测（`curl_cffi`） | 原生内置 | 无 | 无 | 无 | 部分支持 |
| 自动化渗透与 Fuzzer 防御（`XBOW`/`Strix`/`Artex`/`PentAGI`/`Schemathesis`） | 原生内置 | 无 | 无 | 日志正则 | 特征规则 |
| 10 ms 内 Fail-Open Sidecar 模式 | 原生内置 | 反向代理 | 独立端口 | 日志轮询 | Bouncer |
| SSH 慢速横幅 Tarpit | 原生内置 | 无 | 支持 | 仅封禁 IP | 仅封禁 IP |

---

## 实测性能基准

测试环境：Apple M3 Max（14 核 ARM64，Go 1.27 开启 PGO，`profile=balanced`，`enforce=full`，启用 `X-Mazetrix-Connector-Token`，零外部 Go 模块）：

| 负载场景 / 基准测试 | 优化前（单全局锁 + 回溯扫描） | 优化后（64 分片存储 + 零分配热路径 + PGO） | 提升幅度 |
| :--- | :--- | :--- | :--- |
| `BenchmarkGatewayMixedHistogram-14`（进程内混合流量） | `8,335–8,545 ns/op` · `89–91 µs` p50 · `450–494 µs` p99 · `117k–120k rps` · `14,546 B/op` (`168 allocs`) | **`1,736 ns/op`** · **`14.0 µs` p50** · **`173 µs` p99** · **`575,988 rps`** · **`188 B/op`** (`2 allocs`) | **吞吐提升 4.8 倍**，**内存分配减少 98.7%** |
| `BenchmarkPassThrough`（`/` HTML 诱饵注入 + gzip） | `72,013 B/op` (`483 allocs`) | **`27,082 B/op`** (`318 allocs`) | **内存分配减少 62%** |
| 实测 Sidecar Unix Socket (`c=1` / `c=16` / `c=64`) | `c=1: 15,440 rps (p50 0.061 ms)` · `c=64: 134,120 rps (p50 0.399 ms, p99 1.854 ms)` | **`c=1: 16,751 rps (p50 0.057 ms)`** · **`c=16: 84,360 rps (p50 0.166 ms)`** · **`c=64: 141,552 rps (p50 0.400 ms, p99 1.447 ms)`** | **单连接 +8.5%**，**c=64 尾延迟 p99 降低 22%** |
| 实测 Sidecar Loopback TCP (`c=1` / `c=16` / `c=64`) | `c=1: 11,535 rps (p50 0.078 ms, p99 0.195 ms)` · `c=64: 105,287 rps (p50 0.463 ms)` | **`c=1: 21,496 rps (p50 0.041 ms, p99 0.128 ms)`** · **`c=16: 76,683 rps (p50 0.194 ms)`** · **`c=64: 113,546 rps (p50 0.434 ms)`** | **单连接 +59%**，**41 µs p50**，**零轮询抖动** |

**实时遥测与 Prometheus `/metrics`：** `:9090/api/summary` 与 `:9090/metrics` 输出无锁 281 桶 60 秒滑动窗口 `inspect_latency` 与 `sidecar_latency` 直方图（`p50`/`p95`/`p99`/`max`）、真实操作系统 `process_cpu_sec`、16 分条 5 秒增量 `time_series` 序列以及 Ring 1/2/3 监听器状态。

**为何坚持纯 Go 1.27 标准库（而非 Rust 重写）：** 在进程内检测仅需 `0.014 ms`（`14.0 µs`，`575,988 rps`，`188 B/op`）、Loopback/Unix Sidecar 往返仅 `0.041–0.17 ms`（`c=1..16`）的量级下，操作系统内核套接字调度的开销已远超语言本身的计算差异。坚持纯 Go 1.27 标准库可同时保持零外部供应链依赖、`linux`/`darwin`/`windows` 单静态二进制交叉编译、Green Tea GC、容器感知 `GOMAXPROCS`/`GOMEMLIMIT` 自动调优以及标准库后量子混合 TLS 1.3（`X25519MLKEM768`），无需承担任何 CGo FFI 复杂度。

---

## 安全架构与 Kerckhoffs 原则

Mazetrix 中的所有诱饵路径（`internal_prefix`）、多态移动目标拓扑种子（`InfraSeed`）、Tier-128 无缝 Base62 蜜罐凭据信封（`internal/token`）以及内部 HTTP 头均由 `HMAC-SHA256(MAZETRIX_SECRET, ...)` 动态派生，绝不在公开源码中硬编码任何静态指纹。公开探活端点 `/healthz` 仅返回 `{"status":"ok"}`，不暴露任何产品标识（通过全部 `42/42` 项 `mazetrix selftest -tells` 检测）。

---

## 作者与自愿赞助

Mazetrix 由 PhuongNA（`@misecx`）基于 GNU AGPL-3.0 许可证开源发布，仓库内所有功能均完整开放，无许可证密钥或付费墙。

如果 Mazetrix 为您的服务器节省了带宽或拦截了自动化攻击噪音，欢迎通过 [GitHub Sponsors](https://github.com/sponsors/misecx) 或 [mazetrix.pages.dev/zh-cn/#donate](https://mazetrix.pages.dev/zh-cn/#donate) 进行自愿个人赞助，支持持续维护与新增开源应用栈模板。赞助完全出于自愿，不附带任何功能限制或商业服务义务。

## 参与贡献

欢迎提交 Pull Request 贡献 CMS 应用栈模板、轻量级连接器与隐蔽性自检用例。详情请参阅 [CONTRIBUTING.md](../../CONTRIBUTING.md) 与 [SECURITY.md](../../SECURITY.md)。
