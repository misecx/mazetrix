<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="./assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="./assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="./assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>Self-hosted, zero-dependency Go <strong>Active Cyber-Defense &amp; Counter-AI Labyrinth</strong> platform: detect attacks and autonomous AI agents in microseconds, strip away free <code>HTTP 403</code> recon oracles, make exploitation neither easy nor cheap, and steer intruders into a 16-service 66,304-host virtual corporate labyrinth (<code>0.04–0.17 ms</code> sidecar p50, sub-10 ms Fail-Open, ~12 MB static binary for Linux, macOS, Windows/IIS, and Docker).</p>
  <p><a href="https://mazetrix.pages.dev">Website</a> | <a href="#quickstart-and-full-lifecycle">Quickstart</a> | <a href="#walkthrough-demo">Demo</a> | <a href="./docs/OPERATIONS-GUIDE.md">Operations Guide (All OS)</a> | <a href="./docs/WINDOWS-IIS.md">Windows IIS</a> | <a href="#author-and-voluntary-support">Sponsor</a></p>
  <p><a href="./docs/i18n/README.ar.md">Arabic (العربية)</a> &middot; <a href="./docs/i18n/README.zh-CN.md">Chinese (简体中文)</a> &middot; <a href="./docs/i18n/README.de.md">Deutsch</a> &middot; <strong>English</strong> &middot; <a href="./docs/i18n/README.es.md">Español</a> &middot; <a href="./docs/i18n/README.fr.md">Français</a> &middot; <a href="./docs/i18n/README.ja.md">Japanese (日本語)</a> &middot; <a href="./docs/i18n/README.ko.md">Korean (한국어)</a> &middot; <a href="./docs/i18n/README.pt-BR.md">Português</a> &middot; <a href="./docs/i18n/README.ru.md">Russian (Русский)</a> &middot; <a href="./docs/i18n/README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=flat-square&logo=go)](./go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](./LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](./go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#5-anti-ai-pillars) [![Sidecar p50](https://img.shields.io/badge/Sidecar%20p50-0.05%E2%80%930.17%20ms-informational?style=flat-square)](#verified-performance-benchmarks) [![Zero-Tell Stealth](https://img.shields.io/badge/Zero--Tell-42%2F42-success?style=flat-square)](#quickstart-and-full-lifecycle) [![Suspect Audit](https://img.shields.io/badge/Suspect%20Audit-24%2F24-success?style=flat-square)](#quickstart-and-full-lifecycle) [![Agentic Defense](https://img.shields.io/badge/Pentest%20Agents-CyberStrike%20%7C%20Decepticon%20%7C%20HexStrike%20%7C%20Cairn%20%7C%20XBOW%20%7C%20Strix%20%7C%20Artex-critical?style=flat-square)](#5-anti-ai-pillars)

Autonomous AI pentest/red-team agents (`CyberStrike`, `Decepticon`, `HexStrike`, `Cairn`, `XBOW`, `Strix`, `Artex`, `PentAGI`, `Schemathesis`) and TLS-impersonating toolchains (`curl_cffi`, `tls-client`, `undici`) have driven the marginal cost of automated reconnaissance and exploitation near zero — ignoring `robots.txt`, solving basic JS gates, and rotating egress proxies faster than static WAF rules keep up. Worse, returning a passive `HTTP 403` / `429` block acts as a **free binary oracle** that immediately teaches AI agents where your rules sit so they mutate and retry in milliseconds.

**Mazetrix** flips that asymmetry from passive blocking to **Active Defense**: verified search engines, CGNAT offices, and real visitors pass straight to your origin in `0.04–0.17 ms` median Sidecar latency (`0.014 ms` / `14.0 µs` in-process `Inspect` at `575,988 rps`, `189 B/op`, `2 allocs/op` on Apple M3 Max 14-core, `0.00%` FPR, `<= 10 ms` Fail-Open), while hostile recon and AI agents are detected on first touch and silently steered into a **16-Service, `66,304`-Host Dual-Topology Virtual Corporate Labyrinth ("Mê Trận")** (`/_gw/*` Zero-DNS + Wildcard `*.domain` incl. `llm-gw` & `rag-kb` MCP). Backed by `42/42` zero-tell checks (`mazetrix selftest -tells`), `24/24` statistical anti-fingerprinting checks (`mazetrix selftest -suspect`, `3–4 µs` median across `1,034` requests & `665` hosts), **per-operator stateful `POST/PUT/PATCH/DELETE -> GET` causal write-back (`4 MiB`) & `[MARK:<8hex>]` PII scrubbing**, **8 `< 5 µs` Shamir `GF(256)` & Turing cognitive puzzle chains**, `< 50 ns` lock-free contextual Bandit (`aidirector`), Causal Differential Mirage, HoneyGraph & Anti-`tmux` Heartbeat Tarpits, Mazetrix makes automated attacks **neither easy nor cheap** — burning attacker LLM token budgets and replaying every lateral move on Console `:9090` (Concentric Time-Travel Replay, Animated SVG, OCSF v1.3, STIX 2.1 & Governed Read-Only Defensive SOC MCP `/api/v1/soc/mcp`) across Linux, macOS, Windows/IIS, and Docker without sacrificing SEO.

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/mazetrix-labyrinth-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/mazetrix-labyrinth-light.jpg" />
    <img alt="Mazetrix Zero-FPR Fast Path and Polymorphic Deception Labyrinth Architecture" src="./assets/mazetrix-labyrinth-light.jpg" width="920" />
  </picture>
  <p><sub><strong>Zero-FPR Fast Path &amp; Polymorphic Deception Labyrinth:</strong> Real browsers, CGNAT offices &amp; RFC 9421 bots reach origin untouched in <code>0.04–0.17 ms</code> (<code>&lt;= 10 ms</code> Fail-Open, <code>0.00%</code> FPR), while AI red-team agents &amp; rotating proxy swarms are trapped inside the polymorphic labyrinth (<code>0</code> origin DB hits) and traced step-by-step on Console <code>:9090</code>.</sub></p>
</div>

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console Overview" src="./assets/screenshots/console-overview-light.png" width="920" />
  </picture>
</div>

| AI Session Forensics &amp; Token Drain | Web Server &amp; Proxy Connectors |
| :---: | :---: |
| ![Mazetrix CE Forensics Drawer](./assets/screenshots/console-forensics-dark.png) | ![Mazetrix CE Web Connectors](./assets/screenshots/console-iis-connectors-light.png) |
| **AI Prompt Shield &amp; Policy Dry-Run** | **Dark Theme Cluster Telemetry** |
| ![Mazetrix CE Prompt Shield](./assets/screenshots/console-policies-shield-light.png) | ![Mazetrix CE Dark Overview](./assets/screenshots/console-overview-dark.png) |

---

## Quickstart and Full Lifecycle

Complete operator runbooks for all supported platforms: [End-to-End Operations Guide (Linux, macOS, Windows, Docker, Proxies)](./docs/OPERATIONS-GUIDE.md) and [Windows Server &amp; IIS 10+ Guide](./docs/WINDOWS-IIS.md).

### Option 1: Docker Compose (Linux / macOS / Windows)

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

- Protected origin: `http://127.0.0.1:8080` (map `-p 80:8080 -p 443:8443` for public TLS)
- Command Console (`127.0.0.1` loopback): `http://127.0.0.1:9090`
- Test a credential probe without touching any secret: `curl -i http://127.0.0.1:8080/.env`

### Option 2: Native Linux Packages (`.deb`, `.rpm`, `.apk`) &amp; Pre-Built Static Binaries

Every GitHub Release includes hardened, PGO-optimized packages (`LimitNOFILE=1048576`, `99-mazetrix.conf` sysctl tuning, non-root `mazetrix` user, UFW/Firewalld/SELinux/OpenRC hooks):

```bash
# Debian / Ubuntu (.deb — amd64 or arm64)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_amd64.deb
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo dpkg -i mazetrix_1.8.1_linux_amd64.deb

# RHEL 9 / Rocky 9 / AlmaLinux 9 / Oracle Linux 9 / CentOS Stream 9 (.el9.rpm, GOAMD64=v2)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el9.x86_64.rpm

# RHEL 8 / Rocky 8 / AlmaLinux 8 / Oracle Linux 8 / CentOS 7-8 (.el8.rpm, GOAMD64=v1)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el8.x86_64.rpm

# Alpine Linux (.apk — x86_64 or aarch64, includes /etc/init.d/mazetrix)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_x86_64.apk
sudo apk add --allow-untrusted mazetrix_1.8.1_linux_x86_64.apk
```

Or install the standalone static binary directly (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`):

```bash
# Example: Linux x86_64 (use mazetrix-linux-arm64 or mazetrix-darwin-arm64 on ARM/Apple Silicon)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-linux-amd64
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo install -m 0755 mazetrix-linux-amd64 /usr/local/bin/mazetrix
mazetrix selftest -tells
```

### Option 3: Build or Install Anywhere with Go 1.27+

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
```

Verify stealth against all `42/42` automated honeypot-tell checks and `24/24` statistical anti-fingerprinting crawler checks at any time:

```bash
mazetrix selftest -tells
mazetrix selftest -suspect
```

### Option 4: Native Windows Server &amp; IIS 10+ Add-on (PowerShell Admin)

Download the pre-built `mazetrix-windows-amd64.exe` release binary directly in PowerShell (no Go toolchain, Visual Studio, or external SDK required; `Install-MazetrixIIS.ps1` compiles `MazetrixHttpModule.cs` with the in-box `.NET Framework 4.x csc.exe /langversion:5` compiler and sets `<httpErrors existingResponse="PassThrough" />`):

```powershell
# 1. Download pre-built Windows x86_64 binary and verify SHA-256 checksum (Server 2016–2025)
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-windows-amd64.exe" -OutFile .\mazetrix-windows-amd64.exe
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS" -OutFile .\SHA256SUMS
$expected = ((Select-String -Path .\SHA256SUMS -Pattern "mazetrix-windows-amd64\.exe$").Line -split '\s+')[0]
if ((Get-FileHash .\mazetrix-windows-amd64.exe -Algorithm SHA256).Hash.ToLower() -ne $expected.ToLower()) { throw "SHA256 mismatch" }

# 2. Install native Win32 SCM Windows service and provision Machine tokens
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield

# 3. Compile MazetrixHttpModule and attach cleanly to IIS (<=10 ms Fail-Open)
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```

- **Windows Server 2016 / 2019 / 2022 / 2025:** Native Win32 SCM `mazetrix.exe` service + local IIS 10.0 `MazetrixHttpModule` (or DMZ Gateway).
- **Legacy Windows Server 2012 / 2012 R2 (IIS 8.0 / 8.5):** Run `Install-MazetrixIIS.ps1` (`csc.exe /langversion:5`, `.NET 4.5+`) pointing `-SidecarUrl` to a remote Linux or Windows Server 2016+ Mazetrix sidecar. Optional Go 1.27+ source builds, ARR setup, ASP.NET safe routes, and 1-command rollback (`-Uninstall`) are detailed in [Windows Server &amp; IIS 10+ Guide](./docs/WINDOWS-IIS.md).

### Console Sign-In (`:9090`) &amp; Zero-Downtime Upgrades

- Open `http://127.0.0.1:9090/` on first start (or tunnel remotely over SSH: `ssh -N -L 9090:127.0.0.1:9090 ops@host`) to complete the First-Run Super Admin setup (Username, Password, and optional 6-digit 2FA OTP). Manage or recover users over SSH anytime via `mazetrix user set -config mazetrix.json -user admin -password '...'`.
- For public `80` / `443` traffic in live production, either keep Nginx/Apache/IIS on `80`/`443` using Sidecar mode (`127.0.0.1:9081`) or run Standalone Gateway with TLS certificates and `-p 80:8080 -p 443:8443`.
- Reload policy rules with zero dropped connections via `mazetrix check-config` and `systemctl reload mazetrix` (`SIGHUP`), or follow the native `.deb`/`.rpm`/`.apk` and atomic binary upgrade steps in [Operations Guide](./docs/OPERATIONS-GUIDE.md).

---

## 5 Anti-AI Pillars

| Pillar | What It Defends Against | How It Works |
| :--- | :--- | :--- |
| 1. RFC 9421 Web Bot Auth & SEO Guard | Blocking Googlebot/Bingbot by mistake, or bots spoofing search UAs | Verifies Ed25519/HTTP Message Signatures (`Signature` / `Signature-Input`) plus reverse DNS/ASN checks for search engines and ACME. |
| 2. 16-Service `66,304`-Host Corporate Estate, `< 5 µs` Shamir/Turing Puzzles & Bandit Mirage | Multi-service AI recon agents, differential fuzzers, Neo4j KG agents & CLI `tmux` wrappers (`CyberStrike`, `Decepticon`, `Cairn`, `GPTBot`) | Dual-topology `/_gw/*` Zero-DNS + Wildcard `*.domain` across 16 services (incl. `llm-gw` & `rag-kb` MCP), 8 `< 5 µs` Shamir `GF(256)` `4-of-5` & Turing puzzles, `4 MiB` per-operator stateful write-back + `[MARK:<8hex>]` PII scrubber, `< 50 ns` Bandit (`aidirector`), `baseline == control` Causal Mirage, `cost=0.20` HoneyGraph, and `6–11s` non-prompt heartbeat drip. |
| 3. JA4/Raw-Wire Guard + Passive 0-Dial OOB Sink + 8 CMS Stacks | Autonomous pentest & Kali-MCP stacks (`CyberStrike`, `HexStrike`, `XBOW`, `Strix`, `Artex`, `PentAGI`, `Schemathesis`, `curl_cffi`) | Detects `undici`/raw-socket/JA4 drift, differential probe triplets, passive zero-dial `oob_callback_probe` (`.oob.cyberstrike.io:8053`, `.oast*`), `Cairn` backtrack/awareness probes, GraphQL/JOSE abuse, and ships 8 CMS profiles. |
| 4. Adaptive Web-Worker PoW, Tier-128 Base62 & 3-Layer `llmgen` Firewall | Credential scanners (`/.env`, `/.git/config`) & indirect prompt-injection attempts | Flagged clients solve an inline Web-Worker SHA-256 PoW; `.env` probes receive Tier-128 Zero-Seam Base62 tokens (`sk_live_51...`); optional `llmgen` uses 6-byte `SynthJob` enum prompts (`0` raw attacker bytes) + `ARTEX` boilerplate AST firewall. |
| 5. Journey Arena, Concentric Operator Replay, OCSF v1.3, STIX 2.1 & Defensive SOC MCP | Multi-step reconnaissance, lateral cross-IP pivots & port-22 spray bots | `13.6 MiB` `0`-pointer journey arena, Union-Find concentric operator map with `1x/4x/16x` Time-Travel Replay, Run A/B diff & native SMIL Animated SVG export (`:9090`), OCSF `1.3.0` AI attribution, connected STIX 2.1 campaign graphs, Bearer-only `mzk_soc_read` Defensive MCP (`/api/v1/soc/mcp`), and SSH tarpit. |

---

## Walkthrough Demo

Step-by-step live capture: `0.04–0.17 ms` Sidecar pass-through &rarr; `curl /.env` issuing format-valid Tier-128 AES-128 / CRC32 honeycreds &rarr; polymorphic Markov labyrinth tarpit &rarr; `:9090` Command Console forensics.

<details>
<summary><strong>Watch 27s Walkthrough Demo (calm pace &mdash; click to expand)</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="./assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## Deployment Modes

1. Model 1 (Add-On Sidecar, `mode: sidecar`): runs beside Nginx, Apache, IIS, Envoy, HAProxy, or Traefik via `mazetrix attach -stack nginx -target /etc/nginx/conf.d/app.conf`. It derives `internal_prefix` from `MAZETRIX_SECRET` (`MAZETRIX_INTERNAL_PREFIX` in `mazetrix.env`) and fails open in under `10 ms` if overloaded or restarted.
2. Model 2 (Standalone Gateway, `mode: gateway`): runs as a TLS 1.2+ HTTP/2 reverse proxy with built-in JA4 ClientHello capture (`internal/fingerprint`), `PROXY protocol v2` support, and SIGHUP zero-drop reloads.

Run pre-flight checks before switching DNS or reload traffic:

```bash
mazetrix profiles list
mazetrix doctor -config mazetrix.json
```

---

## Comparison with Related Tools

| Capability | Mazetrix | Trapman | Anubis | Endlessh | Fail2ban | CrowdSec |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Language & Runtime Deps | Go 1.27 (`0` external) | Node.js/TS + npm | Go | C | Python | Go + SQLite/Hub |
| RFC 9421 + rDNS + CGNAT `0.00%` FPR Guard | Built-in | No (dedicated trap domain only) | Partial / manual | No | No | AppSec / Bouncer |
| Multi-Service Corporate Estate & Topology | 16 services, `66,304` hosts (`/_gw/*` Zero-DNS + Wildcard DNS) | 14 services (Wildcard DNS required) | No (PoW only) | SSH only | No | No |
| Stateful `POST/PUT/DELETE -> GET` + PII Scrubber | Built-in (`4 MiB` isolated ring + `[MARK:<8hex>]`) | No (read-only static replies) | No | No | No | No |
| Non-Blocking Crypto/Cognitive Puzzles | 8 chains (`< 5 µs` Shamir `GF(256)` 4/5 & Turing) | Blocking `pbkdf2Sync(10000)` (`~8 ms`) | SHA-256 PoW | No | No | No |
| Automated Stealth & Statistical Verification | `42/42` `-tells` + `24/24` `-suspect` (`3–4 µs`) | 19-point suspect audit | No | No | No | No |
| JA4 + Fetch-Metadata Impersonator Guard (`curl_cffi`) | Built-in | No | No | No | No | Partial |
| Autonomous Pentest & Fuzzer Defense (`CyberStrike`/`Decepticon`/`HexStrike`/`Cairn`/`XBOW`/`Strix`/`Artex`) | Built-in (`< 50 ns` Bandit + Mirage + HoneyGraph) | Labyrinth lures only | No | No | Log regex | Patterns |
| Fail-Open Sub-10ms Sidecar Mode | Built-in | Standalone HTTP server | Reverse proxy | Standalone port | Log tailer | Bouncer |
| Concentric Replay, Animated SVG, OCSF 1.3 & STIX 2.1 | Built-in (`:9090` RBAC/TOTP + Defensive MCP) | Radial UI + SVG | No | No | No | SaaS Console |

---

## Verified Performance Benchmarks

Measured on Apple M3 Max (14-core ARM64, Go 1.27 with PGO enabled, `profile=balanced`, `enforce=full`, `X-Mazetrix-Connector-Token` enabled, zero external Go modules):

| Workload / Benchmark | Before (Single Mutex + Backtracking Gate) | After (64-Shard Store + Zero-Alloc Hot Path + PGO) | Improvement |
| :--- | :--- | :--- | :--- |
| `BenchmarkGatewayMixedHistogram-14` (in-process) | `8,335–8,545 ns/op` · `89–91 µs` p50 · `450–494 µs` p99 · `117k–120k rps` · `14,546 B/op` (`168 allocs`) | **`1,736 ns/op`** · **`14.0 µs` p50** · **`173 µs` p99** · **`575,988 rps`** · **`188 B/op`** (`2 allocs`) | **4.8× throughput**, **98.7% less RAM churn** |
| `BenchmarkPassThrough` (`/` HTML inject + gzip) | `72,013 B/op` (`483 allocs`) | **`27,082 B/op`** (`318 allocs`) | **62% less allocation** |
| Live Sidecar Unix Socket (`c=1` / `c=16` / `c=64`) | `c=1: 15,440 rps (p50 0.061 ms)` · `c=64: 134,120 rps (p50 0.399 ms, p99 1.854 ms)` | **`c=1: 16,751 rps (p50 0.057 ms)`** · **`c=16: 84,360 rps (p50 0.166 ms)`** · **`c=64: 141,552 rps (p50 0.400 ms, p99 1.447 ms)`** | **+8.5% single-conn**, **-22% tail p99 at c=64** |
| Live Sidecar Loopback TCP (`c=1` / `c=16` / `c=64`) | `c=1: 11,535 rps (p50 0.078 ms, p99 0.195 ms)` · `c=64: 105,287 rps (p50 0.463 ms)` | **`c=1: 21,496 rps (p50 0.041 ms, p99 0.128 ms)`** · **`c=16: 76,683 rps (p50 0.194 ms)`** · **`c=64: 113,546 rps (p50 0.434 ms)`** | **+59% single-conn**, **41 µs p50**, **0 polling jitter** |

**Telemetry & Prometheus `/metrics`:** `:9090/api/summary` and `:9090/metrics` expose lock-free 281-bucket rolling 60-second `inspect_latency` and `sidecar_latency` histograms (`p50`/`p95`/`p99`/`max`), real OS `process_cpu_sec`, 16-stripe 5-second delta `time_series` buckets, and live Ring 1/2/3 listener status.

**Why Pure Go 1.27 (vs. a Rust Rewrite):** At `0.014 ms` (`14.0 µs`) in-process inspection (`BenchmarkGatewayMixedHistogram-14`, `575,988 rps`, `188 B/op`) and `0.041–0.17 ms` Sidecar round-trip over Loopback/Unix (`c=1..16`), OS socket/kernel scheduling outweighs language compute cost. Keeping pure Go 1.27 stdlib preserves zero external dependencies, single-binary cross-compilation (`linux`/`darwin`/`windows`), Green Tea GC, container-aware `GOMAXPROCS`/`GOMEMLIMIT` cgroup auto-tuning, and stdlib post-quantum hybrid TLS 1.3 (`X25519MLKEM768`) without CGo FFI overhead.

---

## Security & Kerckhoffs Design

All trap paths (`internal_prefix`), polymorphic moving-target topology seeds (`InfraSeed`), Tier-128 Zero-Seam Base62 credential envelopes (`internal/token`), and internal HTTP headers in Mazetrix derive from `HMAC-SHA256(MAZETRIX_SECRET, ...)` rather than static fingerprints compiled into public source code. Public `/healthz` probes emit `{"status":"ok"}` with zero product strings (`42/42` `mazetrix selftest -tells` checks).

---

## Author and Voluntary Support

Mazetrix is free and open-source software published under GNU AGPL-3.0 by PhuongNA (`@misecx`). All features in this repository are available cleanly without license keys or paywalls.

If Mazetrix saves bandwidth or blocks automated noise on your servers, voluntary personal sponsorship helps fund maintenance and new open-source stack profiles via [GitHub Sponsors](https://github.com/sponsors/misecx) or [mazetrix.pages.dev/#donate](https://mazetrix.pages.dev/#donate). Sponsorship is purely voluntary and carries no feature gates or support obligations.

## Contributing

Pull requests for CMS stack profiles, thin connectors, and stealth checks are welcome. See [CONTRIBUTING.md](./CONTRIBUTING.md) and [SECURITY.md](./SECURITY.md).
