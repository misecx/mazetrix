<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>외부 의존성 없는 자체 호스팅 순수 Go <strong>능동형 사이버 방어 및 대 AI 미궁(Labyrinth)</strong> 플랫폼: 공격과 자율 AI 에이전트를 마이크로초 단위로 즉시 탐지하고 무료 <code>HTTP 403</code> 정찰 단서를 제거하여 자동화 공격을 더 이상 쉽지도 값싸지도 않게 만들며, 침입자를 16개 서비스 × 66,304 호스트 가상 기업 미궁으로 유도합니다 (Sidecar <code>0.04–0.17 ms</code> p50, 10 ms 미만 Fail-Open, Linux · macOS · Windows/IIS · Docker용 약 ~12 MB 단일 정적 바이너리).</p>
  <p><a href="https://mazetrix.pages.dev/ko/">웹사이트</a> | <a href="#빠른-시작-및-전체-수명-주기">빠른 시작</a> | <a href="#워크스루-데모">데모</a> | <a href="../OPERATIONS-GUIDE.md">운영 가이드 (전체 OS)</a> | <a href="../WINDOWS-IIS.md">Windows IIS</a> | <a href="#작성자-및-자발적-후원">후원하기</a></p>
  <p><a href="./README.ar.md">Arabic (العربية)</a> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <a href="./README.fr.md">Français</a> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <strong>Korean (한국어)</strong> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#5가지-anti-ai-핵심-축) [![Sidecar p50](https://img.shields.io/badge/Sidecar%20p50-0.05%E2%80%930.17%20ms-informational?style=flat-square)](#검증된-성능-벤치마크) [![Zero-Tell Stealth](https://img.shields.io/badge/Zero--Tell-42%2F42-success?style=flat-square)](#빠른-시작-및-전체-수명-주기) [![Suspect Audit](https://img.shields.io/badge/Suspect%20Audit-24%2F24-success?style=flat-square)](#빠른-시작-및-전체-수명-주기) [![Agentic Defense](https://img.shields.io/badge/Pentest%20Agents-CyberStrike%20%7C%20Decepticon%20%7C%20HexStrike%20%7C%20Cairn%20%7C%20XBOW%20%7C%20Strix%20%7C%20Artex-critical?style=flat-square)](#5가지-anti-ai-핵심-축)

자율형 AI 모의해킹/레드팀 에이전트(`CyberStrike`, `Decepticon`, `HexStrike`, `Cairn`, `XBOW`, `Strix`, `Artex`, `PentAGI`, `Schemathesis`)와 브라우저 TLS 위장 클라이언트(`curl_cffi`, `tls-client`, `undici`)는 자동 정찰과 익스플로잇 비용을 사실상 제로로 낮추었습니다. 게다가 수동적인 `HTTP 403` / `429` 차단 응답은 AI 에이전트에게 규칙 위치를 즉시 알려주는 **무료 이진 오라클**로 작용하여 밀리초 만에 페이로드를 변이시켜 재시도하게 만듭니다.

**Mazetrix**는 이러한 비대칭을 수동 차단에서 **능동형 방어(Active Defense)**로 역전시킵니다. 검증된 검색 엔진, CGNAT 오피스, 실제 방문자는 Sidecar 중앙값 `0.04–0.17 ms` 만에 원본 서버로 직통 통과시키고(인프로세스 `Inspect` `14.0 µs`, `575,988 rps`, `189 B/op`, 오탐률 `0.00%`, `<= 10 ms` Fail-Open), 적대적 정찰과 AI 에이전트는 첫 접촉에서 즉시 포착하여 **16개 서비스 × `66,304` 호스트 이중 토폴로지 가상 기업 미궁(`/_gw/*` Zero-DNS + Wildcard `*.domain`)**으로 조용히 유도합니다. `42/42` 제로텔 검증(`selftest -tells`), `24/24` 통계적 반핑거프린팅 감사(`selftest -suspect`, 중앙값 `3–4 µs`), **상태 유지 인과 쓰기(`4 MiB`) 및 `[MARK:<8hex>]` PII 마스킹**, **8종 `< 5 µs` Shamir `GF(256)` 및 Turing 인지 퍼즐 체인**을 통해 자동화 공격을 **더 이상 쉽지도 값싸지도 않게** 만들며 공격자의 LLM 토큰 예산을 소진시키고 `:9090` 콘솔에서 모든 이동 경로를 재현합니다.

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-labyrinth-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-labyrinth-light.jpg" />
    <img alt="Mazetrix Zero-FPR Fast Path and Polymorphic Deception Labyrinth Architecture" src="../../assets/mazetrix-labyrinth-light.jpg" width="920" />
  </picture>
  <p><sub><strong>오탐 제로 고속 경로 및 다형성 기만 미궁(Active Deception Labyrinth):</strong> 실제 브라우저, CGNAT 오피스 및 RFC 9421 봇은 <code>0.04–0.17 ms</code> 만에 원본 서버로 직통 통과하며(<code>&lt;= 10 ms</code> Fail-Open, 오탐률 <code>0.00%</code>), AI 모의해킹 에이전트와 프록시 스웜은 다형성 미궁으로 격리되어(원본 DB 부하 <code>0</code>) 콘솔 <code>:9090</code>에 단계별로 기록됩니다.</sub></p>
</div>

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console Overview" src="../../assets/screenshots/console-overview-light.png" width="920" />
  </picture>
</div>

| AI 세션 포렌식 및 토큰 소모 분석 | 웹 서버 &amp; 리버스 프록시 커넥터 |
| :---: | :---: |
| ![Forensics](../../assets/screenshots/console-forensics-dark.png) | ![Web Connectors](../../assets/screenshots/console-iis-connectors-light.png) |
| **AI Prompt Shield 및 정책 Dry-Run** | **다크 테마 클러스터 텔레메트리** |
| ![Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Console Dark](../../assets/screenshots/console-overview-dark.png) |

---

## 빠른 시작 및 전체 수명 주기

모든 지원 플랫폼의 운영 매뉴얼은 [엔드투엔드 운영 가이드 (Linux, macOS, Windows, Docker, 프록시)](../OPERATIONS-GUIDE.md) 및 [Windows Server &amp; IIS 10+ 가이드](../WINDOWS-IIS.md)에서 확인할 수 있습니다.

### 옵션 1: Docker Compose (Linux / macOS / Windows)

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

- 보호 대상 오리진: `http://127.0.0.1:8080` (공인 TLS 운영 시 `-p 80:8080 -p 443:8443` 매핑)
- Command Console (`127.0.0.1` 루프백): `http://127.0.0.1:9090`
- 실제 비밀키 노출 없는 안전한 트랩 검증: `curl -i http://127.0.0.1:8080/.env`

### 옵션 2: 네이티브 Linux 패키지 (`.deb`, `.rpm`, `.apk`) 및 정적 바이너리

모든 GitHub Release에는 PGO 최적화 및 보안 강화 패키지(`LimitNOFILE=1048576`, `99-mazetrix.conf` sysctl 튜닝, 비특권 `mazetrix` 계정, UFW/Firewalld/SELinux/OpenRC 훅 포함)가 제공됩니다:

```bash
# Debian / Ubuntu (.deb — amd64 또는 arm64)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_amd64.deb
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo dpkg -i mazetrix_1.8.1_linux_amd64.deb

# RHEL 9 / Rocky 9 / AlmaLinux 9 / Oracle Linux 9 / CentOS Stream 9 (.el9.rpm, GOAMD64=v2)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el9.x86_64.rpm

# RHEL 8 / Rocky 8 / AlmaLinux 8 / Oracle Linux 8 / CentOS 7-8 (.el8.rpm, GOAMD64=v1)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el8.x86_64.rpm

# Alpine Linux (.apk — x86_64 또는 aarch64, OpenRC /etc/init.d/mazetrix 포함)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_x86_64.apk
sudo apk add --allow-untrusted mazetrix_1.8.1_linux_x86_64.apk
```

또는 독립형 정적 바이너리(`linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`)를 직접 설치할 수 있습니다:

```bash
# 예시: Linux x86_64 (ARM / Apple Silicon에서는 mazetrix-linux-arm64 또는 mazetrix-darwin-arm64 사용)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-linux-amd64
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo install -m 0755 mazetrix-linux-amd64 /usr/local/bin/mazetrix
mazetrix selftest -tells
mazetrix selftest -suspect
```

### 옵션 3: Go 1.27+로 빌드 및 설치

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
```

언제든지 `42/42`개 허니팟 노출 방지 자동 검증을 실행할 수 있습니다:

```bash
mazetrix selftest -tells
mazetrix selftest -suspect
```

### 옵션 4: 네이티브 Windows Server &amp; IIS 10+ 애드온 (관리자 PowerShell)

Go 툴체인, Visual Studio, 외부 SDK 없이 PowerShell에서 사전 빌드된 `mazetrix-windows-amd64.exe` 바이너리를 바로 다운로드할 수 있습니다(`Install-MazetrixIIS.ps1`이 Windows 내장 `.NET Framework 4.x csc.exe /langversion:5`로 `MazetrixHttpModule.cs`를 직접 컴파일하고 `<httpErrors existingResponse="PassThrough" />`를 자동 설정합니다):

```powershell
# 1. 사전 빌드된 Windows x86_64 바이너리 다운로드 및 SHA-256 해시 검증 (Server 2016–2025)
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-windows-amd64.exe" -OutFile .\mazetrix-windows-amd64.exe
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS" -OutFile .\SHA256SUMS
$expected = ((Select-String -Path .\SHA256SUMS -Pattern "mazetrix-windows-amd64\.exe$").Line -split '\s+')[0]
if ((Get-FileHash .\mazetrix-windows-amd64.exe -Algorithm SHA256).Hash.ToLower() -ne $expected.ToLower()) { throw "SHA256 mismatch" }

# 2. 네이티브 Win32 SCM 서비스(MazetrixAgent) 설치 및 머신 보안 토큰 프로비저닝
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield

# 3. MazetrixHttpModule 컴파일 및 IIS 사이트 연결 (<=10 ms Fail-Open)
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```

- **Windows Server 2016 / 2019 / 2022 / 2025**: 네이티브 Win32 SCM `mazetrix.exe` 서비스 + 로컬 IIS 10.0 `MazetrixHttpModule`(또는 DMZ Gateway) 완벽 지원.
- **레거시 Windows Server 2012 / 2012 R2 (IIS 8.0 / 8.5)**: IIS 호스트에서 `Install-MazetrixIIS.ps1`(`csc.exe /langversion:5`, `.NET 4.5+`)만 실행하고 `-SidecarUrl`을 원격 Linux 또는 Windows Server 2016+ Mazetrix 사이드카로 지정합니다. 선택형 Go 1.27+ 소스 빌드, ARR 구성, ASP.NET 안전 라우트, 1줄 롤백(`-Uninstall`)은 [Windows Server &amp; IIS 10+ 가이드](../WINDOWS-IIS.md)를 참조하세요.

### 콘솔 로그인 (`:9090`) 및 무중단 업그레이드

- 최초 실행 후 `http://127.0.0.1:9090/`(원격 서버는 SSH 터널 `ssh -N -L 9090:127.0.0.1:9090 ops@host`)에 접속해 최초 Super Admin 설정(사용자 이름, 비밀번호, 선택형 6자리 2FA OTP)을 완료합니다. SSH에서 `mazetrix user set -config mazetrix.json -user admin -password '...'`로 언제든 계정을 관리하거나 복구할 수 있습니다.
- 실서비스 `80` / `443` 트래픽 운영 시 Nginx/Apache/IIS가 `80`/`443`을 그대로 수신하는 Sidecar 모드(`127.0.0.1:9081`)를 사용하거나, TLS 인증서를 탑재한 Standalone Gateway(`-p 80:8080 -p 443:8443`)로 운영할 수 있습니다.
- 정책 변경은 `mazetrix check-config` 및 `systemctl reload mazetrix`(`SIGHUP`)로 연결 끊김 없이 즉시 반영하며, `.deb`/`.rpm`/`.apk` 패키지 업그레이드 및 원자적 바이너리 교체 절차는 [운영 가이드](../OPERATIONS-GUIDE.md)를 참조하세요.

---

## 5가지 Anti-AI 핵심 축

| 핵심 축 | 방어 대상 | 동작 원리 |
| :--- | :--- | :--- |
| 1. RFC 9421 Web Bot Auth &amp; SEO 보호 | Googlebot/Bingbot 오차단 또는 검색 봇 UA 위장 | Ed25519 HTTP 메시지 서명(`Signature` / `Signature-Input`)과 검색 엔진 및 ACME용 역방향 DNS/ASN을 검증합니다. |
| 2. 다형성 이동 표적 미궁, A2A/JWKS 트랩 &amp; HTTP Tarpit | 무차별 LLM 크롤러(`Bytespider`, `CCBot`, `GPTBot`) 및 A2A/MCP/OIDC 정찰 에이전트 | `12h`/`6h` 주기로 회전하는 라우트 문법(`InfraSeed` MTD), `/.well-known/agent.json` 및 80-bit SIV 래핑 OIDC/JWKS `kid` 혼동 트랩, `/labyrinth/` 쿼럼 싱크, `X-Cursor-Lease` 추적 리스를 운용합니다. |
| 3. JA4 위장 탐지 + 에이전트 시그니처 + 8종 CMS 스택 | 자율형 모의해킹 및 API 퍼저(`CyberStrike`, `Decepticon`, `HexStrike`, `Cairn`, `XBOW`, `Strix`, `Artex`, `PentAGI`, `Schemathesis`, `curl_cffi`) | `curl_cffi` 브라우저 JA4와 Fetch-Metadata 불일치, DNS 리바인딩 IMDSv2 SSRF, 스트리밍 RFC 8259 JOSE `jwk`/`kid`/`x5c` 변조, 비표준 경로 및 multipart GraphQL 깊이/별칭 증폭을 탐지하며 8종 CMS 프로필을 내장합니다. |
| 4. 적응형 Web-Worker PoW &amp; Tier-128 제로심 허니크레드 | `/.env`, `/.git/config`, `/backup.sql` 자격 증명 스캐너 | 실제 브라우저에는 대기 화면을 띄우지 않고 의심 클라이언트만 Web Worker 내부에서 SHA-256 PoW를 수행합니다. `.env` 탐침에는 이음새가 없는 Tier-128 Base62 토큰(`sk_live_51...`)을 발급해 재사용 시 `(SessionID, Epoch, Slot, HopDepth)` 계보를 무상태로 복원합니다. |
| 5. 제로 포인터 Journey Arena, 4-Shield 콘솔 &amp; SSH Tarpit | 다단계 정찰, 다중 IP 측면 피벗 및 22번 포트 브루트포스 봇 | `13.5 MiB` `0`-포인터 여정 아레나가 `:9090`에서 4-Shield 대(對) AI 방어 매트릭스, 6단계 Kill-Chain 스윔레인 DAG, Sankey 흐름도, 3-Ring 토폴로지 레이더, 원클릭 전술 격리/Epoch 회전 및 슬로우 배너 SSH 타르핏을 구동합니다. |

---

## 워크스루 데모

단계별 실시간 캡처: `0.04–0.17 ms` Sidecar 정상 통과 &rarr; `curl /.env`에 형식 유효한 Tier-128 AES-128 / CRC32 허니크레드 발급 &rarr; 다형성 Markov 미궁 타르핏 &rarr; `:9090` Command Console 포렌식 분석.

<details>
<summary><strong>27초 워크스루 데모 보기 (읽기 편한 차분한 속도 &mdash; 클릭하여 펼치기)</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## 배포 모드

1. 모델 1 (애드온 Sidecar, `mode: sidecar`): `mazetrix attach -stack nginx -target /etc/nginx/conf.d/app.conf` 명령으로 Nginx, Apache, IIS, Envoy, HAProxy, Traefik 옆에서 동작합니다. `MAZETRIX_SECRET`에서 `internal_prefix`(`mazetrix.env`의 `MAZETRIX_INTERNAL_PREFIX`)를 파생하며, 과부하나 재시작 시 `10 ms` 이내에 안전하게 Fail-Open합니다.
2. 모델 2 (독립형 Gateway, `mode: gateway`): 내장 JA4 ClientHello 수집(`internal/fingerprint`), `PROXY protocol v2`, `SIGHUP` 무중단 리로드를 갖춘 TLS 1.2+ HTTP/2 리버스 프록시로 실행됩니다.

트래픽 전환 전 사전 점검을 실행하세요:

```bash
mazetrix profiles list
mazetrix doctor -config mazetrix.json
```

---

## 관련 도구와의 비교

| 기능 | Mazetrix | Anubis | Endlessh | Fail2ban | CrowdSec |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 언어 및 외부 런타임 의존성 | Go 1.27 (외부 의존성 0) | Go | C | Python | Go + SQLite/Hub |
| RFC 9421 + rDNS 정상 검색봇 보호 | 기본 내장 | 부분 / 수동 | 없음 | 없음 | AppSec / Bouncer |
| 다형성 AI 미궁 + A2A/JWKS 트랩 | 기본 내장 | 없음 (PoW 전용) | SSH 전용 | 없음 | 없음 |
| 적응형 Web-Worker PoW | 기본 내장 | 지원 | 없음 | 없음 | 추가 Bouncer |
| JA4 + Fetch-Metadata 위장 탐지 (`curl_cffi`) | 기본 내장 | 없음 | 없음 | 없음 | 부분 지원 |
| 자율형 모의해킹 &amp; 퍼저 방어 (`XBOW`/`Strix`/`Artex`/`PentAGI`/`Schemathesis`) | 기본 내장 | 없음 | 없음 | 로그 정규식 | 패턴 매칭 |
| 10 ms 미만 Fail-Open Sidecar 모드 | 기본 내장 | 리버스 프록시 | 독립 포트 | 로그 테일러 | Bouncer |
| SSH 슬로우 배너 Tarpit | 기본 내장 | 없음 | 지원 | IP 차단만 | IP 차단만 |

---

## 검증된 성능 벤치마크

측정 환경: Apple M3 Max (14코어 ARM64, Go 1.27 PGO 활성화, `profile=balanced`, `enforce=full`, `X-Mazetrix-Connector-Token` 활성화, 외부 Go 모듈 0개):

| 워크로드 / 벤치마크 | 개선 전 (단일 Mutex + 역추적 스캔) | 개선 후 (64-샤드 Store + 제로 할당 핫패스 + PGO) | 개선 폭 |
| :--- | :--- | :--- | :--- |
| `BenchmarkGatewayMixedHistogram-14` (인프로세스) | `8,335–8,545 ns/op` · `89–91 µs` p50 · `450–494 µs` p99 · `117k–120k rps` · `14,546 B/op` (`168 allocs`) | **`1,736 ns/op`** · **`14.0 µs` p50** · **`173 µs` p99** · **`575,988 rps`** · **`188 B/op`** (`2 allocs`) | **처리량 4.8배 향상**, **RAM 할당 98.7% 감소** |
| `BenchmarkPassThrough` (`/` HTML 트랩 주입 + gzip) | `72,013 B/op` (`483 allocs`) | **`27,082 B/op`** (`318 allocs`) | **할당량 62% 감소** |
| 실측 Sidecar Unix Socket (`c=1` / `c=16` / `c=64`) | `c=1: 15,440 rps (p50 0.061 ms)` · `c=64: 134,120 rps (p50 0.399 ms, p99 1.854 ms)` | **`c=1: 16,751 rps (p50 0.057 ms)`** · **`c=16: 84,360 rps (p50 0.166 ms)`** · **`c=64: 141,552 rps (p50 0.400 ms, p99 1.447 ms)`** | **단일 연결 +8.5%**, **c=64 p99 지연 22% 단축** |
| 실측 Sidecar Loopback TCP (`c=1` / `c=16` / `c=64`) | `c=1: 11,535 rps (p50 0.078 ms, p99 0.195 ms)` · `c=64: 105,287 rps (p50 0.463 ms)` | **`c=1: 21,496 rps (p50 0.041 ms, p99 0.128 ms)`** · **`c=16: 76,683 rps (p50 0.194 ms)`** · **`c=64: 113,546 rps (p50 0.434 ms)`** | **단일 연결 +59%**, **41 µs p50**, **폴링 지터 0** |

**텔레메트리 &amp; Prometheus `/metrics`:** `:9090/api/summary` 및 `:9090/metrics`는 락프리 281-버킷 60초 슬라이딩 윈도우 `inspect_latency` 및 `sidecar_latency` 히스토그램(`p50`/`p95`/`p99`/`max`), OS 실측 `process_cpu_sec`, 16-스트라이프 5초 델타 `time_series`, Ring 1/2/3 리스너 상태를 제공합니다.

**순수 Go 1.27 표준 라이브러리를 선택한 이유 (Rust 재작성 대비):** 인프로세스 검사가 `0.014 ms`(`14.0 µs`, `575,988 rps`, `188 B/op`), Loopback/Unix Sidecar 왕복이 `0.041–0.17 ms`(`c=1..16`)인 영역에서는 언어 자체의 연산 차이보다 OS 소켓/커널 스케줄링 비용이 지배적입니다. 순수 Go 1.27 표준 라이브러리를 유지함으로써 외부 공급망 의존성 0개, `linux`/`darwin`/`windows` 단일 바이너리 크로스 컴파일, Green Tea GC, 컨테이너 cgroup 인식 `GOMAXPROCS`/`GOMEMLIMIT` 자동 튜닝, 표준 양자 내성 하이브리드 TLS 1.3(`X25519MLKEM768`)을 CGo FFI 오버헤드 없이 모두 확보합니다.

---

## 보안 아키텍처 및 케르크호프스(Kerckhoffs) 원칙

Mazetrix의 모든 트랩 경로(`internal_prefix`), 다형성 이동 표적 시드(`InfraSeed`), Tier-128 제로심 Base62 허니토큰(`internal/token`), 내부 HTTP 헤더는 공개 소스 코드에 고정된 정적 문자열이 아니라 `HMAC-SHA256(MAZETRIX_SECRET, ...)`로부터 파생됩니다. 공개 헬스체크 `/healthz`는 제품 식별자 없이 `{"status":"ok"}`만 반환합니다(`42/42`개 `mazetrix selftest -tells` 검증 완료).

---

## 작성자 및 자발적 후원

Mazetrix는 PhuongNA(`@misecx`)가 GNU AGPL-3.0 라이선스로 배포하는 무료 오픈소스 소프트웨어입니다. 이 저장소의 모든 기능은 라이선스 키나 유료 장벽 없이 그대로 제공됩니다.

Mazetrix가 서버 대역폭 절감이나 자동화 공격 차단에 도움이 되었다면 [GitHub Sponsors](https://github.com/sponsors/misecx) 또는 [mazetrix.pages.dev/ko/#donate](https://mazetrix.pages.dev/ko/#donate)를 통해 유지보수와 신규 오픈소스 스택 프로필 개발을 자발적으로 후원할 수 있습니다. 후원은 전적으로 자발적이며 어떠한 기능 제한이나 상업적 지원 의무도 수반하지 않습니다.

## 기여하기

CMS 스택 프로필, 경량 커넥터, 은폐성 검증 테스트에 대한 Pull Request를 환영합니다. 자세한 내용은 [CONTRIBUTING.md](../../CONTRIBUTING.md) 및 [SECURITY.md](../../SECURITY.md)를 확인하세요.
