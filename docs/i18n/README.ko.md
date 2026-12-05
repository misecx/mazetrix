<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>외부 의존성 없는 순수 Go 사이버 기만 프록시, RFC 9421 Web Bot Auth, AI 미궁 및 Web-Worker PoW 방패 (Sidecar <code>0.06-0.17 ms p50</code>, 10 ms 이내 Fail-Open, 단일 정적 바이너리).</p>
  <p><a href="https://mazetrix.pages.dev">웹사이트</a> | <a href="#30초-빠른-시작">빠른 시작</a> | <a href="#작성자-및-자발적-후원">후원하기</a></p>
  <p><a href="./README.ar.md">Arabic (العربية)</a> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <a href="./README.fr.md">Français</a> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <strong>Korean (한국어)</strong> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#5가지-anti-ai-핵심-축)

AI 크롤러와 자율형 모의해킹 에이전트(`Artex`, `Strix`, `PentAGI`)는 `robots.txt`를 무시하고 프록시 IP를 계속 바꿉니다. 일괄적인 `403` 차단은 검색 엔진 SEO 색인을 망가뜨리거나 봇이 다른 IP로 즉시 재시도하게 만듭니다.

Mazetrix는 검증된 검색 엔진과 정상 사용자를 `0.06-0.17 ms p50` 만에 원본 서버로 통과시키고, 미인가 AI 크롤러와 공격 도구는 무한 Markov 미궁과 저전력 Tarpit, 다형성 허니팟 자격 증명으로 유도합니다.


<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console" src="../../assets/screenshots/console-overview-light.png" width="900" />
  </picture>
</div>

| AI 세션 포렌식 및 토큰 소모 분석 | Windows Server & IIS 10+ 커넥터 |
| :---: | :---: |
| ![Forensics](../../assets/screenshots/console-forensics-dark.png) | ![Windows IIS](../../assets/screenshots/console-iis-connectors-light.png) |
| **AI Prompt Shield 및 정책 Dry-Run** | **다크 모드 클러스터 대시보드** |
| ![Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Console Dark](../../assets/screenshots/console-overview-dark.png) |

---

## 30초 빠른 시작

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

- 보호 대상 엔드포인트: `http://127.0.0.1:8080`
- 로컬 콘솔 (`127.0.0.1`): `http://127.0.0.1:9090`
- 허니팟 트랩 확인: `curl -i http://127.0.0.1:8080/.env`

Go 1.27+로 직접 빌드 및 테스트:

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
mazetrix selftest -tells
```


### Windows IIS, 콘솔 로그인 (:9090) 및 무중단 업그레이드

전체 운영 매뉴얼: [운영 가이드 (설치, :9090 로그인, 업그레이드)](../OPERATIONS-GUIDE.md) 및 [Windows Server & IIS 10+ 가이드](../WINDOWS-IIS.md):

```powershell
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\dist\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```
### 콘솔 초기 설정 (:9090), 운영 포트 `80`/`443` 및 릴리스 바이너리

- 최초 관리자 마법사 (`:9090`): `http://127.0.0.1:9090/` (원격 서버는 `ssh -N -L 9090:127.0.0.1:9090 ops@host`)에서 사용자 이름, 비밀번호, 선택형 6자리 TOTP OTP로 첫 `super_admin` 계정을 생성합니다(정적 웹 토큰 로그인 비활성화). `mazetrix user set -config mazetrix.json -user admin -password '...'` 명령으로 언제든 계정을 관리할 수 있습니다.
- 실서비스 `80` / `443` 포트: Nginx/Apache/IIS가 `80`/`443`을 유지하는 Sidecar 모드(`127.0.0.1:9081`) 또는 TLS 인증서 기반 Gateway (`-p 80:8080 -p 443:8443`)를 사용하세요.
- GitHub Releases 바이너리: `mazetrix-linux-amd64`, `mazetrix-linux-arm64`, `mazetrix-darwin-arm64`, `mazetrix-windows-amd64.exe` 및 `SHA256SUMS`.

---

## 5가지 Anti-AI 핵심 축

| 핵심 축 | 대응 대상 | 동작 방식 |
| :--- | :--- | :--- |
| 1. RFC 9421 봇 인증 & SEO 보호 | Googlebot/Bingbot 오차단 방지 | Ed25519 HTTP 서명(`Signature` / `Signature-Input`)과 rDNS/ASN 역확인을 수행합니다. |
| 2. AI 미궁 & HTTP Tarpit | `robots.txt` 무시 LLM 수집기 | CSP 호환 숨김 트랩 링크를 삽입해 저메모리 무한 Markov 코퍼스로 격리합니다. |
| 3. JA4 + 에이전트 탐지 + 8종 CMS 프리셋 | `Artex`, `Strix`, `PentAGI` & 스캐너 | `JA4` 불일치, OAST, IMDS SSRF를 탐지하며 `wordpress`, `joomla`, `drupal`, `ghost`, `strapi`, `laravel`, `nextjs-spa`, `generic`을 지원합니다. |
| 4. 적응형 Web-Worker PoW & 허니크레드 | `/.env`, `/.git/config`, `/backup.sql` 스캔 | 정상 브라우저는 대기 화면이 없으며, HMAC 파생 가짜 키 재사용 시 즉시 경보를 발생시킵니다. |
| 5. SSH 슬로우 배너 Tarpit | 22번 포트 무차별 대입 공격 | SSH 스캐너 연결을 지연시키고 소모된 시간과 토큰 추정치를 `:9090`에 표시합니다. |

## 워크스루 데모

4단계 실전 흐름: `0.06-0.17 ms p50` 정상 통과 &rarr; `curl /.env` AES-128 / CRC32 형식 호환 미끼 키 발급 &rarr; Markov 미궁 타르핏 &rarr; `:9090` 콘솔 포렌식.

<details>
<summary><strong>27초 데모 보기 (읽기 편한 느린 속도 &mdash; 클릭하여 펼치기)</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## 배포 모드

- **Sidecar (`mode: sidecar`)**: `mazetrix attach`로 Nginx, Apache, IIS, Envoy, HAProxy, Traefik 옆에 부착하며 `<= 10 ms` Fail-Open을 보장합니다.
- **Gateway (`mode: gateway`)**: `JA4` 수집과 `SIGHUP` 무중단 리로드를 지원하는 독립형 TLS 1.2+/HTTP/2 리버스 프록시입니다.

## 작성자 및 자발적 후원

Mazetrix는 PhuongNA(`@misecx`)가 GNU AGPL-3.0 라이선스로 공개한 완전 무료 오픈소스 소프트웨어입니다. [GitHub Sponsors](https://github.com/sponsors/misecx) 또는 [mazetrix.pages.dev/#donate](https://mazetrix.pages.dev/#donate)를 통해 기능 제한이나 상업적 조건 없이 자발적으로 후원할 수 있습니다.

## 기여하기

가이드라인과 보안 제보는 [CONTRIBUTING.md](../../CONTRIBUTING.md) 및 [SECURITY.md](../../SECURITY.md)를 확인하세요.
