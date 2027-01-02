<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>Selbstgehostete <strong>Aktive Cyber-Verteidigungs- &amp; Anti-KI-Labyrinth</strong>-Plattform in reinem Go ohne externe Abhängigkeiten: erkennt Angriffe und autonome KI-Agenten in Mikrosekunden, entzieht kostenlose <code>HTTP 403</code>-Erkennungsorakel, macht Angriffe weder einfach noch billig und führt Eindringlinge in ein virtuelles Unternehmenslabyrinth aus 16 Diensten und 66.304 Hosts (<code>0,04–0,17 ms</code> Sidecar p50, Fail-Open unter 10 ms, ~12 MB statische Binärdatei für Linux, macOS, Windows/IIS und Docker).</p>
  <p><a href="https://mazetrix.pages.dev">Website</a> | <a href="#schnellstart-und-vollständiger-lebenszyklus">Schnellstart</a> | <a href="#walkthrough-demo">Demo</a> | <a href="../OPERATIONS-GUIDE.md">Betriebshandbuch (Alle OS)</a> | <a href="../WINDOWS-IIS.md">Windows IIS</a> | <a href="#autor-und-freiwillige-unterstützung">Sponsoring</a></p>
  <p><a href="./README.ar.md">Arabic (العربية)</a> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <strong>Deutsch</strong> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <a href="./README.fr.md">Français</a> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#5-anti-ai-säulen) [![Sidecar p50](https://img.shields.io/badge/Sidecar%20p50-0.05%E2%80%930.17%20ms-informational?style=flat-square)](#verifizierte-leistungs-benchmarks) [![Zero-Tell](https://img.shields.io/badge/Zero--Tell-42%2F42%20checks-success?style=flat-square)](#schnellstart-und-vollständiger-lebenszyklus) [![Suspect Audit](https://img.shields.io/badge/Suspect%20Audit-24%2F24-success?style=flat-square)](#schnellstart-und-vollständiger-lebenszyklus) [![Agentic Defense](https://img.shields.io/badge/Pentest%20Agents-CyberStrike%20%7C%20Decepticon%20%7C%20HexStrike%20%7C%20Cairn%20%7C%20XBOW%20%7C%20Strix%20%7C%20Artex-critical?style=flat-square)](#5-anti-ai-säulen)

Autonome KI-Pentest-Agenten (`CyberStrike`, `Decepticon`, `HexStrike`, `Cairn`, `XBOW`, `Strix`, `Artex`, `PentAGI`, `Schemathesis`) und TLS-Impersonatoren (`curl_cffi`, `tls-client`, `undici`) haben die Grenzkosten automatisierter Aufklärung und Ausnutzung nahezu auf null gedrückt — sie ignorieren `robots.txt`, umgehen einfache JS-Hürden und rotieren Proxys schneller als statische WAF-Regeln. Schlimmer noch: Ein passives `HTTP 403` wirkt als **kostenloses binäres Orakel**, das KI-Agenten in Millisekunden verrät, wo Filter sitzen.

**Mazetrix** kehrt diese Asymmetrie durch **Aktive Verteidigung** um: Verifizierte Suchmaschinen, CGNAT-Büros und echte Besucher erreichen den Ursprungsserver direkt in `0,04–0,17 ms` Sidecar-Medianlatenz (`14,0 µs` In-Process-`Inspect` bei `575.988 rps`, `189 B/op`, `0,00%` Fehlalarme, `<= 10 ms` Fail-Open), während feindliche Sonden und KI-Agenten beim ersten Kontakt erkannt und lautlos in ein **virtuelles Unternehmenslabyrinth aus 16 Diensten und `66.304` Hosts** (`/_gw/*` Zero-DNS + Wildcard `*.domain` inkl. `llm-gw` & `rag-kb` MCP) gelenkt werden. Mit `42/42` Zero-Tell-Prüfungen (`selftest -tells`), `24/24` statistischen Anti-Fingerprinting-Prüfungen (`selftest -suspect`, `3–4 µs` Median), **zustandsbehaftetem kausalem Write-Back (`4 MiB`) & `[MARK:<8hex>]`-PII-Filter**, **8 `< 5 µs` Shamir-`GF(256)`- & Turing-Rätselketten** und `< 50 ns` Bandit (`aidirector`) macht Mazetrix automatisierte Angriffe **weder einfach noch billig** — verbrennt das LLM-Token-Budget der Angreifer und rekonstruiert jeden Schritt auf Konsole `:9090` unter Linux, macOS, Windows/IIS und Docker ohne SEO-Verluste.

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-labyrinth-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-labyrinth-light.jpg" />
    <img alt="Mazetrix Zero-FPR Fast Path and Polymorphic Deception Labyrinth Architecture" src="../../assets/mazetrix-labyrinth-light.jpg" width="920" />
  </picture>
  <p><sub><strong>Zero-FPR-Schnellpfad &amp; Polymorphes Täuschungslabyrinth:</strong> Echte Browser, CGNAT-Büronetze und RFC-9421-Bots erreichen den Ursprungsserver direkt in <code>0,04–0,17 ms</code> (<code>&lt;= 10 ms</code> Fail-Open, <code>0,00%</code> Fehlalarme), während KI-Pentest-Agenten und rotierende Proxy-Schwärme im polymorphen Labyrinth isoliert (<code>0</code> Origin-DB-Zugriffe) und Schritt für Schritt auf Konsole <code>:9090</code> protokolliert werden.</sub></p>
</div>

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console Overview" src="../../assets/screenshots/console-overview-light.png" width="920" />
  </picture>
</div>

| KI-Sitzungsforensik &amp; Token-Erschöpfung | Webserver- &amp; Proxy-Konnektoren |
| :---: | :---: |
| ![Mazetrix CE Forensics Drawer](../../assets/screenshots/console-forensics-dark.png) | ![Mazetrix CE Web Connectors](../../assets/screenshots/console-iis-connectors-light.png) |
| **AI Prompt Shield &amp; Policy Dry-Run** | **Cluster-Telemetrie im Dunkelmodus** |
| ![Mazetrix CE Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Mazetrix CE Dark Overview](../../assets/screenshots/console-overview-dark.png) |

---

## Schnellstart und vollständiger Lebenszyklus

Vollständige Betriebshandbücher für alle unterstützten Plattformen: [End-to-End Operations Guide (Linux, macOS, Windows, Docker, Proxys)](../OPERATIONS-GUIDE.md) und [Windows Server &amp; IIS 10+ Guide](../WINDOWS-IIS.md).

### Option 1: Docker Compose (Linux / macOS / Windows)

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

- Geschützter Ursprung: `http://127.0.0.1:8080` (für öffentliches TLS `-p 80:8080 -p 443:8443` mappen)
- Command Console (`127.0.0.1` Loopback): `http://127.0.0.1:9090`
- Credential-Probe gefahrlos testen: `curl -i http://127.0.0.1:8080/.env`

### Option 2: Native Linux-Pakete (`.deb`, `.rpm`, `.apk`) &amp; vorkompilierte statische Binaries

Jedes GitHub-Release enthält gehärtete, PGO-optimierte Pakete (`LimitNOFILE=1048576`, `99-mazetrix.conf` sysctl-Tuning, unprivilegierter Benutzer `mazetrix`, UFW/Firewalld/SELinux/OpenRC-Hooks):

```bash
# Debian / Ubuntu (.deb — amd64 oder arm64)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_amd64.deb
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo dpkg -i mazetrix_1.8.1_linux_amd64.deb

# RHEL 9 / Rocky 9 / AlmaLinux 9 / Oracle Linux 9 / CentOS Stream 9 (.el9.rpm, GOAMD64=v2)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el9.x86_64.rpm

# RHEL 8 / Rocky 8 / AlmaLinux 8 / Oracle Linux 8 / CentOS 7-8 (.el8.rpm, GOAMD64=v1)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el8.x86_64.rpm

# Alpine Linux (.apk — x86_64 oder aarch64, inkl. /etc/init.d/mazetrix)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_x86_64.apk
sudo apk add --allow-untrusted mazetrix_1.8.1_linux_x86_64.apk
```

Oder installieren Sie das eigenständige statische Binary direkt (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`):

```bash
# Beispiel: Linux x86_64 (auf ARM/Apple Silicon mazetrix-linux-arm64 bzw. mazetrix-darwin-arm64 verwenden)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-linux-amd64
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo install -m 0755 mazetrix-linux-amd64 /usr/local/bin/mazetrix
mazetrix selftest -tells
mazetrix selftest -suspect
```

### Option 3: Überall mit Go 1.27+ bauen oder installieren

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
```

Überprüfen Sie die Tarnung jederzeit gegen alle **42** automatisierten Honeypot-Tell-Prüfungen (`42/42`):

```bash
mazetrix selftest -tells
mazetrix selftest -suspect
```

### Option 4: Natives Windows Server &amp; IIS 10+ Add-on (PowerShell als Administrator)

Es ist weder Visual Studio noch ein externes SDK erforderlich: Laden Sie zuerst das vorkompilierte Windows-Binary herunter; `Install-MazetrixIIS.ps1` kompiliert `MazetrixHttpModule.cs` direkt mit dem integrierten `.NET Framework 4.x csc.exe` (`/langversion:5`) und setzt `<httpErrors existingResponse="PassThrough" />`.

```powershell
# 1. Vorkompiliertes Windows-Binary herunterladen und SHA-256 prüfen (Windows Server 2016–2025)
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-windows-amd64.exe" -OutFile .\mazetrix-windows-amd64.exe
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS" -OutFile .\SHA256SUMS
Get-FileHash .\mazetrix-windows-amd64.exe -Algorithm SHA256

# 2. Mazetrix-Windows-Dienst installieren und Maschinen-Tokens bereitstellen
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield

# 3. MazetrixHttpModule kompilieren und mit Fail-Open (<= 10 ms) an IIS anbinden
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```

> **Hinweis zu Windows Server 2012 / 2012 R2 (IIS 8.0/8.5):** Go 1.27+ setzt Windows Server 2016+ für den nativen Dienst voraus. Auf Windows Server 2012/2012 R2 führen Sie ausschließlich `Install-MazetrixIIS.ps1` aus und verweisen mit `-SidecarUrl` auf einen Remote-Mazetrix-Sidecar unter Linux oder Windows Server 2016+. Details zu ARR, ASP.NET-Safe-Routes und 1-Befehl-Rollback (`-Uninstall`) finden Sie im [Windows Server &amp; IIS 10+ Guide](../WINDOWS-IIS.md).

### Konsolen-Anmeldung (`:9090`) &amp; unterbrechungsfreie Upgrades

- Öffnen Sie beim ersten Start `http://127.0.0.1:9090/` (oder per SSH-Tunnel: `ssh -N -L 9090:127.0.0.1:9090 ops@host`), um die Ersteinrichtung des `super_admin` (Benutzername, Passwort und optionales 6-stelliges 2FA-TOTP) abzuschließen. Konten lassen sich jederzeit per SSH mit `mazetrix user set -config mazetrix.json -user admin -password '...'` verwalten oder zurücksetzen.
- Für öffentlichen Produktionsverkehr auf `80` / `443` belassen Sie Nginx/Apache/IIS im Sidecar-Modus (`127.0.0.1:9081`) auf `80`/`443` oder betreiben das Standalone-Gateway mit TLS-Zertifikaten (`-p 80:8080 -p 443:8443`).
- Laden Sie Richtlinien ohne Verbindungsabbruch per `mazetrix check-config` und `systemctl reload mazetrix` (`SIGHUP`) neu oder nutzen Sie die Paket-/Binary-Upgrade-Schritte im [Betriebshandbuch](../OPERATIONS-GUIDE.md).

---

## 5 Anti-AI-Säulen

| Säule | Wogegen sie schützt | Funktionsweise |
| :--- | :--- | :--- |
| 1. RFC 9421 Web Bot Auth &amp; SEO-Schutz | Fehlblockaden von Googlebot/Bingbot oder UA-Spoofing | Prüft Ed25519/HTTP Message Signatures (`Signature` / `Signature-Input`) sowie Reverse-DNS/ASN für Suchmaschinen und ACME. |
| 2. Polymorphes KI-Labyrinth, A2A/JWKS-Fallen &amp; HTTP-Tarpit | LLM-Scraper (`Bytespider`, `CCBot`, `GPTBot`) &amp; A2A/MCP/OIDC-Recon-Agenten | Epochenrotierende (`12h`/`6h`) Routengrammatiken, `/.well-known/agent.json`- &amp; `jwks.json`-SIV-`kid`-Fallen, `/oauth/userinfo`, `/labyrinth/`-Quorum-Senken und `X-Cursor-Lease`-Provenienz-Leases. |
| 3. JA4-Impersonator-Schutz + Agentic-Signaturen + 8 CMS-Stacks | Autonome Pentest-Agenten (`CyberStrike`, `Decepticon`, `HexStrike`, `Cairn`, `XBOW`, `Strix`, `Artex`, `PentAGI`, `Schemathesis`, `curl_cffi`) | Erkennt `curl_cffi`-TLS-/Fetch-Metadata-Widersprüche, DNS-Rebinding-IMDSv2-SSRF, RFC-8259-JOSE-`jwk`/`kid`/`x5c`-Manipulationen, Off-Path-GraphQL-Tiefe/Alias-Missbrauch und liefert 8 CMS-Profile. |
| 4. Adaptiver Web-Worker-PoW &amp; Tier-128-Honeycreds | Credential-Scanner auf `/.env`, `/.git/config`, `/backup.sql` | Echte Browser sehen nie eine Vorschaltseite; markierte Clients lösen SHA-256-PoW im Web Worker; `.env`-Sonden erhalten nahtlose Tier-128-Base62-/HMAC-Honeycreds, die bei Wiederverwendung sofort Alarm schlagen. |
| 5. Attack-Story-DAG, Sankey &amp; SSH-Tarpit | Mehrstufige Aufklärung, Cross-IP-Pivots &amp; Port-22-Brute-Force | Zeigerfreie `13,5 MiB`-Journey-Arena für 4-Schild-KI-Posture, 6-stufigen Kill-Chain-Swimlane-DAG, Sankey-Fluss, 3-Ring-Radar, 1-Klick-Taktiksteuerung und Slow-Banner-SSH-Tarpit in `:9090`. |

---

## Walkthrough-Demo

Live-Ablauf Schritt für Schritt: `0,05–0,17 ms` Sidecar-Pass-Through &rarr; `curl /.env` mit formatgültigen AES-128-/CRC32-Honeycreds &rarr; Markov-Labyrinth-Tarpit &rarr; Forensik in der `:9090` Command Console.

<details>
<summary><strong>27s-Walkthrough-Demo ansehen (ruhiges Tempo &mdash; zum Aufklappen klicken)</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## Betriebsmodi

1. Modell 1 (Add-On Sidecar, `mode: sidecar`): läuft neben Nginx, Apache, IIS, Envoy, HAProxy oder Traefik via `mazetrix attach -stack nginx -target /etc/nginx/conf.d/app.conf`, leitet `internal_prefix` aus `MAZETRIX_SECRET` (`MAZETRIX_INTERNAL_PREFIX` in `mazetrix.env`) ab und schaltet bei Überlast oder Neustart in unter `10 ms` auf Fail-Open.
2. Modell 2 (Standalone Gateway, `mode: gateway`): läuft als TLS-1.2+/HTTP/2-Reverse-Proxy mit integrierter JA4-ClientHello-Erfassung (`internal/fingerprint`), `PROXY protocol v2` und verlustfreien `SIGHUP`-Reloads.

Vor dem Umschalten von DNS oder Produktionsverkehr Pre-Flight-Prüfungen ausführen:

```bash
mazetrix profiles list
mazetrix doctor -config mazetrix.json
```

---

## Vergleich mit verwandten Werkzeugen

| Fähigkeit | Mazetrix | Anubis | Endlessh | Fail2ban | CrowdSec |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Sprache &amp; Laufzeit-Abhängigkeiten | Go 1.27 (0 externe) | Go | C | Python | Go + SQLite/Hub |
| RFC 9421 + rDNS Good-Bot-Schutz | Integriert | Teilweise / manuell | Nein | Nein | AppSec / Bouncer |
| Polymorphes KI-Labyrinth + A2A/JWKS-Fallen | Integriert | Nein (nur PoW) | Nur SSH | Nein | Nein |
| Adaptiver Web-Worker-PoW | Integriert | Ja | Nein | Nein | Add-on Bouncer |
| JA4- &amp; `curl_cffi`-Impersonator-Erkennung | Integriert | Nein | Nein | Nein | Teilweise |
| Erkennung autonomer Pentest-Agenten (`XBOW`/`Strix`/`Artex`/`PentAGI`) | Integriert | Nein | Nein | Log-Regex | Signaturen |
| Fail-Open Sidecar-Modus unter 10 ms | Integriert | Reverse-Proxy | Eigener Port | Log-Tailer | Bouncer |
| SSH Slow-Banner-Tarpit | Integriert | Nein | Ja | Nur IP-Sperre | IP-Sperre |

---

## Verifizierte Leistungs-Benchmarks

Gemessen auf Apple M3 Max (14-Core ARM64, Go 1.27 mit PGO, `profile=balanced`, `enforce=full`, aktiviertes `X-Mazetrix-Connector-Token`, null externe Go-Module):

| Workload / Benchmark | Vorher (Einzel-Mutex + Backtracking-Gate) | Nachher (64-Shard-Store + Zero-Alloc Hot Path + PGO) | Verbesserung |
| :--- | :--- | :--- | :--- |
| `BenchmarkGatewayMixedHistogram-14` (In-Process) | `8.335–8.545 ns/op` · `89–91 µs` p50 · `450–494 µs` p99 · `117k–120k rps` · `14.546 B/op` (`168 allocs`) | **`1.736 ns/op`** · **`14,0 µs` p50** · **`173 µs` p99** · **`575.988 rps`** · **`188 B/op`** (`2 allocs`) | **4,8× Durchsatz**, **98,7 % weniger RAM-Allokationen** |
| `BenchmarkPassThrough` (`/` HTML-Injektion + Gzip) | `72.013 B/op` (`483 allocs`) | **`27.082 B/op`** (`318 allocs`) | **62 % weniger Allokationen** |
| Live Sidecar Unix-Socket (`c=1` / `c=16` / `c=64`) | `c=1: 15.440 rps (p50 0,061 ms)` · `c=64: 134.120 rps (p50 0,399 ms, p99 1,854 ms)` | **`c=1: 16.751 rps (p50 0,057 ms)`** · **`c=16: 84.360 rps (p50 0,166 ms)`** · **`c=64: 141.552 rps (p50 0,400 ms, p99 1,447 ms)`** | **+8,5 % Einzelverbindung**, **-22 % p99 bei c=64** |
| Live Sidecar Loopback-TCP (`c=1` / `c=16` / `c=64`) | `c=1: 11.535 rps (p50 0,078 ms, p99 0,195 ms)` · `c=64: 105.287 rps (p50 0,463 ms)` | **`c=1: 18.303 rps (p50 0,047 ms, p99 0,128 ms)`** · **`c=16: 71.593 rps (p50 0,194 ms)`** · **`c=64: 113.546 rps (p50 0,434 ms)`** | **+59 % Einzelverbindung**, **41 µs p50**, **0 Polling-Jitter** |

**Telemetrie &amp; Prometheus `/metrics`:** `:9090/api/summary` und `:9090/metrics` liefern sperrfreie 281-Bucket-60-Sekunden-Histogramme für `inspect_latency` und `sidecar_latency` (`p50`/`p95`/`p99`/`max`), echte OS-`process_cpu_sec`, 16-streifige 5-Sekunden-`time_series`-Deltas und den Live-Status der Listener.

**Warum reines Go 1.27 (statt Rust):** Bei `0,014 ms` (`14,0 µs`) In-Process-Inspektion und `0,047–0,057 ms` Sidecar-Round-Trip über Loopback/Unix-Socket dominiert das Kernel-Socket-Scheduling die reine Sprachlaufzeit. Reines Go 1.27 stdlib bewahrt null externe Abhängigkeiten, statische Einzel-Binaries (`linux`/`darwin`/`windows`), Green-Tea-GC, Container-bewusstes `GOMAXPROCS`/`GOMEMLIMIT`-Tuning und hybrides Post-Quanten-TLS 1.3 (`X25519MLKEM768`) ohne CGo-FFI-Overhead.

---

## Sicherheit &amp; Kerckhoffs-Design

Alle Fallenpfade (`internal_prefix`), polymorphen Credential-Präfixe (`internal/token`), SIV-geschützten JWKS-`kid`-Kennungen und internen HTTP-Header werden mittels `HMAC-SHA256(MAZETRIX_SECRET, ...)` abgeleitet statt als statische Signaturen im Quellcode zu stehen. Öffentliche `/healthz`-Abfragen geben lediglich `{"status":"ok"}` ohne Produkt- oder Versionskennungen zurück.

---

## Autor und freiwillige Unterstützung

Mazetrix ist freie Open-Source-Software unter GNU AGPL-3.0 von PhuongNA (`@misecx`). Sämtliche Funktionen in diesem Repository stehen ohne Lizenzschlüssel oder Paywalls zur Verfügung.

Wenn Mazetrix auf Ihren Servern Bandbreite spart oder automatisiertes Rauschen fernhält, unterstützt freiwilliges persönliches Sponsoring über [GitHub Sponsors](https://github.com/sponsors/misecx) oder [mazetrix.pages.dev/#donate](https://mazetrix.pages.dev/#donate) die Weiterentwicklung und neue Stack-Profile. Sponsoring ist rein freiwillig und mit keinerlei Funktionssperren oder SLA-Pflichten verbunden.

## Mitwirken

Pull Requests für CMS-Stack-Profile, schlanke Konnektoren und Tarnungsprüfungen sind willkommen. Siehe [CONTRIBUTING.md](../../CONTRIBUTING.md) und [SECURITY.md](../../SECURITY.md).
