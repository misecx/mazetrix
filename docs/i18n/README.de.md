<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>Abhängigkeitsfreier Go-Cyber-Deception-Proxy mit RFC 9421 Web Bot Auth, AI-Labyrinth und Web-Worker-PoW (<code>0,06-0,17 ms p50</code> Sidecar-Latenz, &lt;=10 ms Fail-Open, eine statische Binärdatei).</p>
  <p><a href="https://mazetrix.pages.dev">Website</a> | <a href="#30-sekunden-schnellstart">Schnellstart</a> | <a href="#autor-und-freiwillige-unterstützung">Unterstützung</a></p>
  <p><a href="./README.ar.md">Arabic (العربية)</a> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <strong>Deutsch</strong> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <a href="./README.fr.md">Français</a> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#5-anti-ai-säulen)

KI-Scraper und autonome Pentest-Agenten (`Artex`, `Strix`, `PentAGI`) ignorieren `robots.txt` und rotieren Proxys schneller, als statische WAF-Regeln reagieren. Ein pauschales `403` beschädigt häufig die Suchmaschinen-Indexierung (SEO).

Mazetrix leitet verifizierte Suchmaschinen-Crawler und reguläre Nutzer in `0,06-0,17 ms p50` direkt weiter, während nicht autorisierte KI-Bots in ein endloses Markov-Labyrinth, speicherschonende HTTP-Tarpits und polymorphe Honeycreds geleitet werden.


<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console" src="../../assets/screenshots/console-overview-light.png" width="900" />
  </picture>
</div>

| KI-Sitzungsforensik & Token-Erschöpfung | Windows Server & IIS 10+ Konnektoren |
| :---: | :---: |
| ![Forensics](../../assets/screenshots/console-forensics-dark.png) | ![Windows IIS](../../assets/screenshots/console-iis-connectors-light.png) |
| **AI Prompt Shield & Policy Dry-Run** | **Cluster-Übersicht (Dunkelmodus)** |
| ![Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Console Dark](../../assets/screenshots/console-overview-dark.png) |

---

## 30-Sekunden-Schnellstart

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

- Geschützte Web-App: `http://127.0.0.1:8080`
- Lokale Konsole (`127.0.0.1`): `http://127.0.0.1:9090`
- Test der `/.env`-Falle: `curl -i http://127.0.0.1:8080/.env`

Oder mit Go 1.27+ bauen und prüfen:

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
mazetrix selftest -tells
```


### Windows IIS, Console-Login (:9090) & Upgrade

Vollständige Anleitungen: [End-to-End Operations Guide](../OPERATIONS-GUIDE.md) und [Windows Server & IIS 10+ Guide](../WINDOWS-IIS.md):

```powershell
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\dist\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```
### Console-Ersteinrichtung (:9090), Live `80`/`443` & Release-Binaries

- First-Run Setup (`:9090`): Öffnen Sie `http://127.0.0.1:9090/` (oder per SSH-Tunnel `ssh -N -L 9090:127.0.0.1:9090 ops@host`), um den ersten `super_admin` mit Benutzername, Passwort und optionalem 6-stelligem TOTP einzurichten (kein statischer Web-Token). Verwaltung/Recovery jederzeit per `mazetrix user set -config mazetrix.json -user admin -password '...'`.
- Live-Ports `80` / `443`: Belassen Sie Nginx/Apache/IIS im Sidecar-Modus (`127.0.0.1:9081`) auf `80`/`443` oder nutzen Sie Standalone Gateway mit TLS (`-p 80:8080 -p 443:8443`).
- GitHub Releases: Fertige Binaries `mazetrix-linux-amd64`, `mazetrix-linux-arm64`, `mazetrix-darwin-arm64`, `mazetrix-windows-amd64.exe` inkl. `SHA256SUMS`.

---

## 5 Anti-AI-Säulen

| Säule | Schutzgegenstand | Funktionsweise |
| :--- | :--- | :--- |
| 1. RFC 9421 Bot-Auth & SEO-Schutz | Fehlblockaden von Googlebot/Bingbot | Prüft Ed25519-HTTP-Signaturen (`Signature` / `Signature-Input`) sowie rDNS/ASN-Einträge. |
| 2. KI-Labyrinth & HTTP-Tarpit | LLM-Scraper (`Bytespider`, `CCBot`) | Fügt CSP-konforme unsichtbare Fallen in HTML ein und drosselt Crawler im endlosen Markov-Korpus. |
| 3. JA4 + Agent-Signaturen + 8 CMS-Profile | `Artex`, `Strix`, `PentAGI` & Scanner | Erkennt `JA4`-Abweichungen, OAST-Callbacks, IMDS-SSRF und enthält `wordpress`, `joomla`, `drupal`, `ghost`, `strapi`, `laravel`, `nextjs-spa` und `generic`. |
| 4. Adaptiver Web-Worker-PoW & Honeycreds | Scans auf `/.env`, `/.git/config`, `/backup.sql` | Normale Browser warten nie; verdächtige Clients lösen SHA-256 im Web Worker; HMAC-basierte Honeycreds schlagen bei Wiederverwendung Alarm. |
| 5. SSH-Slow-Banner-Tarpit | Brute-Force auf Port 22 | Verlangsamt SSH-Scanner auf dem Socket-Layer und zählt gebundene Angreiferstunden in `:9090`. |

## Walkthrough-Demo

Schritt-für-Schritt-Ablauf: `0,06–0,17 ms p50` Pass-Through &rarr; `curl /.env` mit formatgültigen AES-128 / CRC32 Honeycreds &rarr; Markov-Labyrinth &rarr; `:9090` Command Console.

<details>
<summary><strong>27-Sekunden-Demo ansehen (ruhiges Lesetempo &mdash; zum Aufklappen klicken)</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## Betriebsmodi

- **Sidecar (`mode: sidecar`)**: Läuft neben Nginx, Apache, IIS, Envoy, HAProxy oder Traefik via `mazetrix attach` mit hartem Fail-Open in `<= 10 ms`.
- **Gateway (`mode: gateway`)**: Eigenständiger TLS-1.2+/HTTP/2-Reverse-Proxy mit JA4-Erfassung und unterbrechungsfreiem `SIGHUP`-Reload.

## Autor und freiwillige Unterstützung

Mazetrix ist freie Open-Source-Software unter GNU AGPL-3.0 von PhuongNA (`@misecx`), vollständig ohne Lizenzschlüssel oder Funktionssperren nutzbar. Freiwillige persönliche Zuwendungen sind über [GitHub Sponsors](https://github.com/sponsors/misecx) oder [mazetrix.pages.dev/#donate](https://mazetrix.pages.dev/#donate) möglich.

## Mitwirken

Details zu Tests, Beiträgen und Sicherheitsmeldungen stehen in [CONTRIBUTING.md](../../CONTRIBUTING.md) und [SECURITY.md](../../SECURITY.md).
