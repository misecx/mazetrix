<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>Proxy de decepção cibernética em Go sem dependências externas, com RFC 9421 Web Bot Auth, Labirinto IA e escudo PoW em Web Worker (sidecar <code>0,06-0,17 ms p50</code>, Fail-Open &lt;= 10 ms).</p>
  <p><a href="https://mazetrix.pages.dev">Site</a> | <a href="#início-rápido-em-30-segundos">Início Rápido</a> | <a href="#autor-e-apoio-voluntário">Apoiar</a></p>
  <p><a href="./README.ar.md">Arabic (العربية)</a> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <a href="./README.fr.md">Français</a> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <strong>Português</strong> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#5-pilares-anti-ia)

Raspadores de IA e agentes autônomos de pentest (`Artex`, `Strix`, `PentAGI`) ignoram `robots.txt` e alternam proxies continuamente. Responder com `403` pode prejudicar a indexação SEO ou apenas fazer o atacante trocar de IP.

O Mazetrix encaminha visitantes reais e buscadores verificados em `0,06-0,17 ms p50`, enquanto desvia bots não autorizados para um labirinto Markov infinito, tarpits lentos e credenciais falsas polimórficas.


<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console" src="../../assets/screenshots/console-overview-light.png" width="900" />
  </picture>
</div>

| Forense de Sessões IA e Dreno de Tokens | Conectores Windows Server e IIS 10+ |
| :---: | :---: |
| ![Forensics](../../assets/screenshots/console-forensics-dark.png) | ![Windows IIS](../../assets/screenshots/console-iis-connectors-light.png) |
| **AI Prompt Shield e Dry-Run de Políticas** | **Visão Geral em Tema Escuro** |
| ![Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Console Dark](../../assets/screenshots/console-overview-dark.png) |

---

## Início rápido em 30 segundos

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

- Origem protegida: `http://127.0.0.1:8080`
- Console local (`127.0.0.1`): `http://127.0.0.1:9090`
- Testar isca `/.env`: `curl -i http://127.0.0.1:8080/.env`

Ou instalar via Go 1.27+:

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
mazetrix selftest -tells
```


### Windows IIS, Login no Console (:9090) e Atualização

Guias completos: [Guia de Operações](../OPERATIONS-GUIDE.md) e [Guia Windows Server & IIS 10+](../WINDOWS-IIS.md):

```powershell
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\dist\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```
### Acesso ao Console (:9090), Produção `80`/`443` e Binários

- Assistente Inicial (`:9090`): Acesse `http://127.0.0.1:9090/` (ou via túnel SSH `ssh -N -L 9090:127.0.0.1:9090 ops@host`) para criar o primeiro `super_admin` com usuário, senha e OTP 2FA opcional de 6 dígitos (sem token estático na Web). Gerencie contas com `mazetrix user set -config mazetrix.json -user admin -password '...'`.
- Portas públicas `80` / `443`: Mantenha Nginx/Apache/IIS na `80`/`443` no modo Sidecar (`127.0.0.1:9081`), ou use Gateway com TLS e `-p 80:8080 -p 443:8443`.
- Binários no GitHub Releases: `mazetrix-linux-amd64`, `mazetrix-linux-arm64`, `mazetrix-darwin-arm64`, `mazetrix-windows-amd64.exe` e `SHA256SUMS`.

---

## 5 Pilares Anti-IA

| Pilar | O que bloqueia | Como funciona |
| :--- | :--- | :--- |
| 1. RFC 9421 e Proteção SEO | Bloqueio acidental de Googlebot/Bingbot | Valida assinaturas Ed25519 HTTP (`Signature` / `Signature-Input`) e rDNS/ASN oficial. |
| 2. Labirinto IA e Tarpit HTTP | Scrapers LLM (`Bytespider`, `CCBot`) | Injeta links ocultos compatíveis com CSP para prender crawlers em um corpus Markov leve. |
| 3. JA4 + Assinaturas Agênticas + 8 CMS | `Artex`, `Strix`, `PentAGI` | Detecta divergência `JA4`/UA, OAST, IMDS SSRF e inclui `wordpress`, `joomla`, `drupal`, `ghost`, `strapi`, `laravel`, `nextjs-spa` e `generic`. |
| 4. Web-Worker PoW e Honeycreds | Varreduras em `/.env`, `/.git/config`, `/backup.sql` | Navegadores reais nunca esperam; tokens derivados via HMAC disparam alerta ao serem reutilizados. |
| 5. SSH Slow-Banner Tarpit | Força bruta na porta 22 | Mantém conexões SSH presas e contabiliza horas retidas no console `:9090`. |

## Demonstração guiada

Fluxo passo a passo: passagem em `0,06–0,17 ms p50` &rarr; `curl /.env` emitindo honeycreds AES-128 / CRC32 válidos em formato &rarr; labirinto Markov &rarr; console forense `:9090`.

<details>
<summary><strong>Assistir à demo de 27 s (ritmo calmo &mdash; clique para expandir)</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## Modos de implantação

- **Sidecar (`mode: sidecar`)**: Integra-se ao Nginx, Apache, IIS, Envoy, HAProxy ou Traefik com `mazetrix attach` e Fail-Open `<= 10 ms`.
- **Gateway (`mode: gateway`)**: Proxy reverso TLS 1.2+/HTTP/2 com captura `JA4` e recarga sem queda via `SIGHUP`.

## Autor e apoio voluntário

O Mazetrix é software livre sob licença GNU AGPL-3.0 mantido por PhuongNA (`@misecx`), sem chaves de licença ou recursos bloqueados. Apoios pessoais voluntários via [GitHub Sponsors](https://github.com/sponsors/misecx) ou [mazetrix.pages.dev/#donate](https://mazetrix.pages.dev/#donate) ajudam na manutenção contínua.

## Contribuir

Veja [CONTRIBUTING.md](../../CONTRIBUTING.md) e [SECURITY.md](../../SECURITY.md).
