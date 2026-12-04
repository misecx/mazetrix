<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>Proxy de engaño cibernético en Go sin dependencias externas, autenticación RFC 9421, laberinto para IA y escudo Web-Worker PoW (sidecar <code>0.06-0.17 ms p50</code>, Fail-Open &lt;= 10 ms).</p>
  <p><a href="https://mazetrix.pages.dev">Sitio Web</a> | <a href="#inicio-rápido-en-30-segundos">Inicio Rápido</a> | <a href="#autor-y-patrocinio-voluntario">Patrocinar</a></p>
  <p><a href="./README.ar.md">Arabic (العربية)</a> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <strong>Español</strong> &middot; <a href="./README.fr.md">Français</a> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#5-pilares-anti-ia)

Los rastreadores de IA y agentes autónomos de pentesting (`Artex`, `Strix`, `PentAGI`) ignoran `robots.txt` y rotan proxies continuamente. Bloquear con `403` de forma indiscriminada afecta el SEO o empuja al atacante a cambiar de IP.

Mazetrix deja pasar en `0.06-0.17 ms p50` a usuarios reales y buscadores verificados, mientras desvía bots no autorizados hacia un laberinto de texto Markov infinito, tarpits de goteo y credenciales trampa polimórficas.


<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console" src="../../assets/screenshots/console-overview-light.png" width="900" />
  </picture>
</div>

| Análisis Forense IA y Consumo de Tokens | Conectores Windows Server e IIS 10+ |
| :---: | :---: |
| ![Forensics](../../assets/screenshots/console-forensics-dark.png) | ![Windows IIS](../../assets/screenshots/console-iis-connectors-light.png) |
| **AI Prompt Shield y Dry-Run de Políticas** | **Vista General en Modo Oscuro** |
| ![Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Console Dark](../../assets/screenshots/console-overview-dark.png) |

---

## Inicio rápido en 30 segundos

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

- Aplicación protegida: `http://127.0.0.1:8080`
- Consola local (`127.0.0.1`): `http://127.0.0.1:9090`
- Probar trampa `/.env`: `curl -i http://127.0.0.1:8080/.env`

O compilar con Go 1.24+:

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
mazetrix selftest -tells
```


### Windows IIS, Acceso a Consola (:9090) y Actualización

Guías completas de operación: [Guía de Operaciones](../OPERATIONS-GUIDE.md) y [Guía Windows Server e IIS 10+](../WINDOWS-IIS.md):

```powershell
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\dist\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```
### Acceso a la Consola (:9090), Producción `80`/`443` y Binarios

- Asistente Inicial (`:9090`): Abra `http://127.0.0.1:9090/` (o vía túnel SSH `ssh -N -L 9090:127.0.0.1:9090 ops@host`) para crear el primer `super_admin` con usuario, contraseña y OTP 2FA de 6 dígitos opcional (sin token web estático). Gestione o recupere cuentas con `mazetrix user set -config mazetrix.json -user admin -password '...'`.
- Tráfico público `80` / `443`: Mantenga Nginx/Apache/IIS en `80`/`443` con modo Sidecar (`127.0.0.1:9081`), o use Gateway independiente con TLS y `-p 80:8080 -p 443:8443`.
- Binarios precompilados en GitHub Releases: `mazetrix-linux-amd64`, `mazetrix-linux-arm64`, `mazetrix-darwin-arm64`, `mazetrix-windows-amd64.exe` y `SHA256SUMS`.

---

## 5 Pilares Anti-IA

| Pilar | Qué detiene | Cómo funciona |
| :--- | :--- | :--- |
| 1. RFC 9421 y Protección SEO | Bloqueo accidental de Googlebot/Bingbot | Verifica firmas Ed25519 HTTP (`Signature` / `Signature-Input`) y rDNS/ASN de buscadores. |
| 2. Laberinto IA y Tarpit HTTP | Scrapers LLM (`Bytespider`, `CCBot`) | Inyecta enlaces ocultos compatibles con CSP y encierra bots en un corpus Markov con goteo lento. |
| 3. JA4 + Detección Agéntica + 8 CMS | Agentes `Artex`, `Strix`, `PentAGI` | Detecta discrepancias `JA4`, callbacks OAST, SSRF IMDS e incluye `wordpress`, `joomla`, `drupal`, `ghost`, `strapi`, `laravel`, `nextjs-spa` y `generic`. |
| 4. Web-Worker PoW y Honeycreds | Sondeos a `/.env`, `/.git/config`, `/backup.sql` | Los navegadores legítimos no ven esperas; las credenciales derivadas por HMAC alertan en cualquier reutilización. |
| 5. SSH Slow-Banner Tarpit | Fuerza bruta al puerto 22 | Retiene conexiones SSH sin consumir CPU y registra horas retenidas en `:9090`. |

## Demo paso a paso

Flujo en vivo: paso directo en `0.06-0.17 ms p50` &rarr; `curl /.env` con honeycreds AES-128 / CRC32 válidos en formato &rarr; laberinto Markov &rarr; consola forense `:9090`.

<details>
<summary><strong>Ver demo guiada de 27 s (ritmo pausado &mdash; clic para desplegar)</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## Modos de despliegue

- **Sidecar (`mode: sidecar`)**: Se conecta junto a Nginx, Apache, IIS, Envoy, HAProxy o Traefik con `mazetrix attach` y Fail-Open en `<= 10 ms`.
- **Gateway (`mode: gateway`)**: Proxy inverso TLS 1.2+/HTTP/2 con captura de `JA4` y recarga sin cortes mediante `SIGHUP`.

## Autor y patrocinio voluntario

Mazetrix es software libre bajo licencia GNU AGPL-3.0 creado por PhuongNA (`@misecx`), sin claves de licencia ni funciones bloqueadas. Las contribuciones personales voluntarias ayudan a mantener el proyecto mediante [GitHub Sponsors](https://github.com/sponsors/misecx) o [mazetrix.pages.dev/#donate](https://mazetrix.pages.dev/#donate).

## Contribuciones y seguridad

Consulta [CONTRIBUTING.md](../../CONTRIBUTING.md) y [SECURITY.md](../../SECURITY.md).
