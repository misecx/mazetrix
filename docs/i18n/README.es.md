<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>Plataforma autohospedada de <strong>Defensa Cibernética Activa y Laberinto Anti-IA</strong> en Go puro sin dependencias externas: detecta ataques y agentes autónomos de IA en microsegundos, elimina los oráculos gratuitos <code>HTTP 403</code>, hace que atacar no sea ni fácil ni barato y guía a los intrusos hacia un laberinto corporativo virtual de 16 servicios y 66.304 hosts (sidecar p50 <code>0.04–0.17 ms</code>, Fail-Open &lt; 10 ms, binario estático ~12 MB para Linux, macOS, Windows/IIS y Docker).</p>
  <p><a href="https://mazetrix.pages.dev">Sitio Web</a> | <a href="#inicio-rápido-y-ciclo-de-vida-completo">Inicio Rápido</a> | <a href="#demostración-guiada">Demo</a> | <a href="../OPERATIONS-GUIDE.md">Guía de Operaciones (Todos los SO)</a> | <a href="../WINDOWS-IIS.md">Windows IIS</a> | <a href="#autor-y-patrocinio-voluntario">Patrocinar</a></p>
  <p><a href="./README.ar.md">Arabic (العربية)</a> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <strong>Español</strong> &middot; <a href="./README.fr.md">Français</a> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#5-pilares-anti-ia) [![Sidecar p50](https://img.shields.io/badge/Sidecar%20p50-0.05%E2%80%930.17%20ms-informational?style=flat-square)](#benchmarks-de-rendimiento-verificados) [![Zero-Tell](https://img.shields.io/badge/Zero--Tell-42%2F42%20checks-success?style=flat-square)](#inicio-rápido-y-ciclo-de-vida-completo) [![Suspect Audit](https://img.shields.io/badge/Suspect%20Audit-24%2F24-success?style=flat-square)](#inicio-rápido-y-ciclo-de-vida-completo) [![Agentic Defense](https://img.shields.io/badge/Pentest%20Agents-CyberStrike%20%7C%20Decepticon%20%7C%20HexStrike%20%7C%20Cairn%20%7C%20XBOW%20%7C%20Strix%20%7C%20Artex-critical?style=flat-square)](#5-pilares-anti-ia)

Los agentes autónomos de pentesting/red-team con IA (`CyberStrike`, `Decepticon`, `HexStrike`, `Cairn`, `XBOW`, `Strix`, `Artex`, `PentAGI`, `Schemathesis`) y las herramientas de suplantación TLS (`curl_cffi`, `tls-client`, `undici`) han reducido casi a cero el costo del reconocimiento y la explotación automatizada. Peor aún: responder con un bloqueo pasivo `HTTP 403` / `429` actúa como un **oráculo binario gratuito** que enseña al instante a la IA dónde están sus reglas para mutar payloads en milisegundos.

**Mazetrix** invierte esa asimetría pasando del bloqueo pasivo a la **Defensa Activa**: buscadores verificados, oficinas CGNAT y visitantes reales llegan directo al origen en `0.04–0.17 ms` p50 en modo Sidecar (`14.0 µs` en `Inspect` interno a `575,988 rps`, `189 B/op`, `0.00%` FPR, Fail-Open `<= 10 ms`), mientras el reconocimiento hostil y los agentes IA se detectan al primer contacto y son conducidos en silencio a un **Laberinto Corporativo Virtual de 16 Servicios y `66,304` Hosts** (`/_gw/*` Zero-DNS + Wildcard `*.domain`). Respaldado por `42/42` pruebas sin huellas (`selftest -tells`), `24/24` auditorías estadísticas (`selftest -suspect`, mediana `3–4 µs`), **escritura causal con estado (`4 MiB`) y filtrado PII `[MARK:<8hex>]`**, y **8 cadenas de acertijos Shamir `GF(256)` y Turing `< 5 µs`**, Mazetrix logra que los ataques automatizados **ya no sean ni fáciles ni baratos** — agotando el presupuesto de tokens del atacante y reproduciendo cada movimiento en la Consola `:9090` en Linux, macOS, Windows/IIS y Docker sin afectar el SEO.

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-labyrinth-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-labyrinth-light.jpg" />
    <img alt="Mazetrix Zero-FPR Fast Path and Polymorphic Deception Labyrinth Architecture" src="../../assets/mazetrix-labyrinth-light.jpg" width="920" />
  </picture>
  <p><sub><strong>Ruta Rápida Zero-FPR y Laberinto de Engaño Polimórfico:</strong> Navegadores reales, redes CGNAT y bots RFC 9421 llegan directo al origen en <code>0.04–0.17 ms</code> (Fail-Open <code>&lt;= 10 ms</code>, <code>0.00%</code> falsos positivos), mientras los agentes de pentesting IA y enjambres de proxies quedan atrapados en el laberinto polimórfico (<code>0</code> consultas a la BD real) y trazados paso a paso en la Consola <code>:9090</code>.</sub></p>
</div>

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console Overview" src="../../assets/screenshots/console-overview-light.png" width="920" />
  </picture>
</div>

| Análisis Forense de Sesiones IA y Drenaje de Tokens | Conectores para Servidores Web y Proxies |
| :---: | :---: |
| ![Mazetrix CE Forensics Drawer](../../assets/screenshots/console-forensics-dark.png) | ![Mazetrix CE Web Connectors](../../assets/screenshots/console-iis-connectors-light.png) |
| **AI Prompt Shield y Simulación Dry-Run** | **Telemetría del Clúster en Modo Oscuro** |
| ![Mazetrix CE Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Mazetrix CE Dark Overview](../../assets/screenshots/console-overview-dark.png) |

---

## Inicio rápido y ciclo de vida completo

Manuales operativos completos para todas las plataformas soportadas: [Guía de Operaciones de Extremo a Extremo (Linux, macOS, Windows, Docker, Proxies)](../OPERATIONS-GUIDE.md) y [Guía de Windows Server e IIS 10+](../WINDOWS-IIS.md).

### Opción 1: Docker Compose (Linux / macOS / Windows)

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

- Origen protegido: `http://127.0.0.1:8080` (mapee `-p 80:8080 -p 443:8443` para TLS público)
- Consola de Comando (`127.0.0.1` loopback): `http://127.0.0.1:9090`
- Pruebe un sondeo de credenciales sin exponer secretos reales: `curl -i http://127.0.0.1:8080/.env`

### Opción 2: Paquetes nativos de Linux (`.deb`, `.rpm`, `.apk`) y binarios estáticos precompilados

Cada versión en GitHub Releases incluye paquetes endurecidos y optimizados con PGO (`LimitNOFILE=1048576`, ajuste sysctl `99-mazetrix.conf`, usuario sin privilegios `mazetrix`, hooks para UFW/Firewalld/SELinux/OpenRC):

```bash
# Debian / Ubuntu (.deb — amd64 o arm64)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_amd64.deb
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo dpkg -i mazetrix_1.8.1_linux_amd64.deb

# RHEL 9 / Rocky 9 / AlmaLinux 9 / Oracle Linux 9 / CentOS Stream 9 (.el9.rpm, GOAMD64=v2)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el9.x86_64.rpm

# RHEL 8 / Rocky 8 / AlmaLinux 8 / Oracle Linux 8 / CentOS 7-8 (.el8.rpm, GOAMD64=v1)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el8.x86_64.rpm

# Alpine Linux (.apk — x86_64 o aarch64, incluye /etc/init.d/mazetrix)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_x86_64.apk
sudo apk add --allow-untrusted mazetrix_1.8.1_linux_x86_64.apk
```

O instale directamente el binario estático autónomo (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`):

```bash
# Ejemplo: Linux x86_64 (use mazetrix-linux-arm64 o mazetrix-darwin-arm64 en ARM/Apple Silicon)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-linux-amd64
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo install -m 0755 mazetrix-linux-amd64 /usr/local/bin/mazetrix
mazetrix selftest -tells
mazetrix selftest -suspect
```

### Opción 3: Compilar o instalar en cualquier entorno con Go 1.27+

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
```

Verifique el sigilo frente a las **42** comprobaciones automatizadas anti-delación de honeypot (`42/42`) en cualquier momento:

```bash
mazetrix selftest -tells
mazetrix selftest -suspect
```

### Opción 4: Complemento nativo para Windows Server e IIS 10+ (PowerShell Administrador)

No requiere Visual Studio ni SDK externos: descargue primero el binario precompilado para Windows; `Install-MazetrixIIS.ps1` compila `MazetrixHttpModule.cs` directamente con el compilador integrado `.NET Framework 4.x csc.exe` (`/langversion:5`) y configura `<httpErrors existingResponse="PassThrough" />`.

```powershell
# 1. Descargar el binario precompilado de Windows y verificar SHA-256 (Windows Server 2016–2025)
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-windows-amd64.exe" -OutFile .\mazetrix-windows-amd64.exe
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS" -OutFile .\SHA256SUMS
Get-FileHash .\mazetrix-windows-amd64.exe -Algorithm SHA256

# 2. Instalar el servicio de Windows de Mazetrix y aprovisionar tokens de máquina
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield

# 3. Compilar MazetrixHttpModule y conectarlo a IIS con Fail-Open (<= 10 ms)
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```

> **Nota para Windows Server 2012 / 2012 R2 (IIS 8.0/8.5):** Go 1.27+ requiere Windows Server 2016+ para ejecutar el servicio nativo. En servidores Windows Server 2012/2012 R2 ejecute únicamente `Install-MazetrixIIS.ps1` apuntando `-SidecarUrl` a un Sidecar remoto de Mazetrix en Linux o Windows Server 2016+. Consulte la [Guía de Windows Server e IIS 10+](../WINDOWS-IIS.md) para ARR, rutas seguras de ASP.NET y reversión en un comando (`-Uninstall`).

### Acceso a la Consola (`:9090`) y actualizaciones sin caída

- Abra `http://127.0.0.1:9090/` en el primer arranque (o mediante túnel SSH: `ssh -N -L 9090:127.0.0.1:9090 ops@host`) para completar el asistente inicial de `super_admin` (usuario, contraseña y OTP 2FA opcional de 6 dígitos). Puede gestionar o recuperar cuentas por SSH con `mazetrix user set -config mazetrix.json -user admin -password '...'`.
- Para tráfico público `80` / `443` en producción, mantenga Nginx/Apache/IIS en `80`/`443` con el modo Sidecar (`127.0.0.1:9081`) o ejecute el Gateway autónomo con certificados TLS y `-p 80:8080 -p 443:8443`.
- Recargue políticas sin perder conexiones mediante `mazetrix check-config` y `systemctl reload mazetrix` (`SIGHUP`), o siga los pasos de actualización atómica en la [Guía de Operaciones](../OPERATIONS-GUIDE.md).

---

## 5 Pilares Anti-IA

| Pilar | Contra qué protege | Cómo funciona |
| :--- | :--- | :--- |
| 1. RFC 9421 Web Bot Auth y Protección SEO | Bloqueo accidental de Googlebot/Bingbot o suplantación de User-Agent | Verifica firmas HTTP Ed25519 (`Signature` / `Signature-Input`) junto con comprobaciones rDNS/ASN para buscadores y ACME. |
| 2. Laberinto Polimórfico IA, Trampas A2A/JWKS y Tarpit HTTP | Scrapers LLM (`Bytespider`, `CCBot`, `GPTBot`) y agentes de reconocimiento A2A/MCP/OIDC | Gramáticas de rutas rotativas por época (`12h`/`6h`), señuelos `/.well-known/agent.json` y `jwks.json` con `kid` SIV, `/oauth/userinfo`, sumideros `/labyrinth/` y concesiones de procedencia `X-Cursor-Lease`. |
| 3. Guardia de Suplantación JA4 + Firmas Agénticas + 8 Stacks CMS | Agentes autónomos de pentest (`CyberStrike`, `Decepticon`, `HexStrike`, `Cairn`, `XBOW`, `Strix`, `Artex`, `PentAGI`, `Schemathesis`, `curl_cffi`) | Detecta contradicciones TLS/Fetch-Metadata de `curl_cffi`, SSRF IMDSv2 por DNS rebinding, manipulación JOSE RFC 8259 (`jwk`/`kid`/`x5c`), abuso de profundidad/alias GraphQL fuera de ruta e incluye 8 perfiles CMS. |
| 4. Web-Worker PoW Adaptativo y Honeycreds Tier-128 | Escáneres de credenciales sobre `/.env`, `/.git/config`, `/backup.sql` | Los navegadores reales nunca ven pantallas intermedias; los clientes sospechosos resuelven PoW SHA-256 en un Web Worker; los sondeos a `.env` reciben honeycreds Base62 Tier-128 sin costuras derivadas por HMAC que alertan al reutilizarse. |
| 5. DAG de Historia de Ataque, Sankey y Tarpit SSH | Reconocimiento multifase, pivotes entre IPs y fuerza bruta al puerto 22 | Arena de recorridos de `13.5 MiB` sin punteros GC que alimenta la postura de 4 escudos anti-IA, DAG Swimlane de 6 etapas, flujo Sankey, radar de 3 anillos, controles tácticos en 1 clic y tarpit SSH slow-banner en `:9090`. |

---

## Demostración guiada

Captura en vivo paso a paso: paso directo Sidecar en `0.04–0.17 ms` &rarr; `curl /.env` emitiendo honeycreds AES-128 / CRC32 válidos en formato &rarr; tarpit de laberinto Markov &rarr; análisis forense en la Consola `:9090`.

<details>
<summary><strong>Ver demostración guiada de 27 s (ritmo pausado &mdash; clic para desplegar)</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## Modos de despliegue

1. Modelo 1 (Sidecar Complementario, `mode: sidecar`): se ejecuta junto a Nginx, Apache, IIS, Envoy, HAProxy o Traefik mediante `mazetrix attach -stack nginx -target /etc/nginx/conf.d/app.conf`, deriva `internal_prefix` de `MAZETRIX_SECRET` (`MAZETRIX_INTERNAL_PREFIX` en `mazetrix.env`) y entra en Fail-Open en menos de `10 ms` ante sobrecarga o reinicio.
2. Modelo 2 (Gateway Autónomo, `mode: gateway`): opera como proxy inverso TLS 1.2+ HTTP/2 con captura nativa de ClientHello JA4 (`internal/fingerprint`), soporte `PROXY protocol v2` y recargas `SIGHUP` sin cortes.

Ejecute las comprobaciones previas antes de cambiar el DNS o el tráfico productivo:

```bash
mazetrix profiles list
mazetrix doctor -config mazetrix.json
```

---

## Comparación con herramientas relacionadas

| Capacidad | Mazetrix | Anubis | Endlessh | Fail2ban | CrowdSec |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Lenguaje y dependencias en ejecución | Go 1.27 (0 externas) | Go | C | Python | Go + SQLite/Hub |
| Guardia RFC 9421 + rDNS para buscadores | Integrado | Parcial / manual | No | No | AppSec / Bouncer |
| Laberinto Polimórfico IA + Trampas A2A/JWKS | Integrado | No (solo PoW) | Solo SSH | No | No |
| PoW Adaptativo en Web Worker | Integrado | Sí | No | No | Bouncer adicional |
| Detección de suplantación JA4 y `curl_cffi` | Integrado | No | No | No | Parcial |
| Detección de agentes autónomos (`XBOW`/`Strix`/`Artex`/`PentAGI`) | Integrado | No | No | Regex de logs | Patrones |
| Modo Sidecar Fail-Open en menos de 10 ms | Integrado | Proxy inverso | Puerto dedicado | Lector de logs | Bouncer |
| Tarpit SSH Slow-Banner | Integrado | No | Sí | Solo baneo IP | Baneo IP |

---

## Benchmarks de rendimiento verificados

Medido en Apple M3 Max (ARM64 de 14 núcleos, Go 1.27 con PGO habilitado, `profile=balanced`, `enforce=full`, `X-Mazetrix-Connector-Token` activo, cero módulos externos de Go):

| Carga / Benchmark | Antes (Mutex único + puerta con backtracking) | Después (Store de 64 shards + ruta rápida Zero-Alloc + PGO) | Mejora |
| :--- | :--- | :--- | :--- |
| `BenchmarkGatewayMixedHistogram-14` (en proceso) | `8,335–8,545 ns/op` · `89–91 µs` p50 · `450–494 µs` p99 · `117k–120k rps` · `14,546 B/op` (`168 allocs`) | **`1,736 ns/op`** · **`14.0 µs` p50** · **`173 µs` p99** · **`575,988 rps`** · **`188 B/op`** (`2 allocs`) | **4.8× rendimiento**, **98.7% menos presión de RAM** |
| `BenchmarkPassThrough` (`/` inyección HTML + gzip) | `72,013 B/op` (`483 allocs`) | **`27,082 B/op`** (`318 allocs`) | **62% menos asignaciones** |
| Sidecar en vivo por Unix Socket (`c=1` / `c=16` / `c=64`) | `c=1: 15,440 rps (p50 0.061 ms)` · `c=64: 134,120 rps (p50 0.399 ms, p99 1.854 ms)` | **`c=1: 16,751 rps (p50 0.057 ms)`** · **`c=16: 84,360 rps (p50 0.166 ms)`** · **`c=64: 141,552 rps (p50 0.400 ms, p99 1.447 ms)`** | **+8.5% en 1 conexión**, **-22% cola p99 en c=64** |
| Sidecar en vivo por TCP Loopback (`c=1` / `c=16` / `c=64`) | `c=1: 11,535 rps (p50 0.078 ms, p99 0.195 ms)` · `c=64: 105,287 rps (p50 0.463 ms)` | **`c=1: 21,496 rps (p50 0.041 ms, p99 0.128 ms)`** · **`c=16: 76,683 rps (p50 0.194 ms)`** · **`c=64: 113,546 rps (p50 0.434 ms)`** | **+59% en 1 conexión**, **41 µs p50**, **0 jitter** |

**Telemetría y Prometheus `/metrics`:** `:9090/api/summary` y `:9090/metrics` exponen histogramas sin bloqueos de 281 cubetas sobre ventanas móviles de 60 s para `inspect_latency` y `sidecar_latency` (`p50`/`p95`/`p99`/`max`), `process_cpu_sec` real del SO, series temporales delta de 5 s y estado en vivo de los listeners.

**Por qué Go 1.27 puro (frente a reescribir en Rust):** Con `0.014 ms` (`14.0 µs`) de inspección en proceso y `0.047–0.057 ms` de ida y vuelta Sidecar por Loopback/Unix Socket, la planificación de sockets del kernel supera el coste de cómputo del lenguaje. Mantener la biblioteca estándar pura de Go 1.27 conserva cero dependencias externas, compilación cruzada en un único binario (`linux`/`darwin`/`windows`), Green Tea GC, ajuste automático `GOMAXPROCS`/`GOMEMLIMIT` para contenedores y TLS 1.3 híbrido poscuántico (`X25519MLKEM768`) sin sobrecarga FFI de CGo.

---

## Seguridad y diseño de Kerckhoffs

Todas las rutas trampa (`internal_prefix`), prefijos polimórficos de credenciales (`internal/token`), identificadores JWKS `kid` protegidos con SIV y cabeceras HTTP internas en Mazetrix se derivan mediante `HMAC-SHA256(MAZETRIX_SECRET, ...)` en lugar de firmas estáticas compiladas en el código público. Las sondas públicas `/healthz` devuelven `{"status":"ok"}` sin cadenas de producto ni versión.

---

## Autor y patrocinio voluntario

Mazetrix es software libre y de código abierto publicado bajo GNU AGPL-3.0 por PhuongNA (`@misecx`). Todas las funciones de este repositorio están disponibles sin claves de licencia ni muros de pago.

Si Mazetrix ahorra ancho de banda o detiene ruido automatizado en sus servidores, el patrocinio personal voluntario ayuda a financiar el mantenimiento y nuevos perfiles de stacks abiertos a través de [GitHub Sponsors](https://github.com/sponsors/misecx) o [mazetrix.pages.dev/#donate](https://mazetrix.pages.dev/#donate). El patrocinio es estrictamente voluntario y no conlleva bloqueo de funciones ni obligaciones de soporte.

## Contribuir

Se aceptan Pull Requests para perfiles de stacks CMS, conectores ligeros y comprobaciones de sigilo. Consulte [CONTRIBUTING.md](../../CONTRIBUTING.md) y [SECURITY.md](../../SECURITY.md).
