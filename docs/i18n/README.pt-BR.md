<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>Plataforma auto-hospedada de <strong>Defesa Cibernética Ativa e Labirinto Anti-IA</strong> em Go puro sem dependências externas: detecta ataques e agentes autônomos de IA em microssegundos, elimina oráculos gratuitos <code>HTTP 403</code>, torna a exploração nem fácil nem barata e conduz intrusos a um labirinto corporativo virtual de 16 serviços e 66.304 hosts (sidecar p50 <code>0,04–0,17 ms</code>, Fail-Open &lt; 10 ms, binário estático ~12 MB para Linux, macOS, Windows/IIS e Docker).</p>
  <p><a href="https://mazetrix.pages.dev">Site</a> | <a href="#início-rápido-e-ciclo-de-vida-completo">Início Rápido</a> | <a href="#demonstração-guiada">Demo</a> | <a href="../OPERATIONS-GUIDE.md">Guia de Operações (Todos os SOs)</a> | <a href="../WINDOWS-IIS.md">Windows IIS</a> | <a href="#autor-e-apoio-voluntário">Apoiar</a></p>
  <p><a href="./README.ar.md">Arabic (العربية)</a> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <a href="./README.fr.md">Français</a> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <strong>Português</strong> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#5-pilares-anti-ia) [![Sidecar p50](https://img.shields.io/badge/Sidecar%20p50-0.05%E2%80%930.17%20ms-informational?style=flat-square)](#benchmarks-de-desempenho-verificados) [![Zero-Tell](https://img.shields.io/badge/Zero--Tell-42%2F42%20checks-success?style=flat-square)](#início-rápido-e-ciclo-de-vida-completo) [![Suspect Audit](https://img.shields.io/badge/Suspect%20Audit-24%2F24-success?style=flat-square)](#início-rápido-e-ciclo-de-vida-completo) [![Agentic Defense](https://img.shields.io/badge/Pentest%20Agents-CyberStrike%20%7C%20Decepticon%20%7C%20HexStrike%20%7C%20Cairn%20%7C%20XBOW%20%7C%20Strix%20%7C%20Artex-critical?style=flat-square)](#5-pilares-anti-ia)

Agentes autônomos de pentest/red-team com IA (`CyberStrike`, `Decepticon`, `HexStrike`, `Cairn`, `XBOW`, `Strix`, `Artex`, `PentAGI`, `Schemathesis`) e ferramentas de falsificação TLS (`curl_cffi`, `tls-client`, `undici`) reduziram quase a zero o custo de reconhecimento e exploração automatizados. Pior: responder com um bloqueio passivo `HTTP 403` / `429` funciona como um **oráculo binário gratuito** que ensina imediatamente à IA onde estão suas regras para mutar payloads em milissegundos.

O **Mazetrix** inverte essa assimetria trocando o bloqueio passivo pela **Defesa Ativa**: buscadores verificados, redes CGNAT e visitantes reais passam direto à origem em `0,04–0,17 ms` p50 no Sidecar (`14,0 µs` no `Inspect` em processo a `575.988 rps`, `189 B/op`, `0,00%` FPR, Fail-Open `<= 10 ms`), enquanto o reconhecimento hostil e os agentes de IA são detectados no primeiro toque e conduzidos silenciosamente a um **Labirinto Corporativo Virtual de 16 Serviços e `66.304` Hosts** (`/_gw/*` Zero-DNS + Wildcard `*.domain`). Com `42/42` verificações zero-tell (`selftest -tells`), `24/24` auditorias estatísticas (`selftest -suspect`, mediana `3–4 µs`), **escrita causal com estado (`4 MiB`) e filtragem PII `[MARK:<8hex>]`** e **8 cadeias de desafios Shamir `GF(256)` e Turing `< 5 µs`**, o Mazetrix torna ataques automatizados **nem fáceis nem baratos** — drenando o orçamento de tokens do invasor e reproduzindo cada passo no Console `:9090` em Linux, macOS, Windows/IIS e Docker sem sacrificar o SEO.

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-labyrinth-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-labyrinth-light.jpg" />
    <img alt="Mazetrix Zero-FPR Fast Path and Polymorphic Deception Labyrinth Architecture" src="../../assets/mazetrix-labyrinth-light.jpg" width="920" />
  </picture>
  <p><sub><strong>Via Rápida Zero-FPR e Labirinto de Engodo Polimórfico:</strong> Navegadores reais, redes CGNAT e bots RFC 9421 chegam direto à origem em <code>0,04–0,17 ms</code> (Fail-Open <code>&lt;= 10 ms</code>, <code>0,00%</code> falsos positivos), enquanto agentes de pentest de IA e enxames de proxies ficam retidos no labirinto polimórfico (<code>0</code> acessos ao BD real) e rastreados passo a passo no Console <code>:9090</code>.</sub></p>
</div>

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console Overview" src="../../assets/screenshots/console-overview-light.png" width="920" />
  </picture>
</div>

| Forense de Sessões IA &amp; Dreno de Tokens | Conectores de Servidores Web &amp; Proxies |
| :---: | :---: |
| ![Mazetrix CE Forensics Drawer](../../assets/screenshots/console-forensics-dark.png) | ![Mazetrix CE Web Connectors](../../assets/screenshots/console-iis-connectors-light.png) |
| **AI Prompt Shield &amp; Simulação Dry-Run** | **Telemetria do Cluster em Tema Escuro** |
| ![Mazetrix CE Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Mazetrix CE Dark Overview](../../assets/screenshots/console-overview-dark.png) |

---

## Início rápido e ciclo de vida completo

Manuais completos de operação para todas as plataformas suportadas: [Guia de Operações Ponta a Ponta (Linux, macOS, Windows, Docker, Proxies)](../OPERATIONS-GUIDE.md) e [Guia Windows Server &amp; IIS 10+](../WINDOWS-IIS.md).

### Opção 1: Docker Compose (Linux / macOS / Windows)

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

- Origem protegida: `http://127.0.0.1:8080` (mapeie `-p 80:8080 -p 443:8443` para TLS público)
- Command Console (`127.0.0.1` loopback): `http://127.0.0.1:9090`
- Teste uma sondagem de credenciais sem expor nenhum segredo real: `curl -i http://127.0.0.1:8080/.env`

### Opção 2: Pacotes nativos Linux (`.deb`, `.rpm`, `.apk`) &amp; binários estáticos pré-compilados

Cada lançamento no GitHub Releases inclui pacotes endurecidos e otimizados com PGO (`LimitNOFILE=1048576`, ajuste sysctl `99-mazetrix.conf`, usuário sem privilégios `mazetrix`, hooks para UFW/Firewalld/SELinux/OpenRC):

```bash
# Debian / Ubuntu (.deb — amd64 ou arm64)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_amd64.deb
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo dpkg -i mazetrix_1.8.1_linux_amd64.deb

# RHEL 9 / Rocky 9 / AlmaLinux 9 / Oracle Linux 9 / CentOS Stream 9 (.el9.rpm, GOAMD64=v2)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el9.x86_64.rpm

# RHEL 8 / Rocky 8 / AlmaLinux 8 / Oracle Linux 8 / CentOS 7-8 (.el8.rpm, GOAMD64=v1)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el8.x86_64.rpm

# Alpine Linux (.apk — x86_64 ou aarch64, inclui /etc/init.d/mazetrix)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_x86_64.apk
sudo apk add --allow-untrusted mazetrix_1.8.1_linux_x86_64.apk
```

Ou instale diretamente o binário estático autônomo (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`):

```bash
# Exemplo: Linux x86_64 (use mazetrix-linux-arm64 ou mazetrix-darwin-arm64 em ARM/Apple Silicon)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-linux-amd64
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo install -m 0755 mazetrix-linux-amd64 /usr/local/bin/mazetrix
mazetrix selftest -tells
mazetrix selftest -suspect
```

### Opção 3: Compilar ou instalar em qualquer ambiente com Go 1.27+

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
```

Verifique a furtividade contra todas as **42** verificações automatizadas anti-indícios de honeypot (`42/42`) a qualquer momento:

```bash
mazetrix selftest -tells
mazetrix selftest -suspect
```

### Opção 4: Add-on nativo para Windows Server &amp; IIS 10+ (PowerShell Administrador)

Não é necessário Visual Studio nem SDK externo: baixe primeiro o binário pré-compilado para Windows; `Install-MazetrixIIS.ps1` compila `MazetrixHttpModule.cs` diretamente com o compilador nativo `.NET Framework 4.x csc.exe` (`/langversion:5`) e define `<httpErrors existingResponse="PassThrough" />`.

```powershell
# 1. Baixar o binário pré-compilado do Windows e validar o SHA-256 (Windows Server 2016–2025)
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-windows-amd64.exe" -OutFile .\mazetrix-windows-amd64.exe
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS" -OutFile .\SHA256SUMS
Get-FileHash .\mazetrix-windows-amd64.exe -Algorithm SHA256

# 2. Instalar o serviço Windows do Mazetrix e provisionar os tokens da máquina
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield

# 3. Compilar o MazetrixHttpModule e acoplá-lo ao IIS com Fail-Open (<= 10 ms)
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```

> **Nota para Windows Server 2012 / 2012 R2 (IIS 8.0/8.5):** O Go 1.27+ exige Windows Server 2016+ para o serviço nativo. Em servidores Windows Server 2012/2012 R2, execute apenas `Install-MazetrixIIS.ps1` apontando `-SidecarUrl` para um Sidecar remoto do Mazetrix em Linux ou Windows Server 2016+. Veja o [Guia Windows Server &amp; IIS 10+](../WINDOWS-IIS.md) para configuração de ARR, rotas seguras ASP.NET e remoção em um comando (`-Uninstall`).

### Login no Console (`:9090`) &amp; atualizações sem indisponibilidade

- Abra `http://127.0.0.1:9090/` na primeira inicialização (ou via túnel SSH: `ssh -N -L 9090:127.0.0.1:9090 ops@host`) para concluir a configuração inicial do `super_admin` (usuário, senha e OTP 2FA opcional de 6 dígitos). Gerencie ou recupere usuários via SSH a qualquer momento com `mazetrix user set -config mazetrix.json -user admin -password '...'`.
- Para tráfego público `80` / `443` em produção, mantenha Nginx/Apache/IIS nas portas `80`/`443` usando o modo Sidecar (`127.0.0.1:9081`) ou execute o Gateway autônomo com certificados TLS e `-p 80:8080 -p 443:8443`.
- Recarregue políticas sem derrubar conexões com `mazetrix check-config` e `systemctl reload mazetrix` (`SIGHUP`), ou siga as etapas de atualização atômica no [Guia de Operações](../OPERATIONS-GUIDE.md).

---

## 5 Pilares Anti-IA

| Pilar | Contra o que protege | Como funciona |
| :--- | :--- | :--- |
| 1. RFC 9421 Web Bot Auth &amp; Proteção de SEO | Bloqueio acidental de Googlebot/Bingbot ou falsificação de User-Agent | Valida assinaturas HTTP Ed25519 (`Signature` / `Signature-Input`) além de verificações rDNS/ASN para buscadores e ACME. |
| 2. Labirinto Polimórfico de IA, Armadilhas A2A/JWKS &amp; Tarpit HTTP | Scrapers de LLM (`Bytespider`, `CCBot`, `GPTBot`) &amp; agentes de reconhecimento A2A/MCP/OIDC | Gramáticas de rotas rotativas por época (`12h`/`6h`), iscas `/.well-known/agent.json` &amp; `jwks.json` com `kid` SIV, `/oauth/userinfo`, sumidouros `/labyrinth/` e concessões de proveniência `X-Cursor-Lease`. |
| 3. Guarda de Impersonação JA4 + Assinaturas Agênticas + 8 Stacks CMS | Agentes autônomos de pentest (`CyberStrike`, `Decepticon`, `HexStrike`, `Cairn`, `XBOW`, `Strix`, `Artex`, `PentAGI`, `Schemathesis`, `curl_cffi`) | Detecta contradições TLS/Fetch-Metadata do `curl_cffi`, SSRF IMDSv2 por DNS rebinding, adulteração JOSE RFC 8259 (`jwk`/`kid`/`x5c`), abuso de profundidade/alias GraphQL fora de rota e inclui 8 perfis de CMS. |
| 4. Web-Worker PoW Adaptativo &amp; Honeycreds Tier-128 | Scanners de credenciais em `/.env`, `/.git/config`, `/backup.sql` | Navegadores reais nunca veem telas intermediárias; clientes suspeitos resolvem PoW SHA-256 em um Web Worker; sondagens em `.env` recebem honeycreds Base62 Tier-128 sem costuras derivadas por HMAC que disparam alertas ao serem reutilizadas. |
| 5. DAG da História do Ataque, Sankey &amp; Tarpit SSH | Reconhecimento em múltiplas etapas, pivôs entre IPs &amp; força bruta na porta 22 | Arena de jornadas de `13,5 MiB` sem ponteiros GC alimentando postura de 4 escudos anti-IA, DAG Swimlane de 6 estágios, fluxo Sankey, radar de 3 anéis, controles táticos em 1 clique e tarpit SSH slow-banner em `:9090`. |

---

## Demonstração guiada

Captura ao vivo passo a passo: passagem pelo Sidecar em `0,05–0,17 ms` &rarr; `curl /.env` emitindo honeycreds AES-128 / CRC32 válidos em formato &rarr; tarpit do labirinto de Markov &rarr; perícia forense no Command Console `:9090`.

<details>
<summary><strong>Assistir à demonstração de 27 s (ritmo calmo &mdash; clique para expandir)</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## Modos de implantação

1. Modelo 1 (Sidecar Complementar, `mode: sidecar`): roda ao lado de Nginx, Apache, IIS, Envoy, HAProxy ou Traefik via `mazetrix attach -stack nginx -target /etc/nginx/conf.d/app.conf`, deriva `internal_prefix` de `MAZETRIX_SECRET` (`MAZETRIX_INTERNAL_PREFIX` em `mazetrix.env`) e opera em Fail-Open abaixo de `10 ms` caso sobrecarregado ou reiniciado.
2. Modelo 2 (Gateway Autônomo, `mode: gateway`): opera como proxy reverso TLS 1.2+ HTTP/2 com captura integrada de ClientHello JA4 (`internal/fingerprint`), suporte a `PROXY protocol v2` e recargas `SIGHUP` sem queda.

Execute as verificações prévias antes de virar o DNS ou o tráfego de produção:

```bash
mazetrix profiles list
mazetrix doctor -config mazetrix.json
```

---

## Comparação com ferramentas relacionadas

| Capacidade | Mazetrix | Anubis | Endlessh | Fail2ban | CrowdSec |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Linguagem &amp; dependências de execução | Go 1.27 (0 externas) | Go | C | Python | Go + SQLite/Hub |
| Guarda RFC 9421 + rDNS para bons robôs | Integrado | Parcial / manual | Não | Não | AppSec / Bouncer |
| Labirinto Polimórfico de IA + Armadilhas A2A/JWKS | Integrado | Não (apenas PoW) | Apenas SSH | Não | Não |
| PoW Adaptativo em Web Worker | Integrado | Sim | Não | Não | Bouncer adicional |
| Detecção de impersonação JA4 &amp; `curl_cffi` | Integrado | Não | Não | Não | Parcial |
| Detecção de agentes autônomos (`XBOW`/`Strix`/`Artex`/`PentAGI`) | Integrado | Não | Não | Regex de logs | Padrões |
| Modo Sidecar Fail-Open abaixo de 10 ms | Integrado | Proxy reverso | Porta dedicada | Leitor de logs | Bouncer |
| Tarpit SSH Slow-Banner | Integrado | Não | Sim | Apenas bloqueio IP | Bloqueio IP |

---

## Benchmarks de desempenho verificados

Medido em Apple M3 Max (ARM64 de 14 núcleos, Go 1.27 com PGO ativado, `profile=balanced`, `enforce=full`, `X-Mazetrix-Connector-Token` habilitado, zero módulos externos Go):

| Carga / Benchmark | Antes (Mutex único + portão com backtracking) | Depois (Store de 64 shards + caminho crítico Zero-Alloc + PGO) | Evolução |
| :--- | :--- | :--- | :--- |
| `BenchmarkGatewayMixedHistogram-14` (em processo) | `8.335–8.545 ns/op` · `89–91 µs` p50 · `450–494 µs` p99 · `117k–120k rps` · `14.546 B/op` (`168 allocs`) | **`1.736 ns/op`** · **`14,0 µs` p50** · **`173 µs` p99** · **`575.988 rps`** · **`188 B/op`** (`2 allocs`) | **4,8× vazão**, **98,7% menos alocações de RAM** |
| `BenchmarkPassThrough` (`/` injeção HTML + gzip) | `72.013 B/op` (`483 allocs`) | **`27.082 B/op`** (`318 allocs`) | **62% menos alocações** |
| Sidecar ao vivo via Unix Socket (`c=1` / `c=16` / `c=64`) | `c=1: 15.440 rps (p50 0,061 ms)` · `c=64: 134.120 rps (p50 0,399 ms, p99 1,854 ms)` | **`c=1: 16.751 rps (p50 0,057 ms)`** · **`c=16: 84.360 rps (p50 0,166 ms)`** · **`c=64: 141.552 rps (p50 0,400 ms, p99 1,447 ms)`** | **+8,5% em 1 conexão**, **-22% cauda p99 em c=64** |
| Sidecar ao vivo via TCP Loopback (`c=1` / `c=16` / `c=64`) | `c=1: 11.535 rps (p50 0,078 ms, p99 0,195 ms)` · `c=64: 105.287 rps (p50 0,463 ms)` | **`c=1: 18.303 rps (p50 0,047 ms, p99 0,128 ms)`** · **`c=16: 71.593 rps (p50 0,194 ms)`** · **`c=64: 113.546 rps (p50 0,434 ms)`** | **+59% em 1 conexão**, **41 µs p50**, **0 jitter** |

**Telemetria &amp; Prometheus `/metrics`:** `:9090/api/summary` e `:9090/metrics` expõem histogramas sem trava de 281 faixas em janela móvel de 60 s para `inspect_latency` e `sidecar_latency` (`p50`/`p95`/`p99`/`max`), `process_cpu_sec` real do SO, séries temporais delta de 5 s e estado ao vivo dos listeners.

**Por que Go 1.27 puro (em vez de reescrever em Rust):** Com `0,014 ms` (`14,0 µs`) de inspeção em processo e `0,047–0,057 ms` de ida e volta no Sidecar via Loopback/Unix Socket, o escalonamento de sockets do kernel supera o custo computacional da linguagem. Manter a biblioteca padrão pura do Go 1.27 preserva zero dependências externas, compilação cruzada em binário único (`linux`/`darwin`/`windows`), Green Tea GC, ajuste automático `GOMAXPROCS`/`GOMEMLIMIT` ciente de contêineres e TLS 1.3 híbrido pós-quântico (`X25519MLKEM768`) sem sobrecarga FFI de CGo.

---

## Segurança &amp; princípio de Kerckhoffs

Todos os caminhos-armadilha (`internal_prefix`), prefixos polimórficos de credenciais (`internal/token`), identificadores JWKS `kid` protegidos por SIV e cabeçalhos HTTP internos do Mazetrix derivam de `HMAC-SHA256(MAZETRIX_SECRET, ...)` em vez de assinaturas estáticas compiladas no código público. Sondagens públicas em `/healthz` retornam apenas `{"status":"ok"}` sem expor nome ou versão do produto.

---

## Autor e apoio voluntário

O Mazetrix é um software livre e de código aberto publicado sob a licença GNU AGPL-3.0 por PhuongNA (`@misecx`). Todos os recursos deste repositório estão disponíveis integralmente sem chaves de licença ou paywalls.

Se o Mazetrix economiza largura de banda ou bloqueia ruído automatizado em seus servidores, o patrocínio pessoal voluntário ajuda a financiar a manutenção e novos perfis abertos de stacks via [GitHub Sponsors](https://github.com/sponsors/misecx) ou [mazetrix.pages.dev/#donate](https://mazetrix.pages.dev/#donate). O apoio é estritamente voluntário e não envolve bloqueio de recursos nem obrigações de suporte.

## Contribuir

Pull Requests para perfis de CMS, conectores leves e verificações de furtividade são bem-vindos. Consulte [CONTRIBUTING.md](../../CONTRIBUTING.md) e [SECURITY.md](../../SECURITY.md).
