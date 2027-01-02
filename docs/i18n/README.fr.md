<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>Plateforme auto-hébergée de <strong>Défense Cyber Active et Labyrinthe Anti-IA</strong> en Go pur sans dépendance externe : détecte attaques et agents IA autonomes en microsecondes, supprime les oracles gratuits <code>HTTP 403</code>, rend l'attaque ni facile ni bon marché et guide les intrus dans un labyrinthe d'entreprise virtuel de 16 services et 66 304 hôtes (sidecar p50 <code>0,04–0,17 ms</code>, Fail-Open &lt; 10 ms, binaire statique ~12 Mo pour Linux, macOS, Windows/IIS et Docker).</p>
  <p><a href="https://mazetrix.pages.dev">Site Web</a> | <a href="#démarrage-rapide-et-cycle-de-vie-complet">Démarrage rapide</a> | <a href="#démonstration-pas-à-pas">Démo</a> | <a href="../OPERATIONS-GUIDE.md">Guide d'Exploitation (Tous OS)</a> | <a href="../WINDOWS-IIS.md">Windows IIS</a> | <a href="#auteur-et-soutien-volontaire">Soutenir</a></p>
  <p><a href="./README.ar.md">Arabic (العربية)</a> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <strong>Français</strong> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#5-piliers-anti-ia) [![Sidecar p50](https://img.shields.io/badge/Sidecar%20p50-0.05%E2%80%930.17%20ms-informational?style=flat-square)](#benchmarks-de-performance-vérifiés) [![Zero-Tell](https://img.shields.io/badge/Zero--Tell-42%2F42%20checks-success?style=flat-square)](#démarrage-rapide-et-cycle-de-vie-complet) [![Suspect Audit](https://img.shields.io/badge/Suspect%20Audit-24%2F24-success?style=flat-square)](#démarrage-rapide-et-cycle-de-vie-complet) [![Agentic Defense](https://img.shields.io/badge/Pentest%20Agents-CyberStrike%20%7C%20Decepticon%20%7C%20HexStrike%20%7C%20Cairn%20%7C%20XBOW%20%7C%20Strix%20%7C%20Artex-critical?style=flat-square)](#5-piliers-anti-ia)

Les agents autonomes de pentest IA (`CyberStrike`, `Decepticon`, `HexStrike`, `Cairn`, `XBOW`, `Strix`, `Artex`, `PentAGI`, `Schemathesis`) et les outils d'usurpation TLS (`curl_cffi`, `tls-client`, `undici`) ont réduit presque à zéro le coût de la reconnaissance et de l'exploitation automatisées. Pire encore, renvoyer un blocage passif `HTTP 403` / `429` agit comme un **oracle binaire gratuit** qui indique immédiatement à l'IA où se trouvent vos règles afin qu'elle mute sa charge utile en quelques millisecondes.

**Mazetrix** inverse cette asymétrie en passant du blocage passif à la **Défense Active** : les moteurs de recherche vérifiés, réseaux CGNAT et visiteurs légitimes atteignent directement votre origine en `0,04–0,17 ms` de latence médiane Sidecar (`14,0 µs` en processus à `575 988 rps`, `189 B/op`, `0,00 %` faux positifs, Fail-Open `<= 10 ms`), tandis que les sondes hostiles et agents IA sont détectés dès le premier contact et guidés silencieusement dans un **Labyrinthe d'Entreprise Virtuel de 16 Services et `66 304` Hôtes** (`/_gw/*` Zero-DNS + Wildcard `*.domain`). Appuyé par `42/42` contrôles zéro-indice (`selftest -tells`), `24/24` audits statistiques (`selftest -suspect`, médiane `3–4 µs`), **une écriture causale à état (`4 MiB`) avec filtrage PII `[MARK:<8hex>]`** et **8 chaînes d'énigmes Shamir `GF(256)` & Turing `< 5 µs`**, Mazetrix rend les attaques automatisées **ni faciles ni bon marché** — brûlant le budget de jetons de l'attaquant et rejouant chaque étape sur la Console `:9090` sous Linux, macOS, Windows/IIS et Docker sans pénaliser le SEO.

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-labyrinth-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-labyrinth-light.jpg" />
    <img alt="Mazetrix Zero-FPR Fast Path and Polymorphic Deception Labyrinth Architecture" src="../../assets/mazetrix-labyrinth-light.jpg" width="920" />
  </picture>
  <p><sub><strong>Voie Rapide Zero-FPR &amp; Labyrinthe de Déception Polymorphe :</strong> Les navigateurs réels, réseaux CGNAT et bots RFC 9421 atteignent directement l'origine en <code>0,04–0,17 ms</code> (Fail-Open <code>&lt;= 10 ms</code>, <code>0,00 %</code> faux positifs), tandis que les agents de pentest IA et essaims de proxys sont piégés dans le labyrinthe polymorphe (<code>0</code> requête sur la BD réelle) et tracés étape par étape sur la Console <code>:9090</code>.</sub></p>
</div>

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console Overview" src="../../assets/screenshots/console-overview-light.png" width="920" />
  </picture>
</div>

| Analyse Forensique IA &amp; Épuisement de Jetons | Connecteurs Serveurs Web &amp; Proxys |
| :---: | :---: |
| ![Mazetrix CE Forensics Drawer](../../assets/screenshots/console-forensics-dark.png) | ![Mazetrix CE Web Connectors](../../assets/screenshots/console-iis-connectors-light.png) |
| **AI Prompt Shield &amp; Simulation Dry-Run** | **Télémétrie Cluster en Thème Sombre** |
| ![Mazetrix CE Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Mazetrix CE Dark Overview](../../assets/screenshots/console-overview-dark.png) |

---

## Démarrage rapide et cycle de vie complet

Guides d'exploitation complets pour toutes les plateformes prises en charge : [Guide d'Exploitation de Bout en Bout (Linux, macOS, Windows, Docker, Proxys)](../OPERATIONS-GUIDE.md) et [Guide Windows Server &amp; IIS 10+](../WINDOWS-IIS.md).

### Option 1 : Docker Compose (Linux / macOS / Windows)

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

- Origine protégée : `http://127.0.0.1:8080` (mapper `-p 80:8080 -p 443:8443` pour le TLS public)
- Console de Commande (loopback `127.0.0.1`) : `http://127.0.0.1:9090`
- Tester une sonde d'identifiants sans exposer aucun secret réel : `curl -i http://127.0.0.1:8080/.env`

### Option 2 : Paquets Linux natifs (`.deb`, `.rpm`, `.apk`) &amp; binaires statiques précompilés

Chaque publication GitHub Release fournit des paquets durcis et optimisés par PGO (`LimitNOFILE=1048576`, réglage sysctl `99-mazetrix.conf`, utilisateur non-root `mazetrix`, hooks UFW/Firewalld/SELinux/OpenRC) :

```bash
# Debian / Ubuntu (.deb — amd64 ou arm64)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_amd64.deb
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo dpkg -i mazetrix_1.8.1_linux_amd64.deb

# RHEL 9 / Rocky 9 / AlmaLinux 9 / Oracle Linux 9 / CentOS Stream 9 (.el9.rpm, GOAMD64=v2)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el9.x86_64.rpm

# RHEL 8 / Rocky 8 / AlmaLinux 8 / Oracle Linux 8 / CentOS 7-8 (.el8.rpm, GOAMD64=v1)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el8.x86_64.rpm

# Alpine Linux (.apk — x86_64 ou aarch64, inclut /etc/init.d/mazetrix)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_x86_64.apk
sudo apk add --allow-untrusted mazetrix_1.8.1_linux_x86_64.apk
```

Ou installez directement le binaire statique autonome (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`) :

```bash
# Exemple : Linux x86_64 (utilisez mazetrix-linux-arm64 ou mazetrix-darwin-arm64 sur ARM/Apple Silicon)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-linux-amd64
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo install -m 0755 mazetrix-linux-amd64 /usr/local/bin/mazetrix
mazetrix selftest -tells
mazetrix selftest -suspect
```

### Option 3 : Compiler ou installer partout avec Go 1.27+

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
```

Vérifiez la furtivité à tout moment face aux **42** contrôles automatisés d'indices de honeypot (`42/42`) :

```bash
mazetrix selftest -tells
mazetrix selftest -suspect
```

### Option 4 : Module natif Windows Server &amp; IIS 10+ (PowerShell Administrateur)

Aucun Visual Studio ni SDK externe n'est requis : téléchargez d'abord le binaire Windows précompilé ; `Install-MazetrixIIS.ps1` compile `MazetrixHttpModule.cs` directement avec le compilateur intégré `.NET Framework 4.x csc.exe` (`/langversion:5`) et configure `<httpErrors existingResponse="PassThrough" />`.

```powershell
# 1. Télécharger le binaire Windows précompilé et vérifier le SHA-256 (Windows Server 2016–2025)
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-windows-amd64.exe" -OutFile .\mazetrix-windows-amd64.exe
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS" -OutFile .\SHA256SUMS
Get-FileHash .\mazetrix-windows-amd64.exe -Algorithm SHA256

# 2. Installer le service Windows Mazetrix et générer les jetons machine
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield

# 3. Compiler MazetrixHttpModule et l'attacher proprement à IIS (Fail-Open <= 10 ms)
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```

> **Note pour Windows Server 2012 / 2012 R2 (IIS 8.0/8.5) :** Go 1.27+ requiert Windows Server 2016+ pour le service natif. Sur Windows Server 2012/2012 R2, exécutez uniquement `Install-MazetrixIIS.ps1` en pointant `-SidecarUrl` vers un Sidecar Mazetrix distant sous Linux ou Windows Server 2016+. Consultez le [Guide Windows Server &amp; IIS 10+](../WINDOWS-IIS.md) pour ARR, les routes sûres ASP.NET et la désinstallation en une commande (`-Uninstall`).

### Connexion à la Console (`:9090`) &amp; mises à jour sans coupure

- Ouvrez `http://127.0.0.1:9090/` au premier démarrage (ou via tunnel SSH : `ssh -N -L 9090:127.0.0.1:9090 ops@host`) pour finaliser la configuration initiale du `super_admin` (identifiant, mot de passe et OTP 2FA à 6 chiffres optionnel). Gérez ou réinitialisez les comptes par SSH via `mazetrix user set -config mazetrix.json -user admin -password '...'`.
- Pour le trafic public `80` / `443` en production, conservez Nginx/Apache/IIS sur `80`/`443` en mode Sidecar (`127.0.0.1:9081`) ou exécutez la passerelle autonome avec certificats TLS et `-p 80:8080 -p 443:8443`.
- Rechargez les politiques sans perte de connexion avec `mazetrix check-config` et `systemctl reload mazetrix` (`SIGHUP`), ou suivez la procédure de mise à niveau atomique du [Guide d'Exploitation](../OPERATIONS-GUIDE.md).

---

## 5 Piliers Anti-IA

| Pilier | Menaces ciblées | Fonctionnement |
| :--- | :--- | :--- |
| 1. RFC 9421 Web Bot Auth &amp; Protection SEO | Faux positifs sur Googlebot/Bingbot ou usurpation d'User-Agent | Vérifie les signatures HTTP Ed25519 (`Signature` / `Signature-Input`) ainsi que le rDNS/ASN des moteurs de recherche et d'ACME. |
| 2. Labyrinthe IA Polymorphe, Pièges A2A/JWKS &amp; Tarpit HTTP | Scrapers LLM (`Bytespider`, `CCBot`, `GPTBot`) &amp; agents de reconnaissance A2A/MCP/OIDC | Grammaires de routes rotatives par époque (`12h`/`6h`), leurres `/.well-known/agent.json` &amp; `jwks.json` à `kid` SIV, `/oauth/userinfo`, puits `/labyrinth/` et baux de provenance `X-Cursor-Lease`. |
| 3. Garde Impersonator JA4 + Signatures Agentiques + 8 Stacks CMS | Agents autonomes de pentest (`CyberStrike`, `Decepticon`, `HexStrike`, `Cairn`, `XBOW`, `Strix`, `Artex`, `PentAGI`, `Schemathesis`, `curl_cffi`) | Détecte les contradictions TLS/Fetch-Metadata de `curl_cffi`, les SSRF IMDSv2 par DNS rebinding, les altérations JOSE RFC 8259 (`jwk`/`kid`/`x5c`), les abus GraphQL hors-chemin (profondeur/alias) et fournit 8 profils CMS. |
| 4. PoW Web-Worker Adaptatif &amp; Honeycreds Tier-128 | Scanners d'identifiants ciblant `/.env`, `/.git/config`, `/backup.sql` | Les vrais navigateurs ne voient jamais d'interstitiel ; les clients suspects résolvent un PoW SHA-256 dans un Web Worker ; les sondes `.env` reçoivent des honeycreds Base62 Tier-128 sans couture dérivés par HMAC qui alertent dès leur réutilisation. |
| 5. DAG d'Histoire d'Attaque, Sankey &amp; Tarpit SSH | Reconnaissance multi-étapes, pivots inter-IP &amp; force brute sur le port 22 | Arène de parcours de `13,5 Mio` sans pointeurs GC alimentant la posture à 4 boucliers anti-IA, le DAG Swimlane en 6 étapes, le flux Sankey, le radar à 3 anneaux, les contrôles tactiques en 1 clic et le tarpit SSH slow-banner sur `:9090`. |

---

## Démonstration pas à pas

Capture en direct étape par étape : transit Sidecar en `0,05–0,17 ms` &rarr; `curl /.env` délivrant des honeycreds AES-128 / CRC32 au format valide &rarr; tarpit du labyrinthe de Markov &rarr; analyse forensique dans la Console `:9090`.

<details>
<summary><strong>Voir la démonstration de 27 s (rythme posé &mdash; cliquer pour développer)</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## Modes de déploiement

1. Modèle 1 (Sidecar Complémentaire, `mode: sidecar`) : s'exécute aux côtés de Nginx, Apache, IIS, Envoy, HAProxy ou Traefik via `mazetrix attach -stack nginx -target /etc/nginx/conf.d/app.conf`, dérive `internal_prefix` depuis `MAZETRIX_SECRET` (`MAZETRIX_INTERNAL_PREFIX` dans `mazetrix.env`) et bascule en Fail-Open en moins de `10 ms` en cas de surcharge ou de redémarrage.
2. Modèle 2 (Passerelle Autonome, `mode: gateway`) : fonctionne comme reverse proxy TLS 1.2+ HTTP/2 avec capture native du ClientHello JA4 (`internal/fingerprint`), prise en charge `PROXY protocol v2` et rechargements `SIGHUP` sans coupure.

Exécutez les vérifications préalables avant de basculer le DNS ou le trafic de production :

```bash
mazetrix profiles list
mazetrix doctor -config mazetrix.json
```

---

## Comparaison avec les outils connexes

| Capacité | Mazetrix | Anubis | Endlessh | Fail2ban | CrowdSec |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Langage &amp; dépendances d'exécution | Go 1.27 (0 externe) | Go | C | Python | Go + SQLite/Hub |
| Garde RFC 9421 + rDNS des bons robots | Intégré | Partiel / manuel | Non | Non | AppSec / Bouncer |
| Labyrinthe IA Polymorphe + Pièges A2A/JWKS | Intégré | Non (PoW seul) | SSH seul | Non | Non |
| PoW Adaptatif par Web Worker | Intégré | Oui | Non | Non | Bouncer additionnel |
| Détection d'usurpation JA4 &amp; `curl_cffi` | Intégré | Non | Non | Non | Partiel |
| Détection d'agents autonomes (`XBOW`/`Strix`/`Artex`/`PentAGI`) | Intégré | Non | Non | Regex de journaux | Motifs |
| Mode Sidecar Fail-Open inférieur à 10 ms | Intégré | Reverse proxy | Port dédié | Lecteur de logs | Bouncer |
| Tarpit SSH Slow-Banner | Intégré | Non | Oui | Bannissement IP | Bannissement IP |

---

## Benchmarks de performance vérifiés

Mesuré sur Apple M3 Max (ARM64 14 cœurs, Go 1.27 avec PGO activé, `profile=balanced`, `enforce=full`, `X-Mazetrix-Connector-Token` activé, zéro module Go externe) :

| Charge / Benchmark | Avant (Mutex unique + filtre avec backtracking) | Après (Store 64 shards + chemin critique Zero-Alloc + PGO) | Gain |
| :--- | :--- | :--- | :--- |
| `BenchmarkGatewayMixedHistogram-14` (en processus) | `8 335–8 545 ns/op` · `89–91 µs` p50 · `450–494 µs` p99 · `117k–120k rps` · `14 546 B/op` (`168 allocs`) | **`1 736 ns/op`** · **`14,0 µs` p50** · **`173 µs` p99** · **`575 988 rps`** · **`188 B/op`** (`2 allocs`) | **Débit ×4,8**, **-98,7 % d'allocations RAM** |
| `BenchmarkPassThrough` (`/` injection HTML + gzip) | `72 013 B/op` (`483 allocs`) | **`27 082 B/op`** (`318 allocs`) | **-62 % d'allocations** |
| Sidecar en direct sur Socket Unix (`c=1` / `c=16` / `c=64`) | `c=1: 15 440 rps (p50 0,061 ms)` · `c=64: 134 120 rps (p50 0,399 ms, p99 1,854 ms)` | **`c=1: 16 751 rps (p50 0,057 ms)`** · **`c=16: 84 360 rps (p50 0,166 ms)`** · **`c=64: 141 552 rps (p50 0,400 ms, p99 1,447 ms)`** | **+8,5 % mono-conn**, **-22 % p99 à c=64** |
| Sidecar en direct sur TCP Loopback (`c=1` / `c=16` / `c=64`) | `c=1: 11 535 rps (p50 0,078 ms, p99 0,195 ms)` · `c=64: 105 287 rps (p50 0,463 ms)` | **`c=1: 18 303 rps (p50 0,047 ms, p99 0,128 ms)`** · **`c=16: 71 593 rps (p50 0,194 ms)`** · **`c=64: 113 546 rps (p50 0,434 ms)`** | **+59 % mono-conn**, **41 µs p50**, **0 gigue** |

**Télémétrie &amp; Prometheus `/metrics` :** `:9090/api/summary` et `:9090/metrics` exposent des histogrammes sans verrou à 281 tranches glissantes sur 60 s pour `inspect_latency` et `sidecar_latency` (`p50`/`p95`/`p99`/`max`), le `process_cpu_sec` réel de l'OS, des séries temporelles delta de 5 s et l'état en direct des écouteurs.

**Pourquoi du Go 1.27 pur (plutôt qu'une réécriture en Rust) :** À `0,014 ms` (`14,0 µs`) d'inspection en processus et `0,047–0,057 ms` d'aller-retour Sidecar sur Loopback/Socket Unix, l'ordonnancement noyau/socket l'emporte sur le coût CPU du langage. Conserver la bibliothèque standard pure de Go 1.27 garantit zéro dépendance externe, la compilation croisée en un seul binaire (`linux`/`darwin`/`windows`), le ramasse-miettes Green Tea GC, l'ajustement automatique `GOMAXPROCS`/`GOMEMLIMIT` en conteneur et le TLS 1.3 hybride post-quantique (`X25519MLKEM768`) sans surcoût FFI CGo.

---

## Sécurité &amp; principe de Kerckhoffs

Tous les chemins pièges (`internal_prefix`), préfixes polymorphes d'identifiants (`internal/token`), identifiants JWKS `kid` protégés par SIV et en-têtes HTTP internes de Mazetrix sont dérivés de `HMAC-SHA256(MAZETRIX_SECRET, ...)` plutôt que d'empreintes statiques compilées dans le code public. Les sondes publiques `/healthz` renvoient uniquement `{"status":"ok"}` sans chaîne de produit ni de version.

---

## Auteur et soutien volontaire

Mazetrix est un logiciel libre et open source publié sous licence GNU AGPL-3.0 par PhuongNA (`@misecx`). Toutes les fonctionnalités de ce dépôt sont accessibles sans clé de licence ni mur payant.

Si Mazetrix économise de la bande passante ou bloque le bruit automatisé sur vos serveurs, un parrainage personnel volontaire aide à financer la maintenance et de nouveaux profils open source via [GitHub Sponsors](https://github.com/sponsors/misecx) ou [mazetrix.pages.dev/#donate](https://mazetrix.pages.dev/#donate). Ce soutien est purement volontaire et n'implique aucune restriction fonctionnelle ni obligation de support.

## Contribuer

Les Pull Requests pour des profils CMS, des connecteurs légers et des tests de furtivité sont les bienvenues. Consultez [CONTRIBUTING.md](../../CONTRIBUTING.md) et [SECURITY.md](../../SECURITY.md).
