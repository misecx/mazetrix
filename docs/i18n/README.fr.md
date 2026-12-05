<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>Proxy de déception cybernétique en Go sans dépendance externe, avec RFC 9421 Web Bot Auth, Labyrinthe IA et bouclier PoW Web-Worker (sidecar <code>0,06-0,17 ms p50</code>, Fail-Open &lt;= 10 ms).</p>
  <p><a href="https://mazetrix.pages.dev">Site Web</a> | <a href="#démarrage-rapide-en-30-secondes">Démarrage rapide</a> | <a href="#auteur-et-soutien-volontaire">Soutenir</a></p>
  <p><a href="./README.ar.md">Arabic (العربية)</a> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <strong>Français</strong> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#5-piliers-anti-ia)

Les scrapers IA et les agents autonomes de pentest (`Artex`, `Strix`, `PentAGI`) ignorent `robots.txt` et changent constamment de proxy. Répondre par un simple code `403` risque de pénaliser votre référencement SEO ou pousse le robot à changer d'IP.

Mazetrix laisse passer les navigateurs légitimes et moteurs de recherche vérifiés en `0,06-0,17 ms p50`, tout en redirigeant les robots non autorisés vers un labyrinthe Markov infini, un tarpit HTTP et des identifiants leurres polymorphes.


<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console" src="../../assets/screenshots/console-overview-light.png" width="900" />
  </picture>
</div>

| Analyse Forensique IA & Épuisement de Jetons | Connecteurs Windows Server & IIS 10+ |
| :---: | :---: |
| ![Forensics](../../assets/screenshots/console-forensics-dark.png) | ![Windows IIS](../../assets/screenshots/console-iis-connectors-light.png) |
| **AI Prompt Shield & Simulation de Politique** | **Vue d'Ensemble Mode Sombre** |
| ![Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Console Dark](../../assets/screenshots/console-overview-dark.png) |

---

## Démarrage rapide en 30 secondes

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

- Application protégée : `http://127.0.0.1:8080`
- Console locale (`127.0.0.1`) : `http://127.0.0.1:9090`
- Tester le leurre `/.env` : `curl -i http://127.0.0.1:8080/.env`

Ou compiler directement avec Go 1.27+ :

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
mazetrix selftest -tells
```


### Windows IIS, Connexion Console (:9090) & Mise à jour

Guides complets d'exploitation : [Guide des Opérations](../OPERATIONS-GUIDE.md) et [Guide Windows Server & IIS 10+](../WINDOWS-IIS.md) :

```powershell
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\dist\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```
### Connexion Console (:9090), Production `80`/`443` et Binaires

- Assistant de premier démarrage (`:9090`) : Ouvrez `http://127.0.0.1:9090/` (ou via tunnel SSH `ssh -N -L 9090:127.0.0.1:9090 ops@host`) pour créer le premier `super_admin` (utilisateur, mot de passe et OTP TOTP 6 chiffres optionnel ; aucun jeton web statique). Récupération possible via `mazetrix user set -config mazetrix.json -user admin -password '...'`.
- Ports publics `80` / `443` : Laissez Nginx/Apache/IIS en écoute `80`/`443` en mode Sidecar (`127.0.0.1:9081`), ou déployez la passerelle TLS avec `-p 80:8080 -p 443:8443`.
- Binaires GitHub Releases : `mazetrix-linux-amd64`, `mazetrix-linux-arm64`, `mazetrix-darwin-arm64`, `mazetrix-windows-amd64.exe` et `SHA256SUMS`.

---

## 5 Piliers Anti-IA

| Pilier | Menace ciblée | Mécanisme |
| :--- | :--- | :--- |
| 1. Auth RFC 9421 & Protection SEO | Faux blocages Googlebot/Bingbot | Vérifie les signatures HTTP Ed25519 (`Signature` / `Signature-Input`) et le rDNS/ASN officiel. |
| 2. Labyrinthe IA & Tarpit HTTP | Robots LLM (`Bytespider`, `CCBot`) | Injecte des liens pièges conformes au CSP et ralentit les robots dans un corpus Markov léger. |
| 3. Empreinte JA4 + Agents + 8 CMS | `Artex`, `Strix`, `PentAGI` | Détecte les incohérences `JA4`/UA, OAST, IMDS SSRF et inclut `wordpress`, `joomla`, `drupal`, `ghost`, `strapi`, `laravel`, `nextjs-spa`, `generic`. |
| 4. Web-Worker PoW & Honeycreds | Scans `/.env`, `/.git/config`, `/backup.sql` | Zéro attente pour les vrais navigateurs ; les jetons HMAC déclenchent une alerte lors de toute réutilisation. |
| 5. SSH Slow-Banner Tarpit | Scans force brute sur le port 22 | Retient les bots SSH et mesure le temps consommé dans la console `:9090`. |

## Démonstration pas à pas

Capture en direct : transit légitime en `0,06–0,17 ms p50` &rarr; `curl /.env` générant des honeycreds AES-128 / CRC32 au format valide &rarr; labyrinthe Markov &rarr; télémétrie console `:9090`.

<details>
<summary><strong>Voir la démo pas à pas de 27 s (rythme posé &mdash; cliquer pour afficher)</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## Modes de déploiement

- **Sidecar (`mode: sidecar`)** : S'intègre à Nginx, Apache, IIS, Envoy, HAProxy ou Traefik via `mazetrix attach` avec Fail-Open `<= 10 ms`.
- **Gateway (`mode: gateway`)** : Reverse proxy TLS 1.2+/HTTP/2 avec capture `JA4` et rechargement à chaud `SIGHUP`.

## Auteur et soutien volontaire

Mazetrix est un logiciel libre sous licence GNU AGPL-3.0 maintenu par PhuongNA (`@misecx`), sans clé de licence ni restriction. Un don volontaire personnel via [GitHub Sponsors](https://github.com/sponsors/misecx) ou [mazetrix.pages.dev/#donate](https://mazetrix.pages.dev/#donate) aide au financement de la maintenance.

## Contribuer

Voir [CONTRIBUTING.md](../../CONTRIBUTING.md) et [SECURITY.md](../../SECURITY.md).
