<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>Proxy de déception cybernétique en Go sans dépendance externe, avec RFC 9421 Web Bot Auth, Labyrinthe IA et bouclier PoW Web-Worker (sidecar <code>0,36 ms</code>, Fail-Open &lt;= 10 ms).</p>
  <p><a href="https://mazetrix.pages.dev">Site Web</a> | <a href="#démarrage-rapide-en-30-secondes">Démarrage rapide</a> | <a href="#auteur-et-soutien-volontaire">Soutenir</a></p>
  <p><a href="./README.ar.md">Arabic (العربية)</a> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <strong>Français</strong> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#5-piliers-anti-ia)

Les scrapers IA et les agents autonomes de pentest (`Artex`, `Strix`, `PentAGI`) ignorent `robots.txt` et changent constamment de proxy. Répondre par un simple code `403` risque de pénaliser votre référencement SEO ou pousse le robot à changer d'IP.

Mazetrix laisse passer les navigateurs légitimes et moteurs de recherche vérifiés en `0,36 ms`, tout en redirigeant les robots non autorisés vers un labyrinthe Markov infini, un tarpit HTTP et des identifiants leurres polymorphes.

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

Ou compiler directement avec Go 1.24+ :

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
mazetrix selftest -tells
```

---

## 5 Piliers Anti-IA

| Pilier | Menace ciblée | Mécanisme |
| :--- | :--- | :--- |
| 1. Auth RFC 9421 & Protection SEO | Faux blocages Googlebot/Bingbot | Vérifie les signatures HTTP Ed25519 (`Signature` / `Signature-Input`) et le rDNS/ASN officiel. |
| 2. Labyrinthe IA & Tarpit HTTP | Robots LLM (`Bytespider`, `CCBot`) | Injecte des liens pièges conformes au CSP et ralentit les robots dans un corpus Markov léger. |
| 3. Empreinte JA4 + Agents + 8 CMS | `Artex`, `Strix`, `PentAGI` | Détecte les incohérences `JA4`/UA, OAST, IMDS SSRF et inclut `wordpress`, `joomla`, `drupal`, `ghost`, `strapi`, `laravel`, `nextjs-spa`, `generic`. |
| 4. Web-Worker PoW & Honeycreds | Scans `/.env`, `/.git/config`, `/backup.sql` | Zéro attente pour les vrais navigateurs ; les jetons HMAC déclenchent une alerte lors de toute réutilisation. |
| 5. SSH Slow-Banner Tarpit | Scans force brute sur le port 22 | Retient les bots SSH et mesure le temps consommé dans la console `:9090`. |

## Modes de déploiement

- **Sidecar (`mode: sidecar`)** : S'intègre à Nginx, Apache, IIS, Envoy, HAProxy ou Traefik via `mazetrix attach` avec Fail-Open `<= 10 ms`.
- **Gateway (`mode: gateway`)** : Reverse proxy TLS 1.2+/HTTP/2 avec capture `JA4` et rechargement à chaud `SIGHUP`.

## Auteur et soutien volontaire

Mazetrix est un logiciel libre sous licence GNU AGPL-3.0 maintenu par PhuongNA (`@misecx`), sans clé de licence ni restriction. Un don volontaire personnel via [GitHub Sponsors](https://github.com/sponsors/misecx), [mazetrix.pages.dev/#donate](https://mazetrix.pages.dev/#donate) ou le VietQR ci-dessous aide au financement de la maintenance.

<details>
<summary>Personal VietQR / Napas 247 (SACOMBANK - Nguyen Anh Phuong)</summary>
<p><img src="../../assets/vietqr-donate.png" alt="VietQR Napas 247 - Nguyen Anh Phuong - SACOMBANK 68989" width="240" /></p>
<p>Bank: SACOMBANK (Napas 247) | Account Holder: NGUYEN ANH PHUONG | Account No.: <code>68989</code> | Memo: <code>CHUYEN TIEN NHANH QUA QR</code></p>
</details>

## Contribuer

Voir [CONTRIBUTING.md](../../CONTRIBUTING.md) et [SECURITY.md](../../SECURITY.md).
