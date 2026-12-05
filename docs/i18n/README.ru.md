<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>Прокси киберобмана на чистом Go без внешних зависимостей: RFC 9421 Web Bot Auth, AI-лабиринт и Web-Worker PoW (sidecar <code>0,06–0,17 мс</code> p50, Fail-Open &lt;= 10 мс, единый статический бинарник).</p>
  <p><a href="https://mazetrix.pages.dev">Сайт</a> | <a href="#быстрый-старт-за-30-секунд">Быстрый старт</a> | <a href="#автор-и-добровольная-поддержка">Поддержать</a></p>
  <p><a href="./README.ar.md">Arabic (العربية)</a> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <a href="./README.fr.md">Français</a> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <strong>Russian (Русский)</strong> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#5-уровней-защиты-от-ии)

AI-скраперы и автономные пентест-агенты (`Artex`, `Strix`, `PentAGI`) игнорируют `robots.txt` и постоянно меняют прокси. Простая блокировка кодом `403` нарушает SEO-индексацию или заставляет скрапер сменить IP.

Mazetrix пропускает реальных пользователей и проверенные поисковые системы за `0,06–0,17 мс` p50, направляя неавторизованных ИИ-ботов в бесконечный Марковский лабиринт, HTTP-тарпит и к полиморфным приманкам учётных данных.


<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console" src="../../assets/screenshots/console-overview-light.png" width="900" />
  </picture>
</div>

| Криминалистика ИИ-сессий и расход токенов | Коннекторы Windows Server и IIS 10+ |
| :---: | :---: |
| ![Forensics](../../assets/screenshots/console-forensics-dark.png) | ![Windows IIS](../../assets/screenshots/console-iis-connectors-light.png) |
| **AI Prompt Shield и проверка политик Dry-Run** | **Обзор кластера в тёмной теме** |
| ![Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Console Dark](../../assets/screenshots/console-overview-dark.png) |

---

## Быстрый старт за 30 секунд

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

- Защищённый порт: `http://127.0.0.1:8080`
- Локальная консоль (`127.0.0.1`): `http://127.0.0.1:9090`
- Проверка ловушки `/.env`: `curl -i http://127.0.0.1:8080/.env`

Либо сборка через Go 1.27+:

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
mazetrix selftest -tells
```


### Windows IIS, вход в консоль (:9090) и обновление

Полные руководства: [Руководство по эксплуатации](../OPERATIONS-GUIDE.md) и [Руководство Windows Server & IIS 10+](../WINDOWS-IIS.md):

```powershell
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\dist\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```
### Первая настройка консоли (:9090), продакшн `80`/`443` и релизы

- Мастер первого входа (`:9090`): Откройте `http://127.0.0.1:9090/` (или через SSH-туннель `ssh -N -L 9090:127.0.0.1:9090 ops@host`), чтобы создать первого `super_admin` с логином, паролем и опциональным 6-значным TOTP (статический веб-токен отключен). Сброс и управление доступны через `mazetrix user set -config mazetrix.json -user admin -password '...'`.
- Промышленные порты `80` / `443`: Оставьте Nginx/Apache/IIS на `80`/`443` в режиме Sidecar (`127.0.0.1:9081`) или запустите Gateway с TLS (`-p 80:8080 -p 443:8443`).
- Готовые сборки GitHub Releases: `mazetrix-linux-amd64`, `mazetrix-linux-arm64`, `mazetrix-darwin-arm64`, `mazetrix-windows-amd64.exe` и `SHA256SUMS`.

---

## 5 уровней защиты от ИИ

| Уровень | Цель защиты | Принцип работы |
| :--- | :--- | :--- |
| 1. RFC 9421 и защита SEO | Ошибочная блокировка Googlebot/Bingbot | Проверяет подписи Ed25519 (`Signature` / `Signature-Input`) и rDNS/ASN поисковиков. |
| 2. ИИ-лабиринт и HTTP-тарпит | LLM-скраперы (`Bytespider`, `CCBot`) | Внедряет скрытые CSP-совместимые ссылки и удерживает ботов в Марковском корпусе. |
| 3. JA4 + Детект агентов + 8 CMS | `Artex`, `Strix`, `PentAGI` | Выявляет несоответствие `JA4`/UA, OAST, IMDS SSRF и включает `wordpress`, `joomla`, `drupal`, `ghost`, `strapi`, `laravel`, `nextjs-spa`, `generic`. |
| 4. Адаптивный Web-Worker PoW и Honeycreds | Сканирование `/.env`, `/.git/config`, `/backup.sql` | Настоящие браузеры не видят задержек; скомпрометированные HMAC-токены мгновенно вызывают тревогу. |
| 5. SSH Slow-Banner Tarpit | Перебор паролей на 22 порту | Задерживает SSH-сканеры и учитывает потраченные часы злоумышленников в `:9090`. |

## Пошаговое демо

Живой сценарий: пропуск за `0,06–0,17 мс p50` &rarr; `curl /.env` с выдачей формат-валидных AES-128 / CRC32 приманок &rarr; Марковский лабиринт &rarr; телеметрия консоли `:9090`.

<details>
<summary><strong>Смотреть 27-секундное демо (спокойный темп &mdash; нажмите, чтобы развернуть)</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## Режимы развертывания

- **Sidecar (`mode: sidecar`)**: Подключается к Nginx, Apache, IIS, Envoy, HAProxy или Traefik через `mazetrix attach` с Fail-Open `<= 10 мс`.
- **Gateway (`mode: gateway`)**: Автономный TLS 1.2+/HTTP/2 обратный прокси со сбором `JA4` и горячей перезагрузкой по `SIGHUP`.

## Автор и добровольная поддержка

Mazetrix распространяется бесплатно по лицензии GNU AGPL-3.0 автором PhuongNA (`@misecx`) без платных ограничений. Добровольное некоммерческое пожертвование через [GitHub Sponsors](https://github.com/sponsors/misecx) или [mazetrix.pages.dev/#donate](https://mazetrix.pages.dev/#donate) помогает поддерживать проект.

## Участие в разработке

Правила и политика безопасности описаны в [CONTRIBUTING.md](../../CONTRIBUTING.md) и [SECURITY.md](../../SECURITY.md).
