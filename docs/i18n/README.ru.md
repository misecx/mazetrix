<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>Самохостируемая платформа <strong>Активной киберзащиты и анти-ИИ лабиринта</strong> на чистом Go без внешних зависимостей: мгновенно выявляет атаки и автономных ИИ-агентов, лишает их бесплатных сигналов разведки <code>HTTP 403</code>, делает атаки ни простыми, ни дешёвыми и уводит злоумышленников в виртуальный корпоративный лабиринт из 16 сервисов и 66 304 хостов (sidecar p50 <code>0,04–0,17 мс</code>, Fail-Open &lt; 10 мс, единый статический бинарник ~12 МБ для Linux, macOS, Windows/IIS и Docker).</p>
  <p><a href="https://mazetrix.pages.dev">Сайт</a> | <a href="#быстрый-старт-и-полный-жизненный-цикл">Быстрый старт</a> | <a href="#пошаговая-демонстрация">Демо</a> | <a href="../OPERATIONS-GUIDE.md">Руководство по эксплуатации (Все ОС)</a> | <a href="../WINDOWS-IIS.md">Windows IIS</a> | <a href="#автор-и-добровольная-поддержка">Поддержать</a></p>
  <p><a href="./README.ar.md">Arabic (العربية)</a> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <a href="./README.fr.md">Français</a> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <strong>Russian (Русский)</strong> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#5-столпов-защиты-от-ии) [![Sidecar p50](https://img.shields.io/badge/Sidecar%20p50-0.05%E2%80%930.17%20ms-informational?style=flat-square)](#проверенные-бенчмарки-производительности) [![Zero-Tell](https://img.shields.io/badge/Zero--Tell-42%2F42%20checks-success?style=flat-square)](#быстрый-старт-и-полный-жизненный-цикл) [![Suspect Audit](https://img.shields.io/badge/Suspect%20Audit-24%2F24-success?style=flat-square)](#быстрый-старт-и-полный-жизненный-цикл) [![Agentic Defense](https://img.shields.io/badge/Pentest%20Agents-CyberStrike%20%7C%20Decepticon%20%7C%20HexStrike%20%7C%20Cairn%20%7C%20XBOW%20%7C%20Strix%20%7C%20Artex-critical?style=flat-square)](#5-столпов-защиты-от-ии)

Автономные ИИ-агенты пентеста (`CyberStrike`, `Decepticon`, `HexStrike`, `Cairn`, `XBOW`, `Strix`, `Artex`, `PentAGI`, `Schemathesis`) и инструменты подмены TLS-отпечатков (`curl_cffi`, `tls-client`, `undici`) снизили стоимость автоматической разведки и эксплуатации практически до нуля. Хуже того, пассивная блокировка `HTTP 403` / `429` работает как **бесплатный бинарный оракул**, мгновенно показывающий ИИ-агенту расположение фильтров для мутации нагрузки за миллисекунды.

**Mazetrix** переворачивает эту асимметрию, переходя от пассивной блокировки к **Активной обороне**: проверенные поисковые системы, офисы за CGNAT и реальные посетители проходят напрямую к приложению за `0,04–0,17 мс` медианной задержки Sidecar (`14,0 мкс` внутри процесса при `575 988 rps`, `189 B/op`, `0,00%` ложных срабатываний, Fail-Open `<= 10 мс`), тогда как враждебная разведка и ИИ-агенты выявляются с первого касания и незаметно уводятся в **виртуальный корпоративный лабиринт из 16 сервисов и `66 304` хостов** (`/_gw/*` Zero-DNS + Wildcard `*.domain`). Опираясь на `42/42` проверки скрытности (`selftest -tells`), `24/24` статистических аудита (`selftest -suspect`, медиана `3–4 мкс`), **причинную запись с состоянием (`4 MiB`) и очистку PII `[MARK:<8hex>]`** и **8 цепочек крипто- и когнитивных задач Shamir `GF(256)` и Turing `< 5 мкс`**, Mazetrix делает автоматизированные атаки **ни простыми, ни дешёвыми** — сжигая токен-бюджет атакующего и пошагово воспроизводя весь маршрут в консоли `:9090` на Linux, macOS, Windows/IIS и в Docker без ущерба для SEO.

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-labyrinth-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-labyrinth-light.jpg" />
    <img alt="Mazetrix Zero-FPR Fast Path and Polymorphic Deception Labyrinth Architecture" src="../../assets/mazetrix-labyrinth-light.jpg" width="920" />
  </picture>
  <p><sub><strong>Быстрый тракт Zero-FPR и полиморфный лабиринт обмана:</strong> Реальные браузеры, офисные сети CGNAT и боты RFC 9421 проходят напрямую к серверу за <code>0,04–0,17 мс</code> (Fail-Open <code>&lt;= 10 мс</code>, <code>0,00%</code> ложных срабатываний), а ИИ-агенты пентеста и рои прокси изолируются в полиморфном лабиринте (<code>0</code> обращений к реальной БД) с пошаговой трассировкой в консоли <code>:9090</code>.</sub></p>
</div>

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console Overview" src="../../assets/screenshots/console-overview-light.png" width="920" />
  </picture>
</div>

| Криминалистика ИИ-сессий и сжигание токенов | Коннекторы веб-серверов и прокси |
| :---: | :---: |
| ![Mazetrix CE Forensics Drawer](../../assets/screenshots/console-forensics-dark.png) | ![Mazetrix CE Web Connectors](../../assets/screenshots/console-iis-connectors-light.png) |
| **AI Prompt Shield и тестирование политик Dry-Run** | **Телеметрия кластера в тёмной теме** |
| ![Mazetrix CE Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Mazetrix CE Dark Overview](../../assets/screenshots/console-overview-dark.png) |

---

## Быстрый старт и полный жизненный цикл

Полные руководства по эксплуатации для всех поддерживаемых платформ: [Полное руководство по эксплуатации (Linux, macOS, Windows, Docker, прокси)](../OPERATIONS-GUIDE.md) и [Руководство по Windows Server и IIS 10+](../WINDOWS-IIS.md).

### Вариант 1: Docker Compose (Linux / macOS / Windows)

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

- Защищённый сервис: `http://127.0.0.1:8080` (для публичного TLS пробросьте `-p 80:8080 -p 443:8443`)
- Консоль управления (loopback `127.0.0.1`): `http://127.0.0.1:9090`
- Безопасная проверка ловушки учётных данных: `curl -i http://127.0.0.1:8080/.env`

### Вариант 2: Нативные пакеты Linux (`.deb`, `.rpm`, `.apk`) и готовые статические бинарники

Каждый релиз на GitHub Releases включает защищённые пакеты с PGO-оптимизацией (`LimitNOFILE=1048576`, sysctl-профиль `99-mazetrix.conf`, непривилегированный пользователь `mazetrix`, хуки UFW/Firewalld/SELinux/OpenRC):

```bash
# Debian / Ubuntu (.deb — amd64 или arm64)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_amd64.deb
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo dpkg -i mazetrix_1.8.1_linux_amd64.deb

# RHEL 9 / Rocky 9 / AlmaLinux 9 / Oracle Linux 9 / CentOS Stream 9 (.el9.rpm, GOAMD64=v2)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el9.x86_64.rpm

# RHEL 8 / Rocky 8 / AlmaLinux 8 / Oracle Linux 8 / CentOS 7-8 (.el8.rpm, GOAMD64=v1)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el8.x86_64.rpm

# Alpine Linux (.apk — x86_64 или aarch64, включает /etc/init.d/mazetrix)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_x86_64.apk
sudo apk add --allow-untrusted mazetrix_1.8.1_linux_x86_64.apk
```

Либо установите автономный статический бинарник напрямую (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`):

```bash
# Пример для Linux x86_64 (на ARM/Apple Silicon используйте mazetrix-linux-arm64 или mazetrix-darwin-arm64)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-linux-amd64
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo install -m 0755 mazetrix-linux-amd64 /usr/local/bin/mazetrix
mazetrix selftest -tells
mazetrix selftest -suspect
```

### Вариант 3: Сборка или установка в любой среде с Go 1.27+

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
```

В любой момент проверьте маскировку по всем **42** автоматическим тестам отсутствия признаков ханипота (`42/42`):

```bash
mazetrix selftest -tells
mazetrix selftest -suspect
```

### Вариант 4: Нативный модуль для Windows Server и IIS 10+ (PowerShell от имени Администратора)

Visual Studio и внешние SDK не требуются: сначала скачайте готовый бинарник для Windows; `Install-MazetrixIIS.ps1` компилирует `MazetrixHttpModule.cs` штатным компилятором `.NET Framework 4.x csc.exe` (`/langversion:5`) и включает `<httpErrors existingResponse="PassThrough" />`.

```powershell
# 1. Скачать готовый бинарник Windows и проверить SHA-256 (Windows Server 2016–2025)
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-windows-amd64.exe" -OutFile .\mazetrix-windows-amd64.exe
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS" -OutFile .\SHA256SUMS
Get-FileHash .\mazetrix-windows-amd64.exe -Algorithm SHA256

# 2. Установить службу Windows Mazetrix и сгенерировать машинные токены
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield

# 3. Скомпилировать MazetrixHttpModule и подключить к IIS с Fail-Open (<= 10 мс)
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```

> **Примечание для Windows Server 2012 / 2012 R2 (IIS 8.0/8.5):** Go 1.27+ требует Windows Server 2016+ для запуска нативной службы. На серверах Windows Server 2012/2012 R2 выполните только `Install-MazetrixIIS.ps1`, указав в `-SidecarUrl` адрес удалённого узла Mazetrix Sidecar на Linux или Windows Server 2016+. Подробности по ARR, безопасным маршрутам ASP.NET и откату одной командой (`-Uninstall`) приведены в [Руководстве по Windows Server и IIS 10+](../WINDOWS-IIS.md).

### Вход в Консоль (`:9090`) и обновления без простоя

- Откройте `http://127.0.0.1:9090/` при первом запуске (или через SSH-туннель: `ssh -N -L 9090:127.0.0.1:9090 ops@host`) для завершения первичной настройки `super_admin` (логин, пароль и опциональный 6-значный код 2FA TOTP). Управление и восстановление учётных записей по SSH доступно через `mazetrix user set -config mazetrix.json -user admin -password '...'`.
- Для публичного трафика `80` / `443` в продакшне оставьте Nginx/Apache/IIS на портах `80`/`443` в режиме Sidecar (`127.0.0.1:9081`) либо запустите автономный Gateway с TLS-сертификатами и `-p 80:8080 -p 443:8443`.
- Перезагружайте правила без разрыва соединений командами `mazetrix check-config` и `systemctl reload mazetrix` (`SIGHUP`), либо выполняйте атомарное обновление пакетов и бинарников по [Руководству по эксплуатации](../OPERATIONS-GUIDE.md).

---

## 5 столпов защиты от ИИ

| Столп | От чего защищает | Как это работает |
| :--- | :--- | :--- |
| 1. RFC 9421 Web Bot Auth и защита SEO | Ошибочная блокировка Googlebot/Bingbot и подделка User-Agent | Проверяет HTTP-подписи Ed25519 (`Signature` / `Signature-Input`), а также обратный DNS и ASN поисковых систем и ACME. |
| 2. Полиморфный ИИ-лабиринт, ловушки A2A/JWKS и HTTP-тарпит | LLM-скраперы (`Bytespider`, `CCBot`, `GPTBot`) и агенты разведки A2A/MCP/OIDC | Ротация маршрутных грамматик по эпохам (`12ч`/`6ч`), приманки `/.well-known/agent.json` и `jwks.json` с SIV-защищённым `kid`, `/oauth/userinfo`, стоки `/labyrinth/` и метки связности `X-Cursor-Lease`. |
| 3. Защита от JA4-имперсонации + сигнатуры агентов + 8 CMS-стеков | Автономные пентест-агенты (`CyberStrike`, `Decepticon`, `HexStrike`, `Cairn`, `XBOW`, `Strix`, `Artex`, `PentAGI`, `Schemathesis`, `curl_cffi`) | Выявляет противоречия TLS/Fetch-Metadata у `curl_cffi`, DNS-rebinding IMDSv2 SSRF, подмену JOSE RFC 8259 (`jwk`/`kid`/`x5c`), внемаршрутные злоупотребления глубиной/алиасами GraphQL и включает 8 профилей CMS. |
| 4. Адаптивный Web-Worker PoW и Tier-128 Honeycreds | Сканеры учётных данных `/.env`, `/.git/config`, `/backup.sql` | Обычные браузеры не видят заглушек; подозрительные клиенты решают SHA-256 PoW в Web Worker; при запросе `.env` выдаются бесшовные Base62 Tier-128 HMAC-приманки, поднимающие тревогу при повторном использовании. |
| 5. Граф истории атак (DAG), Sankey и SSH-тарпит | Многошаговая разведка, межсетевые переходы между IP и брутфорс 22 порта | Арена маршрутов на `13,5 МиБ` без GC-указателей: панель 4 щитов анти-ИИ, 6-этапный Swimlane DAG, диаграмма потоков Sankey, 3-кольцевой радар, тактические действия в 1 клик и slow-banner SSH-тарпит в `:9090`. |

---

## Пошаговая демонстрация

Живая запись шаг за шагом: пропуск трафика через Sidecar за `0,05–0,17 мс` &rarr; `curl /.env` с выдачей формат-валидных AES-128 / CRC32 приманок &rarr; Марковский лабиринт-тарпит &rarr; расследование в Консоли `:9090`.

<details>
<summary><strong>Смотреть 27-секундное демо (спокойный темп &mdash; нажмите, чтобы развернуть)</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## Режимы развёртывания

1. Модель 1 (Подключаемый Sidecar, `mode: sidecar`): работает рядом с Nginx, Apache, IIS, Envoy, HAProxy или Traefik через `mazetrix attach -stack nginx -target /etc/nginx/conf.d/app.conf`, вычисляет `internal_prefix` из `MAZETRIX_SECRET` (`MAZETRIX_INTERNAL_PREFIX` в `mazetrix.env`) и переходит в Fail-Open быстрее чем за `10 мс` при перегрузке или перезапуске.
2. Модель 2 (Автономный Gateway, `mode: gateway`): работает как TLS 1.2+ HTTP/2 обратный прокси со встроенным захватом ClientHello JA4 (`internal/fingerprint`), поддержкой `PROXY protocol v2` и горячей перезагрузкой по `SIGHUP`.

Перед переключением DNS или боевого трафика выполните предпусковую проверку:

```bash
mazetrix profiles list
mazetrix doctor -config mazetrix.json
```

---

## Сравнение со смежными инструментами

| Возможность | Mazetrix | Anubis | Endlessh | Fail2ban | CrowdSec |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Язык и внешние зависимости | Go 1.27 (0 внешних) | Go | C | Python | Go + SQLite/Hub |
| Защита поисковых ботов RFC 9421 + rDNS | Встроено | Частично / вручную | Нет | Нет | AppSec / Bouncer |
| Полиморфный ИИ-лабиринт + ловушки A2A/JWKS | Встроено | Нет (только PoW) | Только SSH | Нет | Нет |
| Адаптивный Web-Worker PoW | Встроено | Да | Нет | Нет | Внешний bouncer |
| Детект JA4 и `curl_cffi`-имперсонации | Встроено | Нет | Нет | Нет | Частично |
| Детект автономных агентов (`XBOW`/`Strix`/`Artex`/`PentAGI`) | Встроено | Нет | Нет | Regex по логам | Паттерны |
| Режим Sidecar с Fail-Open быстрее 10 мс | Встроено | Обратный прокси | Отдельный порт | Чтение логов | Bouncer |
| Медленный SSH-тарпит (Slow-Banner) | Встроено | Нет | Да | Только бан IP | Бан IP |

---

## Проверенные бенчмарки производительности

Измерено на Apple M3 Max (14 ядер ARM64, Go 1.27 с включённым PGO, `profile=balanced`, `enforce=full`, включён `X-Mazetrix-Connector-Token`, ноль внешних Go-модулей):

| Нагрузка / Бенчмарк | До (единый мьютекс + фильтр с откатами) | После (64-шардовый Store + Zero-Alloc Hot Path + PGO) | Улучшение |
| :--- | :--- | :--- | :--- |
| `BenchmarkGatewayMixedHistogram-14` (внутри процесса) | `8 335–8 545 нс/оп` · `89–91 мкс` p50 · `450–494 мкс` p99 · `117k–120k rps` · `14 546 Б/оп` (`168 аллок.`) | **`1 736 нс/оп`** · **`14,0 мкс` p50** · **`173 мкс` p99** · **`575 988 rps`** · **`188 Б/оп`** (`2 аллок.`) | **×4,8 пропускная способность**, **-98,7 % нагрузки на RAM** |
| `BenchmarkPassThrough` (`/` HTML-инъекция + gzip) | `72 013 Б/оп` (`483 аллок.`) | **`27 082 Б/оп`** (`318 аллок.`) | **на 62 % меньше аллокаций** |
| Живой Sidecar через Unix Socket (`c=1` / `c=16` / `c=64`) | `c=1: 15 440 rps (p50 0,061 мс)` · `c=64: 134 120 rps (p50 0,399 мс, p99 1,854 мс)` | **`c=1: 16 751 rps (p50 0,057 мс)`** · **`c=16: 84 360 rps (p50 0,166 мс)`** · **`c=64: 141 552 rps (p50 0,400 мс, p99 1,447 мс)`** | **+8,5 % на 1 соед.**, **-22 % хвост p99 при c=64** |
| Живой Sidecar через Loopback TCP (`c=1` / `c=16` / `c=64`) | `c=1: 11 535 rps (p50 0,078 мс, p99 0,195 мс)` · `c=64: 105 287 rps (p50 0,463 мс)` | **`c=1: 18 303 rps (p50 0,047 мс, p99 0,128 мс)`** · **`c=16: 71 593 rps (p50 0,194 мс)`** · **`c=64: 113 546 rps (p50 0,434 мс)`** | **+59 % на 1 соед.**, **47 мкс p50**, **0 джиттера** |

**Телеметрия и Prometheus `/metrics`:** `:9090/api/summary` и `:9090/metrics` предоставляют неблокирующие скользящие 60-секундные гистограммы на 281 корзину для `inspect_latency` и `sidecar_latency` (`p50`/`p95`/`p99`/`max`), реальное системное `process_cpu_sec`, 5-секундные дельты `time_series` и живой статус слушателей.

**Почему чистый Go 1.27 (а не переписывание на Rust):** При `0,014 мс` (`14,0 мкс`) внутрипроцессной проверки и `0,047–0,057 мс` полного цикла Sidecar по Loopback/Unix Socket планировщик сокетов ядра ОС занимает больше времени, чем вычисления самого языка. Чистая стандартная библиотека Go 1.27 сохраняет ноль внешних зависимостей, кросс-компиляцию в единый статический файл (`linux`/`darwin`/`windows`), сборщик мусора Green Tea GC, автоматическую настройку `GOMAXPROCS`/`GOMEMLIMIT` под cgroups контейнера и постквантовый гибридный TLS 1.3 (`X25519MLKEM768`) без накладных расходов CGo FFI.

---

## Безопасность и принцип Керкгоффса

Все ловушечные маршруты (`internal_prefix`), полиморфные префиксы учётных данных (`internal/token`), SIV-защищённые идентификаторы JWKS `kid` и внутренние HTTP-заголовки в Mazetrix вычисляются через `HMAC-SHA256(MAZETRIX_SECRET, ...)`, а не зашиты статическими сигнатурами в открытый исходный код. Публичные проверки `/healthz` возвращают только `{"status":"ok"}` без упоминания продукта или версии.

---

## Автор и добровольная поддержка

Mazetrix — свободное программное обеспечение с открытым исходным кодом, публикуемое под лицензией GNU AGPL-3.0 автором PhuongNA (`@misecx`). Все функции в этом репозитории доступны бесплатно, без лицензионных ключей и платных ограничений.

Если Mazetrix экономит трафик или защищает ваши серверы от автоматизированного шума, добровольная личная поддержка помогает финансировать развитие проекта и новые открытые профили стеков через [GitHub Sponsors](https://github.com/sponsors/misecx) или [mazetrix.pages.dev/#donate](https://mazetrix.pages.dev/#donate). Поддержка полностью добровольна и не связана с закрытыми функциями или обязательствами SLA.

## Участие в разработке

Pull Request'ы с профилями CMS, лёгкими коннекторами и проверками скрытности приветствуются. Подробности — в [CONTRIBUTING.md](../../CONTRIBUTING.md) и [SECURITY.md](../../SECURITY.md).
