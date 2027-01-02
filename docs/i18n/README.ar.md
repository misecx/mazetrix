<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p dir="rtl">منصة <strong>دفاع سيبراني نشط ومتاهة مضادة لوكلاء الذكاء الاصطناعي</strong> ذاتية الاستضافة بلغة Go دون أي تبعيات خارجية: اكتشف الهجمات ووكلاء الذكاء الاصطناعي فورا، ألغ إشارات الاستطلاع المجانية <code>HTTP 403</code>، اجعل الهجوم غير سهل وغير رخيص، وقد المهاجمين إلى متاهة مؤسسية من 16 خدمة و 66,304 مضيف (Sidecar <code>0.04–0.17 ms</code> p50، و Fail-Open أقل من 10 ms، وملف ثابت ~12 MB لأنظمة Linux و macOS و Windows/IIS و Docker).</p>
  <p><a href="https://mazetrix.pages.dev/ar/">الموقع الرسمي</a> | <a href="#التشغيل-السريع-ودورة-الحياة-الكاملة">التشغيل السريع</a> | <a href="#عرض-توضيحي-خطوة-بخطوة">العرض التوضيحي</a> | <a href="../OPERATIONS-GUIDE.md">دليل التشغيل الشامل</a> | <a href="../WINDOWS-IIS.md">Windows IIS</a> | <a href="#المؤلف-والدعم-التطوعي">الدعم التطوعي</a></p>
  <p><strong>Arabic (العربية)</strong> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <a href="./README.fr.md">Français</a> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#الركائز-الخمس-لمكافحة-الذكاء-الاصطناعي) [![Sidecar p50](https://img.shields.io/badge/Sidecar%20p50-0.05%E2%80%930.17%20ms-informational?style=flat-square)](#معايير-الأداء-الموثقة) [![Zero-Tell Stealth](https://img.shields.io/badge/Zero--Tell-42%2F42-success?style=flat-square)](#التشغيل-السريع-ودورة-الحياة-الكاملة) [![Suspect Audit](https://img.shields.io/badge/Suspect%20Audit-24%2F24-success?style=flat-square)](#التشغيل-السريع-ودورة-الحياة-الكاملة) [![Agentic Defense](https://img.shields.io/badge/Pentest%20Agents-CyberStrike%20%7C%20Decepticon%20%7C%20HexStrike%20%7C%20Cairn%20%7C%20XBOW%20%7C%20Strix%20%7C%20Artex-critical?style=flat-square)](#الركائز-الخمس-لمكافحة-الذكاء-الاصطناعي)

<div dir="rtl">

أدّت وكلاء الاختراق المؤتمتة بالذكاء الاصطناعي (`CyberStrike`، `Decepticon`، `HexStrike`، `Cairn`، `XBOW`، `Strix`، `Artex`، `PentAGI`، `Schemathesis`) وأدوات انتحال بصمة TLS (`curl_cffi`، `tls-client`، `undici`) إلى خفض تكلفة الاستطلاع والاستغلال الآلي إلى الصفر تقريباً، متجاوزةً `robots.txt` وتدوير البروكسي بسرعة تفوق قواعد WAF الثابتة. والأسوأ أن الرد السلبي برمز `HTTP 403` يعمل كإشارة مجانية تُعلّم وكيل الذكاء الاصطناعي مكان القاعدة ليعدّل الحمولة ويعيد المحاولة خلال أجزاء من الثانية.

يقلب **Mazetrix** هذه المعادلة من الحظر السلبي إلى **الدفاع النشط**: يمرر الزوار الحقيقيين وشبكات CGNAT ومحركات البحث الموثقة مباشرة إلى الخادم الأصلي خلال `0.04–0.17 ms` p50 (`14.0 µs` داخل العملية بمعدل `575,988 rps`، خطأ إيجابي `0.00%`، و Fail-Open `<= 10 ms`)، بينما يرصد الاستطلاع ووكلاء الذكاء الاصطناعي من أول لمسة ويقودهم بصمت إلى **متاهة مؤسسية افتراضية من 16 خدمة و `66,304` مضيف** (`/_gw/*` Zero-DNS + Wildcard DNS). وبفضل `42/42` فحص انعدام بصمات (`selftest -tells`) و `24/24` تدقيقاً إحصائياً (`selftest -suspect` بوسيط `3–4 µs`)، وكتابة سببية ذات حالة (`4 MiB`) وتنقية PII (`[MARK:<8hex>]`)، و **8 سلاسل ألغاز Shamir `GF(256)` و Turing أقل من `5 µs`**، يجعل Mazetrix الهجمات الآلية **غير سهلة وغير رخيصة** — مستنزفاً ميزانية الرموز لدى المهاجم ومسجلاً كل خطوة على وحدة التحكم `:9090` عبر Linux و macOS و Windows/IIS و Docker دون الإضرار بالـ SEO.

</div>

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-labyrinth-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-labyrinth-light.jpg" />
    <img alt="Mazetrix Zero-FPR Fast Path and Polymorphic Deception Labyrinth Architecture" src="../../assets/mazetrix-labyrinth-light.jpg" width="920" />
  </picture>
  <p dir="rtl"><sub><strong>المسار السريع بدون إيجابيات كاذبة ومتاهة الخداع متعددة الأشكال:</strong> تمر المتصفحات الحقيقية وشبكات CGNAT وبوتات RFC 9421 مباشرة إلى الخادم الأصلي خلال <code>0.04–0.17 ms</code> (مع Fail-Open أقل من <code>10 ms</code> ونسبة خطأ <code>0.00%</code>)، بينما تُستدرج وكلاء الاختبار بالذكاء الاصطناعي وأسراب البروكسي إلى المتاهة المعزولة (<code>0</code> وصول لقاعدة البيانات) مع تتبع كل خطوة على لوحة <code>:9090</code>.</sub></p>
</div>

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console Overview" src="../../assets/screenshots/console-overview-light.png" width="920" />
  </picture>
</div>

| تحليل جلسات الذكاء الاصطناعي واستنزاف التوكن | موصلات خوادم الويب والوكلاء العكسيين |
| :---: | :---: |
| ![Forensics](../../assets/screenshots/console-forensics-dark.png) | ![Web Connectors](../../assets/screenshots/console-iis-connectors-light.png) |
| **درع Prompt Shield ومحاكاة السياسات Dry-Run** | **لوحة القياس بالوضع الداكن** |
| ![Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Console Dark](../../assets/screenshots/console-overview-dark.png) |

---

<div dir="rtl">

## التشغيل السريع ودورة الحياة الكاملة

للاطلاع على أدلة التشغيل الكاملة لجميع المنصات المدعومة، راجع [دليل التشغيل الشامل (Linux، macOS، Windows، Docker، البروكسي)](../OPERATIONS-GUIDE.md) و[دليل Windows Server و IIS 10+](../WINDOWS-IIS.md).

### الخيار 1: Docker Compose (Linux / macOS / Windows)

</div>

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

<div dir="rtl">

- الخادم المحمي: `http://127.0.0.1:8080` (اربط `-p 80:8080 -p 443:8443` لتشغيل TLS العام)
- لوحة التحكم Command Console (واجهة `127.0.0.1` المحلية): `http://127.0.0.1:9090`
- اختبار مصيدة بيانات الاعتماد بأمان تام: `curl -i http://127.0.0.1:8080/.env`

### الخيار 2: حزم Linux الأصلية (`.deb`، `.rpm`، `.apk`) والملفات الثنائية الثابتة

يتضمن كل إصدار على GitHub Releases حزماً محسّنة بتقنية PGO ومحصّنة أمنياً (`LimitNOFILE=1048576`، وضبط نواة `99-mazetrix.conf`، ومستخدم `mazetrix` غير جذري، وتكامل UFW/Firewalld/SELinux/OpenRC):

</div>

```bash
# Debian / Ubuntu (.deb — amd64 or arm64)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_amd64.deb
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo dpkg -i mazetrix_1.8.1_linux_amd64.deb

# RHEL 9 / Rocky 9 / AlmaLinux 9 / Oracle Linux 9 / CentOS Stream 9 (.el9.rpm, GOAMD64=v2)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el9.x86_64.rpm

# RHEL 8 / Rocky 8 / AlmaLinux 8 / Oracle Linux 8 / CentOS 7-8 (.el8.rpm, GOAMD64=v1)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el8.x86_64.rpm

# Alpine Linux (.apk — x86_64 or aarch64, includes /etc/init.d/mazetrix)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_x86_64.apk
sudo apk add --allow-untrusted mazetrix_1.8.1_linux_x86_64.apk
```

<div dir="rtl">

أو ثبّت الملف التنفيذي الثابت المستقل مباشرة (`linux/amd64`، `linux/arm64`، `darwin/arm64`، `windows/amd64`):

</div>

```bash
# Example: Linux x86_64 (use mazetrix-linux-arm64 or mazetrix-darwin-arm64 on ARM/Apple Silicon)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-linux-amd64
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo install -m 0755 mazetrix-linux-amd64 /usr/local/bin/mazetrix
mazetrix selftest -tells
mazetrix selftest -suspect
```

<div dir="rtl">

### الخيار 3: البناء أو التثبيت المباشر عبر Go 1.27+

</div>

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
```

<div dir="rtl">

تحقق من اجتياز جميع فحوص التخفي الـ `42/42` في أي وقت:

</div>

```bash
mazetrix selftest -tells
mazetrix selftest -suspect
```

<div dir="rtl">

### الخيار 4: إضافة Windows Server و IIS 10+ الأصلية (PowerShell كمسؤول)

نزّل الملف التنفيذي الجاهز `mazetrix-windows-amd64.exe` مباشرة عبر PowerShell دون الحاجة إلى Go أو Visual Studio أو أي SDK خارجي (يقوم `Install-MazetrixIIS.ps1` بترجمة `MazetrixHttpModule.cs` عبر مترجم `.NET Framework 4.x csc.exe /langversion:5` المدمج في النظام ويضبط `<httpErrors existingResponse="PassThrough" />` تلقائياً):

</div>

```powershell
# 1. Download pre-built Windows x86_64 binary and verify SHA-256 checksum (Server 2016–2025)
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-windows-amd64.exe" -OutFile .\mazetrix-windows-amd64.exe
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS" -OutFile .\SHA256SUMS
$expected = ((Select-String -Path .\SHA256SUMS -Pattern "mazetrix-windows-amd64\.exe$").Line -split '\s+')[0]
if ((Get-FileHash .\mazetrix-windows-amd64.exe -Algorithm SHA256).Hash.ToLower() -ne $expected.ToLower()) { throw "SHA256 mismatch" }

# 2. Install native Win32 SCM Windows service and provision Machine tokens
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield

# 3. Compile MazetrixHttpModule and attach cleanly to IIS (<=10 ms Fail-Open)
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```

<div dir="rtl">

- **Windows Server 2016 / 2019 / 2022 / 2025:** دعم كامل لخدمة Win32 SCM الأصلية `mazetrix.exe` مع وحدة IIS 10.0 المحلية `MazetrixHttpModule` (أو بوابة DMZ مستقلة).
- **الإصدارات القديمة Windows Server 2012 / 2012 R2 (IIS 8.0 / 8.5):** شغّل `Install-MazetrixIIS.ps1` (`csc.exe /langversion:5` مع `.NET 4.5+`) ووجّه `-SidecarUrl` إلى عقدة Sidecar تعمل على Linux أو Windows Server 2016+. خطوات البناء الاختياري من مصدر Go 1.27+ وإعداد ARR والمسارات الآمنة لـ ASP.NET وإلغاء التثبيت بأمر واحد (`-Uninstall`) موثقة في [دليل Windows Server و IIS 10+](../WINDOWS-IIS.md).

### تسجيل الدخول إلى لوحة التحكم (`:9090`) والترقية بدون توقف

- افتح `http://127.0.0.1:9090/` عند التشغيل الأول (أو عبر نفق SSH: `ssh -N -L 9090:127.0.0.1:9090 ops@host`) لإكمال إعداد حساب Super Admin الأول (اسم المستخدم، وكلمة المرور، ومصادقة TOTP الثنائية الاختيارية المكونة من 6 أرقام). أدر الحسابات أو استعدها في أي وقت عبر `mazetrix user set -config mazetrix.json -user admin -password '...'`.
- لتشغيل الإنتاج الفعلي على المنفذين `80` و `443`، أبقِ Nginx/Apache/IIS مستمعاً على `80`/`443` في وضع Sidecar (`127.0.0.1:9081`) أو شغّل Gateway المستقل بشهادات TLS مع `-p 80:8080 -p 443:8443`.
- أعد تحميل القواعد دون إسقاط أي اتصال نشط عبر `mazetrix check-config` ثم `systemctl reload mazetrix` (`SIGHUP`)، أو اتبع خطوات ترقية الحزم `.deb`/`.rpm`/`.apk` والاستبدال الذري للملف التنفيذي في [دليل التشغيل الشامل](../OPERATIONS-GUIDE.md).

---

## الركائز الخمس لمكافحة الذكاء الاصطناعي

| الركيزة | التهديد المستهدف | آلية العمل |
| :--- | :--- | :--- |
| 1. توثيق RFC 9421 Web Bot Auth وحماية SEO | حجب Googlebot/Bingbot بالخطأ أو انتحال هوية زاحفات البحث | التحقق من تواقيع رسائل HTTP بنظام Ed25519 (`Signature` / `Signature-Input`) مع فحص DNS العكسي و ASN لمحركات البحث وشهادات ACME. |
| 2. متاهة الهدف المتحرك متعددة الأشكال ومصائد A2A/JWKS و HTTP Tarpit | زاحفات LLM العشوائية (`Bytespider`، `CCBot`، `GPTBot`) ووكلاء استطلاع A2A/MCP/OIDC | تدوير قواعد المسارات كل `12h`/`6h` (`InfraSeed` MTD)، ومصائد بطاقات الوكلاء `/.well-known/agent.json` ومفاتيح OIDC/JWKS `kid` المغلفة بـ SIV 80-bit، ومصائد `/labyrinth/`، وعقود التتبع `X-Cursor-Lease`. |
| 3. كاشف انتحال JA4 + بصمات الوكلاء المؤتمتة + 8 قوالب CMS | وكلاء الاختراق والـ Fuzzing الذاتيون (`XBOW`، `Strix`، `Artex`، `PentAGI`، `Schemathesis`، `curl_cffi`) | كشف تناقضات بصمة `JA4` وترويسات Fetch-Metadata في `curl_cffi`، وهجمات DNS-rebinding IMDSv2 SSRF، وتلاعب ترويسات JOSE `jwk`/`kid`/`x5c` وفق RFC 8259، وتضخيم عمق/أسماء GraphQL في المسارات المخصصة و multipart، مع 8 ملفات CMS جاهزة. |
| 4. تحدي Web-Worker PoW التكيفي ومفاتيح Tier-128 عديمة الفواصل | ماسحات بيانات الاعتماد التي تفحص `/.env` و `/.git/config` و `/backup.sql` | المتصفحات الحقيقية لا ترى شاشة انتظار أبداً؛ الجلسات المشبوهة تحل SHA-256 PoW داخل Web Worker؛ فحوص `.env` تتلقى رموز Tier-128 Base62 (`sk_live_51...`) تسترجع نسب `(SessionID, Epoch, Slot, HopDepth)` فور إعادة استخدامها دون تخزين حالة. |
| 5. ساحة الرحلة الخالية من المؤشرات، ولوحة الدروع الأربعة، و SSH Tarpit | الاستطلاع متعدد المراحل، والتنقل عبر عناوين IP، وهجمات المنفذ 22 | ساحة ذاكرة بحجم `13.5 MiB` بـ `0` مؤشرات GC تشغّل مصفوفة الدروع الأربعة المضادة للذكاء الاصطناعي، ومخطط DAG ذي 6 مراحل لسلسلة الهجوم، وتدفق Sankey، ورادار الحلقات الثلاث، وأزرار العزل/تدوير الـ Epoch بنقرة واحدة، ومصيدة SSH البطيئة على `:9090`. |

---

## عرض توضيحي خطوة بخطوة

تسجيل حي متكامل: مرور الزوار الحقيقيين عبر Sidecar خلال `0.04–0.17 ms` &larr; فحص `curl /.env` وإصدار مفاتيح Tier-128 AES-128 / CRC32 وهمية مطابقة للصيغة &larr; متاهة Markov متعددة الأشكال &larr; التحقيق الجنائي على لوحة `:9090`.

<details>
<summary><strong>مشاهدة العرض التوضيحي لمدة 27 ثانية (إيقاع هادئ &mdash; اضغط للفتح)</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## أنماط النشر والتشغيل

1. النموذج 1 (إضافة جانبية Sidecar، `mode: sidecar`): يعمل بجانب Nginx أو Apache أو IIS أو Envoy أو HAProxy أو Traefik عبر `mazetrix attach -stack nginx -target /etc/nginx/conf.d/app.conf`. يشتق `internal_prefix` من `MAZETRIX_SECRET` (`MAZETRIX_INTERNAL_PREFIX` داخل `mazetrix.env`) ويضمن تمرير الحركة (Fail-Open) خلال أقل من `10 ms` عند ضغط الحمل أو إعادة التشغيل.
2. النموذج 2 (بوابة مستقلة Gateway، `mode: gateway`): يعمل كوكيل عكسي TLS 1.2+ HTTP/2 مع التقاط مباشر لبصمة ClientHello `JA4` (`internal/fingerprint`)، ودعم `PROXY protocol v2`، وإعادة تحميل فورية عبر `SIGHUP`.

نفّذ فحوص الجاهزية قبل تحويل حركة المرور الحية:

</div>

```bash
mazetrix profiles list
mazetrix doctor -config mazetrix.json
```

<div dir="rtl">

---

## مقارنة مع الأدوات ذات الصلة

| القدرة | Mazetrix | Anubis | Endlessh | Fail2ban | CrowdSec |
| :--- | :--- | :--- | :--- | :--- | :--- |
| اللغة والتبعيات الخارجية | Go 1.27 (0 تبعيات خارجية) | Go | C | Python | Go + SQLite/Hub |
| توثيق RFC 9421 + فحص rDNS لمحركات البحث | مدمج | جزئي / يدوي | لا | لا | AppSec / Bouncer |
| متاهة الذكاء الاصطناعي متعددة الأشكال + مصائد A2A/JWKS | مدمج | لا (PoW فقط) | SSH فقط | لا | لا |
| تحدي Web-Worker PoW التكيفي | مدمج | نعم | لا | لا | Bouncer إضافي |
| كشف انتحال JA4 + Fetch-Metadata (`curl_cffi`) | مدمج | لا | لا | لا | جزئي |
| صد وكلاء الاختراق والـ Fuzzing (`XBOW`/`Strix`/`Artex`/`PentAGI`/`Schemathesis`) | مدمج | لا | لا | تعابير السجلات | أنماط |
| وضع Sidecar بضمان Fail-Open أقل من 10 ms | مدمج | وكيل عكسي | منفذ مستقل | متتبع سجلات | Bouncer |
| مصيدة SSH البطيئة (Slow-Banner Tarpit) | مدمج | لا | نعم | حظر IP فقط | حظر IP فقط |

---

## معايير الأداء الموثقة

قيس الأداء على معالج Apple M3 Max (14 نواة ARM64، Go 1.27 مع تفعيل PGO، `profile=balanced`، `enforce=full`، وتفعيل `X-Mazetrix-Connector-Token`، مع صفر وحدات Go خارجية):

| عبء العمل / الاختبار | قبل التحسين (قفل واحد + مسح تراجعي) | بعد التحسين (64 شظية + مسار ساخن صفري التخصيص + PGO) | نسبة التحسن |
| :--- | :--- | :--- | :--- |
| `BenchmarkGatewayMixedHistogram-14` (داخل العملية) | `8,335–8,545 ns/op` · `89–91 µs` p50 · `450–494 µs` p99 · `117k–120k rps` · `14,546 B/op` (`168 allocs`) | **`1,736 ns/op`** · **`14.0 µs` p50** · **`173 µs` p99** · **`575,988 rps`** · **`188 B/op`** (`2 allocs`) | **إنتاجية أعلى 4.8×**، **تخصيص ذاكرة أقل 98.7%** |
| `BenchmarkPassThrough` (حقن فخ HTML على `/` + gzip) | `72,013 B/op` (`483 allocs`) | **`27,082 B/op`** (`318 allocs`) | **تخصيصات أقل بنسبة 62%** |
| Sidecar حي عبر Unix Socket (`c=1` / `c=16` / `c=64`) | `c=1: 15,440 rps (p50 0.061 ms)` · `c=64: 134,120 rps (p50 0.399 ms, p99 1.854 ms)` | **`c=1: 16,751 rps (p50 0.057 ms)`** · **`c=16: 84,360 rps (p50 0.166 ms)`** · **`c=64: 141,552 rps (p50 0.400 ms, p99 1.447 ms)`** | **+8.5% اتصال فردي**، **-22% زمن p99 عند c=64** |
| Sidecar حي عبر Loopback TCP (`c=1` / `c=16` / `c=64`) | `c=1: 11,535 rps (p50 0.078 ms, p99 0.195 ms)` · `c=64: 105,287 rps (p50 0.463 ms)` | **`c=1: 21,496 rps (p50 0.041 ms, p99 0.128 ms)`** · **`c=16: 76,683 rps (p50 0.194 ms)`** · **`c=64: 113,546 rps (p50 0.434 ms)`** | **+59% اتصال فردي**، **41 µs p50**، **0 تذبذب** |

**القياسات و Prometheus `/metrics`:** تعرض الواجهتان `:9090/api/summary` و `:9090/metrics` مدرجات تكرارية بلا أقفال (281 شريحة بنافذة متحركة 60 ثانية) لزمن `inspect_latency` و `sidecar_latency` (`p50`/`p95`/`p99`/`max`)، واستهلاك المعالج الفعلي `process_cpu_sec`، وسلاسل زمنية بفاصل 5 ثوانٍ، وحالة مستمعي الحلقات 1/2/3.

**لماذا مكتبة Go 1.27 القياسية الصافية (بدلاً من إعادة الكتابة بلغة Rust):** عند زمن فحص داخلي يبلغ `0.014 ms` (`14.0 µs` بمعدل `575,988 rps` و `188 B/op`) وزمن رحلة Sidecar يبلغ `0.041–0.17 ms` عبر Loopback/Unix (`c=1..16`)، تفوق تكلفة جدولة مقابس النواة في نظام التشغيل أي فرق حسابي بين اللغات. يتيح الاعتماد الحصري على مكتبة Go 1.27 القياسية الحفاظ على صفر تبعيات خارجية، والترجمة المتقاطعة لملف تنفيذي واحد (`linux`/`darwin`/`windows`)، وجامع القمامة Green Tea GC، والضبط التلقائي لحاويات cgroup (`GOMAXPROCS`/`GOMEMLIMIT`)، وتشفير TLS 1.3 الهجين المقاوم للكم (`X25519MLKEM768`) دون تعقيدات CGo FFI.

---

## التصميم الأمني ومبدأ كيركهوفس (Kerckhoffs)

تُشتق جميع مسارات المصائد (`internal_prefix`)، وبذور طوبولوجيا الهدف المتحرك (`InfraSeed`)، ومغلفات المفاتيح الوهمية Tier-128 Base62 (`internal/token`)، والترويسات الداخلية في Mazetrix ديناميكياً عبر `HMAC-SHA256(MAZETRIX_SECRET, ...)` بدلاً من أي بصمات ثابتة في الكود المصدري العام. ويعيد مسار الفحص `/healthz` الاستجابة `{"status":"ok"}` فقط دون أي إشارة لاسم المنتج (`42/42` فحصاً في `mazetrix selftest -tells`).

---

## المؤلف والدعم التطوعي

برنامج Mazetrix حر ومفتوح المصدر منشور بموجب رخصة GNU AGPL-3.0 من تطوير PhuongNA (`@misecx`). جميع المزايا في هذا المستودع متاحة بالكامل دون مفاتيح ترخيص أو حواجز دفع.

إذا ساهم Mazetrix في توفير عرض النطاق الترددي أو صد الضجيج الآلي على خوادمك، فإن الرعاية الشخصية التطوعية عبر [GitHub Sponsors](https://github.com/sponsors/misecx) أو [mazetrix.pages.dev/ar/#donate](https://mazetrix.pages.dev/ar/#donate) تساعد على تمويل الصيانة وإضافة ملفات تعريف جديدة للمنصات مفتوحة المصدر. الرعاية تطوعية تماماً ولا يترتب عليها أي تقييد للمزايا أو التزامات دعم تجارية.

## المساهمة والإبلاغ الأمني

نرحب بطلبات السحب (Pull Requests) لإضافة ملفات CMS والموصلات الخفيفة وفحوص التخفي. راجع [CONTRIBUTING.md](../../CONTRIBUTING.md) و [SECURITY.md](../../SECURITY.md).

</div>
