<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>وكيل خداع سيبراني بلغة Go دون تبعيات خارجية، مع توثيق RFC 9421، ومتاهة ذكاء اصطناعي، ودرع Web-Worker PoW (فحص جانبي <code>0.06-0.17 ms p50</code> وآلية Fail-Open أقل من 10 ms).</p>
  <p><a href="https://mazetrix.pages.dev">الموقع</a> | <a href="#التشغيل-السريع-في-30-ثانية">التشغيل السريع</a> | <a href="#المؤلف-والدعم-التطوعي">الدعم التطوعي</a></p>
  <p><strong>Arabic (العربية)</strong> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <a href="./README.fr.md">Français</a> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#الركائز-الخمس-لمكافحة-الذكاء-الاصطناعي)

<div dir="rtl">

تتجاهل برامج زحف الذكاء الاصطناعي وأدوات الاختبار المؤتمتة (`Artex`، `Strix`، `PentAGI`) ملف `robots.txt` وتبدّل عناوين البروكسي باستمرار. يؤدي الرد برمز `403` مباشرة إلى كسر فهرسة محركات البحث أو دفع المهاجمين لتدوير العناوين.

يمرر Mazetrix محركات البحث الموثقة والزوار الحقيقيين إلى الخادم الأصلي خلال `0.06-0.17 ms p50`، بينما يوجه الزاحفات غير المصرح لها ووكلاء الاختراق الآليين إلى متاهة نصوص Markov لا نهائية ومصائد بطيئة ومفاتيح وهمية متعددة الأشكال لاستنزاف وقت المهاجم وميزانية الـ Token لديه.


## التشغيل السريع في 30 ثانية

</div>

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

<div dir="rtl">

- التطبيق المحمي: `http://127.0.0.1:8080`
- لوحة التحكم المحلية: `http://127.0.0.1:9090`
- اختبار مصيدة `/.env`: `curl -i http://127.0.0.1:8080/.env`

أو التثبيت مباشرة عبر Go 1.27+:

</div>

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
mazetrix selftest -tells
```

<div dir="rtl">

## الركائز الخمس لمكافحة الذكاء الاصطناعي

| الركيزة | المشكلة المستهدفة | آلية العمل |
| :--- | :--- | :--- |
| 1. توثيق RFC 9421 وحماية SEO | حجب Googlebot/Bingbot بالخطأ | التحقق من تواقيع Ed25519 وعكس DNS لمحركات البحث وشهادات ACME. |
| 2. متاهة الذكاء الاصطناعي و Tarpit | زاحفات LLM المخالفة لـ `robots.txt` | حقن روابط فخ مخفية متوافقة مع CSP وتوجيه البوتات لمتاهة Markov منخفضة الذاكرة. |
| 3. بصمة JA4 + كشف Artex/Strix/PentAGI + 8 ملفات CMS | وكلاء الاختبار المؤتمتة وضجيج الماسحات | كشف تعارض `JA4` واستدعاءات OAST مع دعم `wordpress` و `joomla` و `drupal` و `ghost` و `strapi` و `laravel` و `nextjs-spa` و `generic`. |
| 4. تحدي Web-Worker PoW والمفاتيح الوهمية | فحص ملفات `/.env` و `/.git/config` | المتصفحات الحقيقية تمر دون انتظار؛ المفاتيح الوهمية المشتقة من HMAC تنطلق فور إعادة استخدامها. |
| 5. مصيدة SSH البطيئة ومقاييس الاستنزاف | هجمات التخمين على المنفذ 22 | خدمة SSH بطيئة مدمجة مع عداد ساعات الاستنزاف في Console `:9090`. |

## عرض توضيحي (Walkthrough Demo)

تدفق عملي خطوة بخطوة: مرور مباشر خلال `0.06–0.17 ms p50` &larr; فحص `/.env` وإصدار مفاتيح وهمية صالحة AES-128 / CRC32 &larr; متاهة Markov &larr; تحليلات لوحة التحكم `:9090`.

<details>
<summary><strong>مشاهدة العرض التوضيحي البطيء 27 ثانية (اضغط للفتح)</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

## أنماط التشغيل

- **Sidecar (`mode: sidecar`)**: يعمل بجانب Nginx و Apache و IIS و Envoy و HAProxy و Traefik عبر `mazetrix attach` مع ضمان Fail-Open أقل من `10 ms`.
- **Gateway (`mode: gateway`)**: وكيل عكسي TLS 1.2+/HTTP/2 مع التقاط بصمة `JA4` ودعم `PROXY protocol v2`.

## المؤلف والدعم التطوعي

مشروع Mazetrix مجاني ومفتوح المصدر بموجب رخصة GNU AGPL-3.0 من تطوير PhuongNA (`@misecx`). يمكن دعم البحث المستمر تطوعيا عبر [GitHub Sponsors](https://github.com/sponsors/misecx) أو [mazetrix.pages.dev/#donate](https://mazetrix.pages.dev/#donate) دون أي قيود على المزايا.

## المساهمة والأمان

راجع [CONTRIBUTING.md](../../CONTRIBUTING.md) و [SECURITY.md](../../SECURITY.md).

</div>


<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console" src="../../assets/screenshots/console-overview-light.png" width="900" />
  </picture>
</div>

| تحليل جلسات الذكاء الاصطناعي واستنزاف التوكن | موصلات Windows Server و IIS 10+ |
| :---: | :---: |
| ![Forensics](../../assets/screenshots/console-forensics-dark.png) | ![Windows IIS](../../assets/screenshots/console-iis-connectors-light.png) |
| **درع Prompt Shield واختبار السياسات** | **نظرة عامة بالوضع الداكن** |
| ![Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Console Dark](../../assets/screenshots/console-overview-dark.png) |


### Windows IIS وتسجيل الدخول والترقية

راجع [دليل التشغيل الكامل (التثبيت، الدخول :9090، الترقية بدون توقف)](../OPERATIONS-GUIDE.md) و[دليل Windows Server و IIS 10+](../WINDOWS-IIS.md):

```powershell
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\dist\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```
### إعداد لوحة التحكم (:9090)، التشغيل الفعلي `80`/`443` والإصدارات الجاهزة

- الإعداد الأول للمشرف (`:9090`): افتح `http://127.0.0.1:9090/` (أو عبر نفق SSH: `ssh -N -L 9090:127.0.0.1:9090 ops@host`) لإنشاء أول حساب `super_admin` باسم مستخدم وكلمة مرور ومصادقة TOTP ثنائية اختيارية (بدون رمز ثابت على الويب). استرجع أو أضف الحسابات في أي وقت عبر `mazetrix user set -config mazetrix.json -user admin -password '...'`.
- منفذا الإنتاج `80` و `443`: أبقِ Nginx/Apache/IIS على `80`/`443` في وضع Sidecar (`127.0.0.1:9081`)، أو شغّل Gateway مع شهادات TLS ومنافذ `-p 80:8080 -p 443:8443`.
- ملفات GitHub Releases الجاهزة: حمّل `mazetrix-linux-amd64` أو `mazetrix-linux-arm64` أو `mazetrix-darwin-arm64` أو `mazetrix-windows-amd64.exe` وتحقق من `SHA256SUMS`.
