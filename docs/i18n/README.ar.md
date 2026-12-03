<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>وكيل خداع سيبراني بلغة Go دون تبعيات خارجية، مع توثيق RFC 9421، ومتاهة ذكاء اصطناعي، ودرع Web-Worker PoW (فحص جانبي <code>0.36 ms</code> وآلية Fail-Open أقل من 10 ms).</p>
  <p><a href="https://mazetrix.pages.dev">الموقع</a> | <a href="#التشغيل-السريع-في-30-ثانية">التشغيل السريع</a> | <a href="#المؤلف-والدعم-التطوعي">الدعم التطوعي</a></p>
  <p><strong>Arabic (العربية)</strong> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <a href="./README.fr.md">Français</a> &middot; <a href="./README.ja.md">Japanese (日本語)</a> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#الركائز-الخمس-لمكافحة-الذكاء-الاصطناعي)

<div dir="rtl">

تتجاهل برامج زحف الذكاء الاصطناعي وأدوات الاختبار المؤتمتة (`Artex`، `Strix`، `PentAGI`) ملف `robots.txt` وتبدّل عناوين البروكسي باستمرار. يؤدي الرد برمز `403` مباشرة إلى كسر فهرسة محركات البحث أو دفع المهاجمين لتدوير العناوين.

يمرر Mazetrix محركات البحث الموثقة والزوار الحقيقيين إلى الخادم الأصلي خلال `0.36 ms`، بينما يوجه الزاحفات غير المصرح لها ووكلاء الاختراق الآليين إلى متاهة نصوص Markov لا نهائية ومصائد بطيئة ومفاتيح وهمية متعددة الأشكال لاستنزاف وقت المهاجم وميزانية الـ Token لديه.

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

أو التثبيت مباشرة عبر Go 1.24+:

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

## أنماط التشغيل

- **Sidecar (`mode: sidecar`)**: يعمل بجانب Nginx و Apache و IIS و Envoy و HAProxy و Traefik عبر `mazetrix attach` مع ضمان Fail-Open أقل من `10 ms`.
- **Gateway (`mode: gateway`)**: وكيل عكسي TLS 1.2+/HTTP/2 مع التقاط بصمة `JA4` ودعم `PROXY protocol v2`.

## المؤلف والدعم التطوعي

مشروع Mazetrix مجاني ومفتوح المصدر بموجب رخصة GNU AGPL-3.0 من تطوير PhuongNA (`@misecx`). يمكن دعم البحث المستمر تطوعيا عبر [GitHub Sponsors](https://github.com/sponsors/misecx) أو [mazetrix.pages.dev/#donate](https://mazetrix.pages.dev/#donate) أو عبر VietQR الشخصي أدناه دون أي قيود على المزايا.

</div>

<details>
<summary>Personal VietQR / Napas 247 (SACOMBANK - Nguyen Anh Phuong)</summary>
<p><img src="../../assets/vietqr-donate.png" alt="VietQR Napas 247 - Nguyen Anh Phuong - SACOMBANK 68989" width="240" /></p>
<p>Bank: SACOMBANK (Napas 247) | Account Holder: NGUYEN ANH PHUONG | Account No.: <code>68989</code> | Memo: <code>CHUYEN TIEN NHANH QUA QR</code></p>
</details>

<div dir="rtl">

## المساهمة والأمان

راجع [CONTRIBUTING.md](../../CONTRIBUTING.md) و [SECURITY.md](../../SECURITY.md).

</div>
