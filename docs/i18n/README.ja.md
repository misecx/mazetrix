<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>外部依存ゼロの Go 製サイバーデセプション・プロキシ、RFC 9421 Web Bot Auth、AI ラビリンス、Web-Worker PoW 防御（サイドカー <code>0.06-0.17 ms p50</code>、10 ms 未満の Fail-Open、単一静的バイナリ）。</p>
  <p><a href="https://mazetrix.pages.dev">公式サイト</a> | <a href="#30-秒クイックスタート">クイックスタート</a> | <a href="#作者と任意スポンサーシップ">スポンサー</a></p>
  <p><a href="./README.ar.md">Arabic (العربية)</a> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <a href="./README.fr.md">Français</a> &middot; <strong>Japanese (日本語)</strong> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#5つの反-ai-防壁)

AI スクレイパーや自律型ペネトレーションテストエージェント（`Artex`、`Strix`、`PentAGI`）は `robots.txt` を無視し、プロキシ IP を頻繁に切り替えます。一律に `403` を返すと検索エンジンのクロール（SEO）を損ねたり、即座に別 IP から再試行されたりします。

Mazetrix は正当なブラウザや検証済み検索クローラーを `0.06-0.17 ms p50` でオリジンへ通しつつ、未許可の AI クローラーと攻撃エージェントを無限 Markov ラビリンス、低負荷 HTTP Tarpit、動的ハニーポット認証情報へ誘導します。


<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console" src="../../assets/screenshots/console-overview-light.png" width="900" />
  </picture>
</div>

| AI セッション・フォレンジックとトークン消費 | Windows Server & IIS 10+ コネクタ |
| :---: | :---: |
| ![Forensics](../../assets/screenshots/console-forensics-dark.png) | ![Windows IIS](../../assets/screenshots/console-iis-connectors-light.png) |
| **AI Prompt Shield & ポリシー Dry-Run** | **ダークテーマ概要画面** |
| ![Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Console Dark](../../assets/screenshots/console-overview-dark.png) |

---

## 30 秒クイックスタート

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

- 保護対象オリジン：`http://127.0.0.1:8080`
- ローカルコンソール（`127.0.0.1`）：`http://127.0.0.1:9090`
- おとりエンドポイント確認：`curl -i http://127.0.0.1:8080/.env`

Go 1.27+ での直接ビルド・検証手順：

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
mazetrix selftest -tells
```


### Windows IIS・コンソールログイン (:9090)・無停止アップグレード

運用ライフサイクル詳細: [運用ガイド（導入・ログイン・SIGHUP 更新）](../OPERATIONS-GUIDE.md) / [Windows Server & IIS 10+ ガイド](../WINDOWS-IIS.md):

```powershell
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\dist\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```
### 管理コンソール初回設定 (:9090)、本番 `80`/`443`、リリースバイナリ

- 初回セットアップ (:9090): `http://127.0.0.1:9090/`（リモート時は `ssh -N -L 9090:127.0.0.1:9090 ops@host`）を開き、ユーザー名・パスワード・任意の 6 桁 TOTP OTP で最初の `super_admin` を作成します（静的 Web トークンは無効）。復旧や追加は `mazetrix user set -config mazetrix.json -user admin -password '...'` を実行します。
- 本番ポート `80` / `443`: Nginx/Apache/IIS の背面 Sidecar (`127.0.0.1:9081`) で運用するか、TLS 付き Gateway (`-p 80:8080 -p 443:8443`) で公開できます。
- GitHub Releases バイナリ: `mazetrix-linux-amd64`、`mazetrix-linux-arm64`、`mazetrix-darwin-arm64`、`mazetrix-windows-amd64.exe` および `SHA256SUMS` を配布しています。

---

## 5つの反 AI 防壁

| 防壁 | 対象 | 仕組み |
| :--- | :--- | :--- |
| 1. RFC 9421 認証 & SEO 保護 | Googlebot/Bingbot の誤遮断 | Ed25519 HTTP 署名（`Signature` / `Signature-Input`）および rDNS/ASN を検証します。 |
| 2. AI ラビリンス & HTTP Tarpit | LLM クローラー（`Bytespider`、`CCBot`） | CSP 準拠の隠しトラップを埋め込み、省メモリな低速 Markov 迷路へ誘導します。 |
| 3. JA4 + エージェント検知 + 8 CMS プリセット | `Artex`、`Strix`、`PentAGI` | `JA4` 不一致や OAST 通信を検知し、`wordpress`、`joomla`、`drupal`、`ghost`、`strapi`、`laravel`、`nextjs-spa`、`generic` を内蔵します。 |
| 4. 適応型 Web-Worker PoW & ハニークレデンシャル | `/.env`、`/.git/config`、`/backup.sql` 探索 | 正規ブラウザに待機画面を出さず、HMAC 由来の偽認証情報の再利用を即座に検知します。 |
| 5. SSH スローバナー Tarpit | ポート 22 の総当たり攻撃 | SSH スキャナーを遅延させ、消費した時間とトークン量を `:9090` に記録します。 |

## ウォークスルー・デモ

4 ステップの実演フロー：`0.06-0.17 ms p50` 正規パススルー &rarr; `curl /.env` への AES-128 / CRC32 準拠デコイ鍵返却 &rarr; Markov 迷宮ターピット &rarr; `:9090` コンソール解析。

<details>
<summary><strong>27 秒デモを見る（読みやすい低速ペース &mdash; クリックで展開）</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## デプロイモード

- **Sidecar モード (`mode: sidecar`)**：Nginx、Apache、IIS、Envoy、HAProxy、Traefik に `mazetrix attach` で接続し、`10 ms` 以内の Fail-Open を保証します。
- **Gateway モード (`mode: gateway`)**：`JA4` フィンガープリント取得と `SIGHUP` 無停止リロードを備えたスタンドアロン TLS 1.2+/HTTP/2 リバースプロキシです。

## 作者と任意スポンサーシップ

Mazetrix は PhuongNA（`@misecx`）によって GNU AGPL-3.0 ライセンスで公開されている完全無料のオープンソースソフトウェアです。維持・開発への任意のご支援は [GitHub Sponsors](https://github.com/sponsors/misecx) または [mazetrix.pages.dev/#donate](https://mazetrix.pages.dev/#donate) より受け付けています。

## コントリビューション

プルリクエストや脆弱性報告のガイドラインは [CONTRIBUTING.md](../../CONTRIBUTING.md) と [SECURITY.md](../../SECURITY.md) をご覧ください。
