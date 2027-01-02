<div align="center">
  <p><picture><source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-logo-dark.svg" /><source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-logo-light.svg" /><img alt="Mazetrix Logo" src="../../assets/mazetrix-logo-light.svg" width="320" height="64" /></picture></p>
  <p>セルフホスト型・外部依存ゼロの純粋 Go 製<strong>能動的サイバー防御＆対 AI 迷宮（Labyrinth）</strong>基盤：攻撃と自律 AI エージェントをマイクロ秒で即時検知し、無料の <code>HTTP 403</code> 偵察オラクルを遮断して自動攻撃を「容易でも安価でもなく」し、侵入者を 16 サービス × 66,304 ホストの仮想企業迷宮へ誘導（Sidecar <code>0.04–0.17 ms</code> p50、10 ms 未満の Fail-Open、Linux / macOS / Windows IIS / Docker 対応の約 ~12 MB 単一静的バイナリ）。</p>
  <p><a href="https://mazetrix.pages.dev/ja/">公式サイト</a> | <a href="#クイックスタートと運用ライフサイクル">クイックスタート</a> | <a href="#ウォークスルーデモ">デモ</a> | <a href="../OPERATIONS-GUIDE.md">運用ガイド（全 OS）</a> | <a href="../WINDOWS-IIS.md">Windows IIS</a> | <a href="#作者と任意スポンサーシップ">スポンサー</a></p>
  <p><a href="./README.ar.md">Arabic (العربية)</a> &middot; <a href="./README.zh-CN.md">Chinese (简体中文)</a> &middot; <a href="./README.de.md">Deutsch</a> &middot; <a href="../../README.md">English</a> &middot; <a href="./README.es.md">Español</a> &middot; <a href="./README.fr.md">Français</a> &middot; <strong>Japanese (日本語)</strong> &middot; <a href="./README.ko.md">Korean (한국어)</a> &middot; <a href="./README.pt-BR.md">Português</a> &middot; <a href="./README.ru.md">Russian (Русский)</a> &middot; <a href="./README.vi.md">Tiếng Việt</a></p>
</div>

[![Go Version](https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=flat-square&logo=go)](../../go.mod) [![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square)](../../LICENSE) [![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20external-success?style=flat-square)](../../go.mod) [![RFC 9421](https://img.shields.io/badge/Web%20Bot%20Auth-RFC%209421-orange?style=flat-square)](#5つの反-ai-防壁) [![Sidecar p50](https://img.shields.io/badge/Sidecar%20p50-0.05%E2%80%930.17%20ms-informational?style=flat-square)](#検証済みパフォーマンスベンチマーク) [![Zero-Tell Stealth](https://img.shields.io/badge/Zero--Tell-42%2F42-success?style=flat-square)](#クイックスタートと運用ライフサイクル) [![Suspect Audit](https://img.shields.io/badge/Suspect%20Audit-24%2F24-success?style=flat-square)](#クイックスタートと運用ライフサイクル) [![Agentic Defense](https://img.shields.io/badge/Pentest%20Agents-CyberStrike%20%7C%20Decepticon%20%7C%20HexStrike%20%7C%20Cairn%20%7C%20XBOW%20%7C%20Strix%20%7C%20Artex-critical?style=flat-square)](#5つの反-ai-防壁)

自律型 AI ペンテスト／レッドチームエージェント（`CyberStrike`、`Decepticon`、`HexStrike`、`Cairn`、`XBOW`、`Strix`、`Artex`、`PentAGI`、`Schemathesis`）や TLS ハンドシェイク偽装クライアント（`curl_cffi`、`tls-client`、`undici`）により、自動偵察と脆弱性悪用のコストは限りなくゼロに近づいています。さらに受動的な `HTTP 403` / `429` 遮断を返すと、防御ルールの位置を教える**無料の二値オラクル**となり、AI は数ミリ秒でペイロードを変異させて再試行します。

**Mazetrix** は受動的ブロックから**能動的防御（Active Defense）**へと非対称性を逆転させます。検証済み検索エンジン・CGNAT オフィス網・正規訪問者は Sidecar 中央値 `0.04–0.17 ms` でオリジンへ直通させつつ（インプロセス `Inspect` `14.0 µs`、`575,988 rps`、`189 B/op`、誤検知 `0.00%`、`<= 10 ms` Fail-Open）、敵対的偵察や AI エージェントを初回接触で検知し、**16 サービス × `66,304` ホストの仮想企業迷宮（`/_gw/*` Zero-DNS + Wildcard `*.domain`、`llm-gw` / `rag-kb` MCP 含む）**へと静かに誘導します。`42/42` 項目のゼロテル検査（`selftest -tells`）、`24/24` 項目の統計的反フィンガープリント監査（`selftest -suspect`、中央値 `3–4 µs`）、**状態保持因果書き込み（`4 MiB`）と `[MARK:<8hex>]` PII スクラブ**、および **8 種の `< 5 µs` Shamir `GF(256)`・Turing 認知パズル連鎖**により、自動攻撃を**容易でも安価でもなくし**、攻撃者の LLM トークン予算を消耗させながらコンソール `:9090` 上で全経路を可視化します。

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/mazetrix-labyrinth-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/mazetrix-labyrinth-light.jpg" />
    <img alt="Mazetrix Zero-FPR Fast Path and Polymorphic Deception Labyrinth Architecture" src="../../assets/mazetrix-labyrinth-light.jpg" width="920" />
  </picture>
  <p><sub><strong>誤検知ゼロ高速パスとポリモーフィック欺瞞迷宮（Active Deception Labyrinth）：</strong>正規ブラウザ・CGNAT オフィス網・RFC 9421 ボットは <code>0.04–0.17 ms</code> でオリジンへ直通し（<code>&lt;= 10 ms</code> Fail-Open、誤検知 <code>0.00%</code>）、AI ペンテストエージェントと回転プロキシ群はポリモーフィック迷宮へ隔離され（オリジン DB 負荷 <code>0</code>）、コンソール <code>:9090</code> で全ステップが追跡されます。</sub></p>
</div>

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="../../assets/screenshots/console-overview-light.png" />
    <img alt="Mazetrix CE Command Console Overview" src="../../assets/screenshots/console-overview-light.png" width="920" />
  </picture>
</div>

| AI セッション・フォレンジックとトークン消費解析 | Web サーバー &amp; リバースプロキシ接続 |
| :---: | :---: |
| ![Forensics](../../assets/screenshots/console-forensics-dark.png) | ![Web Connectors](../../assets/screenshots/console-iis-connectors-light.png) |
| **AI Prompt Shield &amp; ポリシー Dry-Run** | **ダークテーマ・クラスターテレメトリ** |
| ![Prompt Shield](../../assets/screenshots/console-policies-shield-light.png) | ![Console Dark](../../assets/screenshots/console-overview-dark.png) |

---

## クイックスタートと運用ライフサイクル

全対応 OS の詳細な運用手順書は [エンドツーエンド運用ガイド（Linux、macOS、Windows、Docker、プロキシ）](../OPERATIONS-GUIDE.md) および [Windows Server &amp; IIS 10+ ガイド](../WINDOWS-IIS.md) を参照してください。

### オプション 1: Docker Compose（Linux / macOS / Windows）

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
docker compose up -d
```

- 保護対象オリジン: `http://127.0.0.1:8080`（公開 TLS 運用時は `-p 80:8080 -p 443:8443` をマッピング）
- Command Console（`127.0.0.1` ループバック）: `http://127.0.0.1:9090`
- 実秘密情報に触れない安全なデコイ検証: `curl -i http://127.0.0.1:8080/.env`

### オプション 2: ネイティブ Linux パッケージ（`.deb`、`.rpm`、`.apk`）と静的バイナリ

すべての GitHub Release で PGO 最適化・ハードニング済みパッケージ（`LimitNOFILE=1048576`、`99-mazetrix.conf` sysctl 調整、非特権 `mazetrix` ユーザー、UFW/Firewalld/SELinux/OpenRC フック同梱）を配布しています:

```bash
# Debian / Ubuntu (.deb — amd64 または arm64)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_amd64.deb
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo dpkg -i mazetrix_1.8.1_linux_amd64.deb

# RHEL 9 / Rocky 9 / AlmaLinux 9 / Oracle Linux 9 / CentOS Stream 9 (.el9.rpm, GOAMD64=v2)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el9.x86_64.rpm

# RHEL 8 / Rocky 8 / AlmaLinux 8 / Oracle Linux 8 / CentOS 7-8 (.el8.rpm, GOAMD64=v1)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-1.8.1-1.el8.x86_64.rpm

# Alpine Linux (.apk — x86_64 または aarch64、OpenRC /etc/init.d/mazetrix 同梱)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix_1.8.1_linux_x86_64.apk
sudo apk add --allow-untrusted mazetrix_1.8.1_linux_x86_64.apk
```

または単一静的バイナリ（`linux/amd64`、`linux/arm64`、`darwin/arm64`、`windows/amd64`）を直接導入できます:

```bash
# 例: Linux x86_64（ARM / Apple Silicon 環境では mazetrix-linux-arm64 または mazetrix-darwin-arm64 を指定）
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-linux-amd64
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo install -m 0755 mazetrix-linux-amd64 /usr/local/bin/mazetrix
mazetrix selftest -tells
mazetrix selftest -suspect
```

### オプション 3: Go 1.27+ によるビルド・インストール

```bash
go install github.com/misecx/mazetrix/cmd/mazetrix@latest
mazetrix init -mode gateway -upstream http://127.0.0.1:8081 -profile balanced -stack wordpress -out mazetrix.json
set -a; . ./mazetrix.env; set +a
mazetrix run -config mazetrix.json
```

全 `42/42` 項目のハニーポット秘匿性セルフテストをいつでも実行できます:

```bash
mazetrix selftest -tells
mazetrix selftest -suspect
```

### オプション 4: ネイティブ Windows Server &amp; IIS 10+ アドオン（管理者 PowerShell）

ビルド済みの `mazetrix-windows-amd64.exe` を PowerShell で直接取得できます。Go 環境や Visual Studio、外部 SDK は一切不要です（`Install-MazetrixIIS.ps1` が OS 標準搭載の `.NET Framework 4.x csc.exe /langversion:5` で `MazetrixHttpModule.cs` をコンパイルし、`<httpErrors existingResponse="PassThrough" />` を自動構成します）:

```powershell
# 1. ビルド済み Windows x86_64 バイナリを取得し SHA-256 チェックサムを検証（Server 2016–2025）
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/mazetrix-windows-amd64.exe" -OutFile .\mazetrix-windows-amd64.exe
Invoke-WebRequest -Uri "https://github.com/misecx/mazetrix/releases/download/v1.8.1/SHA256SUMS" -OutFile .\SHA256SUMS
$expected = ((Select-String -Path .\SHA256SUMS -Pattern "mazetrix-windows-amd64\.exe$").Line -split '\s+')[0]
if ((Get-FileHash .\mazetrix-windows-amd64.exe -Algorithm SHA256).Hash.ToLower() -ne $expected.ToLower()) { throw "SHA256 mismatch" }

# 2. ネイティブ Win32 SCM サービス（MazetrixAgent）の登録とマシン秘密鍵の自動生成
.\deploy\Install-MazetrixWindows.ps1 -BinaryPath .\mazetrix-windows-amd64.exe -Mode sidecar -Profile ai-shield

# 3. MazetrixHttpModule をビルドして IIS サイトへアタッチ（<=10 ms Fail-Open）
.\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl "http://127.0.0.1:9081" -TimeoutMs 10
```

- **Windows Server 2016 / 2019 / 2022 / 2025**: ネイティブ Win32 SCM サービス `mazetrix.exe` + ローカル IIS 10.0 `MazetrixHttpModule`（または DMZ Gateway）をフルサポート。
- **レガシー Windows Server 2012 / 2012 R2（IIS 8.0 / 8.5）**: IIS ホスト上で `Install-MazetrixIIS.ps1`（`csc.exe /langversion:5`、`.NET 4.5+`）を実行し、`-SidecarUrl` を別ホスト（Linux または Windows Server 2016+）の Mazetrix Sidecar に向けて運用できます。Go 1.27+ からのソースビルド手順、ARR 構成、ASP.NET 安全ルート、1 コマンドロールバック（`-Uninstall`）は [Windows Server &amp; IIS 10+ ガイド](../WINDOWS-IIS.md) を参照してください。

### コンソール初回サインイン（`:9090`）と無停止アップグレード

- 初回起動後に `http://127.0.0.1:9090/`（リモート環境では SSH トンネル `ssh -N -L 9090:127.0.0.1:9090 ops@host`）を開き、初回セットアップウィザードで Super Admin アカウント（ユーザー名、パスワード、任意の 6 桁 2FA TOTP）を作成します。SSH 経由のアカウント追加・復旧は `mazetrix user set -config mazetrix.json -user admin -password '...'` でいつでも行えます。
- 本番の `80` / `443` トラフィックでは、Nginx/Apache/IIS を `80`/`443` に残したまま Sidecar モード（`127.0.0.1:9081`）で連携するか、TLS 証明書を設定した Standalone Gateway（`-p 80:8080 -p 443:8443`）として公開できます。
- ルール変更は `mazetrix check-config` と `systemctl reload mazetrix`（`SIGHUP`）で接続断ゼロのまま即時反映でき、`.deb`/`.rpm`/`.apk` パッケージ更新やアトミックバイナリ置換の手順は [運用ガイド](../OPERATIONS-GUIDE.md) に記載されています。

---

## 5つの反 AI 防壁

| 防壁 | 防御対象 | 動作メカニズム |
| :--- | :--- | :--- |
| 1. RFC 9421 Web Bot Auth &amp; SEO ガード | Googlebot/Bingbot の誤遮断や検索クローラー UA のなりすまし | Ed25519 HTTP メッセージ署名（`Signature` / `Signature-Input`）および検索エンジン・ACME 用の逆引き DNS / ASN を検証します。 |
| 2. ポリモーフィック移動目標ラビリンス、A2A/JWKS 罠 &amp; HTTP Tarpit | 無差別 LLM クローラー（`Bytespider`、`CCBot`、`GPTBot`）および A2A/MCP/OIDC 偵察エージェント | `12h`/`6h` 周期で変化するルート文法（`InfraSeed` MTD）、`/.well-known/agent.json` と 80-bit SIV 保護 OIDC/JWKS `kid` 鍵混乱トラップ、`/labyrinth/` クォーラムシンク、`X-Cursor-Lease` 追跡リースを展開します。 |
| 3. JA4 偽装検知 + エージェント署名 + 8 種 CMS スタック | 自律型ペンテスト &amp; API ファザー（`XBOW`、`Strix`、`Artex`、`PentAGI`、`Schemathesis`、`curl_cffi`） | `curl_cffi` のブラウザ JA4 と Fetch-Metadata の矛盾、DNS リバインディング IMDSv2 SSRF、ストリーミング RFC 8259 JOSE `jwk`/`kid`/`x5c` 改ざん、オフパス／multipart GraphQL 深度・エイリアス増幅を検知し、8 種の CMS プロファイルを内蔵します。 |
| 4. 適応型 Web-Worker PoW &amp; Tier-128 ゼロシーム・ハニークレデンシャル | `/.env`、`/.git/config`、`/backup.sql` を狙う認証情報スキャナー | 正規ブラウザには待機画面を一切表示せず、不審クライアントのみ Web Worker 内で SHA-256 PoW を実行。`.env` 探査には区切り文字の癖がない Tier-128 Base62 トークン（`sk_live_51...`）を発行し、再利用時に `(SessionID, Epoch, Slot, HopDepth)` の系譜をステートレスに復元します。 |
| 5. ゼロポインタ Journey Arena、4-Shield コンソール &amp; SSH Tarpit | 多段階偵察、複数 IP を跨ぐ横展開ピボット、ポート 22 総当たりボット | `13.5 MiB`・GC ポインタ `0` の行動アリーナにより、`:9090` 上で 4-Shield 対 AI 防御マトリクス、6 ステージ Kill-Chain スイムレーン DAG、Sankey フロー、3 リング・トポロジーレーダー、1 クリック戦術隔離／Epoch ローテーション、低速バナー SSH ターピットを提供します。 |

---

## ウォークスルーデモ

ライブ動作キャプチャ: `0.04–0.17 ms` の Sidecar 正規通過 &rarr; `curl /.env` に対する形式準拠の Tier-128 AES-128 / CRC32 ハニークレデンシャル発行 &rarr; ポリモーフィック Markov 迷宮ターピット &rarr; `:9090` Command Console でのフォレンジック追跡。

<details>
<summary><strong>27 秒ウォークスルーデモを再生（読みやすい落ち着いた速度 &mdash; クリックで展開）</strong></summary>

<p align="center"><img alt="Mazetrix Active Deception Walkthrough Demo" src="../../assets/mazetrix-demo.gif" width="880" /></p>

</details>

---

## デプロイメントモード

1. モデル 1（アドオン Sidecar、`mode: sidecar`）: `mazetrix attach -stack nginx -target /etc/nginx/conf.d/app.conf` により Nginx、Apache、IIS、Envoy、HAProxy、Traefik の横に並走します。`internal_prefix` は `MAZETRIX_SECRET`（`mazetrix.env` 内の `MAZETRIX_INTERNAL_PREFIX`）から自動導出され、過負荷や再起動時も `10 ms` 未満で安全に Fail-Open します。
2. モデル 2（スタンドアロン Gateway、`mode: gateway`）: JA4 ClientHello 取得（`internal/fingerprint`）、`PROXY protocol v2`、`SIGHUP` 無停止リロードを内蔵した TLS 1.2+ HTTP/2 リバースプロキシとして動作します。

本番トラフィック切り替え前の事前診断コマンド:

```bash
mazetrix profiles list
mazetrix doctor -config mazetrix.json
```

---

## 類似ツールとの機能比較

| 機能 | Mazetrix | Anubis | Endlessh | Fail2ban | CrowdSec |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 実装言語と外部依存 | Go 1.27（外部依存 0） | Go | C | Python | Go + SQLite/Hub |
| RFC 9421 + rDNS 正規ボット保護 | 標準内蔵 | 一部 / 手動 | なし | なし | AppSec / Bouncer |
| ポリモーフィック AI 迷宮 + A2A/JWKS 罠 | 標準内蔵 | なし（PoW のみ） | SSH のみ | なし | なし |
| 適応型 Web-Worker PoW | 標準内蔵 | あり | なし | なし | 追加 Bouncer |
| JA4 + Fetch-Metadata 偽装検知（`curl_cffi`） | 標準内蔵 | なし | なし | なし | 一部対応 |
| 自律型ペンテスト &amp; ファザー防御（`XBOW`/`Strix`/`Artex`/`PentAGI`/`Schemathesis`） | 標準内蔵 | なし | なし | ログ正規表現 | パターン集 |
| 10 ms 未満の Fail-Open Sidecar モード | 標準内蔵 | リバースプロキシ | 独立ポート | ログ監視 | Bouncer |
| SSH スローバナー Tarpit | 標準内蔵 | なし | あり | IP 遮断のみ | IP 遮断のみ |

---

## 検証済みパフォーマンスベンチマーク

計測環境: Apple M3 Max（14 コア ARM64、Go 1.27 PGO 有効、`profile=balanced`、`enforce=full`、`X-Mazetrix-Connector-Token` 有効、外部 Go モジュール 0）:

| ワークロード / ベンチマーク | 改善前（単一 Mutex + バックトラック走査） | 改善後（64 シャード Store + ゼロ割当ホットパス + PGO） | 改善率 |
| :--- | :--- | :--- | :--- |
| `BenchmarkGatewayMixedHistogram-14`（インプロセス） | `8,335–8,545 ns/op` · `89–91 µs` p50 · `450–494 µs` p99 · `117k–120k rps` · `14,546 B/op` (`168 allocs`) | **`1,736 ns/op`** · **`14.0 µs` p50** · **`173 µs` p99** · **`575,988 rps`** · **`188 B/op`** (`2 allocs`) | **スループット 4.8 倍**、**メモリ割当 98.7% 削減** |
| `BenchmarkPassThrough`（`/` HTML 罠注入 + gzip） | `72,013 B/op` (`483 allocs`) | **`27,082 B/op`** (`318 allocs`) | **アロケーション 62% 削減** |
| 実測 Sidecar Unix Socket (`c=1` / `c=16` / `c=64`) | `c=1: 15,440 rps (p50 0.061 ms)` · `c=64: 134,120 rps (p50 0.399 ms, p99 1.854 ms)` | **`c=1: 16,751 rps (p50 0.057 ms)`** · **`c=16: 84,360 rps (p50 0.166 ms)`** · **`c=64: 141,552 rps (p50 0.400 ms, p99 1.447 ms)`** | **単一接続 +8.5%**、**c=64 p99 テール遅延 22% 低減** |
| 実測 Sidecar Loopback TCP (`c=1` / `c=16` / `c=64`) | `c=1: 11,535 rps (p50 0.078 ms, p99 0.195 ms)` · `c=64: 105,287 rps (p50 0.463 ms)` | **`c=1: 21,496 rps (p50 0.041 ms, p99 0.128 ms)`** · **`c=16: 76,683 rps (p50 0.194 ms)`** · **`c=64: 113,546 rps (p50 0.434 ms)`** | **単一接続 +59%**、**41 µs p50**、**ポーリングジッター 0** |

**テレメトリと Prometheus `/metrics`:** `:9090/api/summary` および `:9090/metrics` は、ロックフリー 281 バケット・直近 60 秒ローリングの `inspect_latency` / `sidecar_latency` ヒストグラム（`p50`/`p95`/`p99`/`max`）、OS 実測 `process_cpu_sec`、16 ストライプ 5 秒粒度 `time_series`、および Ring 1/2/3 リスナー稼働状態を公開します。

**なぜ純粋な Go 1.27 標準ライブラリなのか（Rust 再実装との比較）:** インプロセス検査が `0.014 ms`（`14.0 µs`、`575,988 rps`、`188 B/op`）、Loopback/Unix 経由の Sidecar 往復が `0.041–0.17 ms`（`c=1..16`）という領域では、言語ランタイムの演算差よりも OS カーネルのソケットスケジューリングが大半を占めます。純粋な Go 1.27 標準ライブラリを維持することで、外部サプライチェーン依存ゼロ、`linux`/`darwin`/`windows` 向け単一バイナリ・クロスコンパイル、Green Tea GC、コンテナ cgroup 対応 `GOMAXPROCS`/`GOMEMLIMIT` 自動最適化、そして標準ライブラリの耐量子ハイブリッド TLS 1.3（`X25519MLKEM768`）を CGo FFI のオーバーヘッドなしで両立しています。

---

## セキュリティ設計とケルクホフスの原理

Mazetrix のトラップパス（`internal_prefix`）、ポリモーフィック移動目標トポロジーシード（`InfraSeed`）、Tier-128 ゼロシーム Base62 ハニートークン（`internal/token`）、および内部 HTTP ヘッダーはすべて `HMAC-SHA256(MAZETRIX_SECRET, ...)` から動的に導出され、公開ソースコード内に静的な識別子を残しません。公開ヘルスチェック `/healthz` は製品名を含まない `{"status":"ok"}` のみを返却します（`42/42` 項目の `mazetrix selftest -tells` で検証済み）。

---

## 作者と任意スポンサーシップ

Mazetrix は PhuongNA（`@misecx`）によって GNU AGPL-3.0 ライセンスの下で公開されているフリー・オープンソースソフトウェアです。本リポジトリの全機能はライセンスキーや有料制限なしでそのまま利用できます。

Mazetrix がサーバー帯域の節約や自動化ボットノイズの削減に役立ちましたら、[GitHub Sponsors](https://github.com/sponsors/misecx) または [mazetrix.pages.dev/ja/#donate](https://mazetrix.pages.dev/ja/#donate) からの任意の個人スポンサーシップをご検討ください。ご支援は完全に任意であり、機能制限や商用サポート義務を伴うものではありません。

## コントリビューション

CMS スタックプロファイル、軽量コネクタ、ステルス検査項目の Pull Request を歓迎します。詳細は [CONTRIBUTING.md](../../CONTRIBUTING.md) および [SECURITY.md](../../SECURITY.md) をご覧ください。
