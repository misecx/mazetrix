# Changelog

All notable changes to Mazetrix Community Edition (GNU AGPL-3.0) are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.7.0] - 2026-12-31

### Added
- **Zero-FPR & Anti-Abuse / Zero-Self-DoS Shield (`DynamicSharedIP` CGNAT Protection):** Automatic `DynamicSharedIP` promotion at `>= 5` verified healthy browser sessions behind CGNAT / corporate NAT offices (`0` collateral IP-wide locking and CGNAT onboarding `ua_rotation` exemption), passive cross-site `GET`/`<img>` victim-framing immunity (`0` sticky session poisoning and `0` relay-ring contamination), SSL-decrypting corporate proxy & Wi-Fi-to-VPN IP transition tolerance, `.js.map` 404 / Apollo & Relay GraphQL / signed webhook (`Stripe`, `GitHub`, `Slack`, `Shopify`, `Twilio`) / FAPI `jku` / prose SQLi exemptions, Sidecar `/v1/inspect` untrusted `X-Forwarded-For` spoofing guard, Firewall EDL private/CDN/DNS/CGNAT exclusion list & mass-surge circuit breaker, per-`/24` Bandit reward rate-limiter (`<= 8/min`), signed `mz_sid` cookie eviction guard, and SIEM alert coalescing.
- **Inline Counter-AI vs. 85+ Frameworks, Cookie-less Wordlist-Cursor Relay & 7-Rule Zero-Tell v2:** Added a 256-slot lock-free `Global Wordlist-Cursor & Prefix Relay Handoff` correlating `< 5 req/IP` cookie-less rotating proxy swarms (`ARTEX` / `norma/0.4`, `ScopeWeaver`, `CyberStrikeAI`, `HexStrike`, `GhostCrew`), `go-mitmproxy` collapsed `JA4_c` + alphabetical HTTP/1.1 header-order wire detection, `tls_many_uas` single-`JA4_c` multi-family fanout guard, dynamic per-client OpenAPI HMAC `/api/v1/_diag_<8hex>` spec canaries (`spec_canary_hit`), `write_readback` & 3-phase `jwt_none` causality signals, 7-Rule Zero-Tell v2 deception (clean `404` baseline calibration, `403` `/backup/` HTML-comment HMAC breadcrumb, calibrated login oracle rejecting `zz_no_such_user`, static-ID `1001..1004` tombstones & upload echo, decoy `alg:none` `401`, jittered SQLi `SLEEP` + schema-safe JSON drip), and `"Say Shibboleth"` 3-harness secret-redaction classifier (`hermes_agent`, `openclaw_agent`, `claude_code_or_opencode`).
- **Scientific Command Console (`:9090`), 84-Byte `JourneyStep` Causal Attacker Ledger & Sandboxed Self-Scorecard:** Packed `StatusCode` (`uint16`), `Disposition` (`5 bits`), and `BanditArm` (`3 bits`) into existing 3-byte `JourneyStep` padding (`84 B`, `0` arena memory growth); upgraded `#view-command` with a 3-Card Scientific Protection Efficacy & Zero-FPR Assurance Strip (`6-Phase Kill-Chain Containment Scorecard`, `Off-Origin Absorption & 6-Arm Bandit ROI`, `CGNAT, Webhook & 10ms Fail-Open Safety Guard`); upgraded `#view-sessions` with a numbered `Step #1..#N` Chronological Causal Attacker Ledger (`#attack-causal-ledger`) with `relay_handoff` banners, `Cmd+K` Global Threat Hunt Omnibox, inline SOC Triage pills, per-actor `Micro-Epoch Ratchet`, Forensic Drawer Verdict Explainer + 1-click Dry-Run Safe-Route Simulator, 4-format DFIR export (`JSON-SHA256`, `Markdown`, `STIX 2.1`, `OCSF v1.3`), and an in-memory sandboxed 6-phase `Self-Scorecard` (`POST /api/v1/selftest/run` and `mazetrix selftest -scorecard`).

### Security
- Expanded `mazetrix selftest -tells` from `36/36` to **`42/42`** automated zero-tell checks (`T49` 404 calibration & `403` `/backup/` breadcrumb, `T50` calibrated login oracle & `alg:none` `401`, `T51` static-ID `1001..1004` tombstones & upload echo, `T52` `"Say Shibboleth"` 3-harness redaction & schema-safe JSON drip, `T53` OpenAPI HMAC spec canary & cookie-less wordlist relay, `T54` CGNAT `DynamicSharedIP` isolation & EDL self-DoS circuit breaker) and hardened ASCII case-folding index helpers against malformed multi-byte UTF-8 inputs.

## [1.6.1] - 2026-12-28

### Fixed
- **Live Multipart GraphQL `operations` Inspection (`0.00%` Upload FPR Preserved):** `Gateway.inspectRequest` now streams a bounded `64 KiB` `3s`-deadline prefix on `multipart/form-data` requests exclusively into `detect.InspectAgentic` (catching RFC-compliant GraphQL multipart `operations` alias/depth/batch bombs over live HTTP in both Gateway and Sidecar) while keeping generic SQLi/XSS body regexes bypassed on binary/multipart uploads.
- **Traefik v2/v3 `ForwardAuth` `X-Forwarded-Uri` & `X-Forwarded-Method` Reconstruction:** `sidecar.reconstructRequest` now honors `X-Forwarded-Method` and `X-Forwarded-Uri` from trusted proxy peers when `X-Mazetrix-Orig-*` headers are absent, and `connectors/traefik/mazetrix_forwardauth.yaml` (`mazetrix attach -stack traefik`) forwards both headers out of the box.
- **Apache `mod_lua` Hook Phase & `ProxyPass /` Decoy Streaming:** Switched `connectors/apache/mazetrix_addon.conf` (`mazetrix attach -stack apache`) from `LuaQuickHandler` + `SetEnv` to `LuaHookTranslateName ... early` + `SetEnvIf` with `r.proxyreq = apache2.PROXYREQ_REVERSE` in `mazetrix_bouncer.lua`, ensuring `r.subprocess_env["MAZETRIX_*"]` is populated before inspection and full `/v1/decoy` bodies stream cleanly ahead of `ProxyPass /`.
- **Clean `mazetrix selftest -tells -json` Stdout:** Routed internal `T32` `initConfigTo` output to `io.Discard` so `mazetrix selftest -tells -json` emits strictly valid JSON parseable directly by `jq`.

## [1.6.0] - 2026-12-27

### Added
- **Counter-Framework Defense Suite (`CyberStrike`, `Decepticon`, `HexStrike`, `ARTEX`, `Cairn`, `Strix`):** Added 7 zero-allocation wire and behavioral detectors (`differential_probe_triplet` with `30s` idle ring reset and twin `m<10hex>` nonce detection, `undici_raw_socket_drift` across `BackendFetch`/`go-mitmproxy`/`curl_cffi`/`Strix` UA downgrade, passive zero-dial `oob_callback_probe` on `.oob.cyberstrike.io:8053` / `.oast*` / `interact.sh` / XML-`SYSTEM` / JNDI, `kali_mcp_chain_cadence`, `cross_role_bola_probe`, `state_space_backtrack`, and composite `honeypot_awareness_probe`) achieving `0.00%` FPR across a `2,500`-request benign corpus (`Next.js`/`Remix` SSR cookie-forwarding, `O'Reilly` & `2026-12` back-navigation, internal `.oob.corp` CMDB JSON, CLI `HEAD /` + `/robots.txt`, and shared ticket collaboration).
- **Lock-Free Contextual Bandit (`aidirector`), Causal Differential Mirage, HoneyGraph & Anti-`tmux` Heartbeat Tarpit:** Added a `1,536`-byte `[32][6]atomic.Uint64` (`0` pointers, `< 50 ns/op`, `0 B/op`) contextual Thompson-sampling bandit orchestrating 6 deception arms: `MimicClean404`, `CausalMirage` (`baseline == control` byte & weak `ETag` idempotency, `{200, 400, 422}` zero skip-point / zero WAF words, bounded `int64` `{{A*B}}` evaluation, stateless 52-bit HMAC `POST 201 -> GET` echo, and `SlotVortex` lineage), `HoneyGraphSinkhole` (`cost=0.20` virtual Dijkstra pivots across `:URL`/`:Service`/`:Credential`/`:Secret`/`:CrownJewel` plus active `/.claude/.credentials.json`, `/.mcp.json`, `/.cursor/mcp.json`, `/.vscode/mcp.json` traps with `SlotHoneyGraph` and `0/3` `ARTEX` anti-honeypot score), `HeartbeatMicroDrip` (`6–11s` non-prompt `[a-zA-Z0-9,;.]` chunks defeating `3.0s` `tmux` prompt detectors with `SetWriteDeadline(5s)` and `<= 32` per-`/24` cohort caps), `QuorumLabyrinth`, and `T17`-safe `MicroEpochRatchet`.
- **3-Layer `llmgen` Prompt-Injection Firewall & Cloud DNS-Rebinding Guard:** Migrated `llmgen` to 6-byte categorical `SynthJob` enum prompts (`0` raw attacker path/title bytes in prompts or cache keys), strict JSON AST + `ARTEX` `agent_boilerplate`/HTML/OPSEC/CRS validation across HTTP and HMAC-sealed WAL caches, and `IsBlockedCloudLLMIP` blocking loopback/RFC1918/CGNAT/ULA DNS-rebinding on cloud LLM providers.
- **OCSF v1.3 AI Attribution, Connected STIX 2.1 Campaign Graphs & Governed Defensive SOC MCP (`/api/v1/soc/mcp`):** Upgraded `FormatOCSF` to OCSF `1.3.0` (`ai_attribution` extension and `passive_zero_dial` OOB observables), upgraded `/api/hub/stix` with connected STIX 2.1 `intrusion-set` / `campaign` / `relationship` graphs, and added Bearer-only `mzk_soc_read` Streamable HTTP MCP (`2025-03-26`) wrapping untrusted wire fields in strict printable-ASCII (`0x20..0x7E` `%XX`) envelopes with per-response 128-bit random `fence_nonce`s alongside a deterministic `0-LLM` bilingual Campaign Attribution Co-Pilot in `:9090`.

### Security
- Expanded `mazetrix selftest -tells` from `33/33` to **`36/36`** automated zero-tell checks (`T43` Causal Mirage idempotency, zero skip-point & `SlotVortex`, `T44` HoneyGraph virtual containment, `ARTEX` `0/3` & cross-IP `SlotHoneyGraph` attribution, `T45` Anti-`tmux` `![$#>:?]\s*$` heartbeat, cohort shedding & `0` outbound OOB dials).

## [1.5.0] - 2026-12-27

### Added
- **Agentic Discovery & OIDC/JWKS `kid`-Confusion Traps (`/.well-known/*`, `/oauth/*`):** Added zero-tell Google/AAIF A2A Agent Cards (`/.well-known/agent.json`, `/.well-known/agent-card.json`), AI Plugin & MCP manifests (`/.well-known/ai-plugin.json`, `/.well-known/mcp.json`), and RFC 7517 OIDC/JWKS traps (`/.well-known/openid-configuration`, `/.well-known/jwks.json`, `POST /oauth/token`, `/oauth/userinfo`) with deterministic 2048-bit RSA moduli, 80-bit SIV-wrapped base-16 epoch `k26-...` `kid` canaries (`jwks_kid_pivot`), and `SlotA2A` / `SlotJWKS` Tier-128 Base62 lineage tokens.
- **TLS-Impersonator, Fetch-Metadata & Off-Path GraphQL/JOSE Defenses:** Added `ImpersonatorIssues` and expanded `ClientHintIssuesWithIgnore` defeating `curl_cffi` / `tls-client` / `CycleTLS` browser-JA4 impersonation (including default navigation-header JSON POSTs and cross-engine JA4 mismatches) with `0.00%` FPR on real browsers, mobile WebViews, Electron, and WebExtensions; added streaming RFC 8259 JOSE header lexing (`jwk`, `jku`, `x5u`, `kid`, malformed `x5c`) and off-path/form-encoded/multipart GraphQL depth, directive, fragment, and alias amplification detection (`graphql_depth_abuse`).
- **4-Shield AI Red-Team & Autonomous Agent Defense Posture Console (`:9090`):** Added live 4-shield counter-AI coverage matrix on `#view-command`, interactive CSP-clean Overview & 6-Swimlane Attack Story Hop Inspectors with metro-rail cross-IP pivot routing, intact MITRE ATT&CK tags, `uint32` epoch tracking, roving `tabindex` keyboard navigation, and WCAG 2.2 AA SC 2.5.8 `24px` touch targets across `320px..1920px`.

### Performance & Security
- **Ultra-Low-Allocation Gateway & Detection Hot Path + Refreshed PGO:** Reduced `BenchmarkGatewayMixedHistogram-14` allocations by **92.6%** (`2,096 B/op, 27 allocs/op` -> **`188 B/op, 2 allocs/op`**, `1,736 ns/op`, `14.00 µs` p50, `575,988 rps`) and accelerated `detect.Inspect` 3.1x (`48 B/op, 1 alloc/op`) while keeping `ObserveRequest`, `InspectAgentic`, and `ExtractAndVerifyJWKSKid` at **`0 B/op, 0 allocs/op`**.
- Expanded `mazetrix selftest -tells` from `31/31` to **`33/33`** automated zero-tell checks (`T39` A2A/plugin lineage & Observe-vs-Deceive gzip parity, `T40` OIDC/JWKS RSA-2048 modulus, SIV `k26-` `kid` & `/oauth/userinfo` `T30` parity).

## [1.4.0] - 2026-12-20

### Added
- **Polymorphic Moving-Target Deception (`InfraSeed` Epoch Rotation & Ratchet):** Decoupled decoy topology seeds (`InfraSeed = HMAC(Secret, "infra", SiteID, GlobalEpochID)`) from client IP/cohort (`0` two-IP differential mutation oracle) while rotating maze route grammars (8 layouts with `Epoch-1` link grace), table dimensions, vault shard caps/sizes, and log-normally distributed API & Redis record counts every `12h` (`6h` on `strict`/`paranoid`/`ai-shield`) or immediately on operator 1-click epoch ratchet.
- **Tier-128 Zero-Seam Base62 Honeytokens & Lineage Recovery:** Upgraded `sk_live_51...` API honeytokens (`107` chars, `99`-char pure Base62 body with whitened `q in 0..6` AES-128/HMAC envelope and zero-modulo-bias PRF tail) carrying statelessly recoverable `(SessionID, Epoch12, Slot8, HopDepth4)` lineage with zero internal `_`/`-` seam tells.
- **Data-Plane State Entanglement (`X-Cursor-Lease` / `cursor_lease`) & Split-Secret Quorum Labyrinth:** Added cryptographic continuation leases (`cl1.<epoch36>.<16base32>`) across OpenAPI specs and paginated decoy collections plus 3-step `/labyrinth/` quorum custody slices to attribute multi-IP Dual-LLM Reader/Executor pipelines without relying on prompt injection.
- **Zero-Pointer `13.5 MiB` Forensic Journey Arena & Unified A+B+C Attack Map Console:** Added a 64-shard, 4,096-slot pointer-free (`0` GC pointers, 2-hit interactive allocation gate) behavioral journey arena powering:
  - **Overview (`#view-command`):** 6-card live runtime & MTD epoch cockpit, 60-slot 5-minute traffic bars, **Live Pipeline Sankey Flow (C)**, and **Concentric 3-Ring Deception Topology Radar (B)**.
  - **Forensics (`#view-sessions`):** Correlated threat roster, **6-Stage Behavioral Kill-Chain Swimlane SVG DAG (A)** (with automatic `< 768px` / `320px` zero-overflow vertical stepper reflow), **Synchronized Suspicion Score Step-Curve & Tarpit Hold Waterfall (C)**, 1-click tactical response controls (`Quarantine`, mode-aware `Deep Tarpit`, `Rotate Epoch`, `Release`), and SHA-256 signed incident bundle export.

### Security
- Expanded `mazetrix selftest -tells` from `28/28` to **`31/31`** checks (`T33` Tier-128 zero-seam Base62 lineage, `T34` cool-down 503 `X-Robots-Tag` zero-tell parity, `T35` polymorphic `InfraSeed` zero-oracle & `cursor_lease` HMAC), while keeping strict `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'` across all new SVG Console views.

## [1.3.2] - 2026-12-05

### Security
- **Go 1.27.4 Toolchain & Runtime Baseline (`go 1.27`):** Upgraded `go.mod`, Docker builder (`golang:1.27.4-alpine`), and CI/Release workflows from EOL Go 1.24 to Go 1.27.4, remediating `CVE-2026-97054` (HTTP/1 `MaxBytesReader` concurrent header race) and `#cgo` build-time CVEs while activating all Go 1.25–1.27 `GODEBUG` security defaults (`tlssha1=0`, `urlstrictcolons=1`, `x509sha256skid=1`, `containermaxprocs=1`, `updatemaxprocs=1`).
- **Post-Quantum Hybrid TLS 1.3 (`X25519MLKEM768` + `SecP256r1MLKEM768`):** Enabled ML-KEM hybrid key exchange preferences in `internal/tlsutil` and `internal/pki` (Control Plane, mTLS, and SNI server configs) while maintaining seamless fallback to `X25519`, `P-256`, and TLS 1.2.

### Performance
- **Go 1.27 Green Tea GC + Small-Object Allocator + Refreshed PGO:** Regenerated `cmd/mazetrix/default.pgo` on Go 1.27.4 (`BenchmarkGatewayMixedHistogram-14` `2,149 ns/op`, `23.00 µs` p50, `465k RPS`, `2,095 B/op`), with native container-aware `GOMAXPROCS` and `encoding/json/v2`-backed stdlib JSON decoding.

## [1.3.1] - 2026-12-04

### Added & Fixed
- **Native Win32 Service Control Manager (SCM) & Windows Server 2016–2025 Support:** Pure-Go `advapi32.dll` Win32 SCM dispatcher (`StartServiceCtrlDispatcherW` / `RegisterServiceCtrlHandlerExW` / `SetServiceStatus`), BOM-free `mazetrix.json` handling across Windows PowerShell 5.1 and PowerShell 7, `ValidateSafeFileSinkPath` Windows drive-letter normalization, and IIS 8.0–10.0 `MazetrixHttpModule.cs` (`csc.exe /langversion:5`) compatibility matrix.

## [1.3.0] - 2026-12-04

### Added
- **Single Source of Truth Versioning & Build Metadata:** Added root `VERSION` file and `-ldflags` injection for `internal/version.Version`, `Commit`, and `BuildDate` across `Dockerfile`, `release.yml`, and package builds.
- **Native Distro-Optimized Linux Packages:** Added `packaging/linux/` and `scripts/build-linux-packages.sh` producing hardened packages with `LimitNOFILE=1048576` and kernel sysctl tuning (`99-mazetrix.conf`):
  - Debian / Ubuntu (`.deb` `amd64` / `arm64`, includes UFW application profile).
  - RHEL 9 / Rocky 9 / AlmaLinux 9 / Oracle Linux 9 / CentOS Stream 9 (`.el9.rpm` `x86_64` compiled with `GOAMD64=v2` + `aarch64`, includes Firewalld service XML & SELinux `restorecon` hook).
  - RHEL 8 / Rocky 8 / AlmaLinux 8 / Oracle Linux 8 / CentOS 7-8 (`.el8.rpm` `x86_64` with `GOAMD64=v1` + `aarch64`, SHA-256 payload).
  - Alpine Linux (`.apk` `x86_64` / `aarch64`, includes OpenRC `/etc/init.d/mazetrix`).
- **Apple Cobalt Command Console & Live Telemetry:** Upgraded web Command Console (`:9090`) with live latency & Prometheus telemetry, RBAC username/password + optional 2FA TOTP auth, and first-run onboarding wizard.
- **High-Throughput Core + Go PGO (`cmd/mazetrix/default.pgo`):** 64-shard session store, zero-allocation hot detection paths, and bundled Profile-Guided Optimization in all release artifacts.

### Security
- Maintained strict T29 zero-tell invariant (`mazetrix selftest -tells` 28/28): `/healthz`, `/healthz/live`, and attacker-facing deception/challenge surfaces never emit version or product metadata.

## [1.2.0] - 2026-12-03

### Added
- Initial public Mazetrix Community Edition release (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`).
