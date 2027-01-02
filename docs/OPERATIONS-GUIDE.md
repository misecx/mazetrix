# Mazetrix Community Edition: End-to-End Operations Guide

Complete lifecycle reference for operators running Mazetrix Community Edition (GNU AGPL-3.0) across Linux, macOS, Docker, and [Windows Server / IIS 10+](./WINDOWS-IIS.md): installation, securing and signing in to the Command Console (`:9090`), daily monitoring with the 4-Shield Counter-AI Posture and Unified A+B+C Attack Story views, policy dry-run verification, and zero-downtime upgrades.

---

## 1. Install and Initialize

Mazetrix ships as a single static Go 1.27 binary (roughly 12 MB) compiled strictly from the Go standard library (`0` external Go modules). Choose one of two topologies:

- Mode 1 (`sidecar`, recommended for production sites): A fail-open (`10 ms` timeout) thin connector inside Nginx, Apache, Windows IIS, Caddy, Traefik, HAProxy, or Envoy asks a local `mazetrix` sidecar (`0.04–0.17 ms` median RTT) how to treat suspicious requests while passing normal traffic straight through.
- Mode 2 (`gateway`, fastest trial): Mazetrix sits directly in front of your upstream (`-upstream http://127.0.0.1:8080`).

### 1.1 Linux / macOS (Native Packages `.deb`/`.rpm`/`.apk`, Release Binary, or Source)

Install the distro-optimized package (or static binary) from [GitHub Releases](https://github.com/misecx/mazetrix/releases) and verify `SHA256SUMS`:

```bash
# Debian / Ubuntu (.deb — amd64 or arm64; includes systemd, UFW profile, and sysctl tuning)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.0/mazetrix_1.8.0_linux_amd64.deb
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.0/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing && sudo dpkg -i mazetrix_1.8.0_linux_amd64.deb

# RHEL 9 / Rocky 9 / AlmaLinux 9 / Oracle Linux 9 / CentOS Stream 9 (.el9.rpm, x86_64 GOAMD64=v2 or aarch64)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.0/mazetrix-1.8.0-1.el9.x86_64.rpm
sudo rpm -Uvh mazetrix-1.8.0-1.el9.x86_64.rpm

# RHEL 8 / Rocky 8 / AlmaLinux 8 / Oracle Linux 8 / CentOS 7-8 (.el8.rpm)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.0/mazetrix-1.8.0-1.el8.x86_64.rpm
sudo rpm -Uvh mazetrix-1.8.0-1.el8.x86_64.rpm

# Alpine Linux (.apk — includes OpenRC /etc/init.d/mazetrix)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.0/mazetrix_1.8.0_linux_x86_64.apk
sudo apk add --allow-untrusted mazetrix_1.8.0_linux_x86_64.apk

# Standalone static binary (use mazetrix-linux-arm64 or mazetrix-darwin-arm64 on ARM/Apple Silicon)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.0/mazetrix-linux-amd64
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.0/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
sudo install -m 0755 mazetrix-linux-amd64 /usr/local/bin/mazetrix
mazetrix selftest -tells     # verifies all 42/42 zero-tell stealth invariants
mazetrix selftest -suspect   # verifies all 24/24 statistical anti-fingerprinting checks (1,034 reqs across 665 hosts)
```

Or compile directly from Go 1.27+ source (`0` third-party packages):

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
make build
sudo install -m 0755 bin/mazetrix /usr/local/bin/mazetrix
```

> Windows Server & IIS 10+: Download the pre-built `mazetrix-windows-amd64.exe` binary directly in PowerShell (`Invoke-WebRequest`), verify `SHA256SUMS` via `Get-FileHash`, and run `Install-MazetrixWindows.ps1` + `Install-MazetrixIIS.ps1` (supports Windows Server 2016–2025 native Win32 SCM and Server 2012/2012 R2 Remote Sidecar IIS `csc.exe /langversion:5`). Full steps are in [Windows Server & IIS 10+ Guide](./WINDOWS-IIS.md).

### 1.1b Binding Ports 80 / 443 in Live Production

Quickstart defaults to `:8080` so containers run as non-root (`UID 65532`) without clashing with existing web servers. When going live on HTTP `80` and HTTPS `443`:

- Mode 1 (`sidecar`, zero port or TLS changes): Leave Nginx, Apache, Caddy, Traefik, or Windows IIS listening on `80` and `443` with your existing SSL certificates. Attach Mazetrix locally on `127.0.0.1:9081` (`mazetrix attach -stack nginx ...`).
- Mode 2 (`gateway` on public `80` / `443`): Configure `"tls": {"cert_file": "/etc/letsencrypt/.../fullchain.pem", "key_file": "/etc/letsencrypt/.../privkey.pem"}` inside `mazetrix.json`, map `-p 80:8080 -p 443:8443` in Docker (or grant `sudo setcap cap_net_bind_service=+ep /usr/local/bin/mazetrix` on Linux), and populate `"trusted_proxies"` when behind Cloudflare or a load balancer so real client IPs appear accurately.

Generate a fresh configuration and `0600` credential file (containing random 48-hex tokens for `MAZETRIX_ADMIN_TOKEN`, `MAZETRIX_SECRET`, `MAZETRIX_CONNECTOR_TOKEN`, and the stealth internal prefix):

```bash
sudo mkdir -p /etc/mazetrix /var/lib/mazetrix/logs
cd /etc/mazetrix
sudo mazetrix init \
  -mode gateway \
  -upstream http://127.0.0.1:8080 \
  -profile ai-shield \
  -stack generic \
  -upstream-profile direct \
  -out /etc/mazetrix/mazetrix.json
```

Validate configuration syntax and run pre-flight diagnostics before routing live traffic:

```bash
sudo mazetrix check-config -config /etc/mazetrix/mazetrix.json
sudo mazetrix doctor -config /etc/mazetrix/mazetrix.json
sudo mazetrix selftest -tells
sudo mazetrix selftest -suspect
```

### 1.2 systemd Service Setup (Linux)

Native `.deb` and `.rpm` packages install `/lib/systemd/system/mazetrix.service` automatically. For manual binary installations, create `/etc/systemd/system/mazetrix.service`:

```ini
[Unit]
Description=Mazetrix Community Edition Active Cyber Deception Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/var/lib/mazetrix
EnvironmentFile=/etc/mazetrix/mazetrix.env
ExecStart=/usr/local/bin/mazetrix run -config /etc/mazetrix/mazetrix.json
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=3
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

Enable and verify startup:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now mazetrix
sudo systemctl status mazetrix --no-pager
curl -sf http://127.0.0.1:9090/healthz/live
```

### 1.3 Docker Container Deployment

```bash
docker build -t mazetrix:ce .
docker run -d \
  --name mazetrix \
  --restart unless-stopped \
  --env-file /etc/mazetrix/mazetrix.env \
  -v /etc/mazetrix:/etc/mazetrix:ro \
  -v /var/lib/mazetrix:/var/lib/mazetrix \
  -p 127.0.0.1:9090:9090 \
  -p 8088:8088 \
  mazetrix:ce run -config /etc/mazetrix/mazetrix.json
```

---

## 2. Sign In to the Command Console (`:9090`)

For operational security, the Command Console binds to loopback (`127.0.0.1:9090`) by default and contains zero hardcoded `admin/admin` passwords.

### 2.1 First-Run Admin Setup Wizard & Optional 2FA OTP

1. Open `http://127.0.0.1:9090/` (or forward over SSH first).
2. Because no operator account exists yet, Mazetrix presents the First-Run Super Admin setup screen. Enter your username, a strong password (minimum 10 characters), and optionally tick 2FA OTP to enroll any TOTP Authenticator app immediately.
3. Prefer headless/IaC provisioning? Supply `MAZETRIX_ADMIN_USER` and `MAZETRIX_ADMIN_PASSWORD` in `/etc/mazetrix/mazetrix.env` (or manage accounts anytime via SSH using `mazetrix user`):

```bash
mazetrix user set -config /etc/mazetrix/mazetrix.json -user admin -password '<StrongPass10+>' -role super_admin -totp generate
mazetrix user list -config /etc/mazetrix/mazetrix.json
```

### 2.2 Connect Securely Over SSH (Remote Servers)

Do not expose port `9090` directly on public firewall interfaces unless protected by mTLS or an authenticated VPN. Forward the port over SSH instead:

```bash
ssh -N -L 9090:127.0.0.1:9090 ops@your-server.example.com
```

Open `http://127.0.0.1:9090/` in your browser and sign in with your Username, Password, and optional 6-digit OTP code.

### 2.3 Hardening Console Access (Stealth Prefix, RBAC & API Keys)

1. Stealth Prefix (`console_prefix`): Set `"console_prefix": "/_ops_a9f2"` in `mazetrix.json` if the console shares a proxied domain, removing predictable `/admin` exposure.
2. RBAC Users & OTP Management: Inside SIEM & Audit, open Users & OTP to create scoped accounts (`super_admin`, `tenant_admin`, `soc_responder`, `auditor`), reset passwords, or rotate 2FA OTP secrets. All accounts persist to `<data_dir>/admin_users.json` (`0600`).
3. Scoped Automation API Keys (`mzk_`): Create dedicated Bearer API keys under Users & OTP instead of sharing interactive human credentials:

```bash
curl -H 'Authorization: Bearer mzk_<YOUR_API_KEY>' http://127.0.0.1:9090/api/summary
```

---

## 3. Daily Operations, Monitoring & Tuning

### 3.1 Overview Cockpit, 4-Shield Counter-AI Posture & Sankey / 3-Ring Visualizations

- **Overview Cockpit & Moving-Target Epoch Status**: Displays live cluster totals (`Requests`, `Proxied / Safe`, `Challenged`, `Active Deceive` alongside lifetime `Deceived / total`, `AI Agents`, cumulative tarpit delay held, journey arena occupancy, and active Polymorphic MTD `Epoch #` / rotation schedule).
- **4-Shield Counter-AI Posture Matrix**: Summarizes real-time hit counts and active signal pills across all four counter-AI defensive layers:
  1. *Transport & TLS Impersonator Shield*: JA4 mismatches, `curl_cffi`/`tls-client` Fetch-Metadata invariants (`tls_impersonator`, `sec_ch_mismatch`), and cross-IP TLS drift.
  2. *Agentic Discovery, API Fuzzing & JOSE/GraphQL Shield*: `XBOW`/`Strix`/`Artex`/`PentAGI`/`Schemathesis` agent headers and UAs, streaming RFC 8259 JOSE `jwk`/`kid`/`x5c` tamper, off-path/multipart GraphQL depth & alias amplification, OAST/IMDSv2 SSRF probes, and multi-endpoint schema-fuzzing cadence.
  3. *Polymorphic Deception & Lineage Traps*: A2A Agent Cards (`/.well-known/agent.json`), OIDC/JWKS 80-bit SIV `kid` confusion traps (`jwks_kid_pivot`), `X-Cursor-Lease` continuation entanglement (`cursor_lease_pivot`), Tier-128 Zero-Seam Base62 honeytokens (`sk_live_51...`), and `/labyrinth/` quorum sinks.
  4. *AI Prompt Shield*: Active defensive steering and canary obedience telemetry (`ai_canary`).
  Clicking any signal pill filters the Forensics view directly to matching sessions.
- **5-Min Traffic Bars, Live Pipeline Sankey Flow (C) & 3-Ring Topology Radar (B)**: Toggle between 60-slot 5-second traffic delta bars, the live `Ingress -> Observe / Challenge / Deceive -> Origin / Decoy / Tarpit` **Sankey Flow**, and the concentric **3-Ring Deception Topology Radar** (`Ring 1` HTTP Edge, `Ring 2` L4/SSH/TCP Tarpit, and correlated threat nodes).
- **Ring 1 & Ring 2 Telemetry Tabs**: Ring 1 shows active deceived sessions (`active_deceive`), decoy responses, challenged sessions, AI agent hits, and honeytoken triggers per site; Ring 2 monitors active SSH slow-banner and TCP slow-drain sockets configured under `tcp_decoys` (such as `"ssh_tarpit": "0.0.0.0:22222"`).

### 3.2 Unified A+B+C Attack Story (`6-Stage Swimlane DAG`), Tactical Controls & Epoch Ratchet

Open the **Sessions / Forensics** view (backed by Mazetrix's 64-shard, `13.5 MiB`, `0`-pointer behavioral journey arena) and select any correlated actor or session:

- **6-Stage Behavioral Kill-Chain Swimlane DAG (Option A)**: Visualizes the attacker's hop-by-hop progression across all 6 kill-chain stages (`1. Recon & Discovery`, `2. Challenge & TLS/Sensor`, `3. Schema & Surface Map`, `4. Active Exploit & Auth Probe`, `5. Deception Sink & Maze`, `6. Honeytoken Replay & Cross-IP Pivot`) with MITRE ATT&CK tactic/technique tags, repeat loop compression (`xN`), metro-rail cross-IP pivot arcs, and automatic vertical stepper reflow on mobile screens (`320px..767px`).
- **Synchronized Suspicion Score Step-Curve & Tarpit Waterfall (Option C)**: Inspect per-hop score deltas, cumulative suspicion thresholds (`ChallengeAt` / `DeceiveAt`), synthetic decoy payload bytes, tarpit hold time (`held_ms`), and polymorphic `uint32` `Epoch` IDs.
- **1-Click Tactical Controls & Moving-Target Epoch Ratchet**:
  - **Quarantine** (`Force Deceive`) or **Deep Tarpit**: Escalate an active session, IP, or entire correlated multi-IP actor immediately into deception or maximum tarpit hold.
  - **Release**: Clear a verified false positive immediately (`admin_release` logged to the audit trail).
  - **Rotate Epoch (1-Click MTD Ratchet)**: Advance the active polymorphic `InfraSeed` epoch on demand (`POST /api/forensics/epoch/ratchet`), rotating maze route grammars, table dimensions, and vault shards immediately with zero service restart while honoring `Epoch-1` link grace.

### 3.3 3-Axis Profile Selection & Policy Dry-Run

Mazetrix separates policy tuning into three independent axes (CLI `mazetrix profiles list` or Deploy & Policy -> Policies & Allowlist):

1. Posture (`profile`):
   - `monitor`: Score and log only (`0%` intercept). Ideal for initial baseline rollout.
   - `balanced`: Default web protection (challenge at `30`, deceive at `60`, `12h` polymorphic MTD epoch, tarpit enabled, declared AI crawlers observed).
   - `strict`: Lower thresholds (`25`/`50`), `6h` polymorphic MTD epoch, Web-Worker PoW on declared AI crawlers, unknown Host routed to decoys. Keeps HTML PoW active (does NOT include `api` mode).
   - `paranoid`: Lowest thresholds (`20`/`40`), `6h` polymorphic MTD epoch, heaviest signal weights, declared AI crawlers deceived directly, longer tarpit (`3000 ms` first byte / `30 s` max hold). Keeps HTML PoW active (does NOT include `api` mode).
   - `api`: Purpose-built for JSON APIs and mobile backends; disables HTML bait and Web-Worker PoW, returning `HTTP 429` on challenges.
   - `ai-shield`: Anti-AI defense (`6h` polymorphic MTD epoch) forcing declared and stealth AI crawlers into the Markov maze with all AI Prompt Shield rules active (`steering.mode = "stop"`). Note: you can also select `strict` or `paranoid` and enable AI Prompt Shield independently in the Console.
2. Application Stack (`stack`): 8 open-source presets (`generic`, `wordpress`, `joomla`, `drupal`, `ghost`, `strapi`, `laravel`, `nextjs-spa`) pre-mapped to safe admin routes vs scanner traps.
3. Upstream / WAF (`upstream_profile`): `direct`, `cloudflare`, `nginx-proxy`, `modsec-crs`, `f5-awaf`, `iis-arr`, `caddy`, `strict-json-api`.

Always test candidate rules using Policy Dry-Run (`POST /api/v1/policy/dry-run`) inside Policies & Allowlist before switching a site from `monitor` to `enforce: "full"`:

```bash
curl -b cookies.txt -X POST http://127.0.0.1:9090/api/v1/policy/dry-run \
  -H 'Content-Type: application/json' \
  -d '{"site_id":"default","method":"GET","path":"/.env","user_agent":"Strix-Agent/1.0"}'
```

### 3.4 AI Prompt Shield, Quiet Shield & SIEM Exports

- AI Prompt Shield (Policies & Allowlist): Configure and preview defensive injection mechanisms (`policy_halt`, `canary`, `tool_redirect`, `loop_anchor`, `rag_taint`, `aria_guidance`, `budget_drain`, plus `custom`) guarding against autonomous LLM pentest agents such as XBOW, Strix, Artex, and PentAGI.
- Quiet Shield Emergency Breaker: One toggle temporarily downgrades active trapping to passive observation (`quiet_shield: true`) during high-traffic legitimate events or CDN failovers without losing allowlists.
- 3-Tier Log Storage & SIEM / Threat Intel (SIEM & Audit Tab): Export Wazuh JSON (`mazetrix`), CEF, or JSONL telemetry via `/api/hub/logs/export`; pull STIX 2.1 Threat Bundles (`/api/hub/stix`), firewall External Dynamic Lists (`/api/hub/edl`), Prometheus `/metrics`, and SHA-256 signed Forensic Evidence Packages (`/api/hub/evidence`).

---

## 4. Safe Upgrades and Zero-Downtime Reload (`SIGHUP`)

Never overwrite a running config blindly. Always verify schema compatibility and `42/42` deception stealth checks before reloading production nodes.

### 4.1 Hot-Reload Policy & Config Without Dropping Connections

After editing `mazetrix.json` (adding an allowlist route, toggling Prompt Shield, or tuning thresholds):

```bash
sudo mazetrix check-config -config /etc/mazetrix/mazetrix.json
sudo systemctl reload mazetrix   # sends SIGHUP; falls back to kill -HUP $(pidof mazetrix)
```

Active connections drain gracefully and new rules apply immediately.

### 4.2 Upgrading to a New Mazetrix CE Release

Back up configuration and credentials first:

```bash
sudo tar -czf /root/mazetrix-backup-$(date +%F).tar.gz /etc/mazetrix /var/lib/mazetrix/logs
```

#### Option A: Native Linux Package Upgrade (`.deb`, `.el9.rpm`, `.el8.rpm`, `.apk`)

All distro package maintainer scripts preserve your existing `/etc/mazetrix/mazetrix.env` (`0640` secrets) and `/etc/mazetrix/mazetrix.json` non-destructively while upgrading `/usr/bin/mazetrix` and restarting the service:

```bash
# Debian / Ubuntu (.deb — amd64 or arm64)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.0/mazetrix_1.8.0_linux_amd64.deb
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.0/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && sudo dpkg -i mazetrix_1.8.0_linux_amd64.deb

# RHEL 9 / Rocky 9 / AlmaLinux 9 / Oracle Linux 9 / CentOS Stream 9 (.el9.rpm)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.0/mazetrix-1.8.0-1.el9.x86_64.rpm

# RHEL 8 / Rocky 8 / AlmaLinux 8 / Oracle Linux 8 / CentOS 7-8 (.el8.rpm)
sudo rpm -Uvh https://github.com/misecx/mazetrix/releases/download/v1.8.0/mazetrix-1.8.0-1.el8.x86_64.rpm

# Alpine Linux (.apk — x86_64 or aarch64)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.0/mazetrix_1.8.0_linux_x86_64.apk
sudo apk add --allow-untrusted mazetrix_1.8.0_linux_x86_64.apk

# Verify upgraded version, 42/42 zero-tell checks, and live health
mazetrix version
mazetrix selftest -tells
curl -sf http://127.0.0.1:9090/healthz/live
```

#### Option B: Standalone Static Binary or Go 1.27+ Source Atomic Swap

Download the new static binary (or build from source via `git pull --ff-only && make build`), validate it before swapping, and replace atomically:

```bash
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.0/mazetrix-linux-amd64
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.8.0/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
chmod +x ./mazetrix-linux-amd64
./mazetrix-linux-amd64 version
./mazetrix-linux-amd64 check-config -config /etc/mazetrix/mazetrix.json
./mazetrix-linux-amd64 selftest -tells

sudo install -m 0755 ./mazetrix-linux-amd64 /usr/local/bin/mazetrix.new
sudo mv -f /usr/local/bin/mazetrix.new /usr/local/bin/mazetrix
sudo systemctl restart mazetrix
curl -sf http://127.0.0.1:9090/healthz/live
```

For Docker deployments, rebuild or pull the updated image (`docker build -t mazetrix:ce .`), recreate the container while keeping the `/etc/mazetrix` and `/var/lib/mazetrix` volumes mounted, and run `docker exec mazetrix mazetrix healthcheck`.

For Windows Server & IIS upgrades, follow Section 5 of [WINDOWS-IIS.md](./WINDOWS-IIS.md).
