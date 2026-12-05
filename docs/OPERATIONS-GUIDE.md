# Mazetrix Community Edition: End-to-End Operations Guide

Complete lifecycle reference for operators running Mazetrix Community Edition (GNU AGPL-3.0) across Linux, macOS, Docker, and [Windows Server / IIS 10+](./WINDOWS-IIS.md): installation, securing and signing in to the Command Console (`:9090`), daily monitoring and policy verification, and zero-downtime upgrades.

---

## 1. Install and Initialize

Mazetrix ships as a single static Go 1.27 binary (roughly 11 MB) compiled strictly from the Go standard library. Choose one of two topologies:

- Mode 1 (`sidecar`, recommended for production sites): A fail-open (`10 ms` timeout) thin connector inside Nginx, Apache, Windows IIS, Caddy, Traefik, HAProxy, or Envoy asks a local `mazetrix` sidecar how to treat suspicious requests while passing normal traffic straight through.
- Mode 2 (`gateway`, fastest trial): Mazetrix sits directly in front of your upstream (`-upstream http://127.0.0.1:8080`).

### 1.1 Linux / macOS (Native Packages `.deb`/`.rpm`/`.apk`, Release Binary, or Source)

Install the distro-optimized package (or static binary) from [GitHub Releases](https://github.com/misecx/mazetrix/releases) and verify `SHA256SUMS`:

```bash
# Debian / Ubuntu (.deb — amd64 or arm64; includes systemd, UFW profile, and sysctl tuning)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.3.2/mazetrix_1.3.2_linux_amd64.deb
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.3.2/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing && sudo dpkg -i mazetrix_1.3.2_linux_amd64.deb

# RHEL 9 / Rocky 9 / AlmaLinux 9 / Oracle Linux 9 / CentOS Stream 9 (.el9.rpm, x86_64 GOAMD64=v2 or aarch64)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.3.2/mazetrix-1.3.2-1.el9.x86_64.rpm
sudo rpm -Uvh mazetrix-1.3.2-1.el9.x86_64.rpm

# RHEL 8 / Rocky 8 / AlmaLinux 8 / Oracle Linux 8 / CentOS 7-8 (.el8.rpm)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.3.2/mazetrix-1.3.2-1.el8.x86_64.rpm
sudo rpm -Uvh mazetrix-1.3.2-1.el8.x86_64.rpm

# Alpine Linux (.apk — includes OpenRC /etc/init.d/mazetrix)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.3.2/mazetrix_1.3.2_linux_x86_64.apk
sudo apk add --allow-untrusted mazetrix_1.3.2_linux_x86_64.apk

# Standalone static binary (use mazetrix-linux-arm64 or mazetrix-darwin-arm64 on ARM/Apple Silicon)
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.3.2/mazetrix-linux-amd64
curl -fsSLO https://github.com/misecx/mazetrix/releases/download/v1.3.2/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
sudo install -m 0755 mazetrix-linux-amd64 /usr/local/bin/mazetrix
```

Or compile directly from Go 1.27+ source (`0` third-party packages):

```bash
git clone https://github.com/misecx/mazetrix.git
cd mazetrix
make build
sudo install -m 0755 bin/mazetrix /usr/local/bin/mazetrix
```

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
```

### 1.2 systemd Service Setup (Linux)

Create `/etc/systemd/system/mazetrix.service`:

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

> Windows Server & IIS 10+: Follow the dedicated [Windows Server & IIS 10+ Guide](./WINDOWS-IIS.md) covering `Install-MazetrixWindows.ps1`, `Install-MazetrixIIS.ps1`, in-box `.NET 4.x` `csc.exe` module compilation, and rollback.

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

### 3.1 Reading Overview KPIs vs Ring 1 & Ring 2 Telemetry

- Overview Tab: Displays live cluster totals (`Requests`, `Proxied / Safe`, `Challenged`, `Active Deceive` alongside lifetime `Deceived / total`, and cumulative tarpit delay held).
- Ring 1 Tab (HTTP Edge): Shows active deceived sessions per protected site (`active_deceive`), cumulative decoy responses (`decoy_requests`), challenged sessions (`challenged`), AI agent hits (`ai_agents`), and honeytoken triggers. Overview and Ring 1 share identical live session state (`levels.deceive`) so counts stay synchronized when sessions are trapped or released.
- Ring 2 Tab (L4 / SSH / TCP Tarpit): Monitors active SSH banner-drip and TCP slow-drain sockets configured under `tcp_decoys` (such as `"ssh_tarpit": "0.0.0.0:22222"`) without tying up application worker threads.

### 3.2 Triaging Sessions (`Sessions` Tab & Forensics Drawer)

Click any suspicious session row to open the Forensics Drawer:

- Inspect trigger signals (`scanner_path`, `sql_probe`, `prompt_injection`, `mcp_tool_call`, `ai_agent`), Feistel cross-IP Canary IDs, held tarpit duration, and WAF-safe synthetic payload bytes served.
- Click Force Deceive to escalate an active abusive IP or session immediately into the maze, or click Release Session to forgive a verified false positive (`admin_release` recorded in the audit log).

### 3.3 3-Axis Profile Selection & Policy Dry-Run

Mazetrix separates policy tuning into three independent axes (CLI `mazetrix profiles list` or Deploy & Policy, then Policies & Allowlist):

1. Posture (`profile`):
   - `monitor`: Score and log only (`0%` intercept). Ideal for initial baseline rollout.
   - `balanced`: Default web protection (challenge at `30`, deceive at `60`, tarpit enabled, declared AI crawlers observed).
   - `strict`: Lower thresholds (`25`/`50`), JS sensor on, Web-Worker PoW on declared AI crawlers, unknown Host routed to decoys. Keeps HTML PoW active (does NOT include `api` mode).
   - `paranoid`: Lowest thresholds (`20`/`40`), heaviest signal weights, declared AI crawlers deceived directly, longer tarpit (`3000 ms` first byte / `30 s` max hold). Keeps HTML PoW active (does NOT include `api` mode).
   - `api`: Purpose-built for JSON APIs and mobile backends; disables HTML bait, JS sensor, and Web-Worker PoW, returning `HTTP 429` on challenges.
   - `ai-shield`: Anti-AI defense forcing declared and stealth AI crawlers into the Markov maze with all 7 AI Prompt Shield rules active (`steering.mode = "stop"`). Note: you can also select `strict` or `paranoid` and enable AI Prompt Shield independently in the Console.
2. Application Stack (`stack`): 8 open-source presets (`generic`, `wordpress`, `joomla`, `drupal`, `ghost`, `strapi`, `laravel`, `nextjs-spa`) pre-mapped to safe admin routes vs scanner traps.
3. Upstream / WAF (`upstream_profile`): `direct`, `cloudflare`, `nginx-proxy`, `modsec-crs`, `f5-awaf`, `iis-arr`, `caddy`, `strict-json-api`.

Always test candidate rules using Policy Dry-Run (`POST /api/v1/policy/dry-run`) inside Policies & Allowlist before switching a site from `monitor` to `enforce: "full"`:

```bash
curl -b cookies.txt -X POST http://127.0.0.1:9090/api/v1/policy/dry-run \
  -H 'Content-Type: application/json' \
  -d '{"site_id":"default","method":"GET","path":"/.env","user_agent":"ArtexAgent/1.1"}'
```

### 3.4 AI Prompt Shield, Quiet Shield & SIEM Exports

- AI Prompt Shield (Policies & Allowlist): Configure and preview the 7 anti-AI defensive injection mechanisms (`policy_halt`, `canary`, `tool_redirect`, `loop_anchor`, `rag_taint`, `aria_guidance`, `budget_drain`, plus `custom`) guarding against autonomous pentest agents such as Artex, Strix, and PentAGI.
- Quiet Shield Emergency Breaker: One toggle temporarily downgrades active trapping to passive observation (`quiet_shield: true`) during high-traffic legitimate events or CDN failovers without losing allowlists.
- 3-Tier Log Storage & SIEM / Threat Intel (SIEM & Audit Tab): Export Wazuh JSON (`mazetrix`), CEF, or JSONL telemetry via `/api/hub/logs/export`; pull STIX 2.1 Threat Bundles (`/api/hub/stix`), firewall External Dynamic Lists (`/api/hub/edl`), Prometheus `/metrics`, and signed Forensic Evidence Packages (`/api/hub/evidence`).

---

## 4. Safe Upgrades and Zero-Downtime Reload (`SIGHUP`)

Never overwrite a running config blindly. Always verify schema compatibility and deception stealth before reloading production nodes.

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

Build or download the new binary into a temporary path and verify it before swapping:

```bash
cd mazetrix && git pull --ff-only && make build
./bin/mazetrix version
./bin/mazetrix check-config -config /etc/mazetrix/mazetrix.json
./bin/mazetrix selftest -tells
```

Swap the binary atomically and restart cleanly:

```bash
sudo install -m 0755 ./bin/mazetrix /usr/local/bin/mazetrix.new
sudo mv -f /usr/local/bin/mazetrix.new /usr/local/bin/mazetrix
sudo systemctl restart mazetrix
curl -sf http://127.0.0.1:9090/healthz/live
```

For Docker deployments, rebuild the image (`docker build -t mazetrix:ce .`), recreate the container while keeping the `/etc/mazetrix` and `/var/lib/mazetrix` volumes mounted, and run `docker exec mazetrix mazetrix healthcheck`.

For Windows Server & IIS upgrades, follow Section 5 of [WINDOWS-IIS.md](./WINDOWS-IIS.md).
