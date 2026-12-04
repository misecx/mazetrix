# Mazetrix Community Edition: Windows Server & IIS 10+ Guide

Production deployment guide for Microsoft Windows Server 2016, 2019, 2022, and 2025 (native local `mazetrix.exe` + IIS 10.0+) as well as legacy Windows Server 2012 / 2012 R2 (IIS 8.0/8.5 Thin Connector forwarding to a remote sidecar), covering service installation, in-box native `HttpModule` compilation, Command Console login (`:9090`), ASP.NET and CMS safe routes, non-destructive binary upgrades, and clean 1-command rollback.

## Windows Server Compatibility Matrix (2012–2025)

| Windows Server | NT Kernel & IIS | Native `mazetrix.exe` Agent (Win32 SCM) | IIS `MazetrixHttpModule.cs` (.NET 4.5+, C# 5.0) | Recommended Architecture |
| :--- | :--- | :--- | :--- | :--- |
| **Server 2025** | NT 10.0 · IIS 10.0 | Supported (verified on `windows-2025` / PS 7) | Supported (`csc.exe /langversion:5`) | Local Sidecar + IIS Module or DMZ Gateway |
| **Server 2022** | NT 10.0 · IIS 10.0 | Supported (verified on `windows-2022` / WinPS 5.1) | Supported (`csc.exe /langversion:5`) | Local Sidecar + IIS Module or DMZ Gateway |
| **Server 2019 / 2016** | NT 10.0 · IIS 10.0 | Supported (PE Subsystem `10.0`, WinPS 5.1+) | Supported (`csc.exe /langversion:5`) | Local Sidecar + IIS Module or DMZ Gateway |
| **Server 2012 R2 / 2012** *(EOL)* | NT 6.3 / 6.2 · IIS 8.5 / 8.0 | Not supported (Go 1.24+ binaries enforce `MajorSubsystemVersion=10.0` + `bcryptprimitives.dll!ProcessPrng`) | Supported via Remote Sidecar (`Install-MazetrixIIS.ps1` only, `.NET 4.5+`) | Install `MazetrixHttpModule` on IIS 8.0/8.5 pointing `-SidecarUrl` to a Linux or Server 2016+ Mazetrix node |

---

## 1. Deployment Modes on Windows & IIS

Mazetrix integrates with IIS through two supported architectures:

| Mode | Component | Overhead & Fail-Open | Best Fit |
| :--- | :--- | :--- | :--- |
| **Mode A: Native IIS `HttpModule` + Local Sidecar (Recommended)** | `connectors/iis/MazetrixHttpModule.cs` compiled to `Mazetrix.IIS.dll` + local `mazetrix.exe` on `127.0.0.1:9081` | Async `BeginRequest`, `<= 10 ms` timeout, auto fail-open HTTP pass-through if sidecar is down | Existing IIS / ASP.NET / WordPress-on-IIS sites without changing DNS or TLS termination |
| **Mode B: IIS ARR + URL Rewrite to Mazetrix Gateway** | IIS Reverse Proxy (`Application Request Routing`) forwarding HTTP to `mazetrix.exe` (`mode: gateway`) | Full edge gateway + HTML token injection & tarpit stream | Dedicated Windows DMZ / reverse-proxy tier |

IIS `CustomErrorModule` normally intercepts `401`, `403`, `429`, and `500` responses and swaps them with generic IIS error pages, leaking server identity. To prevent that, `Install-MazetrixIIS.ps1` sets `<httpErrors existingResponse="PassThrough" />` automatically so Proof-of-Work challenges, honey-login traps, and decoy payloads preserve their intended status codes and bodies.

---

## 2. Step-by-Step Installation (Sidecar + Native IIS Module)

Run all commands in an elevated PowerShell (Administrator) terminal inside your extracted release or cloned `mazetrix` directory.

### Step 2.1 Build or Prepare `mazetrix-windows-amd64.exe`

On a build machine with Go 1.24+ installed:

```powershell
$env:GOOS = "windows"
$env:GOARCH = "amd64"
$env:CGO_ENABLED = "0"
go build -tags community -trimpath -ldflags "-s -w" -o .\dist\mazetrix-windows-amd64.exe .\cmd\mazetrix
```

### Step 2.2 Install Mazetrix Windows Service & Machine Secrets

Run `deploy/Install-MazetrixWindows.ps1` (`Mode`: `sidecar`, `Profile`: `ai-shield`):

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\Install-MazetrixWindows.ps1 `
  -BinaryPath .\dist\mazetrix-windows-amd64.exe `
  -InstallDir "C:\Program Files\Mazetrix" `
  -DataDir "C:\ProgramData\Mazetrix" `
  -Mode sidecar `
  -Profile ai-shield `
  -ServiceName "MazetrixAgent"
```

What this script performs automatically:
1. Installs `mazetrix.exe` into `C:\Program Files\Mazetrix\mazetrix.exe`.
2. Creates `C:\ProgramData\Mazetrix\mazetrix.json` if absent (never overwrites existing config on upgrades).
3. Provisions cryptographic Machine-scoped environment variables (`MAZETRIX_SECRET`, `MAZETRIX_ADMIN_TOKEN`, `MAZETRIX_HUB_TOKEN`, `MAZETRIX_CONNECTOR_TOKEN`) once.
4. Runs `mazetrix check-config` before registering auto-start service `MazetrixAgent`, starts it, and runs `mazetrix doctor`.

### Step 2.3 Compile & Attach `MazetrixHttpModule` to IIS Sites

You do not need Visual Studio or the .NET SDK, because `Install-MazetrixIIS.ps1` compiles `MazetrixHttpModule.cs` directly with the built-in .NET Framework 4.x compiler (`%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe`):

```powershell
# List available IIS sites first
Import-Module WebAdministration
Get-Website | Format-Table Name, State, PhysicalPath -AutoSize

# Attach MazetrixHttpModule cleanly to your IIS site
powershell -ExecutionPolicy Bypass -File .\connectors\iis\Install-MazetrixIIS.ps1 `
  -SiteName "Default Web Site" `
  -SidecarUrl "http://127.0.0.1:9081" `
  -TimeoutMs 10
```

> Optional standalone sidecar flags: pass `-RegisterService -MazetrixExe "C:\Program Files\Mazetrix\mazetrix.exe" -ConfigPath "C:\ProgramData\Mazetrix\mazetrix.json"` if you prefer `Install-MazetrixIIS.ps1` to register the `MazetrixSidecar` service in a single step instead of Section 2.2.

What `Install-MazetrixIIS.ps1` updates safely:
- Saves your untouched original configuration at `web.config.mazetrix.bak` (created only once on first install).
- Compiles `bin\Mazetrix.IIS.dll` and prepends `MazetrixHttpModule` (`preCondition=""`) at the top of `<system.webServer><modules>` so it runs before URL Rewrite modules on Integrated Pipeline pools.
- Sets `<httpErrors existingResponse="PassThrough" />` and `<appSettings>` keys (`Mazetrix:SidecarUrl`, `Mazetrix:TimeoutMs`, `Mazetrix:ConnectorToken`, `Mazetrix:InternalPrefix`).

If IIS sits behind Cloudflare, Azure Front Door, or a corporate reverse proxy, pass `-TrustedProxies "10.0.0.0/8,172.16.0.0/12" -ClientIPHeader "X-Forwarded-For"` so Mazetrix tracks real attacker IPs instead of the load balancer.

### Step 2.4 Verify Windows Sidecar & Fail-Open Health

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:9090/healthz/live"
& "C:\Program Files\Mazetrix\mazetrix.exe" selftest -tells
```

---

## 3. Sign In to the Command Console on Windows (`:9090`)

1. Open `http://127.0.0.1:9090/` locally on the Windows host (or tunnel port `9090` over OpenSSH Server, RDP, or bastion, keeping `9090` blocked on public Windows Firewall profiles).
2. On first launch, Mazetrix presents the First-Run Super Admin Setup Wizard: create your initial username, password (minimum 10 characters), and optionally enroll a 6-digit TOTP Authenticator app.
3. To provision or reset an operator password and OTP from PowerShell anytime:

```powershell
& "C:\Program Files\Mazetrix\mazetrix.exe" user set `
  -config "C:\ProgramData\Mazetrix\mazetrix.json" `
  -user admin -password "<StrongPass10+>" -role super_admin -totp generate
```

4. After signing in, open Deploy & Policy, go to Sites & Connectors (select Windows IIS), and verify live telemetry under Overview and Sessions.

---

## 4. IIS Path Normalization & ASP.NET Safe Routes

Windows IIS and NTFS match URLs case-insensitively (`/.ENV`, `/Wp-Login.php`, `/WEB.CONFIG`). When configuring site policy in `C:\ProgramData\Mazetrix\mazetrix.json`:

- Enable `"case_insensitive_path": true` on IIS-backed sites (enabled automatically when selecting `"upstream_profile": "iis-arr"`).
- Add legitimate ASP.NET, SignalR, or WCF endpoints to `"allow_prefixes"` if needed (for example `"/api/"`, `"/signalr/"`, `"/Scripts/"`, `"/Content/"`).
- Never whitelist `/web.config`, `/elmah.axd`, or `/trace.axd`; keep those paths active as high-confidence scanner traps.

---

## 5. Non-Destructive Upgrade (New Release Binary)

Existing configuration (`C:\ProgramData\Mazetrix\mazetrix.json`), logs, Machine tokens, and `web.config.mazetrix.bak` are preserved across upgrades:

```powershell
# 1. Back up config & logs
Compress-Archive -Path "C:\ProgramData\Mazetrix" -DestinationPath "C:\Backups\mazetrix-$(Get-Date -Format yyyyMMdd).zip" -Force

# 2. Stop service cleanly, swap binary, validate & restart
Stop-Service -Name "MazetrixAgent" -Force
Copy-Item -Path .\dist\mazetrix-windows-amd64.exe -Destination "C:\Program Files\Mazetrix\mazetrix.exe" -Force
& "C:\Program Files\Mazetrix\mazetrix.exe" check-config -config "C:\ProgramData\Mazetrix\mazetrix.json"
Start-Service -Name "MazetrixAgent"

# 3. Verify health & module compatibility (re-run Install-MazetrixIIS.ps1 if MazetrixHttpModule.cs changed)
Invoke-RestMethod -Uri "http://127.0.0.1:9090/healthz/live"
```

---

## 6. Clean 1-Command Uninstall / Rollback

Detach IIS integration, restore the original `web.config`, and remove the DLL cleanly:

```powershell
powershell -ExecutionPolicy Bypass -File .\connectors\iis\Install-MazetrixIIS.ps1 `
  -SiteName "Default Web Site" `
  -Uninstall

powershell -ExecutionPolicy Bypass -File .\deploy\Install-MazetrixWindows.ps1 `
  -ServiceName "MazetrixAgent" `
  -Uninstall
```

Data and audit logs in `C:\ProgramData\Mazetrix` are retained intentionally for incident forensics until you remove that folder manually.
