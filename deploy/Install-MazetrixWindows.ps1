# Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.
# Mazetrix Community Edition — Production Windows Service Installer / Uninstaller
# Installs MazetrixAgent (Model 1 Sidecar or Model 2 Gateway/Sensor) cleanly on Windows Server 2019/2022.

[CmdletBinding()]
param(
    [string]$BinaryPath = ".\dist\mazetrix-windows-amd64.exe",
    [string]$InstallDir = "C:\Program Files\Misoft\Mazetrix",
    [string]$DataDir = "C:\ProgramData\Misoft\Mazetrix",
    [ValidateSet("sidecar", "gateway", "sensor", "hub")]
    [string]$Mode = "sidecar",
    [ValidateSet("monitor", "balanced", "strict", "paranoid", "api", "ai-shield")]
    [string]$Profile = "monitor",
    [string]$Upstream = "",
    [string]$ServiceName = "MazetrixAgent",
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($Uninstall) {
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        & sc.exe delete $ServiceName | Out-Null
        Write-Host "[OK] Removed Windows Service '$ServiceName'."
    } else {
        Write-Host "[INFO] Service '$ServiceName' not present."
    }
    Write-Host "[INFO] Configuration and logs in '$DataDir' were preserved."
    return
}

if (-not (Test-Path $BinaryPath)) {
    throw "Mazetrix Windows binary not found at: $BinaryPath"
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $DataDir "data") | Out-Null

$ExeDest = Join-Path $InstallDir "mazetrix.exe"
Copy-Item -Path $BinaryPath -Destination $ExeDest -Force

$CfgPath = Join-Path $DataDir "mazetrix.json"
if (-not (Test-Path $CfgPath)) {
    $initArgs = @("init", "-mode", $Mode, "-profile", $Profile, "-out", $CfgPath)
    if ($Upstream -ne "") {
        $initArgs += @("-upstream", $Upstream)
    }
    & $ExeDest @initArgs
    if ($LASTEXITCODE -ne 0) { throw "mazetrix init failed with exit code $LASTEXITCODE" }
}

# Generate machine-scoped credentials once if absent
foreach ($envName in @("MAZETRIX_SECRET", "MAZETRIX_ADMIN_TOKEN", "MAZETRIX_HUB_TOKEN", "MAZETRIX_CONNECTOR_TOKEN")) {
    $existing = [System.Environment]::GetEnvironmentVariable($envName, "Machine")
    if ([string]::IsNullOrWhiteSpace($existing)) {
        $bytes = New-Object byte[] 24
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($bytes)
        $rng.Dispose()
        $hex = -join ($bytes | ForEach-Object { $_.ToString("x2") })
        [System.Environment]::SetEnvironmentVariable($envName, $hex, "Machine")
        [System.Environment]::SetEnvironmentVariable($envName, $hex, "Process")
        Write-Host "[OK] Provisioned machine secret: $envName"
    }
}

& $ExeDest check-config -config $CfgPath
if ($LASTEXITCODE -ne 0) { throw "mazetrix check-config failed; refusing to register service." }

$binCmd = "`"$ExeDest`" run -config `"$CfgPath`""
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    & sc.exe config $ServiceName binPath= $binCmd start= auto | Out-Null
} else {
    & sc.exe create $ServiceName binPath= $binCmd start= auto DisplayName= "Mazetrix Community Edition Security Agent" | Out-Null
    & sc.exe description $ServiceName "Mazetrix Community Edition Active Cyber Defense & Anti-AI Deception Agent (PhuongNA @misecx)" | Out-Null
    & sc.exe failure $ServiceName reset= 86400 actions= restart/3000/restart/5000/restart/10000 | Out-Null
}

Start-Service -Name $ServiceName
Start-Sleep -Seconds 1
& $ExeDest doctor -config $CfgPath
Write-Host "[OK] Windows Service '$ServiceName' installed and running."
