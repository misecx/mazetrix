# Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.
# Mazetrix — Windows Server IIS 8.0/8.5/10.0+ Add-on Installer & Uninstaller
# Supports local/remote sidecar on Server 2016/2019/2022/2025 (IIS 10.0+) and Remote Sidecar on Server 2012/2012 R2 (IIS 8.0/8.5, .NET 4.5+).
#
# Features:
#   - Compiles MazetrixHttpModule.cs directly with built-in .NET Framework 4.x csc.exe (no Visual Studio needed).
#   - Safely backs up web.config -> web.config.mazetrix.bak (preserves original backup on re-runs).
#   - Prepends MazetrixHttpModule with preCondition="" at the TOP of <system.webServer><modules>
#     (executes BEFORE UrlRewriter.NET 2.0.0 / IIS URL Rewrite on Integrated Pipeline).
#   - Configures <httpErrors existingResponse="PassThrough" /> so IIS CustomErrorModule never replaces
#     Mazetrix PoW 403, fake-login 401, backoff 429, or decoy 500 responses (P1-6).
#   - Writes per-site <appSettings> (including TrustedProxies, ClientIPHeader, TrustJA4) so zero reboot is needed.
#   - Optional -RegisterService installs & starts MazetrixSidecar Windows Service.
#   - Clean 1-command rollback via -Uninstall (removes all Mazetrix:* appSettings keys).
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [string]$SiteName,
    [string]$SidecarUrl = "http://127.0.0.1:9081",
    [int]$TimeoutMs = 10,
    [string]$ConnectorToken = "",
    [string]$InternalPrefix = "/__mt",
    [string]$TrustedProxies = "",
    [string]$ClientIPHeader = "",
    [switch]$TrustJA4,
    [switch]$RegisterService,
    [string]$MazetrixExe = "",
    [string]$ConfigPath = "",
    [string]$ServiceName = "MazetrixSidecar",
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Import-Module WebAdministration -ErrorAction Stop
$sitePath = "IIS:\Sites\$SiteName"
if (-not (Test-Path $sitePath)) {
    throw "IIS site '$SiteName' not found. Run Get-Website to list valid IIS site names."
}

$physicalPath = [Environment]::ExpandEnvironmentVariables((Get-Item $sitePath).physicalPath)
$webConfigPath = Join-Path $physicalPath "web.config"
$backupPath = "$webConfigPath.mazetrix.bak"
$binDir = Join-Path $physicalPath "bin"
$dllPath = Join-Path $binDir "Mazetrix.IIS.dll"
$sourceCs = Join-Path $PSScriptRoot "MazetrixHttpModule.cs"

if ($Uninstall) {
    if ($PSCmdlet.ShouldProcess($SiteName, "Uninstall Mazetrix IIS connector")) {
        if (Test-Path $backupPath) {
            Copy-Item -Force $backupPath $webConfigPath
            Remove-Item -Force $backupPath
            Write-Host "Restored original web.config from backup: $webConfigPath"
        } elseif (Test-Path $webConfigPath) {
            [xml]$doc = Get-Content -Raw -Encoding UTF8 $webConfigPath
            $modNode = $doc.SelectSingleNode("/configuration/system.webServer/modules/add[@name='MazetrixHttpModule']")
            if ($null -ne $modNode) {
                [void]$modNode.ParentNode.RemoveChild($modNode)
            }
            # Remove all Mazetrix:* appSettings keys cleanly
            $mazetrixNodes = @($doc.SelectNodes("/configuration/appSettings/add[starts-with(@key, 'Mazetrix:')]"))
            foreach ($appNode in $mazetrixNodes) {
                [void]$appNode.ParentNode.RemoveChild($appNode)
            }
            $doc.Save($webConfigPath)
            Write-Host "Removed MazetrixHttpModule and all Mazetrix:* entries from $webConfigPath"
        }
        if (Test-Path $dllPath) {
            Remove-Item -Force $dllPath
            Write-Host "Removed module DLL: $dllPath"
        }
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if ($null -ne $svc) {
            if ($svc.Status -ne "Stopped") {
                Stop-Service -Name $ServiceName -Force
            }
            sc.exe delete $ServiceName | Out-Null
            Write-Host "Stopped and removed Windows Service: $ServiceName"
        }
        Write-Host "Mazetrix IIS connector cleanly detached from '$SiteName'."
    }
    exit 0
}

if (-not (Test-Path $sourceCs)) {
    throw "MazetrixHttpModule.cs not found beside script at: $sourceCs"
}

# 1. Locate built-in .NET Framework 4.x C# compiler (present on Windows Server 2012/2012 R2/2016/2019/2022/2025 IIS hosts with .NET 4.5+).
$cscCandidates = @(
    (Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319\csc.exe"),
    (Join-Path $env:WINDIR "Microsoft.NET\Framework\v4.0.30319\csc.exe")
)
$cscExe = $cscCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $cscExe) {
    throw ".NET Framework 4.x csc.exe not found. Ensure .NET Framework 4.8 is installed on this IIS host."
}

if ($PSCmdlet.ShouldProcess($SiteName, "Compile Mazetrix.IIS.dll and register in web.config")) {
    # 2. Compile Mazetrix.IIS.dll directly into site's bin\ directory.
    if (-not (Test-Path $binDir)) {
        New-Item -ItemType Directory -Path $binDir -Force | Out-Null
    }
    $compileArgs = @(
        "/nologo",
        "/target:library",
        "/optimize+",
        "/out:$dllPath",
        "/reference:System.dll",
        "/reference:System.Core.dll",
        "/reference:System.Configuration.dll",
        "/reference:System.Web.dll",
        "/reference:System.Net.Http.dll",
        $sourceCs
    )
    & $cscExe @compileArgs
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $dllPath)) {
        throw "Failed to compile $sourceCs (csc.exe exit code $LASTEXITCODE)."
    }
    Write-Host "Compiled IIS module: $dllPath"

    # 3. Backup existing web.config once (never overwrite original backup on upgrades).
    if ((Test-Path $webConfigPath) -and -not (Test-Path $backupPath)) {
        Copy-Item -Force $webConfigPath $backupPath
        Write-Host "Original web.config backed up to: $backupPath"
    }

    # 4. Load or initialize web.config XML DOM cleanly.
    if (Test-Path $webConfigPath) {
        [xml]$doc = Get-Content -Raw -Encoding UTF8 $webConfigPath
    } else {
        [xml]$doc = "<?xml version=`"1.0`" encoding=`"utf-8`"?><configuration/>"
    }
    $root = $doc.DocumentElement

    function Ensure-Element([System.Xml.XmlDocument]$XmlDoc, [System.Xml.XmlElement]$Parent, [string]$Name) {
        $child = $Parent.SelectSingleNode($Name)
        if ($null -eq $child) {
            $child = $XmlDoc.CreateElement($Name)
            [void]$Parent.AppendChild($child)
        }
        return $child
    }

    function Set-AppSetting([System.Xml.XmlDocument]$XmlDoc, [System.Xml.XmlElement]$AppSettings, [string]$Key, [string]$Value) {
        $existing = $AppSettings.SelectSingleNode("add[@key='$Key']")
        if ([string]::IsNullOrEmpty($Value)) {
            if ($null -ne $existing) { [void]$AppSettings.RemoveChild($existing) }
            return
        }
        if ($null -eq $existing) {
            $existing = $XmlDoc.CreateElement("add")
            $existing.SetAttribute("key", $Key)
            [void]$AppSettings.AppendChild($existing)
        }
        $existing.SetAttribute("value", $Value)
    }

    # Write per-site <appSettings> (overrides env vars, avoids machine reboot).
    $appSettings = Ensure-Element $doc $root "appSettings"
    Set-AppSetting $doc $appSettings "Mazetrix:SidecarUrl" $SidecarUrl
    Set-AppSetting $doc $appSettings "Mazetrix:TimeoutMs" "$TimeoutMs"
    Set-AppSetting $doc $appSettings "Mazetrix:InternalPrefix" $InternalPrefix
    Set-AppSetting $doc $appSettings "Mazetrix:ConnectorToken" $ConnectorToken
    Set-AppSetting $doc $appSettings "Mazetrix:TrustedProxies" $TrustedProxies
    Set-AppSetting $doc $appSettings "Mazetrix:ClientIPHeader" $ClientIPHeader
    Set-AppSetting $doc $appSettings "Mazetrix:TrustJA4" ($(if ($TrustJA4) { "true" } else { "" }))

    # Register MazetrixHttpModule FIRST inside <system.webServer><modules> with preCondition=""
    # so it inspects ALL requests BEFORE UrlRewriter.NET 2.0.0 or IIS URL Rewrite.
    $sysWeb = Ensure-Element $doc $root "system.webServer"
    $modules = Ensure-Element $doc $sysWeb "modules"
    $oldNodes = $modules.SelectNodes("add[@name='MazetrixHttpModule']")
    foreach ($n in $oldNodes) {
        [void]$modules.RemoveChild($n)
    }
    $addMod = $doc.CreateElement("add")
    $addMod.SetAttribute("name", "MazetrixHttpModule")
    $addMod.SetAttribute("type", "Mazetrix.IIS.MazetrixHttpModule, Mazetrix.IIS")
    $addMod.SetAttribute("preCondition", "")
    if ($modules.HasChildNodes) {
        [void]$modules.InsertBefore($addMod, $modules.FirstChild)
    } else {
        [void]$modules.AppendChild($addMod)
    }

    # P1-6: Ensure <httpErrors existingResponse="PassThrough" /> so IIS never replaces Mazetrix PoW/decoy bodies.
    $httpErrors = Ensure-Element $doc $sysWeb "httpErrors"
    $httpErrors.SetAttribute("existingResponse", "PassThrough")

    $doc.Save($webConfigPath)
    Write-Host "Updated $webConfigPath (MazetrixHttpModule prepended with preCondition='', httpErrors PassThrough, Fail-Open <= ${TimeoutMs}ms -> $SidecarUrl)."

    # 5. Optional Windows Service registration for mazetrix.exe sidecar.
    if ($RegisterService) {
        if (-not $MazetrixExe -or -not (Test-Path $MazetrixExe)) {
            throw "-RegisterService requires a valid -MazetrixExe path (e.g. C:\Mazetrix\bin\mazetrix.exe)."
        }
        if (-not $ConfigPath -or -not (Test-Path $ConfigPath)) {
            throw "-RegisterService requires a valid -ConfigPath (e.g. C:\Mazetrix\configs\poc-vishipel-iis.json)."
        }
        $binCmd = "`"$MazetrixExe`" run -config `"$ConfigPath`""
        $existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if ($null -eq $existingSvc) {
            New-Service -Name $ServiceName -BinaryPathName $binCmd -DisplayName "Mazetrix Sidecar" -StartupType Automatic | Out-Null
        } else {
            if ($existingSvc.Status -ne "Stopped") {
                Stop-Service -Name $ServiceName -Force
            }
            sc.exe delete $ServiceName | Out-Null
            Start-Sleep -Seconds 1
            New-Service -Name $ServiceName -BinaryPathName $binCmd -DisplayName "Mazetrix Sidecar" -StartupType Automatic | Out-Null
        }
        sc.exe failure $ServiceName reset= 60 actions= restart/3000/restart/5000/restart/10000 | Out-Null
        Start-Service -Name $ServiceName
        Write-Host "Started Windows Service '$ServiceName' ($binCmd)."
    }

    Write-Host "Done. Verify health: Invoke-RestMethod $SidecarUrl/v1/health"
    Write-Host "Instant rollback anytime: .\Install-MazetrixIIS.ps1 -SiteName `"$SiteName`" -Uninstall"
}
