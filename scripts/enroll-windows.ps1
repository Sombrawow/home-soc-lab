#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs the Wazuh agent on a Windows machine, enrolls it in the manager with the registration password and,
    if requested, installs Sysmon with the configuration versioned in the repository.

.DESCRIPTION
    Meant for Windows PowerShell 5.1 on Windows 10/11 Pro or Home. It uses no Pro-only features.

    Steps:
      1. Checks that no agent is installed yet and that the manager answers on 1514 and 1515.
      2. Downloads the official MSI and verifies its Authenticode signature.
      3. Installs the MSI WITHOUT the password on the command line (it does not show up in the process list
         or in the installer log).
      4. Writes the registration password to authd.pass with permissions for SYSTEM and Administrators only.
      5. (-Sysmon) Verifies the configuration's sha256, downloads Sysmon, verifies its signature, installs it
         or updates its configuration and adds the Sysmon/Operational channel to the agent's ossec.conf.
      5b. (-Defender) Adds the Microsoft Defender channel to the agent's ossec.conf.
      6. Starts the service, waits for enrollment (client.keys) and deletes authd.pass.

    Sources (consulted on 2026-11-22):
      - https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html
      - https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/deployment-variables/deployment-variables-windows.html
      - https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/security-options/using-password-authentication.html
      - https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuration.html
      - https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
      - docs/adr/004-sysmon-configuration.md
      - docs/adr/014-sysmon-pwsh-logging.md (derived configuration used by default)

.PARAMETER Manager
    IP or FQDN of the Wazuh manager.

.PARAMETER AgentName
    Agent name in the SIEM. Use the inventory alias (e.g. LAPTOP, PC-01) instead of the real hostname,
    so as not to expose it in alerts or screenshots.

.PARAMETER AgentGroup
    Existing group or groups on the manager, comma-separated. Optional.

.PARAMETER Sysmon
    Installs Sysmon (or updates its configuration) and adds its channel to the agent.

.PARAMETER Defender
    Adds the Microsoft-Windows-Windows Defender/Operational channel to the agent (ADR-012). On an agent that is
    already installed and enrolled, the script skips the installation, adds the channel and restarts the service.
    Source: https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/win-defender-logs-collection.html

.EXAMPLE
    .\scripts\enroll-windows.ps1 -Manager 192.0.2.16 -AgentName LAPTOP -Sysmon -Defender

.NOTES
    Rollback on the machine (PowerShell as administrator):
      msiexec.exe /x "$env:TEMP\wazuh-agent-<version>.msi" /q     # or uninstall "Wazuh Agent" from Settings
      & "$env:ProgramFiles\Sysmon\Sysmon64.exe" -u                # only if Sysmon was installed
    Remove only the Defender channel (-Defender), with the agent stopped:
      Copy-Item "${env:ProgramFiles(x86)}\ossec-agent\ossec.conf.pre-defender" "${env:ProgramFiles(x86)}\ossec-agent\ossec.conf" -Force
      Restart-Service WazuhSvc
    On the manager, remove the agent:
      sudo /var/ossec/bin/manage_agents -r <ID>                    # not verified in the 4.14 documentation
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Manager,
    [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z0-9._-]{1,64}$')][string]$AgentName,
    [string]$AgentGroup,
    [string]$WazuhVersion = '4.14.10-1',
    [switch]$Sysmon,
    [switch]$Defender,
    [string]$SysmonConfig,
    [string]$SysmonConfigSha256 = 'b4a0b84c8596d9f5b09b6d9f45c143947db5a5a2b4a5c495d02da39cc04755d4'
)

$ErrorActionPreference = 'Stop'
# In Windows PowerShell 5.1, $PSScriptRoot can be empty in param() default values,
# so the default configuration path is computed here.
if (-not $SysmonConfig) {
    $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    # Derived per ADR-014: the sysmon-modular original plus pwsh.exe (scripts/generate-sysmon-soc.py).
    $SysmonConfig = Join-Path $scriptDir '..\configs\windows\sysmon\sysmonconfig-15.21-soc.xml'
}
$InstallDir = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
$OssecConf  = Join-Path $InstallDir 'ossec.conf'
$AuthPass   = Join-Path $InstallDir 'authd.pass'
$ClientKeys = Join-Path $InstallDir 'client.keys'
$OssecLog   = Join-Path $InstallDir 'ossec.log'

function Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }

function Test-Port([string]$hostName, [int]$port) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $c.BeginConnect($hostName, $port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(5000)) { return $false }
        $c.EndConnect($iar); return $true
    } catch { return $false } finally { $c.Close() }
}

# Runs a native program without its stderr being treated as an error. In PowerShell 5.1, with
# $ErrorActionPreference = 'Stop', any line on stderr (Sysmon writes its banner there) aborts the
# script even if redirected. Returns the combined output; success is decided by the exit code.
function Invoke-Native([string]$exe, [string[]]$arguments) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $output = & $exe @arguments 2>&1 | ForEach-Object { "$_" } }
    finally { $ErrorActionPreference = $prev }
    return [pscustomobject]@{ Code = $LASTEXITCODE; Output = ($output -join "`n") }
}

function Assert-Signature([string]$path, [string]$signerPattern) {
    $sig = Get-AuthenticodeSignature -FilePath $path
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch $signerPattern) {
        throw "Invalid signature on ${path}: status '$($sig.Status)', signer '$($sig.SignerCertificate.Subject)'. Aborting."
    }
    Write-Host "Valid signature: $($sig.SignerCertificate.Subject)"
}

# Adds a Windows event channel to the agent's ossec.conf (idempotent): it is inserted before the
# last </ossec_config> and a previous copy ossec.conf.pre-<suffix> is kept.
function Add-EventChannel([string]$channel, [string]$suffix) {
    $conf = [IO.File]::ReadAllText($OssecConf)
    if ($conf -notmatch [regex]::Escape("<location>$channel</location>")) {
        Copy-Item $OssecConf "$OssecConf.pre-$suffix" -Force
        $block = "  <localfile>`r`n    <location>$channel</location>`r`n    <log_format>eventchannel</log_format>`r`n  </localfile>`r`n"
        $i = $conf.LastIndexOf('</ossec_config>')
        if ($i -lt 0) { throw "</ossec_config> not found in $OssecConf." }
        [IO.File]::WriteAllText($OssecConf, $conf.Insert($i, $block), (New-Object Text.UTF8Encoding($false)))
        Write-Host "Channel $channel added to ossec.conf (previous copy: ossec.conf.pre-$suffix)"
    } else {
        Write-Host "Channel $channel was already in ossec.conf"
    }
}

# 1. Preliminary checks ---------------------------------------------------------------------------
Step 'Preliminary checks'
# Resumable: if an earlier run was cut short, the steps already done are skipped.
$installed = [bool](Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue)
$enrolled  = (Test-Path $ClientKeys) -and ((Get-Item $ClientKeys -ErrorAction SilentlyContinue).Length -gt 0)
Write-Host "Agent installed: $installed; enrolled: $enrolled"
foreach ($p in 1514, 1515) {
    if (-not (Test-Port $Manager $p)) { throw "The manager $Manager does not answer on TCP $p. Check the network or UFW." }
    Write-Host "Manager reachable on TCP $p"
}

if (-not $installed) {
# 2. Download and verification of the MSI ----------------------------------------------------------
Step "Downloading wazuh-agent-$WazuhVersion.msi"
$msi = Join-Path $env:TEMP "wazuh-agent-$WazuhVersion.msi"
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion.msi" -OutFile $msi -UseBasicParsing
Assert-Signature $msi 'Wazuh'
Write-Host "MSI sha256: $((Get-FileHash $msi -Algorithm SHA256).Hash)  (record it in ESTADO.md)"

# 3. Installation without the password on the command line ------------------------------------------
Step 'Installing the agent'
$msiArgs = @('/i', "`"$msi`"", '/q', "WAZUH_MANAGER=`"$Manager`"", "WAZUH_AGENT_NAME=`"$AgentName`"")
if ($AgentGroup) { $msiArgs += "WAZUH_AGENT_GROUP=`"$AgentGroup`"" }
$proc = Start-Process -FilePath msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
if ($proc.ExitCode -ne 0) { throw "msiexec exited with code $($proc.ExitCode)." }
if (-not (Test-Path $OssecConf)) { throw "$OssecConf not found after installation." }
# The official guide starts the service by hand after installing. If the MSI had started it,
# it is stopped until authd.pass exists, so that the first enrollment attempt carries the password.
if ((Get-Service -Name WazuhSvc).Status -eq 'Running') { Stop-Service -Name WazuhSvc }
} else {
    Write-Host 'Agent already installed: skipping the MSI download and installation.'
}

if (-not $enrolled) {
if ((Get-Service -Name WazuhSvc).Status -eq 'Running') { Stop-Service -Name WazuhSvc }
# 4. Registration password --------------------------------------------------------------------------
Step 'Registration password (not shown)'
$sec = Read-Host -AsSecureString 'Agent registration password (the one in the password manager)'
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try {
    # Leading and trailing spaces and line breaks are removed (typical copy errors).
    $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr).Trim()
    if ([string]::IsNullOrWhiteSpace($plain)) { throw 'Empty password.' }
    # The length lets you compare it with 'sudo wc -c /var/ossec/etc/authd.pass' on the manager without showing it.
    Write-Host "Length received: $($plain.Length) characters"
    [IO.File]::WriteAllText($AuthPass, $plain, (New-Object Text.ASCIIEncoding))
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr); $plain = $null
}
# Only SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544), without inheritance.
$r = Invoke-Native 'icacls.exe' @($AuthPass, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F')
if ($r.Code -ne 0) { throw "icacls failed ($($r.Code)): $($r.Output)" }
} else {
    Write-Host 'Agent already enrolled (client.keys exists): the password is not requested.'
}

# 5. Sysmon (optional) -------------------------------------------------------------------------------
if ($Sysmon) {
    Step 'Sysmon'
    $cfg = (Resolve-Path $SysmonConfig).Path
    $h = (Get-FileHash $cfg -Algorithm SHA256).Hash.ToLower()
    if ($h -ne $SysmonConfigSha256.ToLower()) { throw "The sha256 of $cfg ($h) does not match the expected one." }
    Write-Host "Configuration verified: $cfg"

    $dir = Join-Path $env:ProgramFiles 'Sysmon'
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $zip = Join-Path $env:TEMP 'Sysmon.zip'
    Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip -UseBasicParsing
    Expand-Archive -Path $zip -DestinationPath $dir -Force
    $exe = Join-Path $dir 'Sysmon64.exe'
    Assert-Signature $exe 'Microsoft'

    # Warning if the binary's schema is older than the configuration's (ADR-004: compatibility unverified).
    # Unverified: the exact output format of -s; if it is not recognized, it only warns.
    $schema = (Invoke-Native $exe @('-accepteula', '-s')).Output
    if ($schema -match 'schemaversion="([\d.]+)"') {
        Write-Host "Binary schema: $($Matches[1]); configuration: 4.91"
        if ([version]$Matches[1] -lt [version]'4.91') { Write-Warning 'The Sysmon binary is older than the configuration schema 4.91.' }
    } else {
        Write-Warning 'Could not read the Sysmon binary schema.'
    }

    if (Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue) {
        $r = Invoke-Native $exe @('-c', $cfg)
    } else {
        $r = Invoke-Native $exe @('-accepteula', '-i', $cfg)
    }
    $r.Output -split "`n" | Where-Object { $_ -match '\S' } | Select-Object -Last 8 | ForEach-Object { Write-Host "  sysmon> $_" }
    if ($r.Code -ne 0) { throw "Sysmon64 exited with code $($r.Code)." }
    if ((Get-Service -Name Sysmon64).Status -ne 'Running') { throw 'The Sysmon64 service is not running.' }

    Add-EventChannel 'Microsoft-Windows-Sysmon/Operational' 'sysmon'
}

# 5b. Microsoft Defender channel (optional, ADR-012) --------------------------------------------------
if ($Defender) {
    Step 'Microsoft Defender channel'
    Add-EventChannel 'Microsoft-Windows-Windows Defender/Operational' 'defender'
}

# 6. Start and enrollment -----------------------------------------------------------------------------
Step 'Starting the agent and waiting for enrollment'
if ((Get-Service -Name WazuhSvc).Status -eq 'Running') { Restart-Service -Name WazuhSvc } else { Start-Service -Name WazuhSvc }
$ok = $false
for ($t = 0; $t -lt 60; $t += 5) {
    Start-Sleep -Seconds 5
    if ((Test-Path $ClientKeys) -and ((Get-Item $ClientKeys).Length -gt 0)) { $ok = $true; break }
}
if (Test-Path $OssecLog) {
    Get-Content $OssecLog -Tail 40 | Select-String -Pattern 'Valid key received|Connected to the server|ERROR' | Select-Object -Last 6 | ForEach-Object { $_.Line }
}
if ($ok) {
    # On an agent that was already enrolled (e.g. -Defender only) authd.pass is not created: delete it only if it exists.
    if (Test-Path $AuthPass) { Remove-Item $AuthPass -Force }
    Write-Host "`nEnrollment successful: client.keys present and authd.pass deleted or absent." -ForegroundColor Green
    Write-Host "Check in the API that agent '$AgentName' shows as Active."
} else {
    Write-Warning "client.keys was not created within 60 s. authd.pass is kept for a retry; check $OssecLog."
    exit 1
}
