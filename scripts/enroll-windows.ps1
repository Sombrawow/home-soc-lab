#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Instala el agente Wazuh en un equipo Windows, lo enrola en el manager con la contraseña de registro y,
    si se pide, instala Sysmon con la configuración versionada del repositorio.

.DESCRIPTION
    Pensado para Windows PowerShell 5.1 en Windows 10/11 Pro o Home. No usa funciones exclusivas de Pro.

    Pasos:
      1. Comprueba que no haya ya un agente instalado y que el manager responda en 1514 y 1515.
      2. Descarga el MSI oficial y verifica su firma Authenticode.
      3. Instala el MSI SIN la contraseña en la línea de comandos (no aparece en la lista de procesos
         ni en el log del instalador).
      4. Escribe la contraseña de registro en authd.pass con permisos solo para SYSTEM y Administradores.
      5. (-Sysmon) Verifica el sha256 de la configuración, descarga Sysmon, verifica su firma, lo instala
         o actualiza su configuración y añade el canal Sysmon/Operational al ossec.conf del agente.
      5b. (-Defender) Añade el canal de Microsoft Defender al ossec.conf del agente.
      6. Arranca el servicio, espera al enrolado (client.keys) y borra authd.pass.

    Fuentes (consultadas el 2026-11-22):
      - https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html
      - https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/deployment-variables/deployment-variables-windows.html
      - https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/security-options/using-password-authentication.html
      - https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuration.html
      - https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
      - docs/adr/004-configuracion-sysmon.md
      - docs/adr/014-sysmon-registro-pwsh.md (configuración derivada por defecto)

.PARAMETER Manager
    IP o FQDN del manager de Wazuh.

.PARAMETER AgentName
    Nombre del agente en el SIEM. Usa el alias del inventario (p. ej. LAPTOP, PC-01) en vez del hostname
    real, para no exponerlo en alertas ni capturas.

.PARAMETER AgentGroup
    Grupo o grupos existentes en el manager, separados por comas. Opcional.

.PARAMETER Sysmon
    Instala Sysmon (o actualiza su configuración) y añade su canal al agente.

.PARAMETER Defender
    Añade el canal Microsoft-Windows-Windows Defender/Operational al agente (ADR-012). En un agente ya
    instalado y enrolado, el script se salta la instalación, añade el canal y reinicia el servicio.
    Fuente: https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/win-defender-logs-collection.html

.EXAMPLE
    .\scripts\enroll-windows.ps1 -Manager 192.0.2.16 -AgentName LAPTOP -Sysmon -Defender

.NOTES
    Reversión en el equipo (PowerShell como administrador):
      msiexec.exe /x "$env:TEMP\wazuh-agent-<versión>.msi" /q     # o desinstalar "Wazuh Agent" desde Configuración
      & "$env:ProgramFiles\Sysmon\Sysmon64.exe" -u                # solo si se instaló Sysmon
    Quitar solo el canal de Defender (-Defender), con el agente parado:
      Copy-Item "${env:ProgramFiles(x86)}\ossec-agent\ossec.conf.pre-defender" "${env:ProgramFiles(x86)}\ossec-agent\ossec.conf" -Force
      Restart-Service WazuhSvc
    En el manager, dar de baja el agente:
      sudo /var/ossec/bin/manage_agents -r <ID>                    # sin verificar en la documentación de 4.14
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
# En Windows PowerShell 5.1, $PSScriptRoot puede estar vacío en los valores por defecto de param(),
# así que la ruta por defecto de la configuración se calcula aquí.
if (-not $SysmonConfig) {
    $dirScript = Split-Path -Parent $MyInvocation.MyCommand.Path
    # Derivado de ADR-014: el original de sysmon-modular más pwsh.exe (scripts/generar-sysmon-soc.py).
    $SysmonConfig = Join-Path $dirScript '..\configs\windows\sysmon\sysmonconfig-15.21-soc.xml'
}
$InstallDir = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
$OssecConf  = Join-Path $InstallDir 'ossec.conf'
$AuthPass   = Join-Path $InstallDir 'authd.pass'
$ClientKeys = Join-Path $InstallDir 'client.keys'
$OssecLog   = Join-Path $InstallDir 'ossec.log'

function Paso($texto) { Write-Host "`n==> $texto" -ForegroundColor Cyan }

function Test-Puerto([string]$hostName, [int]$puerto) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $c.BeginConnect($hostName, $puerto, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(5000)) { return $false }
        $c.EndConnect($iar); return $true
    } catch { return $false } finally { $c.Close() }
}

# Ejecuta un programa nativo sin que su stderr se trate como error. En PowerShell 5.1, con
# $ErrorActionPreference = 'Stop', cualquier línea en stderr (Sysmon escribe ahí su cabecera) aborta el
# script aunque se redirija. Devuelve la salida combinada; el éxito se decide por el código de salida.
function Invoke-Nativo([string]$exe, [string[]]$argumentos) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $salida = & $exe @argumentos 2>&1 | ForEach-Object { "$_" } }
    finally { $ErrorActionPreference = $prev }
    return [pscustomobject]@{ Codigo = $LASTEXITCODE; Salida = ($salida -join "`n") }
}

function Assert-Firma([string]$ruta, [string]$patronFirmante) {
    $sig = Get-AuthenticodeSignature -FilePath $ruta
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch $patronFirmante) {
        throw "Firma no válida en ${ruta}: estado '$($sig.Status)', firmante '$($sig.SignerCertificate.Subject)'. Se aborta."
    }
    Write-Host "Firma válida: $($sig.SignerCertificate.Subject)"
}

# Añade un canal de eventos de Windows al ossec.conf del agente (idempotente): se inserta antes del
# último </ossec_config> y se guarda una copia previa ossec.conf.pre-<sufijo>.
function Add-CanalEventos([string]$canal, [string]$sufijo) {
    $conf = [IO.File]::ReadAllText($OssecConf)
    if ($conf -notmatch [regex]::Escape("<location>$canal</location>")) {
        Copy-Item $OssecConf "$OssecConf.pre-$sufijo" -Force
        $bloque = "  <localfile>`r`n    <location>$canal</location>`r`n    <log_format>eventchannel</log_format>`r`n  </localfile>`r`n"
        $i = $conf.LastIndexOf('</ossec_config>')
        if ($i -lt 0) { throw "No se encuentra </ossec_config> en $OssecConf." }
        [IO.File]::WriteAllText($OssecConf, $conf.Insert($i, $bloque), (New-Object Text.UTF8Encoding($false)))
        Write-Host "Canal $canal añadido a ossec.conf (copia previa: ossec.conf.pre-$sufijo)"
    } else {
        Write-Host "El canal $canal ya estaba en ossec.conf"
    }
}

# 1. Comprobaciones previas ------------------------------------------------------------------------
Paso 'Comprobaciones previas'
# Reanudable: si una ejecución anterior se cortó, se saltan los pasos ya hechos.
$instalado = [bool](Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue)
$enrolado  = (Test-Path $ClientKeys) -and ((Get-Item $ClientKeys -ErrorAction SilentlyContinue).Length -gt 0)
Write-Host "Agente instalado: $instalado; enrolado: $enrolado"
foreach ($p in 1514, 1515) {
    if (-not (Test-Puerto $Manager $p)) { throw "El manager $Manager no responde en TCP $p. Revisa la red o UFW." }
    Write-Host "Manager accesible en TCP $p"
}

if (-not $instalado) {
# 2. Descarga y verificación del MSI ----------------------------------------------------------------
Paso "Descargando wazuh-agent-$WazuhVersion.msi"
$msi = Join-Path $env:TEMP "wazuh-agent-$WazuhVersion.msi"
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion.msi" -OutFile $msi -UseBasicParsing
Assert-Firma $msi 'Wazuh'
Write-Host "sha256 del MSI: $((Get-FileHash $msi -Algorithm SHA256).Hash)  (anótalo en ESTADO.md)"

# 3. Instalación sin contraseña en la línea de comandos ----------------------------------------------
Paso 'Instalando el agente'
$msiArgs = @('/i', "`"$msi`"", '/q', "WAZUH_MANAGER=`"$Manager`"", "WAZUH_AGENT_NAME=`"$AgentName`"")
if ($AgentGroup) { $msiArgs += "WAZUH_AGENT_GROUP=`"$AgentGroup`"" }
$proc = Start-Process -FilePath msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
if ($proc.ExitCode -ne 0) { throw "msiexec terminó con código $($proc.ExitCode)." }
if (-not (Test-Path $OssecConf)) { throw "No se encuentra $OssecConf tras la instalación." }
# La guía oficial arranca el servicio a mano después de instalar. Si el MSI lo hubiera arrancado,
# se para hasta que exista authd.pass, para que el primer intento de enrolado lleve la contraseña.
if ((Get-Service -Name WazuhSvc).Status -eq 'Running') { Stop-Service -Name WazuhSvc }
} else {
    Write-Host 'Agente ya instalado: se salta la descarga y la instalación del MSI.'
}

if (-not $enrolado) {
if ((Get-Service -Name WazuhSvc).Status -eq 'Running') { Stop-Service -Name WazuhSvc }
# 4. Contraseña de registro --------------------------------------------------------------------------
Paso 'Contraseña de registro (no se muestra)'
$sec = Read-Host -AsSecureString 'Contraseña de registro de agentes (la del gestor de contraseñas)'
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try {
    # Se quitan espacios y saltos de línea al principio y al final (errores típicos al copiar).
    $plano = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr).Trim()
    if ([string]::IsNullOrWhiteSpace($plano)) { throw 'Contraseña vacía.' }
    # La longitud permite compararla con 'sudo wc -c /var/ossec/etc/authd.pass' en el manager sin mostrarla.
    Write-Host "Longitud recibida: $($plano.Length) caracteres"
    [IO.File]::WriteAllText($AuthPass, $plano, (New-Object Text.ASCIIEncoding))
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr); $plano = $null
}
# Solo SYSTEM (S-1-5-18) y Administradores (S-1-5-32-544), sin herencia.
$r = Invoke-Nativo 'icacls.exe' @($AuthPass, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F')
if ($r.Codigo -ne 0) { throw "icacls falló ($($r.Codigo)): $($r.Salida)" }
} else {
    Write-Host 'Agente ya enrolado (client.keys existe): no se pide la contraseña.'
}

# 5. Sysmon (opcional) -------------------------------------------------------------------------------
if ($Sysmon) {
    Paso 'Sysmon'
    $cfg = (Resolve-Path $SysmonConfig).Path
    $h = (Get-FileHash $cfg -Algorithm SHA256).Hash.ToLower()
    if ($h -ne $SysmonConfigSha256.ToLower()) { throw "El sha256 de $cfg ($h) no coincide con el esperado." }
    Write-Host "Configuración verificada: $cfg"

    $dir = Join-Path $env:ProgramFiles 'Sysmon'
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $zip = Join-Path $env:TEMP 'Sysmon.zip'
    Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip -UseBasicParsing
    Expand-Archive -Path $zip -DestinationPath $dir -Force
    $exe = Join-Path $dir 'Sysmon64.exe'
    Assert-Firma $exe 'Microsoft'

    # Aviso si el esquema del binario es anterior al de la configuración (ADR-004: compatibilidad sin verificar).
    # Sin verificar: el formato exacto de la salida de -s; si no se reconoce, solo se avisa.
    $esquema = (Invoke-Nativo $exe @('-accepteula', '-s')).Salida
    if ($esquema -match 'schemaversion="([\d.]+)"') {
        Write-Host "Esquema del binario: $($Matches[1]); configuración: 4.91"
        if ([version]$Matches[1] -lt [version]'4.91') { Write-Warning 'El binario de Sysmon es anterior al esquema 4.91 de la configuración.' }
    } else {
        Write-Warning 'No se pudo leer el esquema del binario de Sysmon.'
    }

    if (Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue) {
        $r = Invoke-Nativo $exe @('-c', $cfg)
    } else {
        $r = Invoke-Nativo $exe @('-accepteula', '-i', $cfg)
    }
    $r.Salida -split "`n" | Where-Object { $_ -match '\S' } | Select-Object -Last 8 | ForEach-Object { Write-Host "  sysmon> $_" }
    if ($r.Codigo -ne 0) { throw "Sysmon64 terminó con código $($r.Codigo)." }
    if ((Get-Service -Name Sysmon64).Status -ne 'Running') { throw 'El servicio Sysmon64 no está en marcha.' }

    Add-CanalEventos 'Microsoft-Windows-Sysmon/Operational' 'sysmon'
}

# 5b. Canal de Microsoft Defender (opcional, ADR-012) --------------------------------------------------
if ($Defender) {
    Paso 'Canal de Microsoft Defender'
    Add-CanalEventos 'Microsoft-Windows-Windows Defender/Operational' 'defender'
}

# 6. Arranque y enrolado -----------------------------------------------------------------------------
Paso 'Arrancando el agente y esperando el enrolado'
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
    # En un agente ya enrolado (p. ej. solo -Defender) no se crea authd.pass: se borra solo si existe.
    if (Test-Path $AuthPass) { Remove-Item $AuthPass -Force }
    Write-Host "`nEnrolado correcto: client.keys presente y authd.pass borrado o inexistente." -ForegroundColor Green
    Write-Host "Comprueba en la API que el agente '$AgentName' aparece como Active."
} else {
    Write-Warning "No se ha creado client.keys en 60 s. authd.pass se conserva para reintentar; revisa $OssecLog."
    exit 1
}
