<#
Removes the Fivo gateway service and its program folder. Run in an elevated PowerShell.

  uninstall.ps1 [-RemoveState] [-InstallDir <folder>]

Without -RemoveState the state folder %ProgramData%\Fivo\Gateway (keys, certificate, queue,
log) is kept, so a later install comes back as the same gateway. With -RemoveState it is
deleted and the gateway must be enrolled again with a new code.

Before anything is stopped or deleted it runs "fivo-gateway.exe goodbye" (M12 C), which tells
Fivo that this gateway is removed from its host, so its row shows that. Best effort: one try,
10 seconds. If the program is missing or fails, one line says so and the uninstall goes on.
Revoking the gateway in Fivo stays a person's step either way.
#>
param(
  [string]$InstallDir = (Join-Path $env:ProgramFiles 'Fivo\Gateway'),
  [switch]$RemoveState
)
$ErrorActionPreference = 'Stop'
$ServiceName = 'FivoGateway'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  [Console]::Error.WriteLine('uninstall.ps1: run this in an elevated PowerShell (Run as administrator).')
  exit 1
}

# Goodbye first: the program, the identity and the certificate are all still here, and with
# -RemoveState they are gone afterwards. Nothing below depends on how this ends.
$told = $false
$program = Join-Path $InstallDir 'fivo-gateway.exe'
if (Test-Path -LiteralPath $program -PathType Leaf) {
  $hadProxy = $env:HTTPS_PROXY
  try {
    # The proxy the service uses is in its WinSW file; the program reads HTTPS_PROXY.
    $installedXml = Join-Path $InstallDir 'fivo-gateway-service.xml'
    if (-not $env:HTTPS_PROXY -and (Test-Path -LiteralPath $installedXml)) {
      $kept = ([xml](Get-Content -LiteralPath $installedXml -Raw)).service.env |
        Where-Object { $_.name -eq 'HTTPS_PROXY' } | Select-Object -First 1
      if ($kept) { $env:HTTPS_PROXY = $kept.value }
    }
    $goodbye = @('goodbye')
    if ($RemoveState) { $goodbye += '--state-removed' }
    & $program @goodbye | ForEach-Object { Write-Host $_ }
    $told = ($LASTEXITCODE -eq 0)
  }
  catch { $told = $false }
  finally { $env:HTTPS_PROXY = $hadProxy }
}
if (-not $told) { Write-Host 'Fivo was not told; revoke the gateway on the Gateways page.' }

$existing = Get-Service $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
  if ($existing.Status -ne 'Stopped') {
    Stop-Service $ServiceName -Force
    (Get-Service $ServiceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
  }
  $service = Join-Path $InstallDir 'fivo-gateway-service.exe'
  $removed = $false
  if (Test-Path -LiteralPath $service) {
    & $service uninstall
    $removed = ($LASTEXITCODE -eq 0)
  }
  if (-not $removed) {
    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
      [Console]::Error.WriteLine('uninstall.ps1: the service could not be removed. Nothing else was changed.')
      exit 1
    }
  }
  Write-Host 'Removed the Fivo Gateway service.'
}
else { Write-Host 'No Fivo Gateway service on this machine.' }

# Only a folder that holds the gateway is removed, whatever -InstallDir says.
if (Test-Path -LiteralPath $InstallDir -PathType Container) {
  if (Test-Path -LiteralPath (Join-Path $InstallDir 'fivo-gateway.exe')) {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
    Write-Host "Removed $InstallDir."
  }
  else { Write-Warning "$InstallDir does not hold fivo-gateway.exe: left alone." }
}

$state = Join-Path $env:ProgramData 'Fivo\Gateway'
if ($RemoveState) {
  if (Test-Path -LiteralPath $state) {
    Remove-Item -LiteralPath $state -Recurse -Force
    Write-Host "Removed the state folder $state (keys, certificate, queue, log)."
  }
}
elseif (Test-Path -LiteralPath $state) {
  Write-Host "Kept the state folder $state. Run again with -RemoveState to delete it."
}

Write-Host ''
Write-Host 'One step is left, and only Linkworks can do it: Rob must also revoke this gateway in'
Write-Host 'the Gateways tab of Fivo, so its certificate stops being accepted.'
