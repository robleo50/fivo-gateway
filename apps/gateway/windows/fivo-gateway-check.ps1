<#
Is there a Fivo gateway on this machine, and which one?

  powershell -NoProfile -ExecutionPolicy Bypass -File fivo-gateway-check.ps1

Read-only: it changes nothing on the machine, uses no network and always exits 0. Windows
PowerShell 5.1, no modules beyond what ships with Windows. It prints exactly one of:

  No Fivo gateway on this machine.
  Fivo gateway found: id <uuid>, Fivo address <url>, <running|stopped>, found by <traces>.
  Traces of a Fivo gateway but no identity: <traces>.

and, when the state folder is there but closed to this user and the shell is not elevated,
also "Run as administrator to read the state folder."

What it looks at: the service FivoGateway, the install folder %ProgramFiles%\Fivo\Gateway and
fivo-gateway.exe in it, the state folder %ProgramData%\Fivo\Gateway, and processes whose
program name starts with fivo-gateway (the name only, never a command line).

What it reads: identity.json, and from it the gateway id and the Fivo address only. Both are
checked (a UUID, an https address) before they are printed. It never opens a key, a
certificate, config.json, the queue or the log, and it never reads a command line or an
environment.

Files and folders are looked at with cmdlets only, so the script also works where PowerShell
runs in constrained language mode.

Tests only: -TestRoot <folder> is a made-up machine. The two folders are looked for under
<folder>\ProgramFiles and <folder>\ProgramData; the files "service" (one word: Running or
Stopped), "process" and "elevated" in <folder> stand for the service, a process and an
elevated shell.
#>
param([string]$TestRoot)

$found = $null
$traces = @()
$running = $false
$closed = $false
$elevated = $false

try {
  $ErrorActionPreference = 'Stop'
  $programFiles = if ($TestRoot) { Join-Path $TestRoot 'ProgramFiles' } else { $env:ProgramFiles }
  $programData = if ($TestRoot) { Join-Path $TestRoot 'ProgramData' } else { $env:ProgramData }
  $installDir = Join-Path $programFiles 'Fivo\Gateway'
  $stateDir = Join-Path $programData 'Fivo\Gateway'

  # 1. The service.
  $serviceStatus = $null
  try {
    if ($TestRoot) {
      $file = Join-Path $TestRoot 'service'
      if (Test-Path -LiteralPath $file -PathType Leaf) {
        $serviceStatus = "$(Get-Content -LiteralPath $file -Raw)".Trim()
      }
    } else {
      $service = Get-Service -Name 'FivoGateway' -ErrorAction SilentlyContinue
      if ($service) { $serviceStatus = [string]$service.Status }
    }
  } catch { $serviceStatus = $null }
  if ($serviceStatus) {
    $traces += 'service'
    if ($serviceStatus -eq 'Running') { $running = $true }
  }

  # 2. The folders.
  if (Test-Path -LiteralPath $installDir -PathType Container) {
    $traces += 'install folder'
    if (Test-Path -LiteralPath (Join-Path $installDir 'fivo-gateway.exe') -PathType Leaf) {
      $traces += 'fivo-gateway.exe'
    }
  }
  $hasState = Test-Path -LiteralPath $stateDir -PathType Container
  if ($hasState) { $traces += 'state folder' }

  # 3. Processes, by program name only.
  $hasProcess = $false
  try {
    if ($TestRoot) {
      $hasProcess = Test-Path -LiteralPath (Join-Path $TestRoot 'process') -PathType Leaf
    } else {
      $hasProcess = @(Get-Process -Name 'fivo-gateway*' -ErrorAction SilentlyContinue).Count -gt 0
    }
  } catch { $hasProcess = $false }
  if ($hasProcess) {
    $traces += 'process'
    if (-not $serviceStatus) { $running = $true }
  }

  # 4. The identity: one file, two fields.
  if ($hasState) {
    $identityPath = Join-Path $stateDir 'identity.json'
    try {
      # Asks for that one name only: this is how a folder closed to this user shows.
      $info = Get-ChildItem -LiteralPath $stateDir -Filter 'identity.json' -Force -ErrorAction Stop |
        Where-Object { $_.Name -eq 'identity.json' -and -not $_.PSIsContainer } | Select-Object -First 1
      # A plain file of a sane size only: a link could point at any other file.
      if ($info -and $info.Length -le 65536 -and "$($info.Attributes)" -notmatch 'ReparsePoint') {
        $identity = "$(Get-Content -LiteralPath $identityPath -Raw -ErrorAction Stop)" | ConvertFrom-Json
        $id = $identity.gateway_id
        $address = $identity.hub_url
        if ($id -is [string] -and $address -is [string] -and
          $id -cmatch '\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z' -and
          $address -cmatch '\Ahttps://[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]{0,200})?\z') {
          $found = @{ id = $id; address = $address }
        }
      }
    } catch [UnauthorizedAccessException] {
      $closed = $true
    } catch [Security.SecurityException] {
      $closed = $true
    } catch {
      $found = $null
    }
  }

  if ($closed) {
    try {
      if ($TestRoot) {
        $elevated = Test-Path -LiteralPath (Join-Path $TestRoot 'elevated') -PathType Leaf
      } else {
        $principal = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
        $elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
      }
    } catch { $elevated = $false }
  }
} catch {
  # Whatever went wrong, what was found so far is still reported below.
}

$ErrorActionPreference = 'Continue'
$list = $traces -join ', '
if ($found) {
  $word = if ($running) { 'running' } else { 'stopped' }
  Write-Output "Fivo gateway found: id $($found.id), Fivo address $($found.address), $word, found by $list."
} elseif ($traces.Count -gt 0) {
  Write-Output "Traces of a Fivo gateway but no identity: $list."
} else {
  Write-Output 'No Fivo gateway on this machine.'
}
if ($closed -and -not $elevated) { Write-Output 'Run as administrator to read the state folder.' }
exit 0
