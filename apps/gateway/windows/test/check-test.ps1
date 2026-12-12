<#
Tests of fivo-gateway-check.ps1 on made-up machines: planted folders under a test root, and
files that stand for the service, a process and an elevated shell. No service is installed
and the real folders are not looked at.

  powershell -NoProfile -ExecutionPolicy Bypass -File apps\gateway\windows\test\check-test.ps1

1. An empty machine: "No Fivo gateway on this machine."
2. A gateway with its identity: one "found" line with the id and the Fivo address, running
   and stopped, and nothing else from the state folder (org_id, keys, config, queue, log).
3. Folders and a service but no identity: the "Traces" line.
4. A malformed id or a Fivo address that is not https: no identity.
5. A state folder this user may not read, in a shell that is not elevated: the service and
   the folders are still reported, with "Run as administrator to read the state folder."
6. Every run exits 0 and changes no file.
#>
param([string]$Script = (Join-Path $PSScriptRoot '..\fivo-gateway-check.ps1'))
$ErrorActionPreference = 'Stop'
$work = Join-Path ([IO.Path]::GetTempPath()) ('fivo-check-test-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$script:failures = 0

# Made-up values. The id and the address may be printed; nothing else below ever may.
$id = '0b6f3c1e-5a47-4d2b-9c1f-3e8a7d6b5c40'
$org = '7d1e9a52-0c3b-4f6e-8a2d-1b9c4e5f6a70'
$address = 'https://gw.fivo.example'
$secret = 'made-up-secret-9f3a1c7e5b2d4f60'

function Pass([string]$Text) { Write-Host "ok: $Text" }
function Fail([string]$Text) { Write-Host "FAIL: $Text"; $script:failures++ }

$root = Join-Path $work 'root'
$state = Join-Path $root 'ProgramData\Fivo\Gateway'
$install = Join-Path $root 'ProgramFiles\Fivo\Gateway'

function Reset-Machine {
  if (Test-Path $root) { Remove-Item -Recurse -Force $root }
  New-Item -ItemType Directory -Path $root | Out-Null
}

# Plants a whole install; only the id and the address may be printed.
function Plant([string]$GatewayId, [string]$Url) {
  New-Item -ItemType Directory -Force -Path $state, $install | Out-Null
  $json = "{`n  `"gateway_id`": `"$GatewayId`",`n  `"org_id`": `"$org`",`n  `"hub_url`": `"$Url`"`n}`n"
  [IO.File]::WriteAllText((Join-Path $state 'identity.json'), $json)
  [IO.File]::WriteAllText((Join-Path $state 'tls.key'), "key $secret")
  [IO.File]::WriteAllText((Join-Path $state 'sealing.key'), "key $secret")
  [IO.File]::WriteAllText((Join-Path $state 'config.json'), "{`"password`":`"$secret`"}")
  [IO.File]::WriteAllText((Join-Path $state 'queue.json'), "{`"queue`":`"$secret`"}")
  [IO.File]::WriteAllText((Join-Path $state 'gateway.log'), "log line with a token $secret")
  [IO.File]::WriteAllText((Join-Path $install 'fivo-gateway.exe'), 'made-up program')
}

function Get-Listing {
  (Get-ChildItem -Recurse -Force $root -ErrorAction SilentlyContinue | Sort-Object FullName | ForEach-Object {
      if ($_.PSIsContainer) { $_.FullName } else { "$($_.FullName) $($_.Length) $($_.LastWriteTimeUtc.Ticks)" }
    }) -join "`n"
}

# Runs the script on the made-up machine and compares the whole output.
function Check([string]$Name, [string[]]$Expected) {
  $before = Get-Listing
  $out = @(& powershell -NoProfile -ExecutionPolicy Bypass -File $Script -TestRoot $root 2>&1 | ForEach-Object { "$_" })
  $code = $LASTEXITCODE
  $text = $out -join "`n"
  if ($code -ne 0) { Fail "${Name}: exit code $code, expected 0" }
  if ($before -ne (Get-Listing)) { Fail "${Name}: the script changed a file" }
  foreach ($banned in @($secret, $org, 'password', 'token')) {
    if ($text.Contains($banned)) { Fail "${Name}: the output holds something from a file it must not print" }
  }
  if ($text -eq ($Expected -join "`n")) {
    Pass $Name
    $out | ForEach-Object { Write-Host "    $_" }
  } else {
    Fail $Name
    Write-Host "    expected: $($Expected -join ' | ')"
    Write-Host "    got:      $($out -join ' | ')"
  }
}

try {
  # 1.
  Reset-Machine
  Check 'an empty machine has no gateway' @('No Fivo gateway on this machine.')

  # 2.
  Reset-Machine
  Plant $id $address
  [IO.File]::WriteAllText((Join-Path $root 'service'), 'Running')
  [IO.File]::WriteAllText((Join-Path $root 'process'), '')
  Check 'a running gateway is found by its service, folders and process' @(
    "Fivo gateway found: id $id, Fivo address $address, running, found by service, install folder, fivo-gateway.exe, state folder, process.")

  Remove-Item (Join-Path $root 'process')
  [IO.File]::WriteAllText((Join-Path $root 'service'), 'Stopped')
  Check 'a stopped gateway is found, stopped' @(
    "Fivo gateway found: id $id, Fivo address $address, stopped, found by service, install folder, fivo-gateway.exe, state folder.")

  Reset-Machine
  Plant $id $address
  Remove-Item -Recurse -Force (Join-Path $root 'ProgramFiles')
  Check 'a state folder alone is found, stopped' @(
    "Fivo gateway found: id $id, Fivo address $address, stopped, found by state folder.")

  # 3.
  Reset-Machine
  New-Item -ItemType Directory -Force -Path $state, $install | Out-Null
  [IO.File]::WriteAllText((Join-Path $root 'service'), 'Stopped')
  Check 'folders and a service with no identity are traces' @(
    'Traces of a Fivo gateway but no identity: service, install folder, state folder.')

  # 4.
  Reset-Machine
  Plant 'not-a-uuid' $address
  Check 'a malformed id counts as no identity' @(
    'Traces of a Fivo gateway but no identity: install folder, fivo-gateway.exe, state folder.')

  Reset-Machine
  Plant $id 'http://gw.fivo.example'
  Check 'an address that is not https counts as no identity' @(
    'Traces of a Fivo gateway but no identity: install folder, fivo-gateway.exe, state folder.')

  Reset-Machine
  Plant $id 'https://gw.fivo.example/$(whoami)'
  Check 'an address with other characters counts as no identity' @(
    'Traces of a Fivo gateway but no identity: install folder, fivo-gateway.exe, state folder.')

  Reset-Machine
  Plant $id $address
  [IO.File]::WriteAllText((Join-Path $state 'identity.json'), "not json $secret")
  Check 'an identity file that is not JSON counts as no identity' @(
    'Traces of a Fivo gateway but no identity: install folder, fivo-gateway.exe, state folder.')

  # 5. The state folder is closed to everyone, as it is to a user who is not an administrator.
  Reset-Machine
  Plant $id $address
  [IO.File]::WriteAllText((Join-Path $root 'service'), 'Running')
  & icacls $state /inheritance:r /deny '*S-1-1-0:(OI)(CI)(RD,R)' | Out-Null
  try {
    $out = @(& powershell -NoProfile -ExecutionPolicy Bypass -File $Script -TestRoot $root 2>&1 | ForEach-Object { "$_" })
    $code = $LASTEXITCODE
    $wanted = @(
      'Traces of a Fivo gateway but no identity: service, install folder, fivo-gateway.exe, state folder.',
      'Run as administrator to read the state folder.')
    if ($code -eq 0 -and ($out -join "`n") -eq ($wanted -join "`n")) {
      Pass 'a closed state folder, not elevated: the rest is reported, with the administrator line'
      $out | ForEach-Object { Write-Host "    $_" }
    } else {
      Fail "a closed state folder, not elevated (exit code $code)"
      Write-Host "    got: $($out -join ' | ')"
    }
    # An elevated shell that still cannot read it is not told to elevate.
    [IO.File]::WriteAllText((Join-Path $root 'elevated'), '')
    $out = @(& powershell -NoProfile -ExecutionPolicy Bypass -File $Script -TestRoot $root 2>&1 | ForEach-Object { "$_" })
    if ($LASTEXITCODE -eq 0 -and ($out -join "`n") -eq $wanted[0]) {
      Pass 'a closed state folder, elevated: no administrator line'
    } else {
      Fail 'a closed state folder, elevated'
      Write-Host "    got: $($out -join ' | ')"
    }
  } finally {
    & icacls $state /reset /T /C | Out-Null
  }
} finally {
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}

if ($script:failures -ne 0) {
  Write-Host "$($script:failures) check(s) failed"
  exit 1
}
Write-Host 'check-test: all passed'
