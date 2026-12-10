<#
The privileged half of a remote update of the Fivo gateway (Windows service installs).

install.ps1 copies this file into the install folder. The gateway service (LocalSystem)
starts it through the one-time scheduled task "Fivo Gateway Update", after it has downloaded
a release's install.ps1 and compared its SHA-256 with the one in a command signed by Fivo.
A scheduled task, not a child process: stopping the service ends its children. Nobody runs
this by hand.

What it does:
  1. Reads <state>\update\request.json {version, installer, sha256, requested_at}. No file:
     nothing to do.
  2. Copies the staged installer to a new folder under the Windows temp folder and compares
     the copy's SHA-256 with the request. A mismatch stops here.
  3. Copies the install folder to "<install folder>.prev".
  4. Runs the copy in upgrade mode with nothing on standard input: the gateway is already
     enrolled, so no code is asked for. The installer checks every file's own hash, which is
     written into it.
  5. Waits up to 180 s for the service to run, on the new version, with its link to Fivo up
     (the gateway's local status answer).
  6. If that does not happen: stops the service, puts .prev back and starts it.
  7. Writes update\outcome.json {version, outcome: succeeded|rolled_back|failed, at} for the
     gateway to report, removes request.json and the staged installer either way, and
     removes its own scheduled task.

It never runs when the host's switch says off (<state>\remote_update), and it installs only
a version strictly newer than the installed one (the file VERSION in the install folder,
written by install.ps1).

The service runs as LocalSystem, so on Windows the gateway and this script have the same
rights: there is no boundary between them to defend, unlike Linux, where the root runner
downloads the installer itself.
#>
param(
  [string]$InstallDir = $PSScriptRoot,
  # Tests only.
  [string]$StateDir,
  [int]$WaitSeconds = 180,
  [string]$ServiceName = 'FivoGateway',
  [switch]$KeepTask
)
$ErrorActionPreference = 'Stop'
$TaskName = 'Fivo Gateway Update'
$state = if ($StateDir) { $StateDir } else { Join-Path $env:ProgramData 'Fivo\Gateway' }
$update = Join-Path $state 'update'
$requestFile = Join-Path $update 'request.json'
$outcomeFile = Join-Path $update 'outcome.json'
$logFile = Join-Path $update 'last-run.log'
$previous = "$InstallDir.prev"
$gateway = Join-Path $InstallDir 'fivo-gateway.exe'
$script:version = $null
$temp = $null

function Write-Outcome([string]$Outcome) {
  # at is epoch milliseconds, as everywhere on the link. Written whole, then moved into place.
  $at = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
  $json = '{"version":"' + $script:version + '","outcome":"' + $Outcome + '","at":' + $at + '}'
  [IO.File]::WriteAllText("$outcomeFile.tmp", $json, (New-Object Text.UTF8Encoding $false))
  Move-Item -LiteralPath "$outcomeFile.tmp" -Destination $outcomeFile -Force
  Write-Host "update-runner: $($script:version): $Outcome"
}

function Stop-Update([string]$Message) {
  [Console]::Error.WriteLine("update-runner.ps1: $Message")
  if ($script:version) { Write-Outcome 'failed' }
  exit 1
}

# True when the service runs, reports the wanted version and its link is up.
function Test-Healthy {
  $service = Get-Service $ServiceName -ErrorAction SilentlyContinue
  if (-not $service -or $service.Status -ne 'Running') { return $false }
  try {
    if ($StateDir) { $env:FIVO_GATEWAY_STATE = $StateDir }
    $text = & $gateway status --json 2>$null
    if ($LASTEXITCODE -ne 0) { return $false }
    $status = ($text -join "`n") | ConvertFrom-Json
    return ("gateway-v$($status.version)" -eq $script:version) -and ($status.link.state -eq 'up')
  }
  catch { return $false }
}

try {
  # 1. The request.
  if (-not (Test-Path -LiteralPath $requestFile -PathType Leaf)) { exit 0 }
  try { $request = Get-Content -LiteralPath $requestFile -Raw | ConvertFrom-Json }
  catch { Stop-Update 'the request cannot be read.' }
  if ("$($request.version)" -notmatch '^gateway-v\d+\.\d+\.\d+$') { Stop-Update 'the request names no release version.' }
  $script:version = "$($request.version)"
  if ("$($request.installer)" -ne 'install.ps1') { Stop-Update 'the request names another installer.' }
  if ("$($request.sha256)" -notmatch '^[0-9a-f]{64}$') { Stop-Update 'the request holds no SHA-256.' }
  $switch = Join-Path $state 'remote_update'
  if ((Test-Path -LiteralPath $switch) -and ((Get-Content -LiteralPath $switch -Raw).Trim().ToLowerInvariant() -eq 'off')) {
    Stop-Update 'remote updates are switched off on this host.'
  }

  # Strictly newer than what is installed. Older, equal or not readable: nothing is run.
  $form = '^gateway-v(\d{1,5})\.(\d{1,5})\.(\d{1,5})$'
  $versionFile = Join-Path $InstallDir 'VERSION'
  $installed = ''
  if (Test-Path -LiteralPath $versionFile -PathType Leaf) { $installed = "$(Get-Content -LiteralPath $versionFile -Raw)".Trim() }
  if ($installed -notmatch $form) { Stop-Update "the installed version is not recorded in $versionFile." }
  $have = @([int]$Matches[1], [int]$Matches[2], [int]$Matches[3])
  if ($script:version -notmatch $form) { Stop-Update 'the request names no release version.' }
  $want = @([int]$Matches[1], [int]$Matches[2], [int]$Matches[3])
  $newer = $false
  for ($i = 0; $i -lt 3; $i++) {
    if ($want[$i] -ne $have[$i]) { $newer = $want[$i] -gt $have[$i]; break }
  }
  if (-not $newer) { Stop-Update "$($script:version) is not newer than the installed $installed." }

  # 2. A copy of the staged installer, checked before it is run.
  $staged = Join-Path $update 'install.ps1'
  if (-not (Test-Path -LiteralPath $staged -PathType Leaf)) { Stop-Update 'no staged installer.' }
  $temp = Join-Path ([IO.Path]::GetTempPath()) ('fivo-gateway-update-' + [Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $temp | Out-Null
  $installer = Join-Path $temp 'install.ps1'
  Copy-Item -LiteralPath $staged -Destination $installer
  $actual = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actual -ne "$($request.sha256)") {
    Stop-Update "SHA-256 mismatch for the staged installer: expected $($request.sha256), got $actual."
  }

  # 3. The version that runs now, kept.
  if (-not (Test-Path -LiteralPath $gateway -PathType Leaf)) { Stop-Update "no gateway in $InstallDir." }
  if (Test-Path -LiteralPath $previous) { Remove-Item -LiteralPath $previous -Recurse -Force }
  Copy-Item -LiteralPath $InstallDir -Destination $previous -Recurse

  # 4. The installer, in upgrade mode. Its exit code is not the verdict: step 5 is.
  Write-Host "update-runner: installing $($script:version) ..."
  $arguments = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $installer,
    '-Version', $script:version, '-InstallDir', $InstallDir)
  $ErrorActionPreference = 'Continue'
  $null | & powershell.exe @arguments *> $logFile
  $code = $LASTEXITCODE
  $ErrorActionPreference = 'Stop'
  Write-Host "update-runner: the installer ended with exit code $code."

  # 5. Running, on the new version, link up: within the wait.
  $deadline = (Get-Date).AddSeconds($WaitSeconds)
  while ($true) {
    if (Test-Healthy) { Write-Outcome 'succeeded'; exit 0 }
    if ((Get-Date) -ge $deadline) { break }
    Start-Sleep -Seconds 5
  }

  # 6. Back to the version that ran before.
  Write-Host "update-runner: $($script:version) did not link within $WaitSeconds s; putting the previous version back."
  $service = Get-Service $ServiceName -ErrorAction SilentlyContinue
  if ($service -and $service.Status -ne 'Stopped') {
    Stop-Service $ServiceName -Force
    (Get-Service $ServiceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
  }
  Get-ChildItem -LiteralPath $previous -Force | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination $InstallDir -Recurse -Force
  }
  Write-Outcome 'rolled_back'
  if ($service) {
    try { Start-Service $ServiceName }
    catch { Stop-Update 'the previous version could not be started.' }
  }
  exit 1
}
finally {
  # Either way: the request and the staged installer are gone when this ends.
  Remove-Item -LiteralPath $requestFile, (Join-Path $update 'install.ps1') -Force -ErrorAction SilentlyContinue
  if ($temp -and (Test-Path -LiteralPath $temp)) { Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue }
  if (-not $KeepTask) { & schtasks.exe /Delete /TN $TaskName /F 2>&1 | Out-Null }
}
