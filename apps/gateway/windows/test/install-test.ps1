<#
Tests of install.ps1 with made-up files. Run in an elevated Windows PowerShell 5.1 (the CI
runner is elevated):

  powershell -NoProfile -ExecutionPolicy Bypass -File apps\gateway\windows\test\install-test.ps1

The gateway executable is a stand-in built here: it writes its arguments to a file, and for
"enroll" it reads one line from standard input, writes that line's SHA-256 (never the line)
and exits 3, so every run stops at the enroll step. Nothing is installed as a service and
the real state folder is not touched.

1. A source file (no release hashes) refuses to run without -AllowUnpinned.
2. Pinned, with the right files: the hash check passes (the positive control) and the run
   reaches the enroll step.
3. Pinned, with one byte changed: refused, and the install folder is never created.
4. -AllowUnpinned: a loud warning, the enroll step is reached, the code arrives on standard
   input only, and it is in no file and no output afterwards.
   -RemoteUpdate Off writes the switch next to install_kind=windows-service; an upgrade
   keeps it; -RemoteUpdate On removes it.
6. update-runner.ps1 (M8f), with a made-up state folder: no request does nothing; a staged
   installer with another hash is not run; the host switch off stops it; a version that is
   not strictly newer than the installed one is not run; in each case the
   request and the staged file are removed and the outcome is written.
7. uninstall.ps1 (M12 C) runs "fivo-gateway.exe goodbye" before anything is stopped or
   deleted, with -RemoveState while the identity is still there; a goodbye that fails, and a
   missing program, print one line and the uninstall goes on. ProgramData points at a
   made-up folder for these runs, and they do not run on a machine with a real service.
5. A Windows older than Windows 10 version 1607 / Server 2016 (10.0.14393) is refused with a
   plain message before anything is copied; 10.0.14393 itself goes on.
#>
param(
  [string]$Installer = (Join-Path $PSScriptRoot '..\install.ps1'),
  [string]$Node = 'node'
)
$ErrorActionPreference = 'Stop'
$gatewayDir = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$work = Join-Path ([IO.Path]::GetTempPath()) ('fivo-install-test-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$script:failures = 0
$script:outputs = @()
# Made up for this run, so it can be searched for exactly. It is never printed.
$code = 'made-up-code-' + [Guid]::NewGuid().ToString('N')

function Pass([string]$Text) { Write-Host "ok: $Text" }
function Fail([string]$Text) { Write-Host "FAIL: $Text"; $script:failures++ }

function Invoke-Installer([string]$Script, [string[]]$Arguments, [string]$StandardInput) {
  $info = New-Object Diagnostics.ProcessStartInfo
  $info.FileName = (Get-Command powershell.exe).Source
  $quoted = ($Arguments | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
  $info.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Script`" $quoted"
  $info.UseShellExecute = $false
  $info.RedirectStandardInput = $true
  $info.RedirectStandardOutput = $true
  $info.RedirectStandardError = $true
  $process = [Diagnostics.Process]::Start($info)
  $out = $process.StandardOutput.ReadToEndAsync()
  $err = $process.StandardError.ReadToEndAsync()
  if ($StandardInput) { $process.StandardInput.WriteLine($StandardInput) }
  $process.StandardInput.Close()
  $process.WaitForExit()
  $text = $out.Result + $err.Result
  $script:outputs += $text
  return @{ Code = $process.ExitCode; Text = $text }
}

try {
  # The stand-in gateway executable.
  $assets = Join-Path $work 'assets'
  New-Item -ItemType Directory -Path $assets | Out-Null
  $stub = @'
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
public static class Stub {
  public static int Main(string[] args) {
    string dir = AppDomain.CurrentDomain.BaseDirectory;
    File.AppendAllText(Path.Combine(dir, "stub-args.txt"), string.Join(" ", args) + "\n");
    if (args.Length > 0 && args[0] == "goodbye") {
      // Section 7: what uninstall.ps1 ran, whether the identity was still there, the proxy.
      string log = Environment.GetEnvironmentVariable("FIVO_TEST_GOODBYE_LOG");
      if (log != null) {
        string data = Environment.GetEnvironmentVariable("ProgramData") ?? "";
        bool identity = File.Exists(Path.Combine(data, "Fivo", "Gateway", "identity.json"));
        File.AppendAllText(log, string.Join(" ", args) + " identity=" + (identity ? "present" : "absent")
          + " proxy=" + (Environment.GetEnvironmentVariable("HTTPS_PROXY") ?? "none") + "\n");
      }
      if (Environment.GetEnvironmentVariable("FIVO_TEST_GOODBYE_EXIT") == "1") return 1;
      Console.WriteLine("Fivo was told: this gateway is removed from its host. Revoke it on the Gateways page.");
      return 0;
    }
    if (args.Length > 0 && args[0] == "enroll") {
      string line = Console.In.ReadLine() ?? "";
      using (SHA256 sha = SHA256.Create()) {
        string hash = BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(line))).Replace("-", "").ToLowerInvariant();
        File.WriteAllText(Path.Combine(dir, "stub-stdin.txt"), hash);
      }
      return 3;
    }
    return 0;
  }
}
'@
  Add-Type -TypeDefinition $stub -OutputAssembly (Join-Path $assets 'fivo-gateway-windows-x64.exe') -OutputType ConsoleApplication
  Set-Content -LiteralPath (Join-Path $assets 'fivo-gateway-service.exe') -Value 'made-up content, not a program' -Encoding ascii
  Copy-Item (Join-Path $gatewayDir 'windows\fivo-gateway-service.xml') $assets
  Set-Content -LiteralPath (Join-Path $assets 'fivo-gateway-linux-x64.cjs') -Value '// made-up content' -Encoding ascii
  Copy-Item (Join-Path $gatewayDir 'windows\update-runner.ps1') $assets
  Copy-Item (Join-Path $gatewayDir 'linux\update-runner.sh') $assets

  # The pinned copy is made from the installer under test, as the release workflow makes it.
  $tree = Join-Path $work 'tree'
  foreach ($folder in 'release', 'windows', 'linux') { New-Item -ItemType Directory -Path (Join-Path $tree $folder) | Out-Null }
  Copy-Item (Join-Path $gatewayDir 'release\pin-installers.mjs') (Join-Path $tree 'release')
  Copy-Item $Installer (Join-Path $tree 'windows\install.ps1')
  Copy-Item (Join-Path $gatewayDir 'linux\install.sh') (Join-Path $tree 'linux')
  $pinnedDir = Join-Path $work 'pinned'
  & $Node (Join-Path $tree 'release\pin-installers.mjs') --assets $assets --version gateway-v0.0.1 --image-digest ('sha256:' + ('0' * 64)) --out $pinnedDir | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'pin-installers failed' }
  $pinned = Join-Path $pinnedDir 'install.ps1'
  $source = Join-Path $tree 'windows\install.ps1'
  $state = Join-Path $work 'state'
  $url = 'https://made-up.example.test'
  $common = @('-Version', 'gateway-v0.0.1', '-Url', $url, '-From', $assets, '-StateDir', $state)

  # 1. The source file refuses.
  $dir1 = Join-Path $work 'program-1'
  $run = Invoke-Installer $source ($common + @('-InstallDir', $dir1)) $code
  if ($run.Code -ne 0 -and $run.Text -match 'holds no release hashes' -and -not (Test-Path $dir1)) {
    Pass 'a source file without release hashes refuses to run'
  }
  else { Fail "a source file without release hashes ran (exit $($run.Code))" }

  # 2. Positive control: the right files get past the hash check, as far as the enroll step.
  $dir2 = Join-Path $work 'program-2'
  $run = Invoke-Installer $pinned ($common + @('-InstallDir', $dir2)) $code
  if ($run.Text -match 'Checked: the SHA-256 of all 4 files' -and (Test-Path (Join-Path $dir2 'stub-args.txt')) -and $run.Text -match 'enrollment failed' -and $run.Code -ne 0) {
    Pass 'the right hashes get past the check, as far as the enroll step'
  }
  else { Fail "the right hashes did not get past the check (exit $($run.Code)): $($run.Text)" }

  # 3. One byte more in one file: refused before anything is copied.
  $wrong = Join-Path $work 'assets-wrong'
  Copy-Item $assets $wrong -Recurse
  Add-Content -LiteralPath (Join-Path $wrong 'fivo-gateway-service.exe') -Value 'x' -Encoding ascii
  $dir3 = Join-Path $work 'program-3'
  $run = Invoke-Installer $pinned @('-Version', 'gateway-v0.0.1', '-Url', $url, '-From', $wrong, '-StateDir', $state, '-InstallDir', $dir3) $code
  Write-Host "refusal output: $($run.Text.Trim())"
  if ($run.Code -ne 0 -and $run.Text -match 'SHA-256 mismatch for fivo-gateway-service\.exe' -and -not (Test-Path $dir3)) {
    Pass 'a wrong hash is refused before anything is copied'
  }
  else { Fail "install.ps1 went on with a wrong hash: exit $($run.Code), install folder exists: $(Test-Path $dir3)" }

  # A pinned script installs its own version only.
  $dir3b = Join-Path $work 'program-3b'
  $run = Invoke-Installer $pinned @('-Version', 'gateway-v9.9.9', '-From', $assets, '-StateDir', $state, '-InstallDir', $dir3b) $code
  if ($run.Code -ne 0 -and $run.Text -match 'installs gateway-v0\.0\.1 only' -and -not (Test-Path $dir3b)) {
    Pass 'a pinned script refuses another version'
  }
  else { Fail "a pinned script took another version (exit $($run.Code))" }

  # 4. Unpinned, for tests: loud, reaches enroll, the code is on standard input only.
  $dir4 = Join-Path $work 'program-4'
  $run = Invoke-Installer $source ($common + @('-InstallDir', $dir4, '-AllowUnpinned')) $code
  $argsFile = Join-Path $dir4 'stub-args.txt'
  $stdinFile = Join-Path $dir4 'stub-stdin.txt'
  $sha = [Security.Cryptography.SHA256]::Create()
  $expected = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($code))) -replace '-', '').ToLowerInvariant()
  if ($run.Text -notmatch 'UNPINNED INSTALL') { Fail 'no loud warning for an unpinned install' }
  elseif (-not (Test-Path $argsFile)) { Fail "the unpinned run did not reach the enroll step (exit $($run.Code)): $($run.Text)" }
  elseif ((Get-Content $argsFile -Raw).Trim() -ne "enroll --url $url") { Fail 'the gateway was not called as "enroll --url <url>" and nothing else' }
  elseif ((Get-Content $stdinFile -Raw).Trim() -ne $expected) { Fail 'the code did not arrive on standard input' }
  elseif ($run.Text -notmatch 'enrollment failed' -or $run.Code -eq 0) { Fail 'a failed enrollment did not stop the install' }
  else { Pass 'unpinned with -AllowUnpinned: warned, reached enroll, the code arrived on standard input and not as an argument' }

  # The install kind and the host's update switch (M8f), written before the enroll step.
  $kindFile = Join-Path $state 'install_kind'
  $switchFile = Join-Path $state 'remote_update'
  if ((Test-Path $kindFile) -and (Get-Content $kindFile -Raw).Trim() -eq 'windows-service' -and -not (Test-Path $switchFile) -and (Test-Path (Join-Path $dir4 'update-runner.ps1'))) {
    Pass 'install_kind=windows-service is written, update-runner.ps1 is installed, remote updates are on by default'
  }
  else { Fail 'install_kind, update-runner.ps1 or the default switch is not as expected' }
  $dir4b = Join-Path $work 'program-4b'
  $run = Invoke-Installer $pinned ($common + @('-InstallDir', $dir4b, '-RemoteUpdate', 'Off')) $code
  if ((Test-Path $switchFile) -and (Get-Content $switchFile -Raw).Trim() -eq 'off' -and $run.Text -match 'Remote updates are off') {
    Pass '-RemoteUpdate Off writes the switch'
  }
  else { Fail "-RemoteUpdate Off was not applied: $($run.Text)" }
  $run = Invoke-Installer $pinned ($common + @('-InstallDir', $dir4b)) $code
  if ((Test-Path $switchFile) -and (Get-Content $switchFile -Raw).Trim() -eq 'off') { Pass 'an upgrade without the argument keeps the switch off' }
  else { Fail 'an upgrade lost the switch' }
  $run = Invoke-Installer $pinned ($common + @('-InstallDir', $dir4b, '-RemoteUpdate', 'On')) $code
  if (-not (Test-Path $switchFile) -and $run.Text -match 'Remote updates are on') { Pass '-RemoteUpdate On removes the switch' }
  else { Fail "-RemoteUpdate On was not applied: $($run.Text)" }
  $run = Invoke-Installer $pinned ($common + @('-InstallDir', $dir4b, '-RemoteUpdate', 'Maybe')) $code
  if ($run.Code -ne 0) { Pass '-RemoteUpdate takes On or Off only' }
  else { Fail '-RemoteUpdate Maybe was taken' }
  # One byte more in update-runner.ps1: refused like any other file.
  $wrongRunner = Join-Path $work 'assets-wrong-runner'
  Copy-Item $assets $wrongRunner -Recurse
  Add-Content -LiteralPath (Join-Path $wrongRunner 'update-runner.ps1') -Value '# x' -Encoding ascii
  $dir4c = Join-Path $work 'program-4c'
  $run = Invoke-Installer $pinned @('-Version', 'gateway-v0.0.1', '-Url', $url, '-From', $wrongRunner, '-StateDir', $state, '-InstallDir', $dir4c) $code
  if ($run.Code -ne 0 -and $run.Text -match 'SHA-256 mismatch for update-runner\.ps1' -and -not (Test-Path $dir4c)) {
    Pass 'a changed update-runner.ps1 is refused before anything is copied'
  }
  else { Fail "install.ps1 went on with a changed update-runner.ps1 (exit $($run.Code))" }

  # 6. update-runner.ps1: the installed copy, a made-up state folder, a service that does not exist.
  $runner = Join-Path $dir4 'update-runner.ps1'
  $runnerState = Join-Path $work 'runner-state'
  $updateDir = Join-Path $runnerState 'update'
  New-Item -ItemType Directory -Path $updateDir | Out-Null
  $runnerArgs = @('-StateDir', $runnerState, '-InstallDir', $dir4, '-WaitSeconds', '0', '-ServiceName', 'FivoGatewayTestNoSuchService', '-KeepTask')
  $marker = Join-Path $work 'staged-installer-ran.txt'
  function Set-Request([string]$Hash, [string]$Version = 'gateway-v0.0.2') {
    $staged = Join-Path $updateDir 'install.ps1'
    Set-Content -LiteralPath $staged -Value "Set-Content -LiteralPath '$marker' -Value ran" -Encoding ascii
    if (-not $Hash) { $Hash = (Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash.ToLowerInvariant() }
    $json = '{"version":"' + $Version + '","installer":"install.ps1","sha256":"' + $Hash + '","requested_at":1}'
    [IO.File]::WriteAllText((Join-Path $updateDir 'request.json'), $json)
  }
  function Test-Cleared { -not (Test-Path (Join-Path $updateDir 'request.json')) -and -not (Test-Path (Join-Path $updateDir 'install.ps1')) }
  function Get-Outcome { $file = Join-Path $updateDir 'outcome.json'; if (Test-Path $file) { Get-Content $file -Raw | ConvertFrom-Json } }

  $run = Invoke-Installer $runner $runnerArgs ''
  if ($run.Code -eq 0 -and -not (Get-Outcome)) { Pass 'update-runner: no request, nothing to do' }
  else { Fail "update-runner did something without a request (exit $($run.Code)): $($run.Text)" }

  Set-Request ('0' * 64)
  $run = Invoke-Installer $runner $runnerArgs ''
  $result = Get-Outcome
  if ($run.Code -ne 0 -and $run.Text -match 'SHA-256 mismatch for the staged installer' -and $result.outcome -eq 'failed' -and $result.version -eq 'gateway-v0.0.2' -and $result.at -gt 1000000000000 -and (Test-Cleared) -and -not (Test-Path $marker) -and -not (Test-Path "$dir4.prev")) {
    Pass 'update-runner: a staged installer with another hash is not run (failed), and the request is removed'
  }
  else { Fail "update-runner ran an installer with a wrong hash (exit $($run.Code)): $($run.Text)" }

  Set-Content -LiteralPath (Join-Path $runnerState 'remote_update') -Value 'off' -Encoding ascii
  Set-Request ''
  $run = Invoke-Installer $runner $runnerArgs ''
  if ($run.Code -ne 0 -and $run.Text -match 'switched off on this host' -and (Get-Outcome).outcome -eq 'failed' -and (Test-Cleared) -and -not (Test-Path $marker)) {
    Pass 'update-runner: the host switch off stops it before anything runs'
  }
  else { Fail "update-runner ignored the host switch (exit $($run.Code)): $($run.Text)" }
  Remove-Item -LiteralPath (Join-Path $runnerState 'remote_update') -Force

  # Only a strictly newer version: the installed one is gateway-v0.0.1 (the file VERSION).
  foreach ($notNewer in 'gateway-v0.0.1', 'gateway-v0.0.0') {
    Set-Request '' $notNewer
    $run = Invoke-Installer $runner $runnerArgs ''
    if ($run.Code -ne 0 -and $run.Text -match 'is not newer than the installed gateway-v0\.0\.1' -and (Get-Outcome).outcome -eq 'failed' -and (Test-Cleared) -and -not (Test-Path $marker)) {
      Pass "update-runner: a request for $notNewer, not newer than the installed version, runs nothing"
    }
    else { Fail "update-runner took a request for $notNewer (exit $($run.Code)): $($run.Text)" }
  }

  # The staged installer runs, the "service" never comes up: the previous files are put back.
  Set-Request ''
  Set-Content -LiteralPath (Join-Path $dir4 'kept.txt') -Value 'the version that ran before' -Encoding ascii
  $run = Invoke-Installer $runner $runnerArgs ''
  if ($run.Code -ne 0 -and (Test-Path $marker) -and (Get-Outcome).outcome -eq 'rolled_back' -and (Test-Cleared) -and (Test-Path (Join-Path "$dir4.prev" 'kept.txt')) -and (Test-Path (Join-Path $dir4 'fivo-gateway.exe'))) {
    Pass 'update-runner: the staged installer ran, nothing linked: the previous version is put back (rolled_back)'
  }
  else { Fail "update-runner did not roll back (exit $($run.Code)): $($run.Text)" }

  # 5. An older Windows is refused first, with a plain message; the first supported one goes on.
  foreach ($old in '6.1.7601', '6.3.9600', '10.0.10240') {
    $dir5 = Join-Path $work "program-5-$old"
    $run = Invoke-Installer $pinned ($common + @('-InstallDir', $dir5, '-TestOsVersion', $old)) $code
    if ($run.Code -eq 1 -and $run.Text -match 'the gateway needs Windows 10 or Windows Server 2016 or newer; it can run on any such machine that reaches the engine' -and $run.Text -notmatch 'Checked: the SHA-256' -and -not (Test-Path $dir5)) {
      Pass "Windows $old is refused with a plain message before anything is copied"
    }
    else { Fail "Windows $old was not refused as expected (exit $($run.Code)): $($run.Text)" }
  }
  $dir5 = Join-Path $work 'program-5-supported'
  $run = Invoke-Installer $pinned ($common + @('-InstallDir', $dir5, '-TestOsVersion', '10.0.14393')) $code
  if ($run.Text -match 'Checked: the SHA-256 of all 4 files' -and (Test-Path (Join-Path $dir5 'stub-args.txt'))) {
    Pass 'Windows 10.0.14393 (Windows 10 version 1607, Server 2016) goes on to the install'
  }
  else { Fail "Windows 10.0.14393 was refused (exit $($run.Code)): $($run.Text)" }
  $dir5 = Join-Path $work 'program-5-no-from'
  $run = Invoke-Installer $pinned @('-Version', 'gateway-v0.0.1', '-InstallDir', $dir5, '-TestOsVersion', '10.0.14393') $code
  if ($run.Code -eq 1 -and $run.Text -match '-TestOsVersion is for tests and needs -From' -and -not (Test-Path $dir5)) {
    Pass '-TestOsVersion without -From is refused'
  }
  else { Fail "-TestOsVersion without -From was taken (exit $($run.Code))" }

  # 7. uninstall.ps1 says goodbye first (M12 C).
  $uninstaller = Join-Path $gatewayDir 'windows\uninstall.ps1'
  $told = 'Fivo was told: this gateway is removed from its host. Revoke it on the Gateways page.'
  $notTold = 'Fivo was not told; revoke the gateway on the Gateways page.'
  $text = Get-Content -LiteralPath $uninstaller -Raw
  $callAt = $text.IndexOf('& $program @goodbye')
  $stopAt = $text.IndexOf('Stop-Service $ServiceName')
  $removeAt = $text.IndexOf('Remove-Item -LiteralPath')
  if ($callAt -gt 0 -and $callAt -lt $stopAt -and $callAt -lt $removeAt) {
    Pass 'uninstall.ps1 calls goodbye before Stop-Service and before any Remove-Item'
  }
  else { Fail "uninstall.ps1 does not call goodbye first (call $callAt, stop $stopAt, remove $removeAt)" }

  if (Get-Service 'FivoGateway' -ErrorAction SilentlyContinue) {
    Fail 'a real FivoGateway service is on this machine: the uninstall tests do not run here'
  }
  else {
    $hadData = $env:ProgramData
    $data = Join-Path $work 'program-data'
    $stateU = Join-Path $data 'Fivo\Gateway'
    $goodbyeLog = Join-Path $work 'goodbye-log.txt'
    $env:ProgramData = $data
    $env:FIVO_TEST_GOODBYE_LOG = $goodbyeLog
    function New-Installed([string]$Dir, [string]$Proxy) {
      New-Item -ItemType Directory -Force -Path $Dir, $stateU | Out-Null
      Copy-Item (Join-Path $assets 'fivo-gateway-windows-x64.exe') (Join-Path $Dir 'fivo-gateway.exe')
      Set-Content -LiteralPath (Join-Path $stateU 'identity.json') -Value '{}' -Encoding ascii
      if ($Proxy) {
        Set-Content -LiteralPath (Join-Path $Dir 'fivo-gateway-service.xml') -Encoding ascii -Value "<service><id>FivoGateway</id><env name=`"HTTPS_PROXY`" value=`"$Proxy`" /></service>"
      }
      Remove-Item -LiteralPath $goodbyeLog -Force -ErrorAction SilentlyContinue
    }
    function Read-Goodbyes { if (Test-Path -LiteralPath $goodbyeLog) { @(Get-Content -LiteralPath $goodbyeLog) } else { @() } }
    try {
      # With -RemoveState: goodbye --state-removed while the identity is still there.
      $dirU = Join-Path $work 'program-u1'
      New-Installed $dirU ''
      $env:FIVO_TEST_GOODBYE_EXIT = '0'
      $run = Invoke-Installer $uninstaller @('-InstallDir', $dirU, '-RemoveState') ''
      Write-Host "--- uninstall.ps1 -RemoveState (exit $($run.Code))`n$($run.Text.Trim())`n--- goodbye calls`n$((Read-Goodbyes) -join "`n")"
      $said = @(Read-Goodbyes)
      if ($run.Code -eq 0 -and $said.Count -eq 1 -and $said[0] -eq 'goodbye --state-removed identity=present proxy=none' -and
        $run.Text.Contains($told) -and -not $run.Text.Contains($notTold) -and
        $run.Text.IndexOf($told) -lt $run.Text.IndexOf('Removed ') -and
        -not (Test-Path -LiteralPath $dirU) -and -not (Test-Path -LiteralPath $stateU) -and
        $run.Text -match 'Rob must also revoke this gateway') {
        Pass 'uninstall.ps1 -RemoveState says goodbye --state-removed first, with the identity still there, then removes everything'
      }
      else { Fail "uninstall.ps1 -RemoveState did not say goodbye first (exit $($run.Code)): $($said -join '; ')" }

      # A goodbye that fails: one line, and the uninstall goes on (the state is kept here).
      $dirU = Join-Path $work 'program-u2'
      New-Installed $dirU 'http://proxy.example:3128'
      $env:FIVO_TEST_GOODBYE_EXIT = '1'
      $run = Invoke-Installer $uninstaller @('-InstallDir', $dirU) ''
      Write-Host "--- uninstall.ps1, goodbye fails (exit $($run.Code))`n$($run.Text.Trim())`n--- goodbye calls`n$((Read-Goodbyes) -join "`n")"
      $said = @(Read-Goodbyes)
      if ($run.Code -eq 0 -and $said.Count -eq 1 -and $said[0] -eq 'goodbye identity=present proxy=http://proxy.example:3128' -and
        $run.Text.Contains($notTold) -and -not $run.Text.Contains($told) -and
        -not (Test-Path -LiteralPath $dirU) -and (Test-Path -LiteralPath (Join-Path $stateU 'identity.json')) -and
        $run.Text -match 'Kept the state folder') {
        Pass 'a goodbye that fails prints one line and the uninstall goes on; goodbye had the proxy of the service'
      }
      else { Fail "uninstall.ps1 stopped on a failed goodbye (exit $($run.Code)): $($said -join '; ')" }

      # No program: nothing to run, one line, and the uninstall goes on.
      $dirU = Join-Path $work 'program-u3'
      New-Item -ItemType Directory -Force -Path $dirU | Out-Null
      Remove-Item -LiteralPath $goodbyeLog -Force -ErrorAction SilentlyContinue
      $run = Invoke-Installer $uninstaller @('-InstallDir', $dirU, '-RemoveState') ''
      if ($run.Code -eq 0 -and @(Read-Goodbyes).Count -eq 0 -and $run.Text.Contains($notTold) -and
        -not (Test-Path -LiteralPath $stateU) -and (Test-Path -LiteralPath $dirU)) {
        Pass 'without the program no goodbye is tried, one line says so, and the uninstall goes on'
      }
      else { Fail "uninstall.ps1 without the program did not go on (exit $($run.Code)): $($run.Text)" }
    }
    finally {
      $env:ProgramData = $hadData
      Remove-Item Env:\FIVO_TEST_GOODBYE_LOG, Env:\FIVO_TEST_GOODBYE_EXIT -ErrorAction SilentlyContinue
    }
  }

  # The code is in no file under the work folder and in no output, in either encoding.
  $leaks = @()
  $needles = @([Text.Encoding]::ASCII.GetBytes($code), [Text.Encoding]::Unicode.GetBytes($code)) |
    ForEach-Object { [BitConverter]::ToString($_) }
  foreach ($file in Get-ChildItem -LiteralPath $work -Recurse -File -Force -ErrorAction SilentlyContinue) {
    $hex = [BitConverter]::ToString([IO.File]::ReadAllBytes($file.FullName))
    foreach ($needle in $needles) { if ($hex.Contains($needle)) { $leaks += $file.FullName } }
  }
  if (($script:outputs -join "`n").Contains($code)) { $leaks += 'the installer output' }
  if ($leaks.Count -eq 0) { Pass 'the code is in no file and no output' }
  else { Fail "the code was left in: $($leaks -join ', ')" }
}
finally {
  # The state folder was closed to SYSTEM and Administrators: open it again to remove it.
  & icacls $work /reset /T /Q 2>&1 | Out-Null
  Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

if ($script:failures -ne 0) { Write-Host "$($script:failures) test(s) failed"; exit 1 }
Write-Host 'all install.ps1 tests passed'
