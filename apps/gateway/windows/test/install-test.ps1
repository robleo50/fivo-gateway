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
  if ($run.Text -match 'Checked: the SHA-256 of all 3 files' -and (Test-Path (Join-Path $dir2 'stub-args.txt')) -and $run.Text -match 'enrollment failed' -and $run.Code -ne 0) {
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
  if ($run.Text -match 'Checked: the SHA-256 of all 3 files' -and (Test-Path (Join-Path $dir5 'stub-args.txt'))) {
    Pass 'Windows 10.0.14393 (Windows 10 version 1607, Server 2016) goes on to the install'
  }
  else { Fail "Windows 10.0.14393 was refused (exit $($run.Code)): $($run.Text)" }
  $dir5 = Join-Path $work 'program-5-no-from'
  $run = Invoke-Installer $pinned @('-Version', 'gateway-v0.0.1', '-InstallDir', $dir5, '-TestOsVersion', '10.0.14393') $code
  if ($run.Code -eq 1 -and $run.Text -match '-TestOsVersion is for tests and needs -From' -and -not (Test-Path $dir5)) {
    Pass '-TestOsVersion without -From is refused'
  }
  else { Fail "-TestOsVersion without -From was taken (exit $($run.Code))" }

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
