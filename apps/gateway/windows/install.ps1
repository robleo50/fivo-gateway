<#
Installs or upgrades the Fivo gateway as a Windows service.

Run it in an elevated PowerShell (Run as administrator) on 64-bit Windows, with the one line
Linkworks sends. That line downloads this script from the release, compares its SHA-256 with
the hash Linkworks sent separately, and only then runs it:

  install.ps1 -Version gateway-v1.2.3 [-Url https://gw.fivo.io] [-Proxy http://host:port]

What it does:
  1. Downloads the three release files for that version into a new temporary folder and
     compares each with the SHA-256 written into this script when the release was built.
     Any mismatch stops the install before anything is copied.
  2. Copies them to the install folder. The state folder %ProgramData%\Fivo\Gateway is
     limited to SYSTEM (the service account) and Administrators.
  3. If the gateway is not enrolled yet, asks for the one-time enrollment code with the
     input hidden and hands it to "fivo-gateway enroll" on standard input. The code is never
     an argument, is never written to a file or a log, and is cleared afterwards.
  4. Installs and starts the service, then prints "fivo-gateway diagnose".

Run again with a newer -Version (and that version's script) to upgrade in place: the service
is stopped, the files are swapped, the service is started. The state folder is kept.

-From <folder> uses files already in a folder instead of downloading (offline installs). The
same hashes are checked.
#>
param(
  [Parameter(Mandatory = $true)][string]$Version,
  [string]$Url = 'https://gw.fivo.io',
  [string]$Proxy,
  [string]$InstallDir = (Join-Path $env:ProgramFiles 'Fivo\Gateway'),
  [string]$From,
  # Tests only. Runs a script whose hashes were never filled in, with files from -From.
  [switch]$AllowUnpinned,
  # Tests only, with -From. The service always uses %ProgramData%\Fivo\Gateway.
  [string]$StateDir
)
$ErrorActionPreference = 'Stop'

# --- Filled in by the release workflow (apps/gateway/release/pin-installers.mjs). ---
# In the source tree these are placeholders, and the script refuses to run.
$ReleaseVersion = '@@VERSION@@'
$ReleaseHashes = @{
  'fivo-gateway-windows-x64.exe' = '@@SHA256_WINDOWS_EXE@@'
  'fivo-gateway-service.exe'     = '@@SHA256_SERVICE_EXE@@'
  'fivo-gateway-service.xml'     = '@@SHA256_SERVICE_XML@@'
}
# Off until Linkworks signs the executables. The release workflow turns it on.
$RequireSignature = $false # @@REQUIRE_SIGNATURE@@
# --- End of the release block. ---

$ReleaseBase = 'https://github.com/robleo50/fivo-gateway/releases/download'
$SignerSubject = 'Linkworks Inc'
# Release file -> its name in the install folder.
$Files = [ordered]@{
  'fivo-gateway-windows-x64.exe' = 'fivo-gateway.exe'
  'fivo-gateway-service.exe'     = 'fivo-gateway-service.exe'
  'fivo-gateway-service.xml'     = 'fivo-gateway-service.xml'
}
$ServiceName = 'FivoGateway'

function Stop-Install([string]$Message) {
  # A plain line and exit code 1, not a stack trace.
  [Console]::Error.WriteLine("install.ps1: $Message")
  exit 1
}

# 1. Who and where.
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Stop-Install 'run this in an elevated PowerShell (Run as administrator).'
}
if (-not [Environment]::Is64BitOperatingSystem) { Stop-Install 'the gateway needs 64-bit Windows.' }
if (-not [Environment]::Is64BitProcess) { Stop-Install 'run this in the 64-bit PowerShell, not "Windows PowerShell (x86)".' }

# 2. Arguments.
if ($Version -notmatch '^gateway-v\d+\.\d+\.\d+$') { Stop-Install '-Version looks like gateway-v1.2.3.' }
if ($Url -notmatch '^https://[A-Za-z0-9.-]+(:\d+)?/?$') { Stop-Install '-Url is an https address, such as https://gw.fivo.io.' }
if ($Proxy -and $Proxy -notmatch '^http://[^\s"<>&]+$') { Stop-Install '-Proxy is an http://host:port address.' }
if ($StateDir -and -not $From) { Stop-Install '-StateDir is for tests and needs -From.' }

# 3. Pinned or not.
$pinned = $true
foreach ($name in $Files.Keys) { if ($ReleaseHashes[$name] -notmatch '^[0-9a-f]{64}$') { $pinned = $false } }
if ($pinned) {
  if ($Version -ne $ReleaseVersion) {
    Stop-Install "this script installs $ReleaseVersion only. For $Version use that release's own install.ps1."
  }
}
elseif ($From -and $AllowUnpinned) {
  Write-Warning '=============================================================================='
  Write-Warning ' UNPINNED INSTALL: this script holds no release hashes, so NOTHING is checked.'
  Write-Warning ' This is for tests only. Never install a real gateway this way.'
  Write-Warning '=============================================================================='
}
else {
  Stop-Install 'this copy holds no release hashes (it is the source file, not a release). Use the install.ps1 of a release.'
}

# 4. Get the files into one folder: a new temporary one, or -From.
$temp = $null
try {
  if ($From) {
    if (-not (Test-Path -LiteralPath $From -PathType Container)) { Stop-Install "-From: no such folder: $From" }
    $source = (Resolve-Path -LiteralPath $From).Path
  }
  else {
    $temp = Join-Path ([IO.Path]::GetTempPath()) ('fivo-gateway-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $temp | Out-Null
    $source = $temp
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = 'SilentlyContinue'
    foreach ($name in $Files.Keys) {
      $request = @{ Uri = "$ReleaseBase/$Version/$name"; OutFile = (Join-Path $temp $name); UseBasicParsing = $true }
      if ($Proxy) { $request.Proxy = $Proxy }
      Write-Host "Downloading $name ..."
      try { Invoke-WebRequest @request }
      catch { Stop-Install "could not download $name of $Version from GitHub. Nothing was installed." }
    }
  }

  # 5. Check every file before anything is copied.
  foreach ($name in $Files.Keys) {
    $path = Join-Path $source $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Stop-Install "missing $name. Nothing was installed." }
    if ($pinned) {
      $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
      if ($actual -ne $ReleaseHashes[$name]) {
        Stop-Install "SHA-256 mismatch for ${name}: expected $($ReleaseHashes[$name]), got $actual. Nothing was installed."
      }
    }
    if ($RequireSignature -and $name -like '*.exe') {
      $signature = Get-AuthenticodeSignature -LiteralPath $path
      if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notlike "*$SignerSubject*") {
        Stop-Install "$name is not signed by $SignerSubject (signature: $($signature.Status)). Nothing was installed."
      }
    }
  }
  if ($pinned) { Write-Host "Checked: the SHA-256 of all $($Files.Count) files matches $ReleaseVersion." }

  # 6. Upgrade or first install: stop a running service before its files are replaced.
  $installedService = Join-Path $InstallDir 'fivo-gateway-service.exe'
  $installedXml = Join-Path $InstallDir 'fivo-gateway-service.xml'
  $existing = Get-Service $ServiceName -ErrorAction SilentlyContinue
  if ($existing -and $existing.Status -ne 'Stopped') {
    Write-Host 'Stopping the running gateway service ...'
    Stop-Service $ServiceName -Force
    (Get-Service $ServiceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
  }
  # An upgrade without -Proxy keeps the proxy the service already had.
  if (-not $Proxy -and (Test-Path -LiteralPath $installedXml)) {
    $kept = ([xml](Get-Content -LiteralPath $installedXml -Raw)).service.env |
      Where-Object { $_.name -eq 'HTTPS_PROXY' } | Select-Object -First 1
    if ($kept) { $Proxy = $kept.value }
  }
  New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
  foreach ($name in $Files.Keys) {
    Copy-Item -LiteralPath (Join-Path $source $name) -Destination (Join-Path $InstallDir $Files[$name]) -Force
  }
  if ($Proxy) {
    # The service reads HTTPS_PROXY from its WinSW file. Written into the installed copy only.
    $xml = New-Object xml
    $xml.PreserveWhitespace = $true
    $xml.Load($installedXml)
    $node = $xml.CreateElement('env')
    $node.SetAttribute('name', 'HTTPS_PROXY')
    $node.SetAttribute('value', $Proxy)
    $xml.service.AppendChild($node) | Out-Null
    $xml.Save($installedXml)
    $env:HTTPS_PROXY = $Proxy
  }

  # 7. State folder: no inherited access, full control for SYSTEM and Administrators only.
  $state = if ($StateDir) { $StateDir } else { Join-Path $env:ProgramData 'Fivo\Gateway' }
  if ($StateDir) { $env:FIVO_GATEWAY_STATE = $StateDir }
  New-Item -ItemType Directory -Force -Path $state | Out-Null
  & icacls $state /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
  if ($LASTEXITCODE -ne 0) { Stop-Install 'could not restrict the state folder.' }

  # 8. Enroll once. The code goes to the gateway on standard input, never as an argument.
  $gateway = Join-Path $InstallDir 'fivo-gateway.exe'
  if (-not (Test-Path -LiteralPath (Join-Path $state 'identity.json'))) {
    $code = $null
    if ([Console]::IsInputRedirected) {
      # No console (a remote tool, a test): one line from standard input.
      $code = [Console]::In.ReadLine()
    }
    else {
      $secure = Read-Host -AsSecureString 'One-time enrollment code (nothing you type or paste is shown)'
      $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
      try { $code = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
      finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr); $secure.Dispose() }
    }
    if (-not $code) { Stop-Install 'no enrollment code was given. The files are installed; run this again to enroll.' }
    try {
      $code | & $gateway enroll --url $Url
      $enrolled = $LASTEXITCODE
    }
    finally {
      $code = $null
      Remove-Variable code -ErrorAction SilentlyContinue
    }
    if ($enrolled -ne 0) { Stop-Install 'enrollment failed. The files are installed; run this again with a new code.' }
  }
  else { Write-Host 'Already enrolled: the enrollment in the state folder is kept.' }

  # 9. The service.
  if (-not (Get-Service $ServiceName -ErrorAction SilentlyContinue)) {
    & $installedService install
    if ($LASTEXITCODE -ne 0) { Stop-Install 'the service could not be installed.' }
  }
  Start-Service $ServiceName
  (Get-Service $ServiceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
  Write-Host "The Fivo Gateway service is running ($Version)."

  # 10. What the gateway itself sees.
  Write-Host ''
  Write-Host 'fivo-gateway diagnose:'
  & $gateway diagnose
  if ($LASTEXITCODE -ne 0) {
    Write-Warning 'diagnose reported a problem (the lines marked FAIL above). The service stays installed.'
    exit 3
  }
}
finally {
  if ($temp -and (Test-Path -LiteralPath $temp)) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
