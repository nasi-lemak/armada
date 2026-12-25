# Armada agent installer for Windows. In an elevated PowerShell (Run as
# Administrator):
#
#   $env:ARMADA_SERVER_URL='https://fleet.example.com'; $env:ARMADA_ENROLLMENT_TOKEN='et_...'
#   irm https://fleet.example.com/install.ps1 | iex
#
# Downloads the newest armada-agent release for this platform from the
# server, verifies its SHA-256, installs it as the armada-agent service
# (started at boot, restarted if it stops) and enrolls. Running it again
# updates the binary and keeps the existing configuration.
#
# This copy comes from the server, so it can only check the download against
# what the same server says. For a check that doesn't depend on the server,
# use a pinned installer from `armadactl installer --windows`, or set:
#   $env:ARMADA_AGENT_VERSION   install this version rather than the newest
#   $env:ARMADA_AGENT_SHA256    the SHA-256 the download must have
#   $env:ARMADA_RELEASE_ROOT    sha256:... from `armadactl trust init`, written
#                               to the agent's config
# Other settings:
#   $env:ARMADA_DOWNLOAD_ONLY   download and verify, save to this file, install nothing
#   $env:ARMADA_ALLOW_HTTP='1'  allow an http:// server URL (test networks only)
#   $env:ARMADA_HARDWARE_KEY='1'  bind the device to a key in its TPM 2.0, so that
#                               a copy of its disk can't pass for it
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue' # Invoke-WebRequest is very slow with the progress bar

function Fail($msg) { throw "armada install: $msg" }

$server = $env:ARMADA_SERVER_URL
$token = $env:ARMADA_ENROLLMENT_TOKEN
if (-not $server) { Fail 'set $env:ARMADA_SERVER_URL to the Armada server URL' }
$server = $server.TrimEnd('/')
# Plain HTTP would expose the enrollment token, the device key and the
# download. It's allowed only to this machine, or when asked for.
if ($server -notmatch '^https://') {
  if ($server -notmatch '^http://') { Fail 'ARMADA_SERVER_URL must start with https://' }
  if ($server -notmatch '^http://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?(/|$)' -and $env:ARMADA_ALLOW_HTTP -ne '1') {
    Fail 'ARMADA_SERVER_URL must start with https:// (http would send the enrollment token and the agent unencrypted; set $env:ARMADA_ALLOW_HTTP=''1'' to allow it on a test network)'
  }
}
$version = $env:ARMADA_AGENT_VERSION
if ($version -and $version -notmatch '^[A-Za-z0-9.+~_-]+$') { Fail 'ARMADA_AGENT_VERSION has characters a version can''t have' }
$root = $env:ARMADA_RELEASE_ROOT
if ($root -and $root -cnotmatch '^sha256:[0-9a-f]{64}$') { Fail 'ARMADA_RELEASE_ROOT must look like sha256:<64 hex digits>' }
$hardwareKey = $env:ARMADA_HARDWARE_KEY
if ($hardwareKey -and $hardwareKey -ne '1') { Fail "ARMADA_HARDWARE_KEY must be 1 or not set, not $hardwareKey" }
$downloadOnly = $env:ARMADA_DOWNLOAD_ONLY

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
  [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin -and -not $downloadOnly) { Fail 'run PowerShell as Administrator' }
# Windows PowerShell 5.1 may not offer TLS 1.2 by default.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
  'AMD64' { 'amd64' }
  'ARM64' { 'arm64' }
  'x86' { '386' }
  default { Fail "unsupported architecture $env:PROCESSOR_ARCHITECTURE" }
}

$installDir = Join-Path $env:ProgramFiles 'Armada'
$dataDir = Join-Path $env:ProgramData 'Armada'
$exe = Join-Path $installDir 'armada-agent.exe'
$conf = Join-Path $dataDir 'agent.json'
$log = Join-Path $dataDir 'agent.log'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("armada-agent-" + [Guid]::NewGuid().ToString('N') + '.exe')

# A pinned SHA-256 for this platform, or for any platform.
$pin = [Environment]::GetEnvironmentVariable("ARMADA_AGENT_SHA256_windows_$arch")
if (-not $pin) { $pin = $env:ARMADA_AGENT_SHA256 }
if ($pin) { $pin = $pin.ToLower() }
if (-not $pin -and $env:ARMADA_PINNED -eq '1') {
  Fail "this installer has no verified armada-agent for windows/$arch; make a new one with armadactl installer once that build is uploaded"
}

try {
  $query = "os=windows&arch=$arch"
  if ($version) { $query += '&version=' + [Uri]::EscapeDataString($version) }
  $label = if ($version) { $version } else { '(newest)' }
  Write-Host "Downloading armada-agent $label for windows/$arch..."
  try {
    $res = Invoke-WebRequest -UseBasicParsing -Uri "$server/api/v1/agent/download?$query" -OutFile $tmp -PassThru
  } catch {
    Fail "download failed; has an armada-agent release for windows/$arch been uploaded? ($($_.Exception.Message))"
  }
  # Invoke-WebRequest follows redirects; refuse one that left https.
  $final = $res.BaseResponse.ResponseUri
  if (-not $final) { $final = $res.BaseResponse.RequestMessage.RequestUri }
  if ($server -match '^https://' -and $final -and $final.Scheme -ne 'https') { Fail "the download was redirected to $final" }
  if ($pin) {
    $want = $pin
    $from = 'the pinned SHA-256'
  } else {
    $want = @($res.Headers['X-Armada-SHA256'])[0]
    $from = 'the SHA-256 the server sent'
  }
  # Hash with .NET rather than Get-FileHash: when Windows PowerShell is
  # started from PowerShell 7 it inherits PowerShell 7's module path and
  # Get-FileHash (a script function in 5.1) fails to load.
  $sha = [Security.Cryptography.SHA256]::Create()
  $fs = [IO.File]::OpenRead($tmp)
  try { $got = -join ($sha.ComputeHash($fs) | ForEach-Object { $_.ToString('x2') }) } finally { $fs.Dispose(); $sha.Dispose() }
  if (-not $want -or $want.ToLower() -ne $got) { Fail "checksum mismatch: expected $want ($from), got $got; nothing was installed" }
  & $tmp -version | Out-Null
  if ($LASTEXITCODE -ne 0) { Fail 'the downloaded agent does not run on this machine' }
  Write-Host "Verified armada-agent against $from ($got)"
  if ($downloadOnly) {
    Copy-Item -Force $tmp $downloadOnly
    Write-Host "Saved to $downloadOnly; nothing installed"
    return
  }

  # Only SYSTEM and Administrators may read the config and state (the
  # device key lives there).
  New-Item -ItemType Directory -Force -Path $installDir, $dataDir | Out-Null
  & icacls.exe $dataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
  if ($LASTEXITCODE -ne 0) { Fail "could not restrict access to $dataDir" }

  if (-not (Test-Path $conf)) {
    if (-not $token) { Fail 'set $env:ARMADA_ENROLLMENT_TOKEN to an enrollment token' }
    $cfg = [ordered]@{
      server_url       = $server
      enrollment_token = $token
      state_dir        = (Join-Path $dataDir 'state')
      auto_update      = $true
      allow_reboot     = $true
      allow_exec       = $false
      log_files        = @{ agent = $log }
    }
    if ($env:ARMADA_DEVICE_NAME) { $cfg.name = $env:ARMADA_DEVICE_NAME }
    if ($root) { $cfg.release_root = $root }
    if ($hardwareKey) { $cfg.hardware_key = $true }
    # UTF-8 without a byte-order mark (Set-Content -Encoding UTF8 adds one in 5.1).
    [IO.File]::WriteAllText($conf, ($cfg | ConvertTo-Json))
    Write-Host "Wrote $conf"
  } else {
    Write-Host "Keeping existing $conf"
    if ($root -and -not (Select-String -Quiet -SimpleMatch '"release_root"' -Path $conf)) {
      Write-Warning "$conf doesn't pin the release root; add `"release_root`": `"$root`" to it"
    }
    if ($hardwareKey -and -not (Select-String -Quiet -SimpleMatch '"hardware_key"' -Path $conf)) {
      Write-Warning "the device isn't bound to its TPM; add `"hardware_key`": true to $conf and restart the armada-agent service"
    }
  }

  $svc = Get-Service -Name 'armada-agent' -ErrorAction SilentlyContinue
  if ($svc -and $svc.Status -ne 'Stopped') {
    Stop-Service -Name 'armada-agent' -Force
    (Get-Service -Name 'armada-agent').WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
  }
  Copy-Item -Force $tmp $exe
  & $exe -install-service -config $conf -log-file $log
  if ($LASTEXITCODE -ne 0) { Fail 'could not install the service' }
  Start-Service -Name 'armada-agent'
  Write-Host "armada-agent installed and running. Logs: $log"
  Write-Host "If the device does not appear on the server, check its setup with: & '$exe' -config '$conf' doctor"
} finally {
  Remove-Item -Force -ErrorAction SilentlyContinue $tmp
}
