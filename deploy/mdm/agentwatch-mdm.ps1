<#
AgentWatch MDM script for Windows (Intune, SCCM, or a scheduled task). PowerShell 5.1+.

Run it as SYSTEM or an elevated Administrator on a schedule. Each run:
  1. puts the pinned agentwatch.exe at C:\Program Files\AgentWatch\agentwatch.exe
     (downloaded from the GitHub release and checked against the SHA-256 pinned
     below, or taken from -Binary), only when its hash changed;
  2. writes the managed (machine-wide) hooks for each agent again, so removed or
     edited hook files are repaired;
  3. enrols the machine with an enrolment token, once.
A failure for one agent never stops the others.

Parameters: -Agents claude-code,cursor,codex,copilot|all  -Mode dry_run|enforce
            -ApiUrl URL  -TokenFile PATH  -Binary PATH  -DryRun  -Uninstall
The enrolment token is read from -TokenFile and never printed.

Exit codes: 0 done; 1 some agents failed; 2 usage error; 3 binary download or
checksum failed; 4 enrolment failed; 5 not elevated.
#>
param(
  [string]$Agents = "all",
  [ValidateSet("", "dry_run", "enforce")][string]$Mode = "",
  [string]$ApiUrl = "",
  [string]$TokenFile = "",
  [string]$Binary = "",
  [switch]$DryRun,
  [switch]$Uninstall
)
$ErrorActionPreference = "Stop"
$ScriptVersion = "1"
# BEGIN PINNED (scripts/pin-checksums.sh rewrites this block at release)
$AwVersion = "0.2.0"
$AwSha256 = "6c065e4d0ff31edfb908a17264f19837aeed599c644dc20741a7cc7b249a62e3"
# END PINNED
$Releases = "https://github.com/chinmayNayar/agentwatch-plugins/releases/download"
$Dest = Join-Path $env:ProgramFiles "AgentWatch\agentwatch.exe"

function Write-Log([string]$m) { Write-Output "agentwatch-mdm[$ScriptVersion]: $m" }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Log "run as SYSTEM or an elevated Administrator: managed hooks are machine-wide"; exit 5
}
if ($Agents -eq "all") { $Agents = "claude-code,cursor,codex,copilot" }
$list = $Agents.Split(",") | ForEach-Object { $_.Trim() } | Where-Object { $_ }

$rc = 0
if ($Uninstall) {
  foreach ($a in $list) {
    if ($DryRun) { Write-Log "dry run: would remove managed hooks for $a"; continue }
    & $Dest uninstall $a --managed | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Log "removing $a failed"; $rc = 1 }
  }
  exit $rc
}

function Get-Sha256([string]$p) { (Get-FileHash -Algorithm SHA256 -Path $p).Hash.ToLowerInvariant() }

if ((Test-Path $Dest) -and ((Get-Sha256 $Dest) -eq $AwSha256)) {
  Write-Log "binary up to date ($AwVersion)"
} else {
  $tmp = [IO.Path]::GetTempFileName()
  try {
    if ($Binary) { Copy-Item $Binary $tmp -Force }
    else {
      [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
      Invoke-WebRequest -UseBasicParsing -Uri "$Releases/v$AwVersion/agentwatch-$AwVersion-windows-x64.exe" -OutFile $tmp
    }
  } catch { Write-Log "download failed"; exit 3 }
  if ((Get-Sha256 $tmp) -ne $AwSha256) { Remove-Item $tmp -Force; Write-Log "checksum mismatch: refusing it"; exit 3 }
  if ($DryRun) { Remove-Item $tmp -Force; Write-Log "dry run: would install at $Dest" }
  else {
    New-Item -ItemType Directory -Force -Path (Split-Path $Dest) | Out-Null
    Move-Item $tmp $Dest -Force
    Write-Log "installed agentwatch $AwVersion at $Dest"
  }
}

foreach ($a in $list) {
  if ($DryRun) { & $Dest install $a --managed --dry-run | Out-Null } else { & $Dest install $a --managed --yes | Out-Null }
  if ($LASTEXITCODE -ne 0) { Write-Log "${a}: install failed"; $rc = 1 } else { Write-Log "${a}: managed hooks in place" }
}

if ($Mode -and -not $DryRun) {
  & $Dest mode $Mode --yes | Out-Null
  if ($LASTEXITCODE -ne 0) { $rc = 1 }
}

if ($TokenFile -and -not $DryRun) {
  $status = & $Dest status 2>$null | Out-String
  if ($status -match "Signed in:  yes") { Write-Log "already enrolled" }
  else {
    $enrollArgs = @("enroll", "--token-file", $TokenFile)
    if ($ApiUrl) { $enrollArgs += @("--api-url", $ApiUrl) }
    & $Dest @enrollArgs | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Log "enrolment failed"; exit 4 }
    Write-Log "enrolled"
  }
}
exit $rc
