<#
.SYNOPSIS
  Assemble a support bundle .zip of crash artifacts. Read-only (only writes the
  bundle itself; never modifies system state).

.DESCRIPTION
  -OutDir is a staging directory the caller has already populated with the
  redacted summary.json and redaction_report.json. This script adds:
    System.evtx, Application.evtx (wevtutil epl — no admin needed for these),
    minidumps\*.dmp, optionally MEMORY.DMP (-IncludeMemoryDump),
    msinfo32.nfo (full system info)
  then compresses OutDir to "<OutDir>.zip". Emits JSON on stdout.

  NOTE: .evtx / .dmp / .nfo are binary and cannot be PII-masked — the caller's
  redaction report must warn recipients accordingly.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$OutDir,
  [switch]$IncludeMemoryDump,
  [switch]$Redacted,
  [int]$Days = 30
)

$ErrorActionPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
$included = New-Object System.Collections.ArrayList
$skipped = New-Object System.Collections.ArrayList
function Add-Inc([string]$x) { [void]$included.Add($x) }
function Add-Skip([string]$x, [string]$r) { [void]$skipped.Add([ordered]@{ artifact = $x; reason = $r }) }

# Confine writes to a bsod-dx staging dir (defense-in-depth for the read-only /
# temp-only guarantee): the path must be rooted and use our staging-dir prefix, so
# a stray -OutDir can never make this script create/zip files in an arbitrary place.
if (-not [System.IO.Path]::IsPathRooted($OutDir) -or (Split-Path -Leaf $OutDir) -notmatch '^bsod-dx-bundle') {
  ([ordered]@{ ok = $false; zip_path = $null; staging_dir = $OutDir; error = 'OutDir must be a rooted bsod-dx-bundle-* staging directory' }) | ConvertTo-Json -Compress
  exit 1
}
if (-not (Test-Path -LiteralPath $OutDir)) {
  New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
}

# Compress-Archive (System.IO.Compression) cannot store a >= 2 GiB entry; a single
# oversized file would throw and (with -ErrorAction Stop over the whole dir) discard
# the ENTIRE bundle. Skip anything at/over this ceiling instead.
$ZIP_ENTRY_MAX = 1932735283  # ~1.8 GiB

# System / Application event logs (exportable without elevation).
# Bound to the last -Days via an XPath time filter so a machine with a huge log
# does not produce a multi-GB export that overruns the budget or the .zip 2GB cap.
$timeMs = [int64][math]::Abs($Days) * 86400000
$query = "*[System[TimeCreated[timediff(@SystemTime) <= $timeMs]]]"
foreach ($log in 'System', 'Application') {
  try {
    $dest = Join-Path $OutDir "$log.evtx"
    & wevtutil epl $log $dest "/q:$query" /ow:true 2>&1 | Out-Null
    $label = "last $Days days"
    if (-not (Test-Path -LiteralPath $dest)) {
      # Filtered query rejected -> fall back to a FULL export, but label it
      # honestly so the recipient knows the time window was NOT applied (and the
      # 2GB cap below still protects against an oversized full log).
      & wevtutil epl $log $dest /ow:true 2>&1 | Out-Null
      $label = 'FULL log - time filter unavailable'
    }
    if (Test-Path -LiteralPath $dest) {
      $sz = (Get-Item -LiteralPath $dest).Length
      if ($sz -ge $ZIP_ENTRY_MAX) {
        Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
        Add-Skip "$log.evtx" ("export {0:N1} GB exceeds the .zip 2GB per-entry limit; export a narrower window manually" -f ($sz / 1GB))
      } else {
        Add-Inc "$log.evtx ($label)"
      }
    } else {
      Add-Skip "$log.evtx" 'export produced no file'
    }
  } catch { Add-Skip "$log.evtx" $_.Exception.Message }
}

# Minidumps (admin-only on most systems — count what actually copies)
try {
  $dumps = @(Get-ChildItem 'C:\Windows\Minidump\*.dmp' -ErrorAction SilentlyContinue)
  if ($dumps.Count -gt 0) {
    $md = Join-Path $OutDir 'minidumps'
    New-Item -ItemType Directory -Force -Path $md | Out-Null
    $copied = 0; $failed = 0; $lastErr = $null
    foreach ($d in $dumps) {
      try { Copy-Item -LiteralPath $d.FullName -Destination $md -ErrorAction Stop; $copied++ }
      catch { $failed++; $lastErr = $_.Exception.Message }
    }
    if ($copied -gt 0) { Add-Inc "minidumps ($copied of $($dumps.Count) file(s))" }
    if ($failed -gt 0) {
      $reason = if ($lastErr -match 'denied|Unauthorized') { "$failed of $($dumps.Count) dump(s) not copied: access denied (minidumps require administrator)" } else { "$failed dump(s) not copied: $lastErr" }
      Add-Skip 'minidumps' $reason
    }
    if ($copied -eq 0) { Remove-Item -LiteralPath $md -Recurse -Force -ErrorAction SilentlyContinue }
  } else {
    Add-Skip 'minidumps' 'none present'
  }
} catch { Add-Skip 'minidumps' $_.Exception.Message }

# Full memory dump (opt-in; large + sensitive)
if ($IncludeMemoryDump) {
  if (Test-Path -LiteralPath 'C:\Windows\MEMORY.DMP') {
    # Pre-check the size: a >= 2 GiB entry would make Compress-Archive throw and,
    # under -ErrorAction Stop, discard the ENTIRE bundle. Skip it (and tell the
    # user to transfer it out of band) instead of losing every other artifact.
    $memSize = (Get-Item -LiteralPath 'C:\Windows\MEMORY.DMP').Length
    if ($memSize -ge $ZIP_ENTRY_MAX) {
      Add-Skip 'MEMORY.DMP' ("{0:N1} GB exceeds the .zip 2GB per-entry limit; transfer it separately (not bundled)" -f ($memSize / 1GB))
    } else {
      try {
        Copy-Item -LiteralPath 'C:\Windows\MEMORY.DMP' -Destination $OutDir -ErrorAction Stop
        Add-Inc 'MEMORY.DMP'
      } catch { Add-Skip 'MEMORY.DMP' $_.Exception.Message }
    }
  } else { Add-Skip 'MEMORY.DMP' 'not present' }
} else {
  Add-Skip 'MEMORY.DMP' 'include_memory_dump=false'
}

# msinfo32 full system report (capped: msinfo32 can hang; never block the tool
# indefinitely against the caller's 240s budget).
try {
  $nfo = Join-Path $OutDir 'msinfo32.nfo'
  $proc = Start-Process -FilePath 'msinfo32.exe' -ArgumentList "/nfo `"$nfo`"" -WindowStyle Hidden -PassThru -ErrorAction Stop
  if (-not $proc.WaitForExit(120000)) {
    try { $proc.Kill() } catch {}
    Add-Skip 'msinfo32.nfo' 'timed out after 120s'
  } elseif (Test-Path -LiteralPath $nfo) {
    Add-Inc 'msinfo32.nfo'
  } else {
    Add-Skip 'msinfo32.nfo' 'export produced no file'
  }
} catch { Add-Skip 'msinfo32.nfo' $_.Exception.Message }

# Note any pre-staged text artifacts the caller wrote
foreach ($f in 'summary.json', 'redaction_report.json') {
  if (Test-Path -LiteralPath (Join-Path $OutDir $f)) { Add-Inc $f }
}

# --- leak manifest + SHA-256 -------------------------------------------------
# Per-file checksum + what PII each artifact carries, so the recipient gets an
# auditable contract instead of a vague "binaries may contain identifiers".
function Get-Leaks([string]$name) {
  $n = $name.ToLower()
  if ($n -like '*.evtx') { return @('usernames', 'file paths', 'hostnames', 'per-event detail') }
  if ($n -like '*.nfo') { return @('machine serial', 'SMBIOS UUID', 'MAC/IP addresses', 'installed-software inventory', 'logged-on user') }
  if ($n -eq 'memory.dmp') { return @('FULL kernel memory (may contain passwords/keys/document fragments)', 'paths', 'driver names') }
  if ($n -like '*.dmp') { return @('kernel stack/memory excerpt', 'driver names', 'paths') }
  if ($n -eq 'summary.json') {
    if ($Redacted) { return @('text PII masked (see redaction_report.json)') }
    return @('RAW (unredacted): PC name, account, domain, IP, user paths')
  }
  if ($n -eq 'redaction_report.json' -or $n -eq 'bundle_manifest.json') { return @('none (metadata)') }
  return @('unknown - review before sharing')
}
$manifest = New-Object System.Collections.ArrayList
foreach ($fi in (Get-ChildItem -LiteralPath $OutDir -Recurse -File -ErrorAction SilentlyContinue)) {
  $rel = $fi.FullName.Substring($OutDir.Length).TrimStart('\', '/')
  $sha = $null
  try { $sha = (Get-FileHash -LiteralPath $fi.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() } catch {}
  # .json text artifacts are redactable; binaries (.evtx/.dmp/.nfo) are not.
  [void]$manifest.Add([ordered]@{ file = $rel; bytes = $fi.Length; sha256 = $sha; redactable = ($rel -match '\.json$'); leaks = @(Get-Leaks $fi.Name) })
}
# The manifest describes itself too (it is bundled). It is metadata and cannot
# carry its own checksum, so it is recorded with null sha and exempted from the
# integrity gate below.
[void]$manifest.Add([ordered]@{ file = 'bundle_manifest.json'; bytes = $null; sha256 = $null; redactable = $true; leaks = @('none (metadata; not self-hashed)') })
# Integrity gate: every non-manifest file must have a checksum AND a known leak
# profile. A failed hash or an 'unknown - review before sharing' entry flags the
# bundle as needing manual review before it leaves the machine.
$problems = @($manifest | Where-Object { ($_.file -ne 'bundle_manifest.json' -and -not $_.sha256) -or ($_.leaks -contains 'unknown - review before sharing') } | ForEach-Object { $_.file })
$integrityVerified = ($problems.Count -eq 0)
try {
  $manifestPath = Join-Path $OutDir 'bundle_manifest.json'
  ([ordered]@{ generated = (Get-Date).ToString('o'); integrity_verified = $integrityVerified; problems = @($problems); files = @($manifest) }) | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
  Add-Inc 'bundle_manifest.json'
} catch { Add-Skip 'bundle_manifest.json' $_.Exception.Message }

# Compress
$zip = "$OutDir.zip"
$ok = $false
try {
  if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue }
  Compress-Archive -Path (Join-Path $OutDir '*') -DestinationPath $zip -Force -ErrorAction Stop
  $ok = Test-Path -LiteralPath $zip
} catch { Add-Skip 'zip' $_.Exception.Message }

$size = $null
if ($ok) { $size = (Get-Item -LiteralPath $zip).Length }

([ordered]@{
    ok          = $ok
    zip_path    = if ($ok) { $zip } else { $null }
    staging_dir = $OutDir
    size_bytes  = $size
    included    = @($included)
    skipped     = @($skipped)
    manifest    = @($manifest)
    integrity_verified = $integrityVerified
    needs_review = (-not $integrityVerified)
  }) | ConvertTo-Json -Depth 6 -Compress
