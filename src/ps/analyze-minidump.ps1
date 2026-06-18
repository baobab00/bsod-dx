<#
.SYNOPSIS
  Analyze Windows kernel minidump(s). Read-only.

.DESCRIPTION
  Single mode (default): analyze one dump (newest, or -DumpPath). If a debugger
  (cdb.exe / WinDbg) is found, runs `!analyze -v` offline; otherwise reads the
  DUMP_HEADER64 directly for the bugcheck code.
  Batch mode (-All): analyze up to -MaxBatch newest dumps and tally the recurring
  culprit module / bugcheck across them (the real driver signal).

  Emits a typed `status` and `is_admin` so the caller can route honestly:
    analyzed_full          - cdb produced module/stack
    header_only            - no debugger, bugcheck read from the dump header
    unavailable_no_admin   - dump exists but is admin-readable only (access denied)
    unavailable_no_debugger- no debugger and the header could not be read
    no_dump                - no minidump found
  Never elevates and never changes anything; on access-denied it emits a
  copy-paste elevated command the USER can run.
  CPER offsets / dump header: signature "PAGEDU64"(64-bit)/"PAGEDUMP"(32-bit),
  0x38 BugCheckCode(u32); 64-bit params at 0x40/0x48/0x50/0x58.
#>
[CmdletBinding()]
param(
  [string]$DumpPath,
  [switch]$All,
  [int]$MaxBatch = 5
)

$ErrorActionPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
$skipped = New-Object System.Collections.ArrayList
function Add-Skip([string]$c, [string]$r) { [void]$skipped.Add([ordered]@{ collector = $c; reason = $r }) }

$ELEVATION_HINT = 'Minidumps are admin-readable only; bugcheck code/parameters are available from collect_crash_evidence (event 1001) without elevation. For module/stack analysis, run elevated with WinDbg/cdb installed.'
$MINIDUMP_DIR = 'C:\Windows\Minidump'
# Batch timing: keep the WHOLE batch comfortably under the Node-side 240s budget so
# a slow batch returns the dumps already analyzed instead of being tree-killed (which
# would lose every result). Per-dump cap * MaxBatch must also fit under the budget.
$BATCH_PER_DUMP_MS = 30000   # cdb cap per dump in batch mode (5 x 30s = 150s)
$BATCH_BUDGET_MS = 200000    # overall batch wall-clock cap (< Node's 240s)

$isAdmin = $false
try {
  $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
} catch {}

function To-Iso($dt) { if ($dt) { return (Get-Date $dt).ToString('o') } return $null }

# --- header fallback parse ---------------------------------------------------
function Read-DumpHeader([string]$path) {
  try {
    $fs = [System.IO.File]::OpenRead($path)
    try {
      $buf = New-Object byte[] 0x100
      $n = $fs.Read($buf, 0, 0x100)
    } finally { $fs.Dispose() }
    if ($n -lt 0x60) { return [ordered]@{ ok = $false; reason = 'dump too small to contain a header' } }
    $sig = [System.Text.Encoding]::ASCII.GetString($buf, 0, 8)
    if ($sig.Substring(0, 4) -ne 'PAGE') { return [ordered]@{ ok = $false; reason = "unrecognized dump signature '$sig'" } }
    $is64 = ($sig -eq 'PAGEDU64')
    $code = [BitConverter]::ToUInt32($buf, 0x38)
    $p = @()
    if ($is64) {
      foreach ($off in 0x40, 0x48, 0x50, 0x58) { $p += ('0x{0:X}' -f [BitConverter]::ToUInt64($buf, $off)) }
    } else {
      foreach ($off in 0x3C, 0x40, 0x44, 0x48) { $p += ('0x{0:X}' -f [BitConverter]::ToUInt32($buf, $off)) }
    }
    $arch = if ($is64) { 'x64' } else { 'x86' }
    return [ordered]@{ ok = $true; code = ('0x{0:x8}' -f $code); params = @($p); arch = $arch; denied = $false }
  } catch [System.UnauthorizedAccessException] {
    return [ordered]@{ ok = $false; reason = 'access denied (minidumps require administrator to read)'; denied = $true }
  } catch {
    return [ordered]@{ ok = $false; reason = $_.Exception.Message; denied = $false }
  }
}

# --- locate debugger ---------------------------------------------------------
function Find-Debugger {
  $candidates = @(
    (Get-Command cdb.exe -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source)
  )
  $roots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432) | Where-Object { $_ }
  foreach ($r in $roots) {
    $candidates += "$r\Windows Kits\10\Debuggers\x64\cdb.exe"
    $candidates += "$r\Windows Kits\11\Debuggers\x64\cdb.exe"
  }
  foreach ($c in $candidates) {
    if ($c -and (Test-Path -LiteralPath $c)) { return $c }
  }
  return $null
}

function Match-One([string]$text, [string]$pattern) {
  if ($text -match $pattern) { return $matches[1].Trim() }
  return $null
}

# Run cdb offline and parse the summary. Offline is enforced THREE ways so an
# ambient _NT_SYMBOL_PATH=srv*https://msdl... cannot cause symbol downloads:
#   -y cache*  sets a cache-only symbol path at STARTUP (before !analyze),
#   -sins      ignores the _NT_SYMBOL_PATH* environment variables entirely,
#   .sympath   re-asserts cache-only for the command. (The Node layer also forces
#   _NT_SYMBOL_PATH=cache* in the child env as an outer backstop.)
# Bounded by $TimeoutMs so one hung dump cannot starve a batch run; on expiry the
# cdb process is killed (the Node layer also tree-kills as an outer backstop).
function Invoke-Cdb([string]$cdb, [string]$path, [int]$TimeoutMs = 120000) {
  $raw = ''
  $timedOut = $false
  $outFile = [System.IO.Path]::GetTempFileName()
  $errFile = [System.IO.Path]::GetTempFileName()
  try {
    # Pass ONE explicitly-quoted argument string, not an array: Start-Process
    # -ArgumentList with an array space-joins the elements without quoting, which
    # splits a dump path containing spaces (e.g. C:\Users\John Doe\...). A Windows
    # filename cannot contain a literal " so simple double-quoting is unambiguous.
    $argLine = '-y cache* -sins -z "{0}" -c ".sympath cache*;!analyze -v;q"' -f $path
    $p = Start-Process -FilePath $cdb -ArgumentList $argLine `
      -NoNewWindow -PassThru -RedirectStandardOutput $outFile -RedirectStandardError $errFile -ErrorAction Stop
    if (-not $p.WaitForExit($TimeoutMs)) {
      try { $p.Kill() } catch {}
      $timedOut = $true
    }
    $raw = (Get-Content -LiteralPath $outFile -Raw -ErrorAction SilentlyContinue)
  } catch {
  } finally {
    Remove-Item -LiteralPath $outFile -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $errFile -Force -ErrorAction SilentlyContinue
  }
  if (-not $raw) { $raw = '' }
  # Access-denial is determined authoritatively by the CALLER via Read-DumpHeader
  # (a locale-independent UnauthorizedAccessException). cdb's stdout text is only a
  # weak, localizable hint, and EMPTY output is NOT denial — it may be a timeout
  # (tracked separately) or a missing debugger. Never conflate the two.
  $deniedHint = ($raw -match 'Access is denied|cannot open the file|Could not open|0x80070005')
  $image = Match-One $raw 'IMAGE_NAME:\s+(\S+)'
  $module = Match-One $raw 'MODULE_NAME:\s+(\S+)'
  $bucket = Match-One $raw 'FAILURE_BUCKET_ID:\s+(\S+)'
  $proc = Match-One $raw 'PROCESS_NAME:\s+(\S+)'
  $bcLine = Match-One $raw 'Bugcheck code\s+([0-9A-Fa-f]+)'
  $bc = $null
  if ($bcLine) { try { $bc = ('0x{0:x8}' -f [Convert]::ToUInt32($bcLine, 16)) } catch { $bc = "0x$bcLine" } }
  $stack = @()
  $inStack = $false; $count = 0
  foreach ($ln in ($raw -split "`r?`n")) {
    if ($ln -match '^STACK_TEXT:') { $inStack = $true; continue }
    if ($inStack) {
      if ($ln.Trim() -eq '' -or $count -ge 25) { break }
      $stack += $ln.Trim(); $count++
    }
  }
  return [ordered]@{
    raw_ok = [bool]$raw; timed_out = $timedOut; denied_hint = $deniedHint
    image = $image; module = $module; bucket = $bucket; process = $proc
    bugcheck = $bc; stack = @($stack)
  }
}

$cdb = Find-Debugger

# =============================================================================
# BATCH MODE (-All): recurring-culprit across the newest dumps
# =============================================================================
if ($All) {
  $dumps = @(Get-ChildItem "$MINIDUMP_DIR\*.dmp" -ErrorAction SilentlyContinue |
      Sort-Object LastWriteTime -Descending | Select-Object -First $MaxBatch)
  if ($dumps.Count -eq 0) {
    ([ordered]@{
        mode = 'batch'; status = 'no_dump'; is_admin = $isAdmin; debugger_used = [bool]$cdb
        dumps_analyzed = 0; per_dump = @(); by_module = @(); by_bugcheck = @()
        note = "No minidumps in $MINIDUMP_DIR."; skipped = @($skipped)
      }) | ConvertTo-Json -Depth 6 -Compress
    return
  }

  $perDump = New-Object System.Collections.ArrayList
  $modTally = @{}; $codeTally = @{}; $deniedCount = 0; $timeoutCount = 0; $anyFull = $false
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  $stoppedEarly = $false
  foreach ($dp in $dumps) {
    # Stop before the Node-side 240s tree-kill, so the dumps already analyzed are
    # returned instead of the whole batch being lost.
    if ($sw.ElapsedMilliseconds -ge $BATCH_BUDGET_MS) { $stoppedEarly = $true; break }
    $img = $null; $mod = $null; $bc = $null
    if ($cdb) {
      $r = Invoke-Cdb $cdb $dp.FullName $BATCH_PER_DUMP_MS
      if ($r.timed_out) { $timeoutCount++ }
      $img = $r.image; $mod = $r.module; $bc = $r.bugcheck
      if ($img -or $mod) { $anyFull = $true }
    }
    # Always read the header: it supplies the bugcheck when cdb didn't, and its
    # UnauthorizedAccessException is the authoritative (locale-independent) denial
    # signal — distinct from a cdb timeout.
    $h = Read-DumpHeader $dp.FullName
    if (-not $bc -and $h.ok) { $bc = $h.code }
    if ($h.denied) { $deniedCount++ }
    $culprit = if ($img) { $img } elseif ($mod) { $mod } else { $null }
    if ($culprit) { $modTally[$culprit] = ([int]$modTally[$culprit]) + 1 }
    if ($bc) { $codeTally[$bc] = ([int]$codeTally[$bc]) + 1 }
    [void]$perDump.Add([ordered]@{ dump_file = $dp.Name; time = To-Iso $dp.LastWriteTime; bugcheck_code = $bc; image_name = $img; module_name = $mod })
  }
  if ($stoppedEarly) {
    Add-Skip 'batch' "stopped after $($perDump.Count) of $($dumps.Count) dump(s) to stay within the time budget; re-run to analyze the rest"
  }

  $byModule = @($modTally.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { [ordered]@{ module = $_.Key; count = $_.Value } })
  $byBugcheck = @($codeTally.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { [ordered]@{ code = $_.Key; count = $_.Value } })

  $status =
  if ($anyFull) { 'analyzed_full' }
  elseif ($byBugcheck.Count -gt 0) { 'header_only' }
  elseif ($deniedCount -gt 0) { 'unavailable_no_admin' }
  elseif ($timeoutCount -gt 0) { 'unavailable_timeout' }
  elseif (-not $cdb) { 'unavailable_no_debugger' }
  else { 'unavailable_no_debugger' }

  $suggestions = @()
  if (-not $anyFull) {
    if (-not $cdb) { $suggestions += 'Install WinDbg (Microsoft Store) or the Windows SDK Debugging Tools for module/stack analysis.' }
    if ($deniedCount -gt 0 -and -not $isAdmin) {
      $suggestions += "Run this in an ELEVATED PowerShell, then re-run: Copy-Item '$MINIDUMP_DIR\*.dmp' `"$env:USERPROFILE\Desktop\bsod-dumps`" -Force"
    }
    if ($timeoutCount -gt 0) {
      $suggestions += "$timeoutCount dump(s) exceeded the per-dump time limit; analyze them individually in WinDbg."
    }
  }

  ([ordered]@{
      mode = 'batch'; status = $status; is_admin = $isAdmin; debugger_used = [bool]$cdb
      dumps_analyzed = $perDump.Count; timed_out_dumps = $timeoutCount; per_dump = @($perDump)
      by_module = @($byModule); by_bugcheck = @($byBugcheck)
      recurring_module = if ($byModule.Count -gt 0 -and $byModule[0].count -ge 2) { $byModule[0].module } else { $null }
      note = 'Batch recurring-culprit analysis. A module recurring across multiple dumps is a strong driver signal; recurring bugcheck codes alone (header-only) suggest a category.'
      suggestions = @($suggestions); skipped = @($skipped)
    }) | ConvertTo-Json -Depth 6 -Compress
  return
}

# =============================================================================
# SINGLE MODE (default)
# =============================================================================
# Mirror the TS guard (defense-in-depth for direct invocation): a caller-supplied
# dump path must be a local, absolute, drive-letter .dmp path. Reject UNC/device
# paths so opening the dump can never trigger an outbound SMB connection.
if ($DumpPath -and ($DumpPath -match '^[\\/]{2}' -or $DumpPath -notmatch '^[A-Za-z]:[\\/]' -or $DumpPath -match '(^|[\\/])\.\.([\\/]|$)' -or $DumpPath -notmatch '\.dmp$')) {
  ([ordered]@{
      mode = 'single'; status = 'invalid_dump_path'; is_admin = $isAdmin
      dump_path = $DumpPath; dump_file = $null; exists = $false; debugger_used = [bool]$cdb
      note = 'dump_path must be a local, absolute, drive-letter .dmp path; UNC/network/device paths are rejected.'
      suggestions = @(); skipped = @($skipped)
    }) | ConvertTo-Json -Depth 6 -Compress
  return
}
if (-not $DumpPath) {
  $newest = Get-ChildItem "$MINIDUMP_DIR\*.dmp" -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
  if ($newest) { $DumpPath = $newest.FullName }
}

if (-not $DumpPath -or -not (Test-Path -LiteralPath $DumpPath)) {
  $reason = if ($DumpPath) { "not found: $DumpPath" } else { "no minidumps in $MINIDUMP_DIR" }
  Add-Skip 'minidump' $reason
  ([ordered]@{
      mode = 'single'; status = 'no_dump'; is_admin = $isAdmin
      dump_path = $DumpPath; dump_file = $null; exists = $false; debugger_used = [bool]$cdb
      note = 'No minidump available to analyze.'; suggestions = @(); skipped = @($skipped)
    }) | ConvertTo-Json -Depth 6 -Compress
  return
}

$dumpFile = Split-Path -Leaf $DumpPath

# --- no debugger: header-only ------------------------------------------------
if (-not $cdb) {
  $hdr = Read-DumpHeader $DumpPath
  $suggestions = @('Install WinDbg (Microsoft Store) or the Windows SDK Debugging Tools (run elevated) for module/stack analysis.')
  if ($hdr.ok) {
    $status = 'header_only'
    $note = 'Debugger not found. Bugcheck read from dump header.'
  } elseif ($hdr.denied) {
    $status = 'unavailable_no_admin'
    $note = "Debugger not found and the dump is admin-readable only. $ELEVATION_HINT"
    if (-not $isAdmin) { $suggestions += "Run elevated, then re-run: Copy-Item '$DumpPath' `"$env:USERPROFILE\Desktop\bsod-dumps`" -Force" }
    Add-Skip 'dump_header' $hdr.reason
  } else {
    $status = 'unavailable_no_debugger'
    $note = "Debugger not found and dump header unreadable ($($hdr.reason)). $ELEVATION_HINT"
    Add-Skip 'dump_header' $hdr.reason
  }
  ([ordered]@{
      mode = 'single'; status = $status; is_admin = $isAdmin
      dump_path = $DumpPath; dump_file = $dumpFile; exists = $true; debugger_used = $false
      bugcheck_code = if ($hdr.ok) { $hdr.code } else { $null }
      bugcheck_params = @(if ($hdr.ok) { $hdr.params } else { @() })
      arch = if ($hdr.ok) { $hdr.arch } else { $null }
      note = $note; suggestions = @($suggestions); skipped = @($skipped)
    }) | ConvertTo-Json -Depth 6 -Compress
  return
}

# --- run cdb (offline, auto-quit) -------------------------------------------
$r = Invoke-Cdb $cdb $DumpPath
# Always read the header too: it supplies bugcheck params + arch (cdb's !analyze
# summary does not parse these), backs up the bugcheck code, and gives the
# authoritative (locale-independent) access-denied signal.
$hdr = Read-DumpHeader $DumpPath
$bcCode = $r.bugcheck
if (-not $bcCode -and $hdr.ok) { $bcCode = $hdr.code }

$status = 'analyzed_full'
$suggestions = @()
if ($hdr.denied) {
  # Real access denial (UnauthorizedAccessException) — distinct from a timeout.
  $status = 'unavailable_no_admin'
  Add-Skip 'debugger' "Dump is admin-readable only. $ELEVATION_HINT"
  if (-not $isAdmin) { $suggestions += "Run elevated, then re-run: Copy-Item '$DumpPath' `"$env:USERPROFILE\Desktop\bsod-dumps`" -Force" }
} elseif ($r.timed_out -and -not $r.image -and -not $r.module) {
  # cdb was killed before producing analysis; any header-derived bugcheck still holds.
  $status = if ($bcCode) { 'header_only' } else { 'unavailable_timeout' }
  Add-Skip 'debugger' 'cdb analysis timed out before producing module/stack output.'
  $suggestions += 'cdb analysis timed out; retry, or open the dump in WinDbg for module/stack detail.'
} elseif (-not $r.image -and -not $r.module -and -not $bcCode) {
  $status = if (-not $isAdmin) { 'unavailable_no_admin' } else { 'unavailable_no_debugger' }
  Add-Skip 'debugger' "cdb could not open the dump. $ELEVATION_HINT"
  if (-not $isAdmin) { $suggestions += "Run elevated, then re-run: Copy-Item '$DumpPath' `"$env:USERPROFILE\Desktop\bsod-dumps`" -Force" }
} elseif (-not $r.image -and -not $r.module) {
  $status = 'header_only'
}

([ordered]@{
    mode = 'single'; status = $status; is_admin = $isAdmin
    dump_path = $DumpPath; dump_file = $dumpFile; exists = $true; debugger_used = $true
    debugger_path = $cdb
    bugcheck_code = $bcCode
    bugcheck_params = @(if ($hdr.ok) { $hdr.params } else { @() })
    arch = if ($hdr.ok) { $hdr.arch } else { $null }
    image_name = $r.image; module_name = $r.module; failure_bucket_id = $r.bucket
    process_name = $r.process; stack_summary = @($r.stack)
    note = 'Analyzed offline (cache-only symbols); module/image names are reliable, symbol-resolved stack frames may be partial without a symbol server.'
    suggestions = @($suggestions); skipped = @($skipped)
  }) | ConvertTo-Json -Depth 6 -Compress
