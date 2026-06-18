<#
.SYNOPSIS
  bsod-dx evidence collector. Read-only, no admin required.

.DESCRIPTION
  Two modes:
    (default)        Emit the normalized crash-evidence summary as
                     compact JSON on stdout. derived_signals are intentionally
                     OMITTED here — they are computed deterministically in
                     TypeScript (lib/signals.ts).
    -Stream <name>   "drill_down" mode: emit raw records for one evidence stream
                     (bugchecks|whea|timeline|drivers|hotfixes|codeintegrity)
                     with -Filter / -Limit / -Offset paging.

  All event/CIM access uses -ErrorAction SilentlyContinue; failures are recorded
  in collection_meta.skipped/errors rather than thrown. Always finishes with
  ConvertTo-Json -Compress so Node parses stdout only.
#>
[CmdletBinding()]
param(
  [int]$TimeWindowDays = 30,
  [switch]$IncludeAdmin,
  [ValidateSet('bugchecks', 'whea', 'timeline', 'drivers', 'hotfixes', 'codeintegrity')]
  [string]$Stream,
  [string]$Filter,
  [int]$Limit = 50,
  [int]$Offset = 0,
  [string]$CollectorVersion = 'dev'
)

$ErrorActionPreference = 'SilentlyContinue'
# Force UTF-8 stdout so JSON with non-ASCII (Korean) survives the pipe to Node;
# the interactive console is often a legacy code page (e.g. CP949).
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
$COLLECTOR_VERSION = $CollectorVersion  # single-sourced from package.json via the TS layer
# Window lower bound. 0 = all history (matches decode_whea and the drill branch): use a
# floor far in the past so every StartTime/DriverDate filter below includes everything,
# instead of (Get-Date).AddDays(-0) = now, which would scan a zero-width window.
$from = if ($TimeWindowDays -gt 0) { (Get-Date).AddDays(-[math]::Abs($TimeWindowDays)) } else { [datetime]::new(1601, 1, 1, 0, 0, 0, [System.DateTimeKind]::Utc) }

# Shared CPER decoder (Decode-CperRecord / Get-CperSeverityCode / classification).
# Dot-sourced so the binary parsing lives in exactly one place (Cper.ps1).
. (Join-Path $PSScriptRoot 'Cper.ps1')
Initialize-CperGuidMap

# CIM operation timeout: a wedged WBEM/WMI repository must not hang the whole
# collection until the Node-side process kill. Each Get-CimInstance gets this.
$CIM_TIMEOUT = 15
$MAX_CLASSIFY = 1000  # full-decode at most this many recent WHEA records for classification
$MAX_CORR_TIMES = 5000  # cap on raw WHEA timestamps kept for BSOD correlation (memory bound)

$script:skipped = New-Object System.Collections.ArrayList
$script:errors = New-Object System.Collections.ArrayList
# Tracks whether the System event log was actually readable. A real read failure
# (not merely "no matching events") flips this so the caller can tell a genuinely
# clean machine from one where collection was degraded — os_supported=true alone
# does not prove the logs were reachable.
$script:systemLogOk = $true

function Add-Skip([string]$collector, [string]$reason) {
  [void]$script:skipped.Add([ordered]@{ collector = $collector; reason = $reason })
}
function Add-Err([string]$msg) { [void]$script:errors.Add($msg) }

function Get-Events($filterHash, [string]$label) {
  try {
    $ev = Get-WinEvent -FilterHashtable $filterHash -ErrorAction Stop
    return @($ev)
  } catch {
    # Match the locale-independent error id, not the (localizable) message text.
    if ($_.FullyQualifiedErrorId -notmatch '^NoMatchingEventsFound') {
      Add-Skip $label $_.Exception.Message
      # A real failure reading the System log (access denied, service stopped) means
      # collection was degraded — distinct from a clean log with no matching events.
      if ("$($filterHash.LogName)" -eq 'System') { $script:systemLogOk = $false }
    }
    return @()
  }
}

function To-Iso($dt) { if ($dt) { return (Get-Date $dt).ToString('o') } return $null }

# --- WER 1001 message parsing ------------------------------------------------
function Parse-BugCheck([string]$msg) {
  $code = $null; $params = @(); $dump = $null
  # The bugcheck code is the hex token immediately preceding the parenthesized
  # parameter list — locale-independent.
  if ($msg -match '(0x[0-9a-fA-F]{1,16})\s*\(([^)]*)\)') {
    try { $code = ('0x{0:x8}' -f [Convert]::ToUInt32($matches[1], 16)) } catch { $code = $matches[1] }
    $params = @(($matches[2] -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
  } elseif ($msg -match '(0x[0-9a-fA-F]{8})') {
    try { $code = ('0x{0:x8}' -f [Convert]::ToUInt32($matches[1], 16)) } catch { $code = $matches[1] }
  }
  if ($msg -match '([A-Za-z]:\\[^\s,;"]+\.(?:dmp|DMP))') { $dump = Split-Path $matches[1] -Leaf }
  elseif ($msg -match '([0-9A-Za-z_\-]+\.dmp)') { $dump = $matches[1] }
  return [ordered]@{ code = $code; params = $params; dump_file = $dump }
}

function First-Line([string]$msg) {
  if (-not $msg) { return $null }
  return (($msg -split "`r?`n") | Select-Object -First 1).Trim()
}

# =============================================================================
# DRILL-DOWN MODE
# =============================================================================
if ($Stream) {
  # time_window_days controls the time-based streams so drill_down agrees with
  # the collect_crash_evidence summary; 0 = all history (mirrors decode_whea).
  # Inventory streams (drivers/hotfixes) are not time-windowed.
  $applyWindow = ($TimeWindowDays -gt 0)
  $records = @()
  switch ($Stream) {
    'bugchecks' {
      $h = @{LogName = 'System'; Id = 1001; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting' }
      if ($applyWindow) { $h['StartTime'] = $from }
      $ev = Get-Events $h 'bugchecks'
      $records = @($ev | ForEach-Object {
          $p = Parse-BugCheck $_.Message
          [ordered]@{ time = To-Iso $_.TimeCreated; code = $p.code; params = @($p.params); dump_file = $p.dump_file; message = First-Line $_.Message }
        })
    }
    'whea' {
      $h = @{LogName = 'System'; ProviderName = 'Microsoft-Windows-WHEA-Logger' }
      if ($applyWindow) { $h['StartTime'] = $from }
      $ev = Get-Events $h 'whea'
      $records = @($ev | ForEach-Object {
          [ordered]@{ time = To-Iso $_.TimeCreated; id = $_.Id; level = $_.LevelDisplayName; message = First-Line $_.Message }
        })
    }
    'timeline' {
      $all = New-Object System.Collections.ArrayList
      $map = @{ '12' = 'boot'; '41' = 'unexpected_shutdown'; '1074' = 'clean_shutdown'; '6008' = 'dirty_shutdown' }
      foreach ($id in 12, 41, 1074, 6008) {
        $h = @{LogName = 'System'; Id = $id }
        if ($applyWindow) { $h['StartTime'] = $from }
        if ($id -eq 12) { $h['ProviderName'] = 'Microsoft-Windows-Kernel-General' }
        if ($id -eq 41) { $h['ProviderName'] = 'Microsoft-Windows-Kernel-Power' }
        foreach ($e in (Get-Events $h "timeline:$id")) {
          [void]$all.Add([ordered]@{ time = To-Iso $e.TimeCreated; id = $e.Id; type = $map["$id"] })
        }
      }
      $records = @($all | Sort-Object { if ($_.time) { [datetime]::Parse($_.time) } else { [datetime]::MinValue } } -Descending)
    }
    'drivers' {
      $d = @(Get-CimInstance Win32_PnPSignedDriver -OperationTimeoutSec $CIM_TIMEOUT -ErrorAction SilentlyContinue |
          Where-Object { $_.DriverDate } |
          Sort-Object DriverDate -Descending)
      $records = @($d | ForEach-Object {
          [ordered]@{ device = $_.DeviceName; version = $_.DriverVersion; date = To-Iso $_.DriverDate; manufacturer = $_.Manufacturer; inf = $_.InfName }
        })
    }
    'hotfixes' {
      $h = @(Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending)
      $records = @($h | ForEach-Object {
          [ordered]@{ id = $_.HotFixID; installed_on = To-Iso $_.InstalledOn; description = $_.Description }
        })
    }
    'codeintegrity' {
      try {
        $ci = @(Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -MaxEvents 1000 -ErrorAction Stop |
            Where-Object { -not $applyWindow -or $_.TimeCreated -ge $from })
        $records = @($ci | ForEach-Object {
            [ordered]@{ time = To-Iso $_.TimeCreated; id = $_.Id; message = First-Line $_.Message }
          })
      } catch { Add-Skip 'codeintegrity' $_.Exception.Message }
    }
  }

  if ($Filter) {
    # Match against the record's JSON (all field values, no column truncation),
    # not Out-String's rendered table which wraps/clips and silently misses
    # substrings that span column boundaries.
    $needle = [regex]::Escape($Filter)
    $records = @($records | Where-Object { ($_ | ConvertTo-Json -Compress -Depth 6) -match $needle })
  }
  $total = $records.Count
  $page = @($records | Select-Object -Skip $Offset -First $Limit)

  $out = [ordered]@{
    stream   = $Stream
    total    = $total
    offset   = $Offset
    limit    = $Limit
    returned = $page.Count
    records  = @($page)
    skipped  = @($script:skipped)
    errors   = @($script:errors)
  }
  $out | ConvertTo-Json -Depth 8 -Compress
  return
}

# =============================================================================
# SUMMARY MODE (default)
# =============================================================================
$isAdmin = $false
try {
  $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
} catch { Add-Err "admin check failed: $($_.Exception.Message)" }

# --- system_env --------------------------------------------------------------
$sysEnv = [ordered]@{
  pc_name = $null; board = $null; bios_version = $null; bios_date = $null
  cpu = $null; cpu_cores = $null; cpu_threads = $null
  microcode_current = $null; microcode_bios = $null
  ram_total_gb = $null; ram_modules = @()
  os_caption = $null; os_display_version = $null; os_build = $null; os_install_date = $null
  vbs_status = $null; hvci_running = $null; hypervisor_present = $null
}
try {
  $cs = Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec $CIM_TIMEOUT -ErrorAction SilentlyContinue
  if ($cs) {
    $sysEnv.pc_name = $cs.Name
    $sysEnv.hypervisor_present = [bool]$cs.HypervisorPresent
  } else {
    # SilentlyContinue swallows CIM faults; a null result is otherwise invisible.
    Add-Err 'computersystem: Win32_ComputerSystem returned no instance (CIM/WMI timeout or unavailable)'
  }
} catch { Add-Err "computersystem: $($_.Exception.Message)" }
try {
  $bb = Get-CimInstance Win32_BaseBoard -OperationTimeoutSec $CIM_TIMEOUT -ErrorAction SilentlyContinue
  $sysEnv.board = (@($bb.Manufacturer, $bb.Product) | Where-Object { $_ }) -join ' '
} catch { Add-Err "baseboard: $($_.Exception.Message)" }
try {
  $bios = Get-CimInstance Win32_BIOS -OperationTimeoutSec $CIM_TIMEOUT -ErrorAction SilentlyContinue
  $sysEnv.bios_version = $bios.SMBIOSBIOSVersion
  if ($bios.ReleaseDate) { $sysEnv.bios_date = (Get-Date $bios.ReleaseDate).ToString('yyyy-MM-dd') }
} catch { Add-Err "bios: $($_.Exception.Message)" }
try {
  $cpu = Get-CimInstance Win32_Processor -OperationTimeoutSec $CIM_TIMEOUT -ErrorAction SilentlyContinue | Select-Object -First 1
  $sysEnv.cpu = $cpu.Name
  $sysEnv.cpu_cores = $cpu.NumberOfCores
  $sysEnv.cpu_threads = $cpu.NumberOfLogicalProcessors
} catch { Add-Err "cpu: $($_.Exception.Message)" }
try {
  $cpu0 = 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0'
  $ur = (Get-ItemProperty $cpu0 -Name 'Update Revision' -ErrorAction SilentlyContinue).'Update Revision'
  $pur = (Get-ItemProperty $cpu0 -Name 'Previous Update Revision' -ErrorAction SilentlyContinue).'Previous Update Revision'
  # "Update Revision" is REG_BINARY: sometimes 8 bytes (revision in high dword
  # at offset 4), sometimes 4 bytes (revision at offset 0).
  if ($ur -and $ur.Length -ge 8) { $sysEnv.microcode_current = ('0x{0:X}' -f [BitConverter]::ToUInt32($ur, 4)) }
  elseif ($ur -and $ur.Length -ge 4) { $sysEnv.microcode_current = ('0x{0:X}' -f [BitConverter]::ToUInt32($ur, 0)) }
  if ($pur -and $pur.Length -ge 8) { $sysEnv.microcode_bios = ('0x{0:X}' -f [BitConverter]::ToUInt32($pur, 4)) }
  elseif ($pur -and $pur.Length -ge 4) { $sysEnv.microcode_bios = ('0x{0:X}' -f [BitConverter]::ToUInt32($pur, 0)) }
} catch { Add-Err "microcode: $($_.Exception.Message)" }
try {
  $arr = Get-CimInstance Win32_PhysicalMemoryArray -OperationTimeoutSec $CIM_TIMEOUT -ErrorAction SilentlyContinue | Select-Object -First 1
  $ecc = if ($arr) { [int]$arr.MemoryErrorCorrection -ge 5 } else { $null }
  $mods = @(Get-CimInstance Win32_PhysicalMemory -OperationTimeoutSec $CIM_TIMEOUT -ErrorAction SilentlyContinue)
  $total = 0
  $sysEnv.ram_modules = @($mods | ForEach-Object {
      $gb = if ($_.Capacity) { [math]::Round($_.Capacity / 1GB, 2) } else { $null }
      if ($_.Capacity) { $total += $_.Capacity }
      [ordered]@{
        manufacturer = $_.Manufacturer; part = $_.PartNumber; gb = $gb
        speed = $_.Speed; configured = $_.ConfiguredClockSpeed; slot = $_.DeviceLocator; ecc = $ecc
      }
    })
  if ($total -gt 0) { $sysEnv.ram_total_gb = [math]::Round($total / 1GB, 2) }
} catch { Add-Err "memory: $($_.Exception.Message)" }
try {
  $os = Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec $CIM_TIMEOUT -ErrorAction SilentlyContinue
  if ($os) {
    $sysEnv.os_caption = $os.Caption
    if ($os.InstallDate) { $sysEnv.os_install_date = To-Iso $os.InstallDate }
  } else {
    Add-Err 'os: Win32_OperatingSystem returned no instance (CIM/WMI timeout or unavailable)'
  }
  $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
  $sysEnv.os_display_version = $cv.DisplayVersion
  if ($cv.CurrentBuildNumber) { $sysEnv.os_build = "$($cv.CurrentBuildNumber).$($cv.UBR)" }
} catch { Add-Err "os: $($_.Exception.Message)" }
try {
  $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -OperationTimeoutSec $CIM_TIMEOUT -ErrorAction SilentlyContinue
  if ($dg) {
    $sysEnv.vbs_status = [int]$dg.VirtualizationBasedSecurityStatus
    $sysEnv.hvci_running = (@($dg.SecurityServicesRunning) -join ',')
  }
} catch { Add-Err "deviceguard: $($_.Exception.Message)" }

# --- bugchecks ---------------------------------------------------------------
$bcEvents = Get-Events @{LogName = 'System'; Id = 1001; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; StartTime = $from } 'bugchecks'
$bcParsed = @($bcEvents | ForEach-Object {
    $p = Parse-BugCheck $_.Message
    [ordered]@{ time = To-Iso $_.TimeCreated; code = $p.code; params = @($p.params); dump_file = $p.dump_file }
  })
# Group by a script-block key: $bcParsed items are hashtables, so Group-Object
# by property NAME would not see 'code' (collapses to one empty group).
$byCode = @($bcParsed | Where-Object { $_.code } | Group-Object { $_.code } | ForEach-Object {
    # Order by the parsed instant, not the ISO string: across a DST change the UTC
    # offset varies, so lexicographic string order can disagree with chronological
    # order and report the wrong first/last.
    $sorted = @($_.Group | Where-Object { $_.time } | Sort-Object { [datetime]::Parse($_.time) })
    [ordered]@{
      code  = $_.Name; name = ''; count = $_.Count
      first = $(if ($sorted.Count) { $sorted[0].time } else { $null })
      last  = $(if ($sorted.Count) { $sorted[-1].time } else { $null })
    }
  } | Sort-Object count -Descending)
$bugchecks = [ordered]@{
  total   = $bcParsed.Count
  by_code = @($byCode)
  events  = @($bcParsed | Where-Object { $_.time } | Sort-Object { [datetime]::Parse($_.time) } -Descending | Select-Object -First 50)
}

# --- whea --------------------------------------------------------------------
$wheaEvents = Get-Events @{LogName = 'System'; ProviderName = 'Microsoft-Windows-WHEA-Logger'; StartTime = $from } 'whea'
# Tally from the authoritative CPER ErrorSeverity (0=Recoverable,1=Fatal,
# 2=Corrected,3=Info). Fall back to event Level only when a record can't be
# decoded — and map Error(2) to corrected, since WHEA logs most corrected
# hardware errors at Error level (never assert Fatal without CPER evidence).
$sev = [ordered]@{ corrected = 0; fatal = 0; recoverable = 0; info = 0; other = 0 }
foreach ($e in $wheaEvents) {
  $sc = Get-CperSeverityCode $e
  if ($null -ne $sc) {
    switch ($sc) {
      0 { $sev.recoverable++ }
      1 { $sev.fatal++ }
      2 { $sev.corrected++ }
      3 { $sev.info++ }
      default { $sev.other++ }
    }
  } else {
    switch ([int]$e.Level) {
      1 { $sev.fatal++ }       # Critical
      2 { $sev.corrected++ }   # Error — predominantly corrected; avoid false fatal
      3 { $sev.corrected++ }   # Warning
      4 { $sev.info++ }
      default { $sev.other++ }
    }
  }
}
$byDay = @($wheaEvents | Group-Object { (Get-Date $_.TimeCreated).ToString('yyyy-MM-dd') } |
    Sort-Object Name | ForEach-Object { [ordered]@{ date = $_.Name; count = $_.Count } })
$idGroups = @($wheaEvents | Group-Object Id | Sort-Object Count -Descending)
$levelGroups = @($wheaEvents | Group-Object LevelDisplayName | Sort-Object Count -Descending)
# Component classification over the FULL in-window population (up to MAX_CLASSIFY
# most-recent records), not just the 5 most recent — the old sample biased the
# headline classification toward whatever happened most recently. decoded_sample
# keeps the detailed recent records (with physical address) for the report.
$toClassify = @($wheaEvents | Sort-Object TimeCreated -Descending | Select-Object -First $MAX_CLASSIFY)
$classified = New-Object System.Collections.ArrayList
$compTally = @{}
foreach ($e in $toClassify) {
  $dec = Decode-CperRecord $e
  if ($dec) {
    [void]$classified.Add($dec)
    # Tally distinct components PER RECORD (de-duped), matching Decode-CperRecord's
    # per-record HashSet semantics: a record with N sections of the same component
    # contributes +1, not +N, so one multi-descriptor firmware record cannot
    # dominate the 60% classification. Components are normalized (trim/lowercase)
    # and 'unknown'/undecodable sections are skipped.
    $recComps = @($dec.sections | ForEach-Object { if ($_.component) { "$($_.component)".Trim().ToLower() } } |
        Where-Object { $_ -and $_ -ne 'unknown' } | Sort-Object -Unique)
    foreach ($c in $recComps) {
      $compTally[$c] = ([int]$compTally[$c]) + 1
    }
  }
}
$wheaComp = Resolve-DominantComponent $compTally
$decoded = @($classified | Select-Object -First 5)
$compDist = [ordered]@{}
foreach ($k in ($compTally.Keys | Sort-Object)) { $compDist[$k] = $compTally[$k] }
$whea = [ordered]@{
  total                    = $wheaEvents.Count
  provider                 = 'Microsoft-Windows-WHEA-Logger'
  event_id                 = if ($idGroups.Count) { [int]$idGroups[0].Name } else { $null }
  level                    = if ($levelGroups.Count) { $levelGroups[0].Name } else { $null }
  by_day                   = @($byDay)
  decoded_sample           = @($decoded)
  component_classification = $wheaComp
  component_distribution   = $compDist
  classified_records       = $classified.Count
  classification_sampled   = ($wheaEvents.Count -gt $MAX_CLASSIFY)
  # True when the raw timestamps fed to BSOD-correlation were capped, so the
  # signals layer can caveat a correlation computed from an incomplete set.
  correlation_times_sampled = ($wheaEvents.Count -gt $MAX_CORR_TIMES)
  severity_summary         = $sev
}

# --- timeline ----------------------------------------------------------------
# Summary-first: counts + first/last per stream (raw timestamps via drill_down
# timeline). Returning hundreds of timestamps here would blow the host context.
# Sort by TimeCreated (a real instant) BEFORE projecting to ISO strings; sorting
# the ISO strings would misorder records across a DST/offset change.
$boots = @((Get-Events @{LogName = 'System'; Id = 12; ProviderName = 'Microsoft-Windows-Kernel-General'; StartTime = $from } 'boot') | Sort-Object TimeCreated | ForEach-Object { To-Iso $_.TimeCreated })
$crashes = @((Get-Events @{LogName = 'System'; Id = 41; ProviderName = 'Microsoft-Windows-Kernel-Power'; StartTime = $from } 'kernel-power-41') | Sort-Object TimeCreated | ForEach-Object { To-Iso $_.TimeCreated })
$clean = @((Get-Events @{LogName = 'System'; Id = 1074; StartTime = $from } 'shutdown-1074') | Sort-Object TimeCreated | ForEach-Object { To-Iso $_.TimeCreated })
$dirty = @((Get-Events @{LogName = 'System'; Id = 6008; StartTime = $from } 'dirty-6008') | Sort-Object TimeCreated | ForEach-Object { To-Iso $_.TimeCreated })
function Time-Summary($arr) {
  $a = @($arr)
  [ordered]@{ count = $a.Count; first = $(if ($a.Count) { $a[0] } else { $null }); last = $(if ($a.Count) { $a[-1] } else { $null }) }
}
# boot loop: >=2 CONSECUTIVE sub-10-minute boot gaps (i.e. >=3 rapid boots in a
# row) — not merely 2 close pairs scattered across the whole window.
$bootLoop = $false
$bootDt = @($boots | ForEach-Object { [datetime]::Parse($_) } | Sort-Object)
$consec = 0
for ($i = 1; $i -lt $bootDt.Count; $i++) {
  if (($bootDt[$i] - $bootDt[$i - 1]).TotalMinutes -lt 10) {
    $consec++
    if ($consec -ge 2) { $bootLoop = $true; break }
  } else { $consec = 0 }
}
$timeline = [ordered]@{
  boots              = Time-Summary $boots
  crashes            = Time-Summary $crashes
  clean_shutdowns    = Time-Summary $clean
  dirty_shutdowns    = Time-Summary $dirty
  boot_loop_detected = $bootLoop
}

# --- changes -----------------------------------------------------------------
$hotfixes = @(Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending |
    Select-Object -First 20 | ForEach-Object { [ordered]@{ id = $_.HotFixID; installed_on = To-Iso $_.InstalledOn } })
$drivers = @(Get-CimInstance Win32_PnPSignedDriver -OperationTimeoutSec $CIM_TIMEOUT -ErrorAction SilentlyContinue |
    Where-Object { $_.DriverDate -and (Get-Date $_.DriverDate) -gt $from } |
    Sort-Object DriverDate -Descending | Select-Object -First 30 |
    ForEach-Object { [ordered]@{ device = $_.DeviceName; version = $_.DriverVersion; date = To-Iso $_.DriverDate } })
$changes = [ordered]@{
  recent_hotfixes = @($hotfixes)
  recent_drivers  = @($drivers)
  os_install_date = $sysEnv.os_install_date
}

# --- integrity ---------------------------------------------------------------
$ciById = @()
$ciBlocked = New-Object System.Collections.Generic.HashSet[string]
try {
  $ci = @(Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -MaxEvents 500 -ErrorAction Stop |
      Where-Object { $_.TimeCreated -ge $from })
  $ciById = @($ci | Group-Object Id | Sort-Object Count -Descending | ForEach-Object {
      [ordered]@{ id = [int]$_.Name; count = $_.Count; sample_first_line = (First-Line $_.Group[0].Message) }
    })
  # 3033 = an image was blocked from loading (signing enforced); 3077 = it WOULD be
  # blocked (audit). Extract the blocked image's LEAF filename only (locale-independent
  # — we parse the path, not the message text; leaf-only avoids leaking full paths).
  # Match .sys/.dll only, NOT .exe: a 3033/3077 message also names the LOADER process
  # (e.g. ...(svchost.exe) attempted to load X.sys...), and that .exe is benign — pulling
  # it in would mis-attribute a system loader as a blocked/suspect driver.
  foreach ($e in ($ci | Where-Object { $_.Id -eq 3033 -or $_.Id -eq 3077 })) {
    foreach ($m in [regex]::Matches("$($e.Message)", '(?i)[^\\/\s">]+\.(?:sys|dll)\b')) {
      [void]$ciBlocked.Add($m.Value.ToLower())
    }
  }
} catch {
  Add-Skip 'codeintegrity' $_.Exception.Message
}
$integrity = [ordered]@{
  codeintegrity_events_by_id = @($ciById)
  blocked_images             = @($ciBlocked | Select-Object -First 50)
}

# --- memory diagnostics (Windows Memory Diagnostic results; no admin) ---------
# A passed/failed memtest is a durable fact, so this is intentionally NOT limited
# to the time window. 1101 = no errors found, 1201 = errors found.
$memDiag = [ordered]@{ ran = $false; last_result = 'unknown'; last_time = $null; passed = 0; errors = 0 }
$mdEvents = @()
try {
  $mdEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-MemoryDiagnostics-Results' } -MaxEvents 20 -ErrorAction Stop)
} catch {
  if ($_.FullyQualifiedErrorId -notmatch '^NoMatchingEventsFound') { Add-Skip 'memory_diagnostics' $_.Exception.Message }
}
if ($mdEvents.Count -gt 0) {
  $memDiag.ran = $true
  foreach ($e in $mdEvents) {
    switch ([int]$e.Id) { 1101 { $memDiag.passed++ } 1201 { $memDiag.errors++ } }
  }
  $latest = $mdEvents | Sort-Object TimeCreated -Descending | Select-Object -First 1
  $memDiag.last_time = To-Iso $latest.TimeCreated
  $memDiag.last_result = if ([int]$latest.Id -eq 1201) { 'errors' } elseif ([int]$latest.Id -eq 1101) { 'passed' } else { 'unknown' }
}

# --- storage health / SMART --------------------------------------------------
# HealthStatus + MediaType come from Get-PhysicalDisk WITHOUT admin. The richer
# StorageReliabilityCounter (wear, uncorrected errors, temperature, power-on
# hours) needs elevation, so it is attempted only with -IncludeAdmin.
$disks = @(Get-PhysicalDisk -ErrorAction SilentlyContinue | ForEach-Object {
    $pd = $_
    $entry = [ordered]@{
      device                  = $pd.FriendlyName
      media_type              = "$($pd.MediaType)"
      health                  = "$($pd.HealthStatus)"
      operational             = (@($pd.OperationalStatus) -join ',')
      wear_pct                = $null
      temperature_c           = $null
      power_on_hours          = $null
      read_errors_uncorrected = $null
      write_errors_uncorrected = $null
    }
    if ($IncludeAdmin) {
      try {
        $rc = $pd | Get-StorageReliabilityCounter -ErrorAction Stop
        $entry.wear_pct = $rc.Wear
        $entry.temperature_c = $rc.Temperature
        $entry.power_on_hours = $rc.PowerOnHours
        $entry.read_errors_uncorrected = $rc.ReadErrorsUncorrected
        $entry.write_errors_uncorrected = $rc.WriteErrorsUncorrected
      } catch {}
    }
    $entry
  })
$countersAvailable = @($disks | Where-Object { $null -ne $_.wear_pct -or $null -ne $_.power_on_hours }).Count -gt 0
if (-not $IncludeAdmin) {
  Add-Skip 'storage_reliability_counters' 'include_admin_collectors=false (HealthStatus/MediaType still collected)'
} elseif (-not $countersAvailable) {
  Add-Skip 'storage_reliability_counters' 'unavailable (needs elevation or unsupported device)'
}
$storage = [ordered]@{
  disks                          = @($disks)
  reliability_counters_available = $countersAvailable
}

# --- live recovery (non-fatal) -----------------------------------------------
# Events the system survived WITHOUT a BSOD, which a fatal-bugcheck view misses:
#   GPU TDR  -> Display 4101 (recovered) / 4102 (not recovered)
#   LiveKernelReports -> non-fatal kernel mini-dumps (watchdog/TDR/etc.)
$gpuTdr = @(Get-Events @{LogName = 'System'; ProviderName = 'Display'; Id = 4101, 4102; StartTime = $from } 'gpu-tdr')
$tdrSorted = @($gpuTdr | Sort-Object TimeCreated)
$tdrDrivers = New-Object System.Collections.Generic.HashSet[string]
foreach ($e in $gpuTdr) {
  # The driver name is the first inserted property (locale-independent), e.g. 'nvlddmkm'.
  try { $d = "$($e.Properties[0].Value)".Trim() } catch { $d = '' }
  if ($d -and $d.Length -le 64) { [void]$tdrDrivers.Add($d) }
}
$gpuTdrSummary = [ordered]@{
  total         = $gpuTdr.Count
  recovered     = @($gpuTdr | Where-Object { $_.Id -eq 4101 }).Count
  not_recovered = @($gpuTdr | Where-Object { $_.Id -eq 4102 }).Count
  first         = $(if ($tdrSorted.Count) { To-Iso $tdrSorted[0].TimeCreated } else { $null })
  last          = $(if ($tdrSorted.Count) { To-Iso $tdrSorted[-1].TimeCreated } else { $null })
  drivers       = @($tdrDrivers)
}
$lkr = @()
if (Test-Path -LiteralPath 'C:\Windows\LiveKernelReports') {
  try {
    $lkr = @(Get-ChildItem 'C:\Windows\LiveKernelReports\*.dmp' -Recurse -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 25 | ForEach-Object {
          [ordered]@{ category = (Split-Path (Split-Path $_.FullName -Parent) -Leaf); file = $_.Name; time = To-Iso $_.LastWriteTime }
        })
  } catch { Add-Skip 'live_kernel_reports' $_.Exception.Message }
}
$liveRecovery = [ordered]@{ gpu_tdr = $gpuTdrSummary; live_kernel_reports = @($lkr) }

# --- assemble ----------------------------------------------------------------
$result = [ordered]@{
  system_env          = $sysEnv
  bugchecks           = $bugchecks
  whea                = $whea
  timeline            = $timeline
  changes             = $changes
  integrity           = $integrity
  memory_diagnostics  = $memDiag
  storage             = $storage
  live_recovery       = $liveRecovery
  collection_meta     = [ordered]@{
    os_supported      = $true
    is_admin          = $isAdmin
    time_window_days  = $TimeWindowDays
    collector_version = $COLLECTOR_VERSION
    # Whether the System event log was actually readable (vs. simply empty); a
    # consumer can tell a clean machine from a degraded collection.
    system_log_ok     = $script:systemLogOk
    skipped           = @($script:skipped)
    errors            = @($script:errors)
  }
  _raw_bugcheck_times = @($bcParsed | ForEach-Object { $_.time } | Where-Object { $_ })
  _raw_whea_times     = @($wheaEvents | ForEach-Object { To-Iso $_.TimeCreated } | Where-Object { $_ } | Select-Object -First $MAX_CORR_TIMES)
}

$result | ConvertTo-Json -Depth 10 -Compress
