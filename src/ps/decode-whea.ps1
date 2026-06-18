<#
.SYNOPSIS
  Decode WHEA-Logger CPER records to the failing component. Read-only.

.DESCRIPTION
  Reads RawData from Microsoft-Windows-WHEA-Logger events and decodes the
  Common Platform Error Record (CPER) using the SHARED decoder in Cper.ps1 (one
  copy of the binary parsing, shared with collect.ps1). Severity is tallied from
  the authoritative CPER ErrorSeverity field; component is classified over the
  decoded records (dominant-share). By default it scans the same time window as
  collect_crash_evidence (-TimeWindowDays 30) so the two tools agree; pass 0 to
  scan all history. Emits JSON on stdout.
#>
[CmdletBinding()]
param(
  [int]$MaxRecords = 20,
  [int]$TimeWindowDays = 30
)

$ErrorActionPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}

. (Join-Path $PSScriptRoot 'Cper.ps1')
Initialize-CperGuidMap

$skipped = New-Object System.Collections.ArrayList
$events = @()
$filter = @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WHEA-Logger' }
if ($TimeWindowDays -gt 0) { $filter['StartTime'] = (Get-Date).AddDays(-[math]::Abs($TimeWindowDays)) }
try {
  $events = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop |
      Sort-Object TimeCreated -Descending | Select-Object -First $MaxRecords)
} catch {
  # Match the locale-independent error id, not the (localizable) message text.
  if ($_.FullyQualifiedErrorId -notmatch '^NoMatchingEventsFound') {
    [void]$skipped.Add([ordered]@{ collector = 'whea'; reason = $_.Exception.Message })
  }
}

$sev = [ordered]@{ corrected = 0; fatal = 0; recoverable = 0; info = 0; other = 0 }
$records = New-Object System.Collections.ArrayList
$compTally = @{}
foreach ($e in $events) {
  # Authoritative severity from the CPER field, with event-Level fallback
  # (matches collect.ps1; never assert Fatal without CPER evidence).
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
      1 { $sev.fatal++ }
      2 { $sev.corrected++ }
      3 { $sev.corrected++ }
      4 { $sev.info++ }
      default { $sev.other++ }
    }
  }
  $dec = Decode-CperRecord $e
  if ($dec) {
    [void]$records.Add($dec)
    # Per-record de-duped component tally (see collect.ps1): one record contributes
    # +1 per distinct component, matching Decode-CperRecord's per-record semantics,
    # so a single multi-descriptor record cannot dominate classification.
    $recComps = @($dec.sections | ForEach-Object { if ($_.component) { "$($_.component)".Trim().ToLower() } } |
        Where-Object { $_ -and $_ -ne 'unknown' } | Sort-Object -Unique)
    foreach ($c in $recComps) {
      $compTally[$c] = ([int]$compTally[$c]) + 1
    }
  }
}

$comp = Resolve-DominantComponent $compTally
$compDist = [ordered]@{}
foreach ($k in ($compTally.Keys | Sort-Object)) { $compDist[$k] = $compTally[$k] }

$out = [ordered]@{
  total_records            = $events.Count
  decoded_count            = $records.Count
  time_window_days         = $TimeWindowDays
  records                  = @($records)
  component_classification = $comp
  component_distribution   = $compDist
  severity_summary         = $sev
  skipped                  = @($skipped)
}
$out | ConvertTo-Json -Depth 8 -Compress
