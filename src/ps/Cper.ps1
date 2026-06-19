<#
.SYNOPSIS
  Shared WHEA / UEFI CPER (Common Platform Error Record) decoder. Dot-sourced by
  collect.ps1 and decode-whea.ps1 so the binary parsing lives in ONE place.

.DESCRIPTION
  CPER layout (UEFI spec Appendix N):
    header  0x0A SectionCount (u16), 0x0C ErrorSeverity (u32, 0=Recoverable
            1=Fatal 2=Corrected 3=Info)
    section descriptor at 0x80 + n*72: +0x00 SectionOffset (u32),
            +0x10 SectionType GUID (16 bytes)
    Processor Generic section data +0x0A: error-type byte (0=Unknown 1=Cache
            2=TLB 3=Bus 4=Micro-arch)
    Memory section data:  +0x00 ValidationBits (u64; bit1 => PhysicalAddress
            valid), +0x08 ErrorStatus (u64), +0x10 PhysicalAddress (u64)

  The GUID -> component map is built from resources/whea-section-guids.json (the
  single source of truth shared with the host LLM), with an embedded fallback so
  collection never hard-fails if the resource file is missing under .mcpb.
#>

$script:CperPetMap = @{ 0 = 'Unknown'; 1 = 'Cache error'; 2 = 'TLB error'; 3 = 'Bus error'; 4 = 'Micro-architectural error' }
$script:CperSevMap = @{ 0 = 'Recoverable'; 1 = 'Fatal'; 2 = 'Corrected'; 3 = 'Info' }
# WHEA_MEMERRTYPE: Memory Error Section ErrorType (u8 @ section+0x48, gated by
# ValidationBits bit14/0x4000). Distinguishes corrected single-bit from
# uncorrectable multi-bit ECC, etc. (UEFI Appendix N / Windows SDK cper.h).
$script:CperMemErrTypeMap = @{
  0 = 'Unknown'; 1 = 'No error'; 2 = 'Single-bit ECC'; 3 = 'Multi-bit ECC';
  4 = 'Single-symbol chipkill ECC'; 5 = 'Multi-symbol chipkill ECC'; 6 = 'Master abort';
  7 = 'Target abort'; 8 = 'Parity error'; 9 = 'Watchdog timeout'; 10 = 'Invalid address';
  11 = 'Mirror broken'; 12 = 'Memory sparing'; 13 = 'Scrub corrected error';
  14 = 'Scrub uncorrected error'; 15 = 'Physical memory map-out event'
}
# Processor Generic section: component is refined by the error-type byte.
$script:CperProcGenericGuid = '9876ccad-47b4-4bdb-b65e-16f193c4f3db'
$script:CperGuidComponent = $null

function Initialize-CperGuidMap {
  if ($script:CperGuidComponent) { return }
  $map = @{}
  try {
    $p = Join-Path $PSScriptRoot '..\resources\whea-section-guids.json'
    $json = Get-Content -LiteralPath $p -Raw -ErrorAction Stop | ConvertFrom-Json
    foreach ($prop in $json.sections.PSObject.Properties) {
      $map[$prop.Name.ToLower()] = $prop.Value.component
    }
  } catch {}
  # Embedded fallback (used to fill any gaps; never overrides the resource file).
  $fallback = @{
    '9876ccad-47b4-4bdb-b65e-16f193c4f3db' = 'cache'      # Processor Generic (error-type byte refines)
    '8a1e1d01-42f9-4557-9c33-565e5cc3f7e8' = 'processor'  # WHEA_XPF_MCA (IA32/x64 Machine Check)
    'dc3ea0b0-a144-4797-b95b-53fa242b6e1d' = 'processor'  # Processor Specific (x86/x64)
    'e19e3d16-bc11-11e4-9caa-c2051d5d46b0' = 'processor'  # Processor Specific (ARM)
    'a5bc1114-6f64-4ede-b863-3e83ed7c83b1' = 'memory'     # Platform Memory
    'd995e954-bbc1-430f-ad91-b44dcb3c6f35' = 'pcie'       # PCI Express
  }
  foreach ($k in $fallback.Keys) { if (-not $map.ContainsKey($k)) { $map[$k] = $fallback[$k] } }
  $script:CperGuidComponent = $map
}

function Get-CperComponentForGuid([string]$guid) {
  if (-not $script:CperGuidComponent) { Initialize-CperGuidMap }
  $c = $script:CperGuidComponent[$guid.ToLower()]
  if ($c) { return $c }
  return 'unknown'
}

# Cheap: read just the CPER ErrorSeverity (u32 @ 0x0C) without decoding sections.
# Used to tally severity_summary from the AUTHORITATIVE CPER field across ALL
# records (event Level is too coarse and can mislabel corrected errors as fatal).
function Get-CperSeverityCode($evt) {
  try {
    $xml = [xml]$evt.ToXml()
    $hex = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq 'RawData' }).'#text'
    if (-not $hex -or $hex.Length -lt 0x20) { return $null }
    $hdr = [byte[]]::new(16)
    for ($i = 0; $i -lt 16; $i++) { $hdr[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16) }
    return [int][BitConverter]::ToUInt32($hdr, 0x0C)
  } catch { return $null }
}

# Full decode of one WHEA event's CPER record -> severity + per-section component,
# processor error type, and (for memory) the physical address.
function Decode-CperRecord($evt) {
  if (-not $script:CperGuidComponent) { Initialize-CperGuidMap }
  try {
    $xml = [xml]$evt.ToXml()
    $hex = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq 'RawData' }).'#text'
    if (-not $hex) { return $null }
    # Floor the byte count: an odd-length (truncated/garbled) RawData must decode
    # best-effort from its valid prefix, not throw on the final partial nibble and
    # drop the whole record. [byte[]]::new($hex.Length/2) would banker's-round UP
    # (e.g. 259/2 -> 130) and then Substring would overrun and throw.
    $n = [int][math]::Floor($hex.Length / 2)
    $b = [byte[]]::new($n)
    for ($i = 0; $i -lt $n; $i++) { $b[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16) }
    if ($b.Length -lt 0x80) { return $null }

    $sevCode = [int][BitConverter]::ToUInt32($b, 0x0C)   # CPER ErrorSeverity is u32
    $sev = $script:CperSevMap[$sevCode]; if (-not $sev) { $sev = "Unknown($sevCode)" }
    $sc = [int][BitConverter]::ToUInt16($b, 0x0A)

    $sections = New-Object System.Collections.ArrayList
    $procEt = $null

    # Section data must begin AFTER the header (0x80) + the descriptor table
    # (sc * 72 bytes). An offset that points earlier (e.g. 0, a common placeholder)
    # would read header/descriptor bytes as section data and fabricate a physical
    # address or a spurious component — so treat such a section as undecodable.
    $dataStart = 0x80 + $sc * 72
    for ($s = 0; $s -lt $sc; $s++) {
      $d = 0x80 + $s * 72
      if ($d + 72 -gt $b.Length) { break }
      $so = [int][BitConverter]::ToUInt32($b, $d)
      $g = [Guid]::new([byte[]]($b[($d + 0x10)..($d + 0x1F)])).ToString().ToLower()
      $component = Get-CperComponentForGuid $g
      $offsetOk = ($so -ge $dataStart -and $so -lt $b.Length)

      $petName = $null; $physAddr = $null; $memValid = $null; $memErrType = $null; $decodeStatus = $null
      if ($g -eq $script:CperProcGenericGuid) {
        # Processor Generic: refine cache vs processor via the error-type byte.
        if ($offsetOk -and ($so + 0x0B -le $b.Length)) {
          $petName = $script:CperPetMap[[int]$b[$so + 0x0A]]
          if (-not $petName) { $petName = 'Unknown' }
          if (-not $procEt) { $procEt = $petName }
          $component = if ($petName -eq 'Cache error') { 'cache' } else { 'processor' }
        } else {
          # Undecodable error-type byte: do NOT default to 'cache' (the most
          # alarming verdict). Mark unknown so it cannot bias classification.
          $component = 'unknown'; $decodeStatus = 'section_offset_out_of_bounds'
        }
      } elseif ($component -eq 'memory') {
        # Memory Error Section: ValidationBits(u64)@+0x00 (bit1 => PhysicalAddress
        # @+0x10; bit14/0x4000 => ErrorType(u8)@+0x48, a WHEA_MEMERRTYPE). A section
        # is a REAL memory fault only when ValidationBits != 0 AND, when ErrorType is
        # valid, it is not No-error/Unknown. A ValidBits=0 placeholder (common on
        # consumer firmware) carries no error data and must NOT be counted as a memory
        # fault — note that gating on bit1/PhysicalAddress would WRONGLY drop a real
        # error that merely omits the address. Out-of-range => undecodable.
        if ($offsetOk -and ($so + 0x18 -le $b.Length)) {
          $vb = [BitConverter]::ToUInt64($b, $so)
          $memValid = (($vb -band 0x2) -ne 0)
          if ($memValid) { $physAddr = ('0x{0:X}' -f [BitConverter]::ToUInt64($b, $so + 0x10)) }
          $etByte = $null
          if ((($vb -band 0x4000) -ne 0) -and ($so + 0x49 -le $b.Length)) {
            $etByte = [int]$b[$so + 0x48]
            $memErrType = $script:CperMemErrTypeMap[$etByte]
            if (-not $memErrType) { $memErrType = "Unknown($etByte)" }
          }
          $hasError = ($vb -ne 0) -and -not (($null -ne $etByte) -and ($etByte -eq 0 -or $etByte -eq 1))
          if (-not $hasError) {
            # No-error placeholder: keep the per-section memory_valid/error_type detail
            # for the host LLM, but do not classify it as a memory fault.
            $component = 'unknown'; $decodeStatus = 'memory_no_error_data'
          }
        } else {
          $component = 'unknown'; $decodeStatus = 'section_offset_out_of_bounds'
        }
      }
      # Other GUID-classified components (pcie/processor/firmware/platform) need no
      # section-data read; their $component is already set from the GUID map.

      [void]$sections.Add([ordered]@{
          index                   = $s
          type_guid               = $g
          component               = $component
          processor_error_type    = $petName
          memory_physical_address = $physAddr
          memory_valid            = $memValid
          memory_error_type       = $memErrType
          decode_status           = $decodeStatus
        })
    }

    $recComps = Get-RecordFaultComponents $sections
    $recordComp = Resolve-DominantComponent (Get-ComponentTally @($recComps))

    return [ordered]@{
      time                 = if ($evt.TimeCreated) { (Get-Date $evt.TimeCreated).ToString('o') } else { $null }
      severity             = $sev
      section_count        = $sc
      sections             = @($sections)
      processor_error_type = $procEt
      component            = $recordComp
    }
  } catch { return $null }
}

# Tally a list of component strings into a hashtable {component = count}, skipping 'unknown'.
function Get-ComponentTally([string[]]$components) {
  $t = @{}
  foreach ($c in $components) {
    if ($c -and $c -ne 'unknown') { $t[$c] = ([int]$t[$c]) + 1 }
  }
  return $t
}

# Reduce ONE record's per-section components to its de-duped fault-LOCUS set: drop
# 'unknown'/undecodable sections, then collapse the cache<-processor hierarchy. A CPU
# cache error (Processor-Generic) and a processor machine-check section (XPF_MCA /
# Processor-Specific) in the SAME record are one fault reported at two granularities;
# counting both would read a single cache fault as 'mixed', so the specific 'cache'
# wins. Both collect.ps1 and decode-whea.ps1 build their cross-record tally from this,
# so the rule applies once and consistently.
function Get-RecordFaultComponents($sections) {
  $set = @($sections | ForEach-Object { if ($_.component) { "$($_.component)".Trim().ToLower() } } |
      Where-Object { $_ -and $_ -ne 'unknown' } | Sort-Object -Unique)
  if (($set -contains 'cache') -and ($set -contains 'processor')) {
    $set = @($set | Where-Object { $_ -ne 'processor' })
  }
  return $set
}

# Resolve a {component=count} tally to a single classification. A clearly dominant
# component (>=60% share) wins; otherwise 'mixed'. Empty -> 'unknown'.
function Resolve-DominantComponent([hashtable]$tally) {
  if (-not $tally -or $tally.Count -eq 0) { return 'unknown' }
  if ($tally.Count -eq 1) { return @($tally.Keys)[0] }
  $total = 0; foreach ($v in $tally.Values) { $total += $v }
  $dominant = $null; $max = -1
  foreach ($k in $tally.Keys) { if ($tally[$k] -gt $max) { $max = $tally[$k]; $dominant = $k } }
  if ($total -gt 0 -and ($max / $total) -ge 0.6) { return $dominant }
  return 'mixed'
}
