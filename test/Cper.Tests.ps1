# Pester tests for the shared CPER decoder (src/ps/Cper.ps1).
# Builds synthetic CPER byte records (golden fixtures) and asserts the decode —
# the binary parsing is the project's differentiator and must be contract-locked.
# Run:  Invoke-Pester -Path test
#requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
  . (Join-Path $PSScriptRoot '..\src\ps\Cper.ps1')
  Initialize-CperGuidMap

  $script:MEM_GUID = 'a5bc1114-6f64-4ede-b863-3e83ed7c83b1'
  $script:PROC_GENERIC_GUID = '9876ccad-47b4-4bdb-b65e-16f193c4f3db'
  $script:PCIE_GUID = 'd995e954-bbc1-430f-ad91-b44dcb3c6f35'
  $script:XPF_MCA_GUID = '8a1e1d01-42f9-4557-9c33-565e5cc3f7e8'

  function New-CperEvent([byte[]]$bytes, [datetime]$time = ([datetime]'2026-06-15T10:00:00')) {
    $hex = ($bytes | ForEach-Object { $_.ToString('x2') }) -join ''
    $evt = [pscustomobject]@{ TimeCreated = $time }
    $evt | Add-Member -MemberType ScriptMethod -Name ToXml -Value (
      [scriptblock]::Create("'<Event><EventData><Data Name=`"RawData`">$hex</Data></EventData></Event>'"))
    return $evt
  }

  # One-section CPER. Section data starts at 0xC8 (header 0x80 + one 72-byte descriptor).
  function New-OneSectionCper([string]$guid, [int]$sevCode, [scriptblock]$fillData) {
    $b = New-Object byte[] 0xE0
    [BitConverter]::GetBytes([uint16]1).CopyTo($b, 0x0A)        # SectionCount
    [BitConverter]::GetBytes([uint32]$sevCode).CopyTo($b, 0x0C) # ErrorSeverity
    [BitConverter]::GetBytes([uint32]0xC8).CopyTo($b, 0x80)     # SectionOffset
    ([Guid]$guid).ToByteArray().CopyTo($b, 0x90)               # SectionType GUID @0x80+0x10
    if ($fillData) { & $fillData $b 0xC8 }
    return , $b
  }

  function New-MemoryCper([uint64]$phys, [bool]$valid, [int]$sevCode = 2) {
    New-OneSectionCper $script:MEM_GUID $sevCode {
      param($b, $off)
      $vb = if ($valid) { [uint64]0x2 } else { [uint64]0x0 }   # bit1 = PhysicalAddress valid
      [BitConverter]::GetBytes($vb).CopyTo($b, $off + 0x00)
      [BitConverter]::GetBytes([uint64]0xCAFEF00DBAAD).CopyTo($b, $off + 0x08) # ErrorStatus (trap: must NOT be read)
      [BitConverter]::GetBytes($phys).CopyTo($b, $off + 0x10)  # PhysicalAddress
    }
  }

  function New-ProcGenericCper([int]$petByte, [int]$sevCode = 2) {
    New-OneSectionCper $script:PROC_GENERIC_GUID $sevCode {
      param($b, $off)
      $b[$off + 0x0A] = [byte]$petByte
    }.GetNewClosure()
  }

  # One-section CPER with an explicit (possibly invalid) SectionOffset.
  function New-OneSectionCperAt([string]$guid, [int]$sevCode, [uint32]$offset) {
    $b = New-Object byte[] 0xE0
    [BitConverter]::GetBytes([uint16]1).CopyTo($b, 0x0A)
    [BitConverter]::GetBytes([uint32]$sevCode).CopyTo($b, 0x0C)
    [BitConverter]::GetBytes([uint32]$offset).CopyTo($b, 0x80)
    ([Guid]$guid).ToByteArray().CopyTo($b, 0x90)
    return , $b
  }

  # Two-section CPER: memory @ data, PCIe @ data+0x30. Descriptors at 0x80, 0xC8;
  # data table starts at 0x80 + 2*72 = 0x110.
  function New-TwoSectionCper {
    $b = New-Object byte[] 0x180
    [BitConverter]::GetBytes([uint16]2).CopyTo($b, 0x0A)        # SectionCount = 2
    [BitConverter]::GetBytes([uint32]2).CopyTo($b, 0x0C)        # ErrorSeverity = Corrected
    $dataStart = 0x80 + 2 * 72                                  # 0x110
    [BitConverter]::GetBytes([uint32]$dataStart).CopyTo($b, 0x80)
    ([Guid]$script:MEM_GUID).ToByteArray().CopyTo($b, 0x80 + 0x10)
    $d1 = 0x80 + 72
    [BitConverter]::GetBytes([uint32]($dataStart + 0x30)).CopyTo($b, $d1)
    ([Guid]$script:PCIE_GUID).ToByteArray().CopyTo($b, $d1 + 0x10)
    [BitConverter]::GetBytes([uint64]0x2).CopyTo($b, $dataStart + 0x00)        # ValidationBits bit1
    [BitConverter]::GetBytes([uint64]0xABCD000).CopyTo($b, $dataStart + 0x10)  # PhysicalAddress
    return , $b
  }

  # Flexible memory section: arbitrary ValidationBits + ErrorType byte (@+0x48) so a
  # real error WITHOUT a physical address (bit1 clear) can be exercised. Buffer 0x140
  # so section+0x48 is in bounds.
  function New-MemoryCperVB([uint64]$vb, [uint64]$phys = 0, [int]$errType = 0, [int]$sevCode = 2) {
    $b = New-Object byte[] 0x140
    [BitConverter]::GetBytes([uint16]1).CopyTo($b, 0x0A)
    [BitConverter]::GetBytes([uint32]$sevCode).CopyTo($b, 0x0C)
    [BitConverter]::GetBytes([uint32]0xC8).CopyTo($b, 0x80)
    ([Guid]$script:MEM_GUID).ToByteArray().CopyTo($b, 0x90)
    [BitConverter]::GetBytes($vb).CopyTo($b, 0xC8)
    [BitConverter]::GetBytes([uint64]0xCAFEF00DBAAD).CopyTo($b, 0xC8 + 0x08)   # ErrorStatus trap (must NOT be read)
    [BitConverter]::GetBytes($phys).CopyTo($b, 0xC8 + 0x10)
    $b[0xC8 + 0x48] = [byte]$errType
    return , $b
  }

  # Two sections in one record: Processor-Generic 'Cache error' + XPF_MCA (processor),
  # to exercise the cache<-processor hierarchy collapse (must read as 'cache', not 'mixed').
  function New-CacheProcCper {
    $b = New-Object byte[] 0x180
    [BitConverter]::GetBytes([uint16]2).CopyTo($b, 0x0A)
    [BitConverter]::GetBytes([uint32]2).CopyTo($b, 0x0C)
    $dataStart = 0x80 + 2 * 72
    [BitConverter]::GetBytes([uint32]$dataStart).CopyTo($b, 0x80)
    ([Guid]$script:PROC_GENERIC_GUID).ToByteArray().CopyTo($b, 0x80 + 0x10)
    $b[$dataStart + 0x0A] = [byte]1   # Cache error
    $d1 = 0x80 + 72
    [BitConverter]::GetBytes([uint32]($dataStart + 0x40)).CopyTo($b, $d1)
    ([Guid]$script:XPF_MCA_GUID).ToByteArray().CopyTo($b, $d1 + 0x10)
    return , $b
  }
}

Describe 'Decode-CperRecord memory section' {
  It 'reads PhysicalAddress from section+0x10 (NOT ErrorStatus at +0x08)' {
    $dec = Decode-CperRecord (New-CperEvent (New-MemoryCper 0x12345000 $true 2))
    $dec.component | Should -Be 'memory'
    $dec.sections[0].component | Should -Be 'memory'
    $dec.sections[0].memory_valid | Should -BeTrue
    $dec.sections[0].memory_physical_address | Should -Be '0x12345000'
    $dec.sections[0].memory_physical_address | Should -Not -Be '0xCAFEF00DBAAD'
  }

  It 'does NOT count an all-zero-ValidationBits memory section (placeholder, not a fault) (#7)' {
    # ValidationBits=0 -> no error data. Keep the per-section detail but classify unknown
    # so a placeholder cannot inflate component_distribution to memory/mixed.
    $dec = Decode-CperRecord (New-CperEvent (New-MemoryCper 0x12345000 $false 2))
    $dec.sections[0].component | Should -Be 'unknown'
    $dec.sections[0].decode_status | Should -Be 'memory_no_error_data'
    $dec.sections[0].memory_valid | Should -BeFalse
    $dec.sections[0].memory_physical_address | Should -BeNullOrEmpty
    $dec.component | Should -Be 'unknown'
  }

  It 'maps CPER ErrorSeverity codes (2=Corrected, 1=Fatal)' {
    (Decode-CperRecord (New-CperEvent (New-MemoryCper 0x1000 $true 2))).severity | Should -Be 'Corrected'
    (Decode-CperRecord (New-CperEvent (New-MemoryCper 0x1000 $true 1))).severity | Should -Be 'Fatal'
  }
}

Describe 'Decode-CperRecord memory validity + error type (#7)' {
  It 'still counts a real memory error that lacks a physical address (no over-narrowing)' {
    # ValidationBits bit14 (ErrorType valid) set, bit1 (address) clear; multi-bit ECC.
    $dec = Decode-CperRecord (New-CperEvent (New-MemoryCperVB ([uint64]0x4000) 0 3 2))
    $dec.component | Should -Be 'memory'
    $dec.sections[0].component | Should -Be 'memory'
    $dec.sections[0].memory_valid | Should -BeFalse
    $dec.sections[0].memory_physical_address | Should -BeNullOrEmpty
    $dec.sections[0].memory_error_type | Should -Be 'Multi-bit ECC'
  }

  It 'does NOT count a memory section whose ErrorType is explicitly No-error' {
    $dec = Decode-CperRecord (New-CperEvent (New-MemoryCperVB ([uint64]0x4000) 0 1 2))
    $dec.sections[0].component | Should -Be 'unknown'
    $dec.sections[0].decode_status | Should -Be 'memory_no_error_data'
    $dec.component | Should -Be 'unknown'
  }

  It 'decodes ErrorType + physical address for a valid single-bit ECC error' {
    # bit1 (address) + bit14 (ErrorType) set.
    $dec = Decode-CperRecord (New-CperEvent (New-MemoryCperVB ([uint64]0x4002) ([uint64]0xABCD000) 2 2))
    $dec.component | Should -Be 'memory'
    $dec.sections[0].memory_valid | Should -BeTrue
    $dec.sections[0].memory_physical_address | Should -Be '0xABCD000'
    $dec.sections[0].memory_error_type | Should -Be 'Single-bit ECC'
  }
}

Describe 'Decode-CperRecord component hierarchy (cache <- processor)' {
  It 'collapses a cache error reported with its processor MCA section to cache (not mixed)' {
    $dec = Decode-CperRecord (New-CperEvent (New-CacheProcCper))
    $dec.section_count | Should -Be 2
    $dec.sections[0].component | Should -Be 'cache'
    $dec.sections[1].component | Should -Be 'processor'
    $dec.component | Should -Be 'cache'
  }
}

Describe 'Get-RecordFaultComponents' {
  It 'drops unknown and collapses cache+processor to cache' {
    $r = @(Get-RecordFaultComponents @(
        [ordered]@{ component = 'unknown' },
        [ordered]@{ component = 'cache' },
        [ordered]@{ component = 'processor' }))
    $r.Count | Should -Be 1
    $r[0] | Should -Be 'cache'
  }
  It 'keeps genuinely distinct components (cache + pcie)' {
    $r = @(Get-RecordFaultComponents @([ordered]@{ component = 'cache' }, [ordered]@{ component = 'pcie' }))
    $r.Count | Should -Be 2
    $r | Should -Contain 'cache'
    $r | Should -Contain 'pcie'
  }
}

Describe 'Decode-CperRecord processor-generic section' {
  It 'classifies a cache error (PET byte = 1) as cache' {
    $dec = Decode-CperRecord (New-CperEvent (New-ProcGenericCper 1 2))
    $dec.component | Should -Be 'cache'
    $dec.processor_error_type | Should -Be 'Cache error'
  }

  It 'classifies a bus error (PET byte = 3) as processor' {
    $dec = Decode-CperRecord (New-CperEvent (New-ProcGenericCper 3 2))
    $dec.component | Should -Be 'processor'
    $dec.processor_error_type | Should -Be 'Bus error'
  }
}

Describe 'Decode-CperRecord robustness' {
  It 'returns $null for a record shorter than the 0x80 header' {
    $short = New-Object byte[] 0x40
    Decode-CperRecord (New-CperEvent $short) | Should -BeNullOrEmpty
  }

  It 'decodes best-effort from odd-length (truncated) RawData instead of dropping the record' {
    $bytes = New-MemoryCper 0x12345000 $true 2
    $hex = (($bytes | ForEach-Object { $_.ToString('x2') }) -join '') + 'a'  # trailing half-byte
    $evt = [pscustomobject]@{ TimeCreated = [datetime]'2026-06-15T10:00:00' }
    $evt | Add-Member -MemberType ScriptMethod -Name ToXml -Value (
      [scriptblock]::Create("'<Event><EventData><Data Name=`"RawData`">$hex</Data></EventData></Event>'"))
    $dec = Decode-CperRecord $evt
    $dec | Should -Not -BeNullOrEmpty
    $dec.component | Should -Be 'memory'
  }

  It 'decodes a multi-section record and reports section_count' {
    $dec = Decode-CperRecord (New-CperEvent (New-TwoSectionCper))
    $dec.section_count | Should -Be 2
    @($dec.sections).Count | Should -Be 2
    $dec.sections[0].component | Should -Be 'memory'
    $dec.sections[1].component | Should -Be 'pcie'
  }
}

Describe 'Decode-CperRecord SectionOffset bounds (anti-fabrication)' {
  It 'does NOT fabricate a physical address when a memory SectionOffset points into the header (offset 0)' {
    $dec = Decode-CperRecord (New-CperEvent (New-OneSectionCperAt $script:MEM_GUID 2 0))
    $dec.sections[0].component | Should -Be 'unknown'
    $dec.sections[0].memory_physical_address | Should -BeNullOrEmpty
    $dec.sections[0].memory_valid | Should -BeNullOrEmpty
    $dec.sections[0].decode_status | Should -Be 'section_offset_out_of_bounds'
    $dec.component | Should -Be 'unknown'
  }

  It 'does NOT default an undecodable processor-generic section to cache' {
    $dec = Decode-CperRecord (New-CperEvent (New-OneSectionCperAt $script:PROC_GENERIC_GUID 2 0))
    $dec.sections[0].component | Should -Be 'unknown'
    $dec.sections[0].component | Should -Not -Be 'cache'
    $dec.component | Should -Be 'unknown'
  }
}

Describe 'Decode-CperRecord fuzz (adversarial / random RawData)' {
  It 'never throws and never fabricates a component/address across random + malformed buffers' {
    Get-Random -SetSeed 20260618 | Out-Null  # deterministic, reproducible
    $valid = @('cache', 'memory', 'pcie', 'processor', 'firmware', 'platform', 'mixed', 'unknown')
    for ($i = 0; $i -lt 400; $i++) {
      $size = Get-Random -Minimum 0 -Maximum 420
      $bytes = New-Object byte[] $size
      for ($j = 0; $j -lt $size; $j++) { $bytes[$j] = [byte](Get-Random -Minimum 0 -Maximum 256) }
      # Half the larger buffers get a VALID section GUID at a RANDOM (often out-of-bounds)
      # SectionOffset, to hammer the anti-fabrication path with a real component type.
      if ($size -ge 0xA0 -and ($i % 2 -eq 0)) {
        [BitConverter]::GetBytes([uint16](Get-Random -Minimum 1 -Maximum 4)).CopyTo($bytes, 0x0A)
        $g = if ($i % 4 -eq 0) { $script:MEM_GUID } else { $script:PROC_GENERIC_GUID }
        ([Guid]$g).ToByteArray().CopyTo($bytes, 0x90)
        [BitConverter]::GetBytes([uint32](Get-Random -Minimum 0 -Maximum 500)).CopyTo($bytes, 0x80)
      }
      $caught = $false; $dec = $null
      try { $dec = Decode-CperRecord (New-CperEvent $bytes) } catch { $caught = $true }
      $caught | Should -BeFalse -Because "Decode-CperRecord must never throw (size=$size, i=$i)"
      if ($null -ne $dec) {
        $dec.component | Should -BeIn $valid
        foreach ($sec in @($dec.sections)) {
          $sec.component | Should -BeIn $valid
          if ($sec.decode_status -eq 'section_offset_out_of_bounds') {
            $sec.component | Should -Be 'unknown'
            $sec.memory_physical_address | Should -BeNullOrEmpty
          }
          # A physical address is only ever emitted when ValidationBits marked it valid.
          if ($sec.memory_physical_address) { $sec.memory_valid | Should -BeTrue }
        }
      }
    }
  }

  It 'never fabricates a memory physical address for any SectionOffset on a zeroed-data record' {
    foreach ($off in 0, 0x10, 0x40, 0x80, 0xC0, 0xC8, 0xD0, 0xFF, 0x1000) {
      $dec = Decode-CperRecord (New-CperEvent (New-OneSectionCperAt $script:MEM_GUID 2 ([uint32]$off)))
      $dec.sections[0].memory_physical_address | Should -BeNullOrEmpty -Because "offset $off must not yield an address from zeroed/OOB data"
    }
  }
}

Describe 'Get-CperSeverityCode' {
  It 'extracts the severity code cheaply from the header' {
    Get-CperSeverityCode (New-CperEvent (New-MemoryCper 0x1000 $true 1)) | Should -Be 1
    Get-CperSeverityCode (New-CperEvent (New-MemoryCper 0x1000 $true 2)) | Should -Be 2
  }
}

Describe 'GUID map is driven by the shipped resource table' {
  It 'resolves component GUIDs beyond the 5 hard-coded fallbacks (e.g. PCIe, firmware)' {
    Get-CperComponentForGuid $script:PCIE_GUID | Should -Be 'pcie'
    # Firmware GUID lives only in whea-section-guids.json, not the embedded fallback.
    Get-CperComponentForGuid '81212a96-09ed-4996-9471-8d729c8e69ed' | Should -Be 'firmware'
    # WHEA_XPF_MCA (IA32/x64 Machine Check) -> processor.
    Get-CperComponentForGuid $script:XPF_MCA_GUID | Should -Be 'processor'
  }
  It 'returns unknown for an unmapped GUID' {
    Get-CperComponentForGuid '00000000-0000-0000-0000-000000000000' | Should -Be 'unknown'
  }
}

Describe 'Resolve-DominantComponent' {
  It 'returns the sole component' {
    Resolve-DominantComponent @{ cache = 10 } | Should -Be 'cache'
  }
  It 'returns the dominant component at >=60% share' {
    Resolve-DominantComponent @{ cache = 10; memory = 1 } | Should -Be 'cache'
  }
  It 'returns mixed when no component dominates' {
    Resolve-DominantComponent @{ cache = 5; memory = 5 } | Should -Be 'mixed'
  }
  It 'returns unknown for an empty tally' {
    Resolve-DominantComponent @{} | Should -Be 'unknown'
  }
}
