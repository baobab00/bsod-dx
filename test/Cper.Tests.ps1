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

  It 'omits the physical address when ValidationBits bit1 is clear' {
    $dec = Decode-CperRecord (New-CperEvent (New-MemoryCper 0x12345000 $false 2))
    $dec.component | Should -Be 'memory'
    $dec.sections[0].memory_valid | Should -BeFalse
    $dec.sections[0].memory_physical_address | Should -BeNullOrEmpty
  }

  It 'maps CPER ErrorSeverity codes (2=Corrected, 1=Fatal)' {
    (Decode-CperRecord (New-CperEvent (New-MemoryCper 0x1000 $true 2))).severity | Should -Be 'Corrected'
    (Decode-CperRecord (New-CperEvent (New-MemoryCper 0x1000 $true 1))).severity | Should -Be 'Fatal'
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
