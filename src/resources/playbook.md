# BSOD Troubleshooting Playbook

A reusable guide for when a Windows PC hits a BSOD: which logs to read, in what order, and how to interpret them. Most commands are PowerShell. Some need administrator rights (marked). On a managed corporate PC, route kernel-driver loading and security-setting changes through IT.

---

## 0. First, preserve the evidence (top priority)

A reboot destroys BSOD evidence. Before analyzing, confirm that crash dumps are being kept.

- Disable automatic restart so the stop code stays on screen: System Properties, Advanced, Startup and Recovery, uncheck "Automatically restart". (Registry: `HKLM\SYSTEM\CurrentControlSet\Control\CrashControl`, `AutoReboot=0`.)
- Increase minidump retention: same key, `MinidumpsCount` (the default is small, so frequent crashes overwrite old dumps quickly). The recommended minimum-dump setting is `CrashDumpEnabled=3`.
- Minidump path: `C:\Windows\Minidump\*.dmp`. Full dump: `C:\Windows\MEMORY.DMP`.

Lesson: when crashes are frequent, old dumps disappear fast. Copy dumps to another folder as soon as you notice a problem.

---

## 1. Analysis priority (read in this order)

| Order | What | Why (what it tells you) |
|---|---|---|
| 1 | BugCheck code and parameters (System 1001) | The "name" of the crash. Sets the category and first direction. |
| 2 | WHEA hardware errors (WHEA-Logger) | The decisive evidence separating hardware from software. |
| 3 | Minidump `!analyze -v` (WinDbg) | Faulting module and call stack, to identify the culprit driver. |
| 4 | Boot/shutdown timeline (12/41/6008/1074) | Crash cadence and boot-loop pattern. |
| 5 | What changed (HotFix/driver/update) | The trigger (when it started). |
| 6 | Environment (BIOS/CPU/RAM/VBS/temperature) | Context and hardware validation. |

---

## 2. Extraction commands and interpretation per step

### 1) BugCheck code (first)
- In System log Event ID 1001 (`Microsoft-Windows-WER-SystemErrorReporting`), read the message: `BugCheck: 0x........ (P1, P2, P3, P4)` and the dump path.
- When there are several, look at the code distribution. Whether the code is consistently one kind or a mix of several kinds is what matters.

### 2) WHEA hardware errors (the core of hardware diagnosis)
- `Microsoft-Windows-WHEA-Logger`. When errors accumulate here, the hardware is genuinely producing errors. This is a strong signal (software cannot create this log).
- Kinds: Corrected (warning) and Uncorrectable (error). An Uncorrectable error is near-certain hardware failure.
- Overlay BSOD times with WHEA times. A cluster of WHEA errors just before a crash is causal circumstantial evidence.
- Decode which component is at fault (CPER record: Processor/Memory/PCIe).

> CPER header offsets: SectionCount=0x0A, ErrorSeverity=0x0C, RecordLength=0x14, section descriptors start at 0x80 (72-byte stride, SectionType GUID at +0x10). Processor Generic section ErrorType byte (section data +0x0A): 0=Unknown, 1=Cache, 2=TLB, 3=Bus, 4=Micro-arch. In the Memory section, ValidationBits(u64) is at +0x00, ErrorStatus(u64) at +0x08, and PhysicalAddress(u64) at +0x10 — the physical address is valid only when ValidationBits bit 1 is set.

### 3) Minidump analysis (identify the culprit module with WinDbg)
- Install WinDbg: "WinDbg" from the Microsoft Store, or the Debugging Tools in the Windows SDK. (On a corporate PC, get IT approval.)
- `!analyze -v` for automatic analysis. Read `MODULE_NAME`, `IMAGE_NAME`, `FAILURE_BUCKET_ID`, and the call stack.
- For WHEA-class crashes, use `!errrec <address>` and `!whea`.
- Key reading: when a third-party `.sys` (driver) appears repeatedly in the call stack / IMAGE_NAME, that driver is the culprit. When only `ntoskrnl.exe` / hardware abstraction shows up, suspect hardware (judge together with step 2).

### 4) Boot/shutdown timeline (pattern)
- BugCheck (1001), Kernel-Power 41 (unexpected), 6008 (unexpected shutdown), 1074 (clean restart/shutdown), boot 12.
- 1074 (user) means a clean shutdown; 41 + 6008 alone means a crash. Boots repeating at short intervals indicate a boot loop.

### 5) What changed (trigger)
- Recent HotFixes (`Get-HotFix`), OS install date, drivers from the last 60 days (`Win32_PnPSignedDriver`). Check whether the crash onset overlaps with any of these.
- Driver integrity / HVCI blocks: `Microsoft-Windows-CodeIntegrity/Operational`. 3033/3077 = driver blocked (signature/HVCI incompatible), 3082/3084 = WHQL/HVCI enforcement.

### 6) Environment / hardware context
- Board/BIOS/CPU/RAM (`Win32_BaseBoard`/`Win32_BIOS`/`Win32_Processor`/`Win32_PhysicalMemory`), VBS/HVCI (`Win32_DeviceGuard`), HypervisorPresent.
- Temperature/voltage/fan: BIOS screen or a sensor tool (needs admin and a kernel driver; route through IT on a corporate PC). Overheating and abnormal voltage are common causes of hardware instability.
- Memory test: MemTest86 (bootable USB) or Windows Memory Diagnostic (`mdsched.exe`).
- Storage SMART: `Get-PhysicalDisk | Get-StorageReliabilityCounter` (admin).

---

## 3. Hardware vs software decision logic

```
Are errors accumulating in WHEA-Logger?
 ├─ Yes (especially Uncorrectable, or a large number of Corrected)  => strong hardware suspicion
 │     => decode CPER to localize the component (cache/memory/PCIe), then check heat/voltage/memory/CPU
 └─ No
       └─ Does a specific third-party .sys repeat in the !analyze -v stack?
             ├─ Yes  => that driver is the culprit => update/roll back/remove
             └─ No (only ntoskrnl etc.)
                   └─ Is the BugCheck code a mix of several kinds?
                         ├─ Yes  => hardware (RAM/CPU/PSU/heat) more likely
                         └─ No (consistently one code) => trace that code's specific cause
```

### Quick BugCheck reading (common ones)
| Code | Name | Frequently associated cause |
|---|---|---|
| 0x124 | WHEA_UNCORRECTABLE_ERROR | Hardware (CPU/memory/heat/overclock). Always check WHEA. |
| 0x9C | MACHINE_CHECK_EXCEPTION | CPU/hardware |
| 0x101 | CLOCK_WATCHDOG_TIMEOUT | CPU/power/C-state/overclock |
| 0x133 | DPC_WATCHDOG_VIOLATION | Driver (especially storage)/firmware |
| 0x1E | KMODE_EXCEPTION_NOT_HANDLED | Driver, or memory/hardware |
| 0x0A / 0xD1 | IRQL_NOT_LESS_OR_EQUAL / DRIVER_... | Driver or RAM |
| 0x50 | PAGE_FAULT_IN_NONPAGED_AREA | RAM/driver |
| 0xBE | ATTEMPTED_WRITE_TO_READONLY_MEMORY | Memory corruption / bit-flip suspicion |
| 0x20001 | HYPERVISOR_ERROR | Fatal hypervisor error. The code alone does not narrow the cause; read it together with WHEA and hardware. |
| 0xEF | CRITICAL_PROCESS_DIED | System file/driver |

> Principle: a mix of several codes points to hardware; the same code with the same driver points to that driver. When WHEA is present, prioritize hardware.

---

## 4. Safety and handoff cautions (when sharing externally)

- `.evtx`, `.dmp`, and `msinfo32` output contain internal information (PC name, account, paths). Review for sensitive data before any public disclosure (such as GitHub). On a corporate PC, share only through an IT channel.
- Disabling security features (HVCI/VBS/Secure Boot) is not recommended. It only masks the symptom and risks corrupting integrity data. If unavoidable, route through IT.

---

## 5. One-page summary

1. Preserve evidence (disable auto-restart, keep dumps, copy immediately).
2. BugCheck code (System 1001) for the category.
3. WHEA (present means hardware; decode CPER to localize the component).
4. Dump `!analyze -v` for the culprit module/driver.
5. Timeline (41/6008/1074/12) for the pattern and boot loops.
6. Changes (HotFix/driver) for the trigger.
7. Environment/hardware (BIOS/RAM/temperature/memory test).
8. Verdict: a mix of codes or WHEA means hardware; the same code with the same .sys means that driver.
