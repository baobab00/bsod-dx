// Central contract: tool input schemas (zod) + normalized output types.
// Everything downstream (tools, signals, PowerShell JSON shapes) agrees here.
import { z } from "zod";

export const SCHEMA_VERSION = "1";

/**
 * Schema migration extension point. The TS layer owns `schema_version`, and
 * normalizeRaw() in collectCrashEvidence defensively fills missing/renamed
 * sections — which is the de-facto forward-compat path today. If a future
 * collector ever emits an older structural shape, register an explicit
 * "<from>-><to>" transform here so cached `.mcpb` collectors upgrade cleanly.
 */
export const SCHEMA_MIGRATIONS: Record<
  string,
  (raw: Record<string, unknown>) => Record<string, unknown>
> = {};

// ---------------------------------------------------------------------------
// Tool input schemas (ZodRawShape — passed straight to server.registerTool)
// ---------------------------------------------------------------------------

export const collectCrashEvidenceInput = {
  time_window_days: z
    .number()
    .int()
    .min(1)
    .max(365)
    .default(30)
    .describe("How many days back to scan event logs (1-365). Default 30."),
  include_admin_collectors: z
    .boolean()
    .default(false)
    .describe(
      "Attempt collectors that need elevation (e.g. SMART). Default false; " +
        "missing privileges cause a graceful skip, never an error.",
    ),
};

// Shared optional redaction flag for the detail tools. Off by default because
// in-session analysis needs the raw identifiers; turn on to share the output.
const redactFlag = z
  .boolean()
  .default(false)
  .describe(
    "Mask PII (user paths, PC name, account, domain, IP/email/MAC) in the output " +
      "for safe sharing. Diagnostic identifiers (driver/device names, GUIDs, " +
      "addresses) are kept. Default false.",
  );

export const decodeWheaInput = {
  max_records: z
    .number()
    .int()
    .min(1)
    .max(200)
    .default(20)
    .describe("Maximum number of WHEA CPER records to decode. Default 20."),
  redact: redactFlag,
  time_window_days: z
    .number()
    .int()
    .min(0)
    .max(365)
    .default(30)
    .describe(
      "Scan WHEA records from the last N days (matches collect_crash_evidence so " +
        "the two agree). 0 = all history. Default 30.",
    ),
};

export const analyzeMinidumpInput = {
  dump_path: z
    .string()
    .max(4096)
    .optional()
    .describe(
      "Absolute path to a .dmp file. If omitted, the newest minidump in " +
        "C:\\Windows\\Minidump is analyzed.",
    ),
  all: z
    .boolean()
    .default(false)
    .describe(
      "Analyze ALL recent minidumps (up to a cap) and report the recurring " +
        "culprit module/bugcheck across them — the real driver signal — instead " +
        "of a single dump. Ignores dump_path. Default false.",
    ),
  redact: redactFlag,
};

export const buildSupportBundleInput = {
  purpose: z
    .enum(["support", "calibration"])
    .default("support")
    .describe(
      "What the output is for. 'support' (default): a redacted .zip of crash " +
        "artifacts for IT/support. 'calibration': a tiny, PII-safe JSON 'calibration " +
        "case' (a whitelist projection of signals only — no raw artifacts, no .zip) the " +
        "user can OPTIONALLY contribute to improve bsod-dx's thresholds, by pasting it " +
        "into the project's calibration-case GitHub issue form. In calibration mode " +
        "redact and include_memory_dump are ignored — the output is a fixed whitelist " +
        "of safe fields, not a redacted copy of everything.",
    ),
  redact: z
    .boolean()
    .default(true)
    .describe(
      "Mask PII (PC name, account, domain, IP, email, MAC, user paths) in the " +
        "text summary and emit a redaction report. Note: machine serials/UUIDs " +
        "are NOT in the text summary but DO appear in binary artifacts (msinfo " +
        ".nfo, .evtx, .dmp) which cannot be masked — see the bundle's leak " +
        "manifest. Default true.",
    ),
  include_memory_dump: z
    .boolean()
    .default(false)
    .describe(
      "Include the full C:\\Windows\\MEMORY.DMP (large; may contain sensitive " +
        "memory contents). Default false.",
    ),
  dry_run: z
    .boolean()
    .default(true)
    .describe(
      "Default true: return a PLAN (what would be bundled + per-type leak " +
        "profile + redaction summary) WITHOUT writing or zipping anything. Call " +
        "again with dry_run=false to actually build the .zip.",
    ),
};

export const validateReportInput = {
  classification: z
    .enum(["hardware", "driver", "firmware", "os", "inconclusive"])
    .describe(
      "The root-cause classification your draft report is about to state. The server " +
        "checks it against the code-derived indicators (a 'hardware'/'driver' verdict " +
        "needs at least a medium matching indicator).",
    ),
  confidence: z
    .enum(["high", "medium", "low"])
    .describe(
      "The confidence your draft report is about to state. The server compares it to " +
        "the code-derived ceiling and clamps it down if it is higher (it may go lower).",
    ),
  component: z
    .string()
    .max(120)
    .optional()
    .describe("Optional component hint your report names (e.g. 'dram', 'cpu-cache', 'driver:nvlddmkm.sys'). Echoed back."),
  time_window_days: z
    .number()
    .int()
    .min(0)
    .max(365)
    .default(30)
    .describe("Re-collect over this window to re-derive the signals; match the window your analysis used. 0 = all. Default 30."),
  include_admin_collectors: z
    .boolean()
    .default(false)
    .describe("Attempt elevation-only collectors when re-deriving (matches collect_crash_evidence). Default false."),
};

export const drillDownStreams = [
  "bugchecks",
  "whea",
  "timeline",
  "drivers",
  "hotfixes",
  "codeintegrity",
] as const;

export const drillDownInput = {
  stream: z
    .enum(drillDownStreams)
    .describe("Which evidence stream to page through raw records for."),
  filter: z
    .string()
    .max(256)
    .optional()
    .describe("Case-insensitive substring filter applied to each record."),
  limit: z
    .number()
    .int()
    .min(1)
    .max(500)
    .default(50)
    .describe("Max records to return. Default 50."),
  offset: z
    .number()
    .int()
    .min(0)
    .default(0)
    .describe("Records to skip from the start (for paging). Default 0."),
  redact: redactFlag,
  time_window_days: z
    .number()
    .int()
    .min(0)
    .max(365)
    .default(30)
    .describe(
      "Scan the time-based streams (bugchecks/whea/timeline/codeintegrity) from " +
        "the last N days, matching collect_crash_evidence so the two agree. " +
        "0 = all history. Inventory streams (drivers/hotfixes) are not " +
        "time-windowed. Default 30.",
    ),
};

export type DrillDownStream = (typeof drillDownStreams)[number];

// ---------------------------------------------------------------------------
// Normalized collection output
// ---------------------------------------------------------------------------

export interface RamModule {
  manufacturer: string | null;
  part: string | null;
  gb: number | null;
  speed: number | null;
  configured: number | null;
  slot: string | null;
  ecc: boolean | null;
}

export interface SystemEnv {
  pc_name: string | null;
  board: string | null;
  bios_version: string | null;
  bios_date: string | null;
  cpu: string | null;
  cpu_cores: number | null;
  cpu_threads: number | null;
  microcode_current: string | null;
  microcode_bios: string | null;
  ram_total_gb: number | null;
  ram_modules: RamModule[];
  os_caption: string | null;
  os_display_version: string | null;
  os_build: string | null;
  os_install_date: string | null;
  vbs_status: number | string | null;
  hvci_running: number | string | null;
  hypervisor_present: boolean | null;
}

export interface BugcheckByCode {
  code: string;
  name: string;
  count: number;
  first: string | null;
  last: string | null;
}

export interface BugcheckEvent {
  time: string;
  code: string;
  name: string;
  params: string[];
  dump_file: string | null;
}

export interface Bugchecks {
  total: number;
  by_code: BugcheckByCode[];
  events: BugcheckEvent[];
}

export interface WheaByDay {
  date: string;
  count: number;
}

export interface WheaDecodedSection {
  index: number;
  type_guid: string;
  component: string;
  processor_error_type?: string | null;
  memory_physical_address?: string | null;
  memory_valid?: boolean;
  /** WHEA_MEMERRTYPE (e.g. "Single-bit ECC", "Multi-bit ECC") when the memory
   *  section's ErrorType is valid; null otherwise. */
  memory_error_type?: string | null;
  /** Set when a section could not be decoded (e.g. SectionOffset out of bounds) or
   *  carries no error data (memory_no_error_data). */
  decode_status?: string | null;
}

export interface WheaDecodedRecord {
  time: string;
  severity: string;
  section_count: number;
  sections: WheaDecodedSection[];
  processor_error_type: string | null;
  component: string;
}

export type ComponentClass =
  | "cache"
  | "memory"
  | "pcie"
  | "processor"
  | "firmware"
  | "platform"
  | "mixed"
  | "unknown";

export interface Whea {
  total: number;
  provider: string | null;
  event_id: number | null;
  level: string | null;
  by_day: WheaByDay[];
  decoded_sample: WheaDecodedRecord[];
  component_classification: ComponentClass;
  /** {component: count} over the full classified population (anti-sampling-bias). */
  component_distribution?: Record<string, number>;
  /** how many records were actually decoded for classification. */
  classified_records?: number;
  /** true when total exceeded the classify cap and classification used a recent sample. */
  classification_sampled?: boolean;
  /** true when raw WHEA timestamps for BSOD-correlation were capped (correlation may be partial). */
  correlation_times_sampled?: boolean;
  /** severity tallies across all in-window records (deterministic, code-counted). */
  severity_summary?: WheaSeveritySummary;
}

export interface WheaSeveritySummary {
  corrected: number;
  fatal: number;
  recoverable: number;
  info: number;
  other: number;
}

/** Summary-first per-stream view: counts + bounds. Raw timestamps via drill_down. */
export interface TimeStreamSummary {
  count: number;
  first: string | null;
  last: string | null;
}

export interface Timeline {
  boots: TimeStreamSummary;
  crashes: TimeStreamSummary;
  clean_shutdowns: TimeStreamSummary;
  dirty_shutdowns: TimeStreamSummary;
  boot_loop_detected: boolean;
}

export interface HotfixChange {
  id: string;
  installed_on: string | null;
}

export interface DriverChange {
  device: string | null;
  version: string | null;
  date: string | null;
}

export interface Changes {
  recent_hotfixes: HotfixChange[];
  recent_drivers: DriverChange[];
  os_install_date: string | null;
}

export interface CodeIntegrityEvent {
  id: number;
  count: number;
  sample_first_line: string | null;
}

export interface Integrity {
  codeintegrity_events_by_id: CodeIntegrityEvent[];
  /** Distinct leaf filenames blocked / would-be-blocked by CodeIntegrity (events 3033/3077). */
  blocked_images?: string[];
}

/** GPU Timeout Detection & Recovery (Display events 4101 recovered / 4102 not recovered). */
export interface GpuTdrSummary {
  total: number;
  recovered: number;
  not_recovered: number;
  first: string | null;
  last: string | null;
  drivers: string[];
}

export interface LiveKernelReport {
  category: string | null;
  file: string | null;
  time: string | null;
}

/** Non-fatal kernel recoveries the system survived WITHOUT a BSOD (a fatal bugcheck misses these). */
export interface LiveRecovery {
  gpu_tdr: GpuTdrSummary;
  live_kernel_reports: LiveKernelReport[];
}

export interface MemoryDiagnostics {
  ran: boolean;
  last_result: "passed" | "errors" | "unknown";
  last_time: string | null;
  passed: number;
  errors: number;
}

export interface StorageDisk {
  device: string | null;
  media_type: string | null;
  health: string | null;
  operational: string | null;
  /** SSD wear % (admin-only via StorageReliabilityCounter). */
  wear_pct: number | null;
  temperature_c: number | null;
  power_on_hours: number | null;
  read_errors_uncorrected: number | null;
  write_errors_uncorrected: number | null;
}

export interface Storage {
  disks: StorageDisk[];
  /** true when admin-only SMART/reliability counters were actually read. */
  reliability_counters_available: boolean;
}

export type Indicator = "high" | "medium" | "low";
export type Correlation = "strong" | "weak" | "none";

/**
 * A driver suspected from NO-ADMIN evidence (so the host can name a culprit even when
 * the minidump — and thus the faulting module — is admin-only). Aggregated facts, not a
 * verdict: `sources` lists which signals named it; >1 source is corroboration.
 */
export interface SuspectDriver {
  name: string;
  sources: string[];
  detail?: string;
}

export interface DerivedSignals {
  distinct_bugcheck_codes: number;
  whea_present: boolean;
  whea_bsod_time_correlation: Correlation;
  hardware_indicator: Indicator;
  driver_indicator: Indicator;
  /**
   * Server-computed confidence in the overall hardware/driver verdict. This is an
   * ADVISORY ceiling: the bsod-triage prompt instructs the host LLM not to report
   * a higher confidence (it may go lower) and to echo this value so any overstep is
   * visible. A stdio collect-only server cannot see the host's report, so it cannot
   * mechanically enforce the ceiling — treat it as a strong instruction, not a hard
   * guarantee. (A future validate_report tool could make it enforceable.)
   */
  confidence: Indicator;
  /** The exact counted facts each indicator point was derived from (auditable). */
  evidence_basis: string[];
  notes: string[];
  /** Reasons to read the signals cautiously (partial collection, thin evidence, sampling). */
  caveats: string[];
  /**
   * Drivers suspected from no-admin evidence (GPU TDR, CodeIntegrity blocks, a recent
   * driver change that precedes the crashes), cross-referenced and deduped. Lets the host
   * name a likely driver culprit without the admin-only minidump. Aggregated facts.
   */
  suspect_drivers: SuspectDriver[];
  /**
   * Short, code-generated plain-text verdict summary (leaning, confidence+ceiling,
   * indicators, top facts, first caveat). A human-first scaffold the host can lead the
   * report with — derived deterministically, never exceeding the other fields.
   */
  card: string;
}

export interface SkippedCollector {
  collector: string;
  reason: string;
}

export interface CollectionMeta {
  os_supported: boolean;
  is_admin: boolean;
  time_window_days: number;
  shell?: string | null;
  collector_version?: string;
  /** Whether the System event log was actually readable (vs. simply empty). */
  system_log_ok?: boolean;
  skipped: SkippedCollector[];
  errors: string[];
  timed_out?: boolean;
}

export interface CrashEvidence {
  schema_version: string;
  collected_at: string;
  system_env: SystemEnv;
  bugchecks: Bugchecks;
  whea: Whea;
  timeline: Timeline;
  changes: Changes;
  integrity: Integrity;
  memory_diagnostics: MemoryDiagnostics;
  storage: Storage;
  live_recovery: LiveRecovery;
  derived_signals: DerivedSignals;
  collection_meta: CollectionMeta;
}

/**
 * Shape emitted by collect.ps1 — the normalized data MINUS derived_signals
 * (those are computed deterministically in TypeScript), PLUS internal `_raw_*`
 * timestamp arrays used only for the signals computation and stripped before
 * the result is returned to the host.
 */
export interface RawCollection
  extends Omit<CrashEvidence, "derived_signals" | "schema_version" | "collected_at"> {
  _raw_bugcheck_times?: string[];
  _raw_whea_times?: string[];
}
