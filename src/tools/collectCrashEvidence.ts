// Tool: collect_crash_evidence
// Runs collect.ps1, normalizes the JSON, enriches bugcheck names from the local
// lookup table, computes deterministic signals in TS, and returns the
// normalized summary. Also exported as collectEvidence() for build_support_bundle.
import { psScript } from "../lib/paths.js";
import { platformGuard } from "../lib/platform.js";
import { runPowerShellJson } from "../lib/powershell.js";
import {
  SCHEMA_VERSION,
  type Bugchecks,
  type Changes,
  type CollectionMeta,
  type CrashEvidence,
  type GpuTdrSummary,
  type Integrity,
  type LiveRecovery,
  type MemoryDiagnostics,
  type RawCollection,
  type Storage,
  type SystemEnv,
  type TimeStreamSummary,
  type Timeline,
  type Whea,
} from "../lib/schema.js";
import { computeSignals } from "../lib/signals.js";
import { bugcheckName } from "../lib/lookup.js";
import { serverVersion } from "../lib/version.js";
import { jsonError, jsonResult, toArray } from "../lib/util.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";

export interface CollectArgs {
  time_window_days: number;
  include_admin_collectors: boolean;
}

export interface CollectOutcome {
  ok: boolean;
  evidence: CrashEvidence | null;
  error?: string;
  code?: string;
}

/**
 * Coerce array-typed fields (PowerShell may emit single objects) and fill
 * defaults for whole sections that a partial/flaky collector run may have
 * omitted — so a partial collection still yields facts instead of crashing the
 * tool with an uncaught TypeError.
 */
export function normalizeRaw(rawIn: RawCollection): RawCollection {
  const raw = rawIn as RawCollection & Record<string, unknown>;
  const emptyStream = (): TimeStreamSummary => ({ count: 0, first: null, last: null });

  raw.system_env = (raw.system_env ?? {}) as SystemEnv;
  raw.system_env.ram_modules = toArray(raw.system_env.ram_modules);

  raw.bugchecks = (raw.bugchecks ?? { total: 0, by_code: [], events: [] }) as Bugchecks;
  raw.bugchecks.by_code = toArray(raw.bugchecks.by_code);
  raw.bugchecks.events = toArray(raw.bugchecks.events);
  if (typeof raw.bugchecks.total !== "number") raw.bugchecks.total = raw.bugchecks.events.length;

  raw.whea = (raw.whea ?? {}) as Whea;
  raw.whea.by_day = toArray(raw.whea.by_day);
  raw.whea.decoded_sample = toArray(raw.whea.decoded_sample);
  for (const d of raw.whea.decoded_sample) d.sections = toArray(d.sections);
  if (typeof raw.whea.total !== "number") raw.whea.total = 0;
  if (!raw.whea.component_classification) raw.whea.component_classification = "unknown";

  raw.timeline = (raw.timeline ?? { boot_loop_detected: false }) as Timeline;
  raw.timeline.boots = raw.timeline.boots ?? emptyStream();
  raw.timeline.crashes = raw.timeline.crashes ?? emptyStream();
  raw.timeline.clean_shutdowns = raw.timeline.clean_shutdowns ?? emptyStream();
  raw.timeline.dirty_shutdowns = raw.timeline.dirty_shutdowns ?? emptyStream();
  raw.timeline.boot_loop_detected = Boolean(raw.timeline.boot_loop_detected);

  raw.changes = (raw.changes ?? { recent_hotfixes: [], recent_drivers: [], os_install_date: null }) as Changes;
  raw.changes.recent_hotfixes = toArray(raw.changes.recent_hotfixes);
  raw.changes.recent_drivers = toArray(raw.changes.recent_drivers);

  raw.integrity = (raw.integrity ?? { codeintegrity_events_by_id: [] }) as Integrity;
  raw.integrity.codeintegrity_events_by_id = toArray(raw.integrity.codeintegrity_events_by_id);
  raw.integrity.blocked_images = toArray(raw.integrity.blocked_images);

  raw.memory_diagnostics = (raw.memory_diagnostics ?? {
    ran: false,
    last_result: "unknown",
    last_time: null,
    passed: 0,
    errors: 0,
  }) as MemoryDiagnostics;

  raw.storage = (raw.storage ?? { disks: [], reliability_counters_available: false }) as Storage;
  raw.storage.disks = toArray(raw.storage.disks);

  raw.live_recovery = (raw.live_recovery ?? {}) as LiveRecovery;
  raw.live_recovery.gpu_tdr = (raw.live_recovery.gpu_tdr ?? {
    total: 0,
    recovered: 0,
    not_recovered: 0,
    first: null,
    last: null,
    drivers: [],
  }) as GpuTdrSummary;
  raw.live_recovery.gpu_tdr.drivers = toArray(raw.live_recovery.gpu_tdr.drivers);
  raw.live_recovery.live_kernel_reports = toArray(raw.live_recovery.live_kernel_reports);

  raw.collection_meta = (raw.collection_meta ?? {}) as CollectionMeta;
  raw.collection_meta.skipped = toArray(raw.collection_meta.skipped);
  raw.collection_meta.errors = toArray(raw.collection_meta.errors);

  raw._raw_bugcheck_times = toArray(raw._raw_bugcheck_times);
  raw._raw_whea_times = toArray(raw._raw_whea_times);
  return raw;
}

/** Fill bugcheck names from the local lookup table (deterministic). */
function enrichNames(raw: RawCollection): void {
  for (const c of raw.bugchecks.by_code) {
    if (!c.name) c.name = bugcheckName(c.code);
  }
  for (const e of raw.bugchecks.events) {
    if (!e.name) e.name = bugcheckName(e.code);
  }
}

export async function collectEvidence(args: CollectArgs): Promise<CollectOutcome> {
  const unsupported = platformGuard();
  if (unsupported) {
    return {
      ok: false,
      evidence: null,
      error: unsupported.message,
      code: "UNSUPPORTED_OS",
    };
  }

  const psArgs = [
    "-TimeWindowDays",
    String(args.time_window_days),
    "-CollectorVersion",
    serverVersion(),
  ];
  if (args.include_admin_collectors) psArgs.push("-IncludeAdmin");

  const res = await runPowerShellJson<RawCollection>(psScript("collect.ps1"), psArgs, {
    timeoutMs: 120_000,
  });

  if (!res.ok || !res.data) {
    return {
      ok: false,
      evidence: null,
      error:
        res.parseError ??
        `collector failed (exit ${res.raw.exitCode}): ${res.raw.stderr.slice(0, 500)}`,
      code: res.code ?? "COLLECTOR_FAILED",
    };
  }

  const raw = normalizeRaw(res.data);
  enrichNames(raw);

  // Record shell + timeout state BEFORE computing signals, so the deterministic
  // signals can lower confidence / add a caveat on a partial (timed-out) run.
  raw.collection_meta.shell = res.raw.shell;
  if (res.raw.timedOut) raw.collection_meta.timed_out = true;

  const signals = computeSignals(raw);

  // Strip internal correlation arrays before returning to the host.
  const { _raw_bugcheck_times, _raw_whea_times, ...rest } = raw;
  void _raw_bugcheck_times;
  void _raw_whea_times;

  const evidence: CrashEvidence = {
    schema_version: SCHEMA_VERSION,
    collected_at: new Date().toISOString(),
    system_env: rest.system_env,
    bugchecks: rest.bugchecks,
    whea: rest.whea,
    timeline: rest.timeline,
    changes: rest.changes,
    integrity: rest.integrity,
    memory_diagnostics: rest.memory_diagnostics,
    storage: rest.storage,
    live_recovery: rest.live_recovery,
    derived_signals: signals,
    collection_meta: rest.collection_meta,
  };

  return { ok: true, evidence };
}

export async function collectCrashEvidence(args: CollectArgs): Promise<CallToolResult> {
  const outcome = await collectEvidence(args);
  if (!outcome.ok || !outcome.evidence) {
    return jsonError({
      ok: false,
      code: outcome.code ?? "COLLECTOR_FAILED",
      error: outcome.error,
      hint: "Run on Windows with PowerShell available. Failures of individual collectors are reported in collection_meta, not here.",
    });
  }
  return jsonResult(outcome.evidence);
}
