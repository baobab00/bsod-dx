// Calibration-contribution projection (privacy by whitelist, not redaction).
//
// A "calibration case" is the distilled (signal vector + confirmed root-cause
// label) that the threshold calibration (DEFAULT_THRESHOLDS / test/corpus /
// `npm run calibrate`) actually needs. It is built by WHITELIST projection: only
// the known-safe hardware/signal fields below are copied out of the full
// collection, so anything the projection does not name (PC name, user paths,
// serials, free-text prose) is structurally absent — far safer than a redaction
// blacklist that leaks whatever it forgets to mask. The build_support_bundle
// calibration mode still runs verifyNoLeak over the result as a second gate.
//
// The projection carries NO resolution label: the confirmed root cause is the
// scarce, valuable part and is collected separately via the GitHub issue-form
// fields (see .github/ISSUE_TEMPLATE/calibration-case.yml), then merged by the
// intake automation. validateCalibrationCase() validates the MERGED record.
import type { CrashEvidence } from "./schema.js";

export const CALIBRATION_SCHEMA_VERSION = 1;

/** Confirmed root cause — the calibration label. Kept deliberately coarse. */
export const ROOT_CAUSES = [
  "cpu",
  "cpu_cache",
  "memory_dimm",
  "gpu_driver",
  "other_driver",
  "firmware_microcode",
  "psu",
  "storage",
  "thermal",
  "software_os",
  "unresolved",
] as const;
export type RootCause = (typeof ROOT_CAUSES)[number];

/** How the root cause was confirmed (weights the case; "unconfirmed" is low-value). */
export const CONFIRMATIONS = [
  "errors_stopped_after_change",
  "vendor_diagnostic",
  "swap_isolation",
  "unconfirmed",
] as const;
export type Confirmation = (typeof CONFIRMATIONS)[number];

export const SELF_CONFIDENCES = ["high", "medium", "low"] as const;
export type SelfConfidence = (typeof SELF_CONFIDENCES)[number];

export interface CalibrationEnv {
  cpu_vendor: string | null;
  cpu_model: string | null;
  cpu_cores: number | null;
  cpu_threads: number | null;
  board: string | null;
  bios_version: string | null;
  bios_date: string | null;
  ram_total_gb: number | null;
  ram_modules: Array<{
    manufacturer: string | null;
    part: string | null;
    gb: number | null;
    speed: number | null;
    ecc: boolean | null;
  }>;
  os_caption: string | null;
  os_display_version: string | null;
  os_build: string | null;
  microcode_current: string | null;
  microcode_bios: string | null;
  hypervisor_present: boolean | null;
}

export interface CalibrationSignals {
  window_days: number;
  bugchecks: { total: number; by_code: Array<{ code: string; count: number }> };
  whea: {
    total: number;
    severity_summary: CrashEvidence["whea"]["severity_summary"] | null;
    component_classification: string;
    component_distribution: Record<string, number> | null;
    classified_records: number | null;
    bsod_time_correlation: string;
  };
  timeline: {
    crashes: number;
    dirty_shutdowns: number;
    boot_loop_detected: boolean;
  };
  memory_diagnostic: string;
  storage_health: "ok" | "concern" | "unknown";
  suspect_drivers: Array<{ name: string; sources: string[] }>;
  derived: {
    leaning: string;
    hardware_indicator: string;
    driver_indicator: string;
    confidence: string;
    evidence_basis: string[];
  };
}

export interface CalibrationResolution {
  root_cause: RootCause;
  confirmation: Confirmation;
  observation_window_days: number;
  self_confidence: SelfConfidence;
  action_taken: string;
}

export interface CalibrationCase {
  schema_version: number;
  tool_version: string;
  collected_at: string; // date only (YYYY-MM-DD)
  env: CalibrationEnv;
  signals: CalibrationSignals;
  // Filled by the contributor via the issue form, merged by the intake
  // automation. Null in the tool-emitted projection.
  resolution: CalibrationResolution | null;
  consent: boolean;
}

/** Best-effort CPU vendor from the model string (no network, no DB). */
function cpuVendor(model: string | null): string | null {
  if (!model) return null;
  const m = model.toLowerCase();
  if (m.includes("intel")) return "Intel";
  if (m.includes("amd") || m.includes("ryzen") || m.includes("epyc")) return "AMD";
  if (m.includes("qualcomm") || m.includes("snapdragon")) return "Qualcomm";
  return null;
}

function storageHealth(evidence: CrashEvidence): "ok" | "concern" | "unknown" {
  const disks = evidence.storage?.disks ?? [];
  if (disks.length === 0) return "unknown";
  const concern = disks.some(
    (d) =>
      (d.health && d.health !== "Healthy" && d.health !== "") ||
      (d.read_errors_uncorrected ?? 0) > 0 ||
      (d.write_errors_uncorrected ?? 0) > 0 ||
      (d.wear_pct ?? 0) >= 80,
  );
  return concern ? "concern" : "ok";
}

/** Short leaning token derived from the indicators (mirrors the verdict card). */
function leaning(hw: string, drv: string): string {
  const rank: Record<string, number> = { low: 0, medium: 1, high: 2 };
  const h = rank[hw] ?? 0;
  const d = rank[drv] ?? 0;
  if (h === d) return h === 0 ? "inconclusive" : "mixed";
  return h > d ? "hardware" : "driver";
}

/**
 * Project a full collection down to a privacy-safe calibration case (no
 * resolution label — that comes from the issue form). Pure: no I/O, so it is
 * unit-tested directly and reused by build_support_bundle and the intake check.
 */
export function projectCalibrationCase(
  evidence: CrashEvidence,
  toolVersion: string,
): CalibrationCase {
  const env = evidence.system_env;
  const whea = evidence.whea;
  const d = evidence.derived_signals;

  return {
    schema_version: CALIBRATION_SCHEMA_VERSION,
    tool_version: toolVersion,
    collected_at: (evidence.collected_at ?? "").slice(0, 10),
    env: {
      cpu_vendor: cpuVendor(env?.cpu ?? null),
      cpu_model: env?.cpu ?? null,
      cpu_cores: env?.cpu_cores ?? null,
      cpu_threads: env?.cpu_threads ?? null,
      board: env?.board ?? null,
      bios_version: env?.bios_version ?? null,
      bios_date: env?.bios_date ?? null,
      ram_total_gb: env?.ram_total_gb ?? null,
      ram_modules: (env?.ram_modules ?? []).map((r) => ({
        manufacturer: r.manufacturer ?? null,
        part: r.part ?? null,
        gb: r.gb ?? null,
        speed: r.speed ?? null,
        ecc: r.ecc ?? null,
      })),
      os_caption: env?.os_caption ?? null,
      os_display_version: env?.os_display_version ?? null,
      os_build: env?.os_build ?? null,
      microcode_current: env?.microcode_current ?? null,
      microcode_bios: env?.microcode_bios ?? null,
      hypervisor_present: env?.hypervisor_present ?? null,
    },
    signals: {
      window_days: evidence.collection_meta?.time_window_days ?? 30,
      bugchecks: {
        total: evidence.bugchecks?.total ?? 0,
        by_code: (evidence.bugchecks?.by_code ?? []).map((c) => ({
          code: c.code,
          count: c.count,
        })),
      },
      whea: {
        total: whea?.total ?? 0,
        severity_summary: whea?.severity_summary ?? null,
        component_classification: whea?.component_classification ?? "unknown",
        component_distribution: whea?.component_distribution ?? null,
        classified_records: whea?.classified_records ?? null,
        bsod_time_correlation: d?.whea_bsod_time_correlation ?? "none",
      },
      timeline: {
        crashes: evidence.timeline?.crashes?.count ?? 0,
        dirty_shutdowns: evidence.timeline?.dirty_shutdowns?.count ?? 0,
        boot_loop_detected: Boolean(evidence.timeline?.boot_loop_detected),
      },
      memory_diagnostic: evidence.memory_diagnostics?.last_result ?? "unknown",
      storage_health: storageHealth(evidence),
      // Leaf driver names + which signals named them; no free-text detail.
      suspect_drivers: (d?.suspect_drivers ?? []).map((s) => ({
        name: s.name,
        sources: s.sources,
      })),
      derived: {
        leaning: leaning(d?.hardware_indicator ?? "low", d?.driver_indicator ?? "low"),
        hardware_indicator: d?.hardware_indicator ?? "low",
        driver_indicator: d?.driver_indicator ?? "low",
        confidence: d?.confidence ?? "low",
        evidence_basis: d?.evidence_basis ?? [],
      },
    },
    resolution: null,
    consent: false,
  };
}

export interface CalibrationValidation {
  ok: boolean;
  errors: string[];
}

/**
 * Validate a MERGED calibration case (projection + form-supplied resolution +
 * consent) before it is written into the contributed corpus. Structural only —
 * it does not judge whether the label is correct.
 */
export function validateCalibrationCase(obj: unknown): CalibrationValidation {
  const errors: string[] = [];
  const c = obj as Partial<CalibrationCase> | null | undefined;
  if (!c || typeof c !== "object") {
    return { ok: false, errors: ["case is not an object"] };
  }
  if (c.schema_version !== CALIBRATION_SCHEMA_VERSION) {
    errors.push(`schema_version must be ${CALIBRATION_SCHEMA_VERSION}`);
  }
  if (typeof c.tool_version !== "string" || !c.tool_version) {
    errors.push("tool_version (string) is required");
  }
  if (!c.env || typeof c.env !== "object" || !c.env.cpu_model) {
    errors.push("env.cpu_model is required");
  }
  if (!c.signals || typeof c.signals !== "object") {
    errors.push("signals object is required");
  } else if (typeof c.signals.window_days !== "number") {
    errors.push("signals.window_days (number) is required");
  }
  const r = c.resolution;
  if (!r || typeof r !== "object") {
    errors.push("resolution is required (root_cause/confirmation/...)");
  } else {
    if (!ROOT_CAUSES.includes(r.root_cause as RootCause)) {
      errors.push(`resolution.root_cause must be one of: ${ROOT_CAUSES.join(", ")}`);
    }
    if (!CONFIRMATIONS.includes(r.confirmation as Confirmation)) {
      errors.push(`resolution.confirmation must be one of: ${CONFIRMATIONS.join(", ")}`);
    }
    if (!Number.isFinite(r.observation_window_days) || (r.observation_window_days as number) < 0) {
      errors.push("resolution.observation_window_days must be a finite number >= 0");
    }
    if (!SELF_CONFIDENCES.includes(r.self_confidence as SelfConfidence)) {
      errors.push(`resolution.self_confidence must be one of: ${SELF_CONFIDENCES.join(", ")}`);
    }
  }
  if (c.consent !== true) {
    errors.push("consent must be true (the case is published to a public repo)");
  }
  return { ok: errors.length === 0, errors };
}
