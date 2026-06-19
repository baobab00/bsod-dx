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

/** How the root cause was confirmed (deprioritized in manual review; "unconfirmed" is lowest-value). */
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
  // Optional free text. The issue-form intake does NOT store it — it is the
  // easiest place for regex-missable PII (names, hostnames, asset tags) to enter
  // the public corpus, so it stays in the issue for human reviewers instead (see
  // scripts/calibration-intake.mjs). Curated corpus entries may set it, in which
  // case validateCalibrationCase bounds its length.
  action_taken?: string;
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

// --- Re-projection at the public boundary -----------------------------------
// projectCalibrationCase whitelists a LOCAL collection. By the time a case
// reaches the intake it has been round-tripped through a public issue form, so it
// is untrusted: a contributor can hand-edit the JSON or paste extra fields, and
// the CI leak scan only catches structural patterns (email/IP/MAC/SID) — a bare
// hostname or asset tag stuffed into an added field would survive. The whitelist
// must therefore be re-applied where the data crosses into the public corpus.
//
// reprojectCalibrationCase rebuilds a clean case from ONLY the known-safe fields
// below, dropping everything else and coercing every value to its expected type.
// It deliberately mirrors projectCalibrationCase's OUTPUT shape — the explicit
// field-by-field copy IS the whitelist — and a round-trip test pins the two
// together so the shapes cannot silently drift apart.

const COMPONENT_CLASSES = new Set<string>([
  "cache",
  "memory",
  "pcie",
  "processor",
  "firmware",
  "platform",
  "mixed",
  "unknown",
]);

function coStr(v: unknown): string | null {
  return typeof v === "string" ? v : null;
}
function coNum(v: unknown): number | null {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}
function coBool(v: unknown): boolean | null {
  return typeof v === "boolean" ? v : null;
}
function coStrArr(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}
function coObj(v: unknown): Record<string, unknown> {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

/** Whitelist the severity tally to its five known numeric fields. */
function coSeverity(v: unknown): CrashEvidence["whea"]["severity_summary"] | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  return {
    corrected: coNum(o.corrected) ?? 0,
    fatal: coNum(o.fatal) ?? 0,
    recoverable: coNum(o.recoverable) ?? 0,
    info: coNum(o.info) ?? 0,
    other: coNum(o.other) ?? 0,
  };
}

/**
 * Keep only known component-class keys with finite numeric counts. Mirrors
 * projectCalibrationCase, which copies the distribution verbatim: an absent/null
 * source stays null, but an OBJECT (even one left empty after whitelisting) stays
 * an object — a healthy machine with no classifiable WHEA projects `{}`, and
 * collapsing that to null would break the re-projection no-op invariant.
 */
function coComponentDistribution(v: unknown): Record<string, number> | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const out: Record<string, number> = {};
  for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
    if (COMPONENT_CLASSES.has(k) && typeof val === "number" && Number.isFinite(val)) {
      out[k] = val;
    }
  }
  return out;
}

/**
 * Re-apply the projection whitelist to an UNTRUSTED, already-projected case
 * (e.g. the JSON a contributor pasted into the issue form). Returns a clean case
 * with resolution/consent reset — those are supplied separately by the form.
 * Pure: no I/O. Used by the intake before a submission is committed.
 */
export function reprojectCalibrationCase(input: unknown): CalibrationCase {
  const root = coObj(input);
  const env = coObj(root.env);
  const sig = coObj(root.signals);
  const whea = coObj(sig.whea);
  const bugchecks = coObj(sig.bugchecks);
  const timeline = coObj(sig.timeline);
  const derived = coObj(sig.derived);

  const cc = coStr(whea.component_classification);
  const sh = coStr(sig.storage_health);

  return {
    schema_version: coNum(root.schema_version) ?? 0,
    tool_version: coStr(root.tool_version) ?? "",
    collected_at: (coStr(root.collected_at) ?? "").slice(0, 10),
    env: {
      cpu_vendor: cpuVendor(coStr(env.cpu_model)),
      cpu_model: coStr(env.cpu_model),
      cpu_cores: coNum(env.cpu_cores),
      cpu_threads: coNum(env.cpu_threads),
      board: coStr(env.board),
      bios_version: coStr(env.bios_version),
      bios_date: coStr(env.bios_date),
      ram_total_gb: coNum(env.ram_total_gb),
      ram_modules: (Array.isArray(env.ram_modules) ? env.ram_modules : []).map((m) => {
        const mo = coObj(m);
        return {
          manufacturer: coStr(mo.manufacturer),
          part: coStr(mo.part),
          gb: coNum(mo.gb),
          speed: coNum(mo.speed),
          ecc: coBool(mo.ecc),
        };
      }),
      os_caption: coStr(env.os_caption),
      os_display_version: coStr(env.os_display_version),
      os_build: coStr(env.os_build),
      microcode_current: coStr(env.microcode_current),
      microcode_bios: coStr(env.microcode_bios),
      hypervisor_present: coBool(env.hypervisor_present),
    },
    signals: {
      window_days: coNum(sig.window_days) ?? 30,
      bugchecks: {
        total: coNum(bugchecks.total) ?? 0,
        by_code: (Array.isArray(bugchecks.by_code) ? bugchecks.by_code : [])
          .map((c) => {
            const co = coObj(c);
            return { code: coStr(co.code) ?? "", count: coNum(co.count) ?? 0 };
          })
          .filter((c) => c.code !== ""),
      },
      whea: {
        total: coNum(whea.total) ?? 0,
        severity_summary: coSeverity(whea.severity_summary),
        component_classification: cc && COMPONENT_CLASSES.has(cc) ? cc : "unknown",
        component_distribution: coComponentDistribution(whea.component_distribution),
        classified_records: coNum(whea.classified_records),
        bsod_time_correlation: coStr(whea.bsod_time_correlation) ?? "none",
      },
      timeline: {
        crashes: coNum(timeline.crashes) ?? 0,
        dirty_shutdowns: coNum(timeline.dirty_shutdowns) ?? 0,
        boot_loop_detected: coBool(timeline.boot_loop_detected) ?? false,
      },
      memory_diagnostic: coStr(sig.memory_diagnostic) ?? "unknown",
      storage_health: sh === "ok" || sh === "concern" ? sh : "unknown",
      suspect_drivers: (Array.isArray(sig.suspect_drivers) ? sig.suspect_drivers : [])
        .map((x) => {
          const xo = coObj(x);
          return { name: coStr(xo.name) ?? "", sources: coStrArr(xo.sources) };
        })
        .filter((x) => x.name !== ""),
      derived: {
        leaning: coStr(derived.leaning) ?? "inconclusive",
        hardware_indicator: coStr(derived.hardware_indicator) ?? "low",
        driver_indicator: coStr(derived.driver_indicator) ?? "low",
        confidence: coStr(derived.confidence) ?? "low",
        evidence_basis: coStrArr(derived.evidence_basis),
      },
    },
    resolution: null,
    consent: false,
  };
}

// --- Draft corpus-entry generation (promotion aid) --------------------------
// Promoting a contributed case into the scored corpus (test/corpus/cases.mjs)
// means a maintainer hand-writing a RawCollection `evidence` + the expected
// deterministic outputs — the real bottleneck. draftCorpusEntry cuts that toil by
// reconstructing what the projection still carries, but it is deliberately NOT a
// promotion: `expect` is left as a TODO because the projection dropped the raw
// timestamps / per-day counts / SMART rows the scorer needs, so WHEA-BSOD
// correlation, burst, and disk signals CANNOT be reproduced and must be re-derived
// from a real scorer run — never copied from the contributor's reported values.

/** Coarse map from the confirmed root cause to the scorer's descriptive label. */
const ROOT_CAUSE_TO_LABEL: Record<RootCause, string> = {
  cpu: "hardware",
  cpu_cache: "hardware",
  memory_dimm: "hardware",
  firmware_microcode: "hardware",
  psu: "hardware",
  storage: "hardware",
  thermal: "hardware",
  gpu_driver: "driver",
  other_driver: "driver",
  software_os: "software",
  unresolved: "inconclusive",
};

/**
 * Render a paste-ready DRAFT test/corpus/cases.mjs entry (as Markdown) from a
 * merged calibration case. Pure (no I/O); the intake writes the result to
 * case-<n>.draft.md. `expect` is intentionally a TODO and the lossy reconstruction
 * is flagged loudly — promotion stays a deliberate human step.
 */
export function draftCorpusEntry(c: CalibrationCase, issueNumber: number | string): string {
  const r = c.resolution;
  const rootCause = (r?.root_cause ?? "unresolved") as RootCause;
  const label = ROOT_CAUSE_TO_LABEL[rootCause] ?? "inconclusive";
  const s = c.signals;
  const d = s.derived;

  // Best-effort RawCollection skeleton: faithful for volume/code signals, but the
  // dropped fields below are left empty (they cannot be recovered from a projection).
  const evidence = {
    bugchecks: {
      total: s.bugchecks.total,
      by_code: s.bugchecks.by_code.map((b) => ({
        code: b.code,
        name: "",
        count: b.count,
        first: null,
        last: null,
      })),
      events: [],
    },
    whea: {
      total: s.whea.total,
      by_day: [], // LOST: per-day counts (burst signal not reproducible)
      decoded_sample: [],
      component_classification: s.whea.component_classification,
      component_distribution: s.whea.component_distribution ?? {},
      classified_records: s.whea.classified_records ?? 0,
      // Include the severity tally only when the projection carried one. Fabricating
      // an all-zero tally would make computeSignals score WHEA actionable=0 (the
      // all-zero object is truthy) instead of falling back to wheaTotal — silently
      // zeroing the hardware-volume signal. Omitting it preserves that fallback so
      // the reconstruction matches the original scorer.
      ...(s.whea.severity_summary ? { severity_summary: s.whea.severity_summary } : {}),
    },
    timeline: {
      crashes: { count: s.timeline.crashes },
      dirty_shutdowns: { count: s.timeline.dirty_shutdowns },
      boot_loop_detected: s.timeline.boot_loop_detected,
    },
    memory_diagnostics: { last_result: s.memory_diagnostic },
    storage: { disks: [], reliability_counters_available: false }, // LOST: raw SMART rows
    changes: { recent_hotfixes: [], recent_drivers: [] }, // LOST
    integrity: { codeintegrity_events_by_id: [] },
    collection_meta: { time_window_days: s.window_days, skipped: [], errors: [] },
    _raw_bugcheck_times: [], // LOST: correlation not reproducible
    _raw_whea_times: [],
  };

  const entry = {
    name: `contributed:case-${issueNumber}`,
    source: "contributed",
    label,
    note:
      `Contributed case #${issueNumber} — root_cause=${rootCause}, ` +
      `confirmation=${r?.confirmation ?? "?"}, observation_window=${r?.observation_window_days ?? "?"}d, ` +
      `self_confidence=${r?.self_confidence ?? "?"}. Reconstructed from a projection: raw ` +
      `timestamps / per-day counts / SMART rows are absent, so WHEA-BSOD correlation, burst, and ` +
      `disk signals cannot be reproduced — verify before trusting.`,
    evidence,
    expect: "TODO: replace with a verified computeSignals(evidence, DEFAULT_THRESHOLDS) run",
  };

  return [
    `# Draft corpus entry — contributed case #${issueNumber}`,
    "",
    "Auto-generated from the contributed projection. **Not** loaded by `cases.mjs` /",
    "`npm run calibrate`. Promotion is a deliberate maintainer step — never automatic:",
    "",
    "1. Review the case for plausibility and confirmation strength.",
    "2. Replace `expect` with the deterministic outputs of a real",
    "   `computeSignals(evidence, DEFAULT_THRESHOLDS)` run — do **not** copy the",
    "   contributor's reported values blindly.",
    "3. Move the entry into `test/corpus/cases.mjs`.",
    "",
    "⚠️ The projection dropped raw timestamps, per-day WHEA counts, and SMART rows, so the",
    "reconstructed `evidence` **cannot** reproduce WHEA↔BSOD correlation, WHEA burst, or disk",
    "signals. The contributor's tool reported (reference only — verify, do not trust):",
    "",
    "```",
    `hardware_indicator         = ${d.hardware_indicator}`,
    `driver_indicator           = ${d.driver_indicator}`,
    `confidence                 = ${d.confidence}`,
    `whea_bsod_time_correlation = ${s.whea.bsod_time_correlation}`,
    "```",
    "",
    "```js",
    JSON.stringify(entry, null, 2) + ",",
    "```",
    "",
  ].join("\n");
}

/**
 * Coarse value tier for maintainer triage (surfaced in the intake PR title):
 * "gold" = the strongest label (errors stopped after the change AND stayed gone
 * for >=2 weeks), "weak" = self-reported / unconfirmed, "confirmed" = in between.
 * Purely advisory — it gates nothing; promotion is still a manual decision.
 */
export function caseValueTier(c: CalibrationCase): "gold" | "confirmed" | "weak" {
  const r = c.resolution;
  if (!r || r.confirmation === "unconfirmed") return "weak";
  if (r.confirmation === "errors_stopped_after_change" && r.observation_window_days >= 14) {
    return "gold";
  }
  return "confirmed";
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
    // action_taken is optional and not stored by the intake; if a curated entry
    // sets it, bound the free text so it cannot carry an unbounded prose blob.
    if (
      r.action_taken !== undefined &&
      (typeof r.action_taken !== "string" || r.action_taken.length > 280)
    ) {
      errors.push("resolution.action_taken, if present, must be a string of <= 280 chars");
    }
  }
  if (c.consent !== true) {
    errors.push("consent must be true (the case is published to a public repo)");
  }
  return { ok: errors.length === 0, errors };
}
