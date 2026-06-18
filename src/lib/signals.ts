// Deterministic signal computation (anti-hallucination).
//
// These signals are computed in code from counted evidence, NOT inferred by an
// LLM. They give the host model a factual scaffold (counts, correlations,
// indicators, a server-computed confidence) so its narrative cannot contradict
// the data. Thresholds are documented inline; `evidence_basis` records the exact
// counted facts each indicator point came from, so a maintainer (or the host)
// can audit *why* a score landed where it did. Notes/evidence are in English;
// the host LLM renders the user-facing report in the user's language.
import type {
  Correlation,
  DerivedSignals,
  Indicator,
  RawCollection,
  SuspectDriver,
} from "./schema.js";
import { parseBugcheckCode } from "./util.js";

// Bugcheck codes that, per the playbook (§3), lean hardware. These agree with the
// `category` field of the bugcheck-codes lookup table (a drift test in
// signals.test.mjs enforces that every code here is a hardware-leaning category).
// Exported read-only for that test.
export const HARDWARE_CODES = new Set<number>([
  0x124, // WHEA_UNCORRECTABLE_ERROR
  0x9c, // MACHINE_CHECK_EXCEPTION
  0x101, // CLOCK_WATCHDOG_TIMEOUT
  0xbe, // ATTEMPTED_WRITE_TO_READONLY_MEMORY (bit-flip / memory corruption)
]);
// Hardware-leaning ONLY when WHEA is also present — on their own they are too
// ambiguous to localize the cause, so they require hardware-error corroboration.
export const HARDWARE_CODES_WITH_WHEA = new Set<number>([
  0x20001, // HYPERVISOR_ERROR
  0x7f, // UNEXPECTED_KERNEL_MODE_TRAP (often CPU/RAM with a double fault, but also driver/software)
]);

// Codes that lean driver/software (playbook §3 quick table).
export const DRIVER_CODES = new Set<number>([
  0xd1, // DRIVER_IRQL_NOT_LESS_OR_EQUAL
  0x133, // DPC_WATCHDOG_VIOLATION
  0x9f, // DRIVER_POWER_STATE_FAILURE
  0xc9, // DRIVER_VERIFIER_IOMANAGER_VIOLATION
  0xce, // DRIVER_UNLOADED_WITHOUT_CANCELLING_PENDING_OPERATIONS
  0xea, // THREAD_STUCK_IN_DEVICE_DRIVER
]);

/**
 * Tunable thresholds for the deterministic scoring. Centralized and injectable so a
 * calibration sweep (scripts/calibrate.mjs) can vary them against a labeled corpus.
 * The defaults are documented, UNVALIDATED heuristics (see ARCHITECTURE "Known
 * limitations"); changing a default re-runs the corpus regression test.
 */
export interface SignalThresholds {
  /** hardware_indicator score cut points: >= hwHighAt -> "high", >= hwMediumAt -> "medium". */
  hwHighAt: number;
  hwMediumAt: number;
  /** driver_indicator score cut points. */
  drvHighAt: number;
  drvMediumAt: number;
  /** actionable WHEA count (corrected+recoverable+fatal) that counts as sustained high volume. */
  wheaVolumeHigh: number;
  /** single-day WHEA count that counts as an acute burst. */
  wheaBurstPerDay: number;
  /** minimum actionable WHEA before a decoded component adds to the score. */
  wheaMinForComponent: number;
  /** window before a BSOD in which a WHEA error counts as preceding it. */
  correlationWindowMs: number;
  /** fraction of BSODs that must be WHEA-preceded (with >=2 of each) for 'strong'. */
  correlationStrongFraction: number;
  /** dominant-code share that flags a single driver as the concentrated culprit. */
  dominantDriverShare: number;
}

export const DEFAULT_THRESHOLDS: SignalThresholds = {
  hwHighAt: 4,
  hwMediumAt: 2,
  drvHighAt: 3,
  drvMediumAt: 2,
  wheaVolumeHigh: 50, // sustained corrected/recoverable count -> strong volume
  wheaBurstPerDay: 20, // a single-day burst is an acute signal even at lower totals
  wheaMinForComponent: 5, // below this, a decoded component is too thin to score
  correlationWindowMs: 15 * 60 * 1000, // 15 min before a BSOD
  correlationStrongFraction: 0.5,
  dominantDriverShare: 0.6,
};

function parseTimes(times: string[] | undefined): number[] {
  if (!times) return [];
  const out: number[] = [];
  for (const t of times) {
    const ms = Date.parse(t);
    if (Number.isFinite(ms)) out.push(ms);
  }
  return out.sort((a, b) => a - b);
}

/** Fraction of BSODs that had >=1 WHEA error in the 15 min immediately before. */
function computeCorrelation(
  bsodTimes: number[],
  wheaTimes: number[],
  windowMs: number,
  strongFraction: number,
): { level: Correlation; hits: number; total: number } {
  if (bsodTimes.length === 0 || wheaTimes.length === 0) {
    return { level: "none", hits: 0, total: bsodTimes.length };
  }
  let hits = 0;
  for (const t of bsodTimes) {
    const has = wheaTimes.some((w) => w <= t && w >= t - windowMs);
    if (has) hits++;
  }
  const fraction = hits / bsodTimes.length;
  // A ratio over a denominator of 1 is coincidence, not correlation: require at
  // least 2 BSODs AND 2 WHEA-preceded hits before calling a correlation 'strong'.
  const strong = fraction >= strongFraction && bsodTimes.length >= 2 && hits >= 2;
  const level: Correlation = strong ? "strong" : fraction > 0 ? "weak" : "none";
  return { level, hits, total: bsodTimes.length };
}

function indicatorFromScore(score: number, highAt: number, mediumAt: number): Indicator {
  if (score >= highAt) return "high";
  if (score >= mediumAt) return "medium";
  return "low";
}

function lower(ind: Indicator): Indicator {
  return ind === "high" ? "medium" : ind === "medium" ? "low" : "low";
}

export function computeSignals(
  raw: RawCollection,
  thresholds: SignalThresholds = DEFAULT_THRESHOLDS,
): DerivedSignals {
  const notes: string[] = [];
  const evidence_basis: string[] = [];
  const caveats: string[] = [];

  const byCode = raw.bugchecks?.by_code ?? [];
  const distinct = byCode.length;
  const whea = raw.whea;
  const wheaTotal = whea?.total ?? 0;
  const wheaPresent = wheaTotal > 0;
  const sev = whea?.severity_summary;
  const windowDays = Math.max(1, raw.collection_meta?.time_window_days ?? 30);
  const memDiag = raw.memory_diagnostics;
  const memDiagErrors = memDiag?.last_result === "errors";

  // A "crash" exists if any bugcheck was recorded. Soft software signals (a
  // recent driver change, the *absence* of WHEA) must NOT manufacture a fault
  // on a machine that never crashed — they only break ties among real crashes.
  const totalBugchecks =
    raw.bugchecks?.total && raw.bugchecks.total > 0
      ? raw.bugchecks.total
      : byCode.reduce((s, c) => s + (c.count ?? 0), 0);
  const hasCrash = totalBugchecks > 0 || distinct > 0;
  // Non-fatal evidence the system survived (no BSOD): GPU TDR, LiveKernelReports, a
  // CodeIntegrity block. These are not scored, but they mean "not nothing to diagnose".
  const hasNonFatalRecovery =
    (raw.live_recovery?.gpu_tdr?.total ?? 0) > 0 ||
    (raw.live_recovery?.live_kernel_reports?.length ?? 0) > 0 ||
    (raw.integrity?.blocked_images?.length ?? 0) > 0;

  const bsodTimes = parseTimes(raw._raw_bugcheck_times);
  const wheaTimes = parseTimes(raw._raw_whea_times);
  const corr = computeCorrelation(
    bsodTimes,
    wheaTimes,
    thresholds.correlationWindowMs,
    thresholds.correlationStrongFraction,
  );

  // Categorize present codes.
  const presentNums = byCode
    .map((c) => ({ ...c, num: parseBugcheckCode(c.code) }))
    .filter((c): c is typeof c & { num: number } => c.num !== null);
  const hardwareHits = presentNums.filter(
    (c) => HARDWARE_CODES.has(c.num) || (wheaPresent && HARDWARE_CODES_WITH_WHEA.has(c.num)),
  );
  const driverHits = presentNums.filter((c) => DRIVER_CODES.has(c.num));
  // Distinct codes that are NOT driver-class — only these justify the
  // "mixed codes -> hardware" inference (a single flaky driver can emit several
  // distinct driver codes, which must not inflate the HARDWARE score). De-duped by
  // normalized numeric code so differently-formatted rows for the same code (e.g.
  // "0x1a"/"0x1A") cannot inflate the boost.
  const distinctNonDriver = new Set(
    presentNums.filter((c) => !DRIVER_CODES.has(c.num)).map((c) => c.num),
  ).size;

  // Dominant code (by count) for "same code repeated" reasoning.
  const dominant = [...presentNums].sort((a, b) => b.count - a.count)[0];
  const dominantShare = dominant && totalBugchecks > 0 ? dominant.count / totalBugchecks : 0;
  const dominantIsDriver = dominant ? DRIVER_CODES.has(dominant.num) : false;

  // WHEA actionable volume (info-level records are noise) + daily burst.
  const actionable = sev ? sev.corrected + sev.recoverable + sev.fatal : wheaPresent ? wheaTotal : 0;
  // by_day counts ALL WHEA records incl. info-level noise. Cap the daily peak at the
  // actionable total so an info-only spike can't trigger the burst boost or print a
  // "peak N/day" exceeding the actionable count (a self-contradictory evidence line).
  const rawMaxDaily = (whea?.by_day ?? []).reduce((m, d) => Math.max(m, d.count ?? 0), 0);
  const maxDaily = Math.min(rawMaxDaily, actionable);
  const perDay = actionable / windowDays;
  const highVolume = actionable >= thresholds.wheaVolumeHigh || maxDaily >= thresholds.wheaBurstPerDay;

  // --- Hardware score ---------------------------------------------------
  let hw = 0;
  if (sev && sev.fatal > 0) {
    hw += 3; // uncorrectable = near-certain hardware fault
    evidence_basis.push(`WHEA Fatal/Uncorrectable=${sev.fatal} (+3 hardware)`);
  } else if (wheaPresent && highVolume) {
    hw += 2;
    evidence_basis.push(
      `WHEA actionable=${actionable} over ${windowDays}d (~${perDay.toFixed(1)}/day, peak ${maxDaily}/day) (+2 hardware)`,
    );
  } else if (wheaPresent) {
    hw += 1;
    evidence_basis.push(`WHEA present, actionable=${actionable} (+1 hardware)`);
  }

  if (distinctNonDriver >= 3) {
    hw += 2;
    evidence_basis.push(`${distinctNonDriver} distinct non-driver bugcheck codes (+2 hardware)`);
  } else if (distinctNonDriver === 2) {
    hw += 1;
    evidence_basis.push(`2 distinct non-driver bugcheck codes (+1 hardware)`);
  }

  if (hardwareHits.length > 0) {
    hw += 1;
    evidence_basis.push(`hardware-class code(s): ${hardwareHits.map((c) => c.code).join(", ")} (+1 hardware)`);
  }
  if (corr.level === "strong") {
    hw += 2;
    evidence_basis.push(`WHEA clusters <15min before ${corr.hits}/${corr.total} BSODs (+2 hardware)`);
  } else if (corr.level === "weak") {
    hw += 1;
    evidence_basis.push(`WHEA before ${corr.hits}/${corr.total} BSODs (+1 hardware)`);
  }

  // A concretely decoded component strengthens the hardware case — but only with
  // enough WHEA volume that the classification is meaningful (a single corrected
  // error with a decoded component must not reach 'medium' on its own).
  const comp = whea?.component_classification;
  if (comp && comp !== "unknown" && actionable >= thresholds.wheaMinForComponent) {
    hw += 1;
    evidence_basis.push(`decoded WHEA component=${comp} with sufficient volume (+1 hardware)`);
  }

  // Windows Memory Diagnostic reporting actual errors is a DEFINITIVE test
  // failure (not a correlation), so it alone is enough for a high hardware
  // indicator — unlike a single corrected WHEA record.
  if (memDiagErrors) {
    hw += 4;
    evidence_basis.push(
      `Windows Memory Diagnostic found errors${memDiag?.last_time ? ` (${memDiag.last_time})` : ""} (+4 hardware, definitive)`,
    );
  }

  let hardware_indicator = indicatorFromScore(hw, thresholds.hwHighAt, thresholds.hwMediumAt);
  // Corrected-only WHEA (no uncorrectable/recoverable fault, no failed memtest, no
  // sustained volume/burst) must not reach hardware 'high' on correlation alone —
  // corrected errors are common on healthy CPUs. memDiagErrors (a definitive test
  // failure) and fatal/recoverable severity still justify high.
  if (
    hardware_indicator === "high" &&
    !memDiagErrors &&
    (!sev || (sev.fatal === 0 && sev.recoverable === 0)) &&
    !highVolume
  ) {
    hardware_indicator = "medium";
    caveats.push(
      "Hardware indicator rests on corrected-only WHEA (no uncorrectable/recoverable error, no failed memory test, no sustained volume/burst) — capped at medium.",
    );
  }

  // --- Driver score -----------------------------------------------------
  let drv = 0;
  if (dominantIsDriver && dominantShare >= thresholds.dominantDriverShare && distinct <= 2) {
    drv += 2;
    evidence_basis.push(
      `bugchecks concentrated on driver code ${dominant!.code} (${Math.round(dominantShare * 100)}%) (+2 driver)`,
    );
  }
  if (driverHits.length > 0) {
    drv += 1;
    evidence_basis.push(`driver-class code(s): ${driverHits.map((c) => c.code).join(", ")} (+1 driver)`);
  }
  // Soft signals: only meaningful when there is an actual crash to attribute.
  if (hasCrash && (raw.changes?.recent_drivers?.length ?? 0) > 0) {
    drv += 1;
    evidence_basis.push(`${raw.changes!.recent_drivers.length} recently changed driver(s) + crashes present (+1 driver)`);
  }
  if (hasCrash && !wheaPresent) {
    drv += 1;
    evidence_basis.push(`crashes present with no WHEA hardware evidence (+1 driver)`);
  }

  const driver_indicator = indicatorFromScore(drv, thresholds.drvHighAt, thresholds.drvMediumAt);

  // --- Confidence (server-computed; the host may not raise it) -----------
  let confidence: Indicator;
  const hwHigh = hardware_indicator === "high";
  const drvHigh = driver_indicator === "high";
  if (!hasCrash && !wheaPresent) {
    confidence = "low";
  } else if (hwHigh && drvHigh) {
    confidence = "medium"; // conflicting strong signals -> ambiguous, not high
  } else if (hwHigh) {
    confidence =
      (sev && sev.fatal > 0) || memDiagErrors || corr.level === "strong" ? "high" : "medium";
  } else if (drvHigh) {
    confidence = dominantIsDriver && dominantShare >= thresholds.dominantDriverShare ? "high" : "medium";
  } else {
    confidence = hardware_indicator === "medium" || driver_indicator === "medium" ? "medium" : "low";
  }

  // --- Caveats (and confidence downgrades for shaky evidence) -----------
  if (raw.collection_meta?.timed_out) {
    caveats.push("Collection timed out; evidence may be partial and the indicators less reliable.");
    confidence = lower(confidence);
  }
  if (whea?.classification_sampled) {
    caveats.push(
      `WHEA component classification used a recent sample of ${whea.classified_records ?? "?"} of ${wheaTotal} records.`,
    );
  }
  if (whea?.correlation_times_sampled) {
    // The raw WHEA timestamps feeding the BSOD time-correlation were capped to the
    // most recent set, so older clustering may be invisible — the correlation is a
    // lower bound, not a complete picture.
    caveats.push(
      "Raw WHEA timestamps for BSOD correlation were capped (older records dropped); the time correlation may understate clustering across the full window.",
    );
  }
  if (wheaPresent && !hasCrash) {
    caveats.push(
      "WHEA hardware errors are present but no BSOD/bugcheck was recorded in the window; corrected errors can accumulate without a crash — treat as a watch item.",
    );
  }
  if (!hasCrash && !wheaPresent) {
    caveats.push(
      hasNonFatalRecovery
        ? "No BSOD/bugcheck and no WHEA in the window, but non-fatal issues are present (GPU TDR / LiveKernelReports / a CodeIntegrity block) — see notes; treat as a watch item rather than a clean bill of health."
        : "No crashes and no WHEA errors in the window; there is nothing to diagnose.",
    );
  }
  // Indicator thresholds are unvalidated heuristics (no labeled dataset); when any
  // indicator is high, tell the host to treat it as a prior, not a measurement.
  if (hardware_indicator === "high" || driver_indicator === "high") {
    caveats.push(
      "Indicators use unvalidated heuristic thresholds; treat them as a prior and verify against the raw evidence_basis.",
    );
  }

  // --- Notes (factual observations, English; LLM localizes the report) -
  if (wheaPresent) {
    const parts: string[] = [`WHEA hardware errors: ${wheaTotal}`];
    if (sev) {
      const segs: string[] = [];
      if (sev.corrected) segs.push(`Corrected ${sev.corrected}`);
      if (sev.fatal) segs.push(`Fatal/Uncorrectable ${sev.fatal}`);
      if (sev.recoverable) segs.push(`Recoverable ${sev.recoverable}`);
      if (segs.length) parts.push(`(${segs.join(", ")})`);
    }
    notes.push(parts.join(" "));
    if (comp && comp !== "unknown") {
      const dist = whea?.component_distribution;
      const distStr = dist
        ? " [" + Object.entries(dist).map(([k, v]) => `${k}:${v}`).join(", ") + "]"
        : "";
      // component_distribution counts records CONTAINING each component (de-duped per
      // record), not a partition: a record can carry several sections, so the values can
      // sum beyond the classified-record count. Say so when they overlap, so the report
      // does not read "N cache + N memory" as two separate faults; the deterministic
      // classification is `comp` (e.g. "mixed"), not any single component.
      const classified = whea?.classified_records;
      let overlapNote = "";
      if (dist && classified) {
        const sum = Object.values(dist).reduce((a, b) => a + b, 0);
        if (sum > classified) {
          overlapNote = ` — these count records containing each component (a record may have several sections, so they sum beyond ${classified} classified records); the classification is "${comp}", not any single component`;
        }
      }
      notes.push(`WHEA CPER decode: ${comp}${distStr}${overlapNote}`);
    }
    if (sev && sev.fatal > 0) {
      notes.push("Uncorrectable WHEA error present: strong hardware-failure signal");
    }
  } else {
    notes.push("No WHEA hardware-error records");
  }

  // CPU microcode: state the running-vs-BIOS-baseline relationship as a fact, so the host
  // LLM cannot invent a "newer microcode is available, apply it first" verdict from two raw
  // revision numbers. Windows loads its own microcode at boot, so running >= the BIOS
  // baseline is normal and means no OS-level update is pending. Whether a newer revision
  // exists upstream is NOT knowable offline — never imply one (that would need network data).
  const mcCur = raw.system_env?.microcode_current;
  const mcBios = raw.system_env?.microcode_bios;
  if (mcCur && mcBios) {
    const cur = Number(mcCur);
    const bios = Number(mcBios);
    if (Number.isFinite(cur) && Number.isFinite(bios)) {
      if (cur >= bios) {
        notes.push(
          `CPU microcode: running ${mcCur} >= BIOS baseline ${mcBios} (Windows loads microcode at boot) — no OS-level microcode update is pending; whether a newer revision exists upstream is not knowable offline, so do not assume one`,
        );
      } else {
        notes.push(
          `CPU microcode: running ${mcCur} is OLDER than the BIOS baseline ${mcBios} — unusual; reapplying the BIOS/firmware microcode may be warranted`,
        );
      }
    }
  }

  if (distinct >= 3) {
    notes.push(
      `${distinct} distinct bugcheck codes (${distinctNonDriver} non-driver): a non-driver mix raises the likelihood of hardware (RAM/CPU/power/heat)`,
    );
  } else if (distinct > 0) {
    notes.push(`${distinct} distinct bugcheck code(s)`);
  }

  if (hardwareHits.length > 0) {
    const names = hardwareHits.map((c) => `${c.code} ${c.name}`.trim()).join(", ");
    notes.push(`Hardware-class bugcheck(s) found: ${names}`);
  }
  if (dominantIsDriver && dominantShare >= thresholds.dominantDriverShare) {
    notes.push(
      `Bugchecks concentrated on ${dominant!.code} ${dominant!.name} (${Math.round(dominantShare * 100)}%): suspect a specific driver`,
    );
  }

  if (corr.level === "strong") {
    notes.push(`WHEA errors cluster within 15 min before BSODs (${corr.hits}/${corr.total} BSODs)`);
  } else if (corr.level === "weak") {
    notes.push(`WHEA errors observed before some BSODs (${corr.hits}/${corr.total} BSODs)`);
  }

  const recentDrivers = raw.changes?.recent_drivers?.length ?? 0;
  if (recentDrivers > 0 && hasCrash) {
    notes.push(`${recentDrivers} recently changed driver(s) (check as a possible trigger)`);
  }

  // CodeIntegrity-blocked images (events 3033/3077): surfaced for the host to weigh,
  // but NOT scored — a blocked image is often a benign unsigned binary that never
  // loaded, so it must not move the driver indicator on its own.
  const blockedImages = raw.integrity?.blocked_images ?? [];
  if (blockedImages.length > 0) {
    const shown = blockedImages.slice(0, 5).join(", ");
    notes.push(
      `CodeIntegrity blocked ${blockedImages.length} image(s): ${shown}${blockedImages.length > 5 ? ", …" : ""} ` +
        `— a blocked/unsigned driver can be a crash culprit or a benign block; verify against the crash timeline`,
    );
  }

  // Non-fatal recoveries (GPU TDR, LiveKernelReports): surfaced for the host, not
  // scored — these are events the system survived, which a fatal-bugcheck view misses.
  const tdr = raw.live_recovery?.gpu_tdr;
  if (tdr && tdr.total > 0) {
    const drv = tdr.drivers?.length ? ` (${tdr.drivers.slice(0, 3).join(", ")})` : "";
    notes.push(
      `GPU TDR: ${tdr.total} timeout-recovery event(s)${tdr.not_recovered ? `, ${tdr.not_recovered} not recovered` : ""}${drv} ` +
        `— repeated TDRs point at the graphics driver or GPU (heat/power/overclock); these are non-fatal (no BSOD)`,
    );
  }
  const lkr = raw.live_recovery?.live_kernel_reports ?? [];
  if (lkr.length > 0) {
    const cats = [...new Set(lkr.map((r) => r.category).filter(Boolean))].slice(0, 4).join(", ");
    notes.push(`${lkr.length} LiveKernelReports dump(s) (non-fatal kernel recoveries${cats ? `: ${cats}` : ""})`);
  }

  // Driver-change <-> crash-onset correlation (temporal only, NOT causal): did
  // crashes begin shortly AFTER a driver was changed?
  let onsetDriver: { device: string; detail: string } | null = null;
  if (hasCrash && bsodTimes.length > 0) {
    const firstBsod = bsodTimes[0]!;
    const onsetWindowMs = 14 * 24 * 60 * 60 * 1000;
    for (const d of raw.changes?.recent_drivers ?? []) {
      const dt = d.date ? Date.parse(d.date) : NaN;
      if (Number.isFinite(dt) && dt <= firstBsod && firstBsod - dt <= onsetWindowMs) {
        const days = Math.round((firstBsod - dt) / (24 * 60 * 60 * 1000));
        const label = `${d.device ?? "a driver"}${d.version ? ` ${d.version}` : ""}`;
        notes.push(`Crashes began ~${days} day(s) after the driver date of ${label} — possible trigger (this is the driver's build date, not necessarily its install date; temporal, not proof)`);
        evidence_basis.push(`crash onset within ${days}d of driver date: ${label}`);
        if (d.device) onsetDriver = { device: d.device, detail: `driver dated ~${days}d before the first crash (build date, not necessarily install; temporal, not proof)` };
        break;
      }
    }
  }

  // Memory diagnostics result (v2.x): durable, no-admin signal.
  if (memDiagErrors) {
    notes.push("Windows Memory Diagnostic found memory errors: strong DRAM hardware signal");
  } else if (memDiag?.last_result === "passed") {
    notes.push(`Windows Memory Diagnostic last passed${memDiag.last_time ? ` (${memDiag.last_time})` : ""} (weakens the RAM hypothesis)`);
  }

  // Storage health / SMART (v2.x): surface concerning disks.
  const badDisks = (raw.storage?.disks ?? []).filter(
    (d) =>
      (d.health && d.health !== "Healthy" && d.health !== "") ||
      (d.read_errors_uncorrected ?? 0) > 0 ||
      (d.write_errors_uncorrected ?? 0) > 0 ||
      (d.wear_pct ?? 0) >= 80,
  );
  if (badDisks.length > 0) {
    notes.push(
      `Storage health concern: ${badDisks
        .map((d) => `${d.device ?? "disk"} (health=${d.health}${d.wear_pct != null ? `, wear ${d.wear_pct}%` : ""})`)
        .join("; ")}`,
    );
    evidence_basis.push(`${badDisks.length} disk(s) reporting degraded health/wear/uncorrected errors`);
  }

  if (raw.timeline?.boot_loop_detected) notes.push("Boot-loop pattern detected");

  // --- Suspect drivers (no-admin attribution) ---------------------------
  // Cross-reference the driver-name signals available WITHOUT admin so the host can
  // name a likely culprit even when the faulting module (minidump) is unreadable.
  // Deduped by a normalized key (strip .sys/.dll/.exe + lowercase) so a TDR driver
  // "nvlddmkm" and a CodeIntegrity-blocked "nvlddmkm.sys" merge into one corroborated
  // suspect. These are aggregated FACTS surfaced for the host, not a scored verdict.
  const suspects = new Map<string, { name: string; sources: Set<string>; details: string[] }>();
  const addSuspect = (rawName: string, source: string, detail?: string): void => {
    const name = (rawName ?? "").trim();
    if (!name) return;
    const key = name.toLowerCase().replace(/\.(sys|dll|exe)$/, "");
    const display = name.replace(/\.(sys|dll|exe)$/i, "");
    const e = suspects.get(key) ?? { name: display, sources: new Set<string>(), details: [] };
    e.sources.add(source);
    if (detail) e.details.push(detail);
    suspects.set(key, e);
  };
  for (const d of raw.live_recovery?.gpu_tdr?.drivers ?? []) addSuspect(d, "gpu_tdr", "GPU timeout-recovery (TDR)");
  for (const img of raw.integrity?.blocked_images ?? []) addSuspect(img, "codeintegrity_block", "blocked by CodeIntegrity");
  if (onsetDriver) addSuspect(onsetDriver.device, "recent_change_before_crash", onsetDriver.detail);
  const suspect_drivers: SuspectDriver[] = [...suspects.values()]
    .sort((a, b) => b.sources.size - a.sources.size)
    .map((e) => ({
      name: e.name,
      sources: [...e.sources],
      ...(e.details.length ? { detail: [...new Set(e.details)].join("; ") } : {}),
    }));
  if (suspect_drivers.length > 0) {
    const corroborated = suspect_drivers.filter((s) => s.sources.length > 1).map((s) => s.name);
    const shown = suspect_drivers.slice(0, 5).map((s) => `${s.name} [${s.sources.join("+")}]`).join(", ");
    notes.push(
      `Suspect driver(s) from no-admin evidence: ${shown}` +
        (corroborated.length ? ` — corroborated across sources: ${corroborated.join(", ")}` : "") +
        ". Aggregated facts (TDR / CodeIntegrity block / recent change), not a confirmed culprit; confirm with an elevated minidump analysis.",
    );
  }

  // --- Plain-text verdict card (human-first, code-derived scaffold) ------
  const rank: Record<Indicator, number> = { low: 0, medium: 1, high: 2 };
  let lean: string;
  if (!hasCrash && !wheaPresent)
    lean = hasNonFatalRecovery ? "NON-FATAL ISSUES (no BSOD) — watch item" : "NOTHING TO DIAGNOSE";
  else if (rank[hardware_indicator] === rank[driver_indicator])
    lean = rank[hardware_indicator] === 0 ? "INCONCLUSIVE" : "MIXED (hardware + driver signals)";
  else lean = rank[hardware_indicator] > rank[driver_indicator] ? "HARDWARE-leaning" : "DRIVER-leaning";

  const factBits: string[] = [];
  if (hasCrash) factBits.push(`bugchecks=${totalBugchecks} (${distinct} code${distinct === 1 ? "" : "s"})`);
  if (wheaPresent) {
    const sevBits = sev
      ? [sev.fatal ? `Fatal ${sev.fatal}` : "", sev.recoverable ? `Recoverable ${sev.recoverable}` : "", sev.corrected ? `Corrected ${sev.corrected}` : ""].filter(Boolean).join(", ")
      : "";
    factBits.push(`WHEA=${wheaTotal}${sevBits ? ` (${sevBits})` : ""}${comp && comp !== "unknown" ? `, component ${comp}` : ""}`);
  }
  const cardLines = [
    `VERDICT (code-derived, advisory): ${lean} — confidence ${confidence} (server ceiling; the report must not exceed it)`,
    `indicators: hardware=${hardware_indicator}, driver=${driver_indicator}; WHEA->BSOD correlation=${corr.level}`,
  ];
  if (factBits.length) cardLines.push(`facts: ${factBits.join("; ")}`);
  if (evidence_basis.length) cardLines.push(`why: ${evidence_basis.slice(0, 3).join("; ")}`);
  if (suspect_drivers.length) {
    cardLines.push(
      `suspect drivers (no-admin, not confirmed): ${suspect_drivers
        .slice(0, 4)
        .map((s) => (s.sources.length > 1 ? `${s.name} (${s.sources.length} sources)` : s.name))
        .join(", ")}`,
    );
  }
  if (caveats.length) cardLines.push(`caveat: ${caveats[0]}`);
  const card = cardLines.join("\n");

  return {
    distinct_bugcheck_codes: distinct,
    whea_present: wheaPresent,
    whea_bsod_time_correlation: corr.level,
    hardware_indicator,
    driver_indicator,
    confidence,
    evidence_basis,
    notes,
    caveats,
    suspect_drivers,
    card,
  };
}
