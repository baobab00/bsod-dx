import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import {
  computeSignals,
  HARDWARE_CODES,
  HARDWARE_CODES_WITH_WHEA,
  DRIVER_CODES,
} from "../dist/lib/signals.js";

const here = dirname(fileURLToPath(import.meta.url));
const load = (n) => JSON.parse(readFileSync(resolve(here, "fixtures", n), "utf8"));

test("hardware/cache golden case -> hardware high, strong WHEA-BSOD correlation, high confidence", () => {
  const s = computeSignals(load("hardware-cache.json"));
  assert.equal(s.whea_present, true);
  assert.equal(s.distinct_bugcheck_codes, 5);
  assert.equal(s.whea_bsod_time_correlation, "strong");
  assert.equal(s.hardware_indicator, "high");
  assert.equal(s.confidence, "high");
  assert.ok(s.notes.some((n) => n.includes("608")), "should note WHEA count");
  assert.ok(s.notes.some((n) => n.includes("cache")), "should note cache component");
  assert.ok(s.evidence_basis.length > 0, "should expose the counted evidence basis");
});

const minimalRaw = (over = {}) => ({
  bugchecks: { total: 0, by_code: [], events: [] },
  whea: { total: 0, by_day: [], decoded_sample: [], component_classification: "unknown" },
  timeline: { boot_loop_detected: false },
  changes: { recent_hotfixes: [], recent_drivers: [] },
  integrity: { codeintegrity_events_by_id: [] },
  collection_meta: { time_window_days: 30, skipped: [], errors: [] },
  _raw_bugcheck_times: [],
  _raw_whea_times: [],
  ...over,
});

test("microcode note: running >= BIOS baseline -> no pending update, never implies a newer one is available", () => {
  const s = computeSignals(minimalRaw({ system_env: { microcode_current: "0xDE", microcode_bios: "0xD6" } }));
  const mc = s.notes.find((n) => n.includes("microcode"));
  assert.ok(mc, "should emit a microcode note");
  assert.ok(mc.includes("no OS-level microcode update is pending"), "states no pending update");
  assert.ok(!/available/i.test(mc), "must not imply a newer microcode is available");
});

test("microcode note: running OLDER than BIOS baseline -> flagged as unusual", () => {
  const s = computeSignals(minimalRaw({ system_env: { microcode_current: "0xD6", microcode_bios: "0xDE" } }));
  const mc = s.notes.find((n) => n.includes("microcode"));
  assert.ok(mc && /OLDER/.test(mc), "should flag running older than the BIOS baseline");
});

test("WHEA component distribution: overlapping per-record counts are clarified, not read as two faults", () => {
  const s = computeSignals(minimalRaw({
    bugchecks: { total: 1, by_code: [{ code: "0x00020001", count: 1 }], events: [] },
    whea: {
      total: 333,
      severity_summary: { corrected: 333, fatal: 0, recoverable: 0 },
      by_day: [],
      decoded_sample: [],
      component_classification: "mixed",
      component_distribution: { cpu_cache: 333, memory: 333 },
      classified_records: 333,
    },
  }));
  const cn = s.notes.find((n) => n.includes("WHEA CPER decode"));
  assert.ok(cn, "should emit a component note");
  assert.ok(cn.includes("mixed"), "classification should be surfaced");
  assert.ok(/records containing each component/.test(cn), "should clarify the per-record overlap");
});

test("driver case -> driver high, hardware low, no WHEA, high confidence", () => {
  const s = computeSignals(load("driver.json"));
  assert.equal(s.whea_present, false);
  assert.equal(s.driver_indicator, "high");
  assert.equal(s.hardware_indicator, "low");
  assert.equal(s.whea_bsod_time_correlation, "none");
  assert.equal(s.confidence, "high");
});

test("clean machine -> all indicators low, low confidence, nothing-to-diagnose caveat", () => {
  const s = computeSignals(load("clean.json"));
  assert.equal(s.whea_present, false);
  assert.equal(s.hardware_indicator, "low");
  assert.equal(s.driver_indicator, "low");
  assert.equal(s.distinct_bugcheck_codes, 0);
  assert.equal(s.whea_bsod_time_correlation, "none");
  assert.equal(s.confidence, "low");
  assert.ok(s.caveats.some((c) => c.toLowerCase().includes("nothing to diagnose")));
});

test("REGRESSION: stable machine + recent driver but ZERO crashes -> driver indicator low (not medium)", () => {
  // Reproduces the old false positive: recent_drivers(+1) and !wheaPresent(+1)
  // scored driver_indicator 'medium' on a machine that never crashed.
  const s = computeSignals({
    bugchecks: { total: 0, by_code: [], events: [] },
    whea: { total: 0, by_day: [], decoded_sample: [], component_classification: "unknown" },
    timeline: { boot_loop_detected: false },
    changes: { recent_hotfixes: [], recent_drivers: [{ device: "GPU", version: "1.0", date: "2026-06-01T00:00:00Z" }] },
    integrity: { codeintegrity_events_by_id: [] },
    collection_meta: { time_window_days: 30, skipped: [], errors: [] },
    _raw_bugcheck_times: [],
    _raw_whea_times: [],
  });
  assert.equal(s.driver_indicator, "low", "no crash must not yield a driver-fault indicator");
  assert.equal(s.hardware_indicator, "low");
  assert.equal(s.confidence, "low");
});

test("REGRESSION: three DRIVER-class codes must NOT inflate the hardware indicator", () => {
  // 0xD1 / 0x133 / 0x9F are all driver-class; the 'mixed codes -> hardware'
  // boost must not fire because none is a non-driver code.
  const s = computeSignals({
    bugchecks: {
      total: 9,
      by_code: [
        { code: "0x000000d1", name: "DRIVER_IRQL_NOT_LESS_OR_EQUAL", count: 3, first: null, last: null },
        { code: "0x00000133", name: "DPC_WATCHDOG_VIOLATION", count: 3, first: null, last: null },
        { code: "0x0000009f", name: "DRIVER_POWER_STATE_FAILURE", count: 3, first: null, last: null },
      ],
      events: [],
    },
    whea: { total: 0, by_day: [], decoded_sample: [], component_classification: "unknown" },
    timeline: { boot_loop_detected: false },
    changes: { recent_hotfixes: [], recent_drivers: [] },
    integrity: { codeintegrity_events_by_id: [] },
    collection_meta: { time_window_days: 30, skipped: [], errors: [] },
    _raw_bugcheck_times: [],
    _raw_whea_times: [],
  });
  assert.equal(s.hardware_indicator, "low", "all-driver code mix must not score hardware");
  // No dominant code (3 codes evenly split) so driver stays medium, not high —
  // the point is hardware must NOT be inflated by a driver-only code mix.
  assert.notEqual(s.driver_indicator, "low");
});

test("REGRESSION: a single corrected WHEA error + decoded component must not reach hardware medium", () => {
  const s = computeSignals({
    bugchecks: { total: 0, by_code: [], events: [] },
    whea: {
      total: 1,
      by_day: [{ date: "2026-06-01", count: 1 }],
      decoded_sample: [],
      component_classification: "cache",
      severity_summary: { corrected: 1, fatal: 0, recoverable: 0, info: 0, other: 0 },
    },
    timeline: { boot_loop_detected: false },
    changes: { recent_hotfixes: [], recent_drivers: [] },
    integrity: { codeintegrity_events_by_id: [] },
    collection_meta: { time_window_days: 30, skipped: [], errors: [] },
    _raw_bugcheck_times: [],
    _raw_whea_times: [],
  });
  assert.equal(s.hardware_indicator, "low", "one corrected error is too thin to score a component");
});

test("v2.x: Windows Memory Diagnostic errors -> hardware high + high confidence", () => {
  const s = computeSignals({
    bugchecks: {
      total: 2,
      by_code: [{ code: "0x0000001a", name: "MEMORY_MANAGEMENT", count: 2, first: null, last: null }],
      events: [],
    },
    whea: { total: 0, by_day: [], decoded_sample: [], component_classification: "unknown" },
    timeline: { boot_loop_detected: false },
    changes: { recent_hotfixes: [], recent_drivers: [] },
    integrity: { codeintegrity_events_by_id: [] },
    memory_diagnostics: { ran: true, last_result: "errors", last_time: "2026-06-10T00:00:00Z", passed: 0, errors: 1 },
    storage: { disks: [], reliability_counters_available: false },
    collection_meta: { time_window_days: 30, skipped: [], errors: [] },
    _raw_bugcheck_times: [],
    _raw_whea_times: [],
  });
  assert.equal(s.hardware_indicator, "high", "a definitive memtest failure is a strong hardware signal");
  assert.equal(s.confidence, "high");
  assert.ok(s.notes.some((n) => n.toLowerCase().includes("memory diagnostic")));
});

test("v2.x: degraded storage health surfaces a note", () => {
  const s = computeSignals({
    bugchecks: { total: 1, by_code: [{ code: "0x0000007a", name: "KERNEL_DATA_INPAGE_ERROR", count: 1, first: null, last: null }], events: [] },
    whea: { total: 0, by_day: [], decoded_sample: [], component_classification: "unknown" },
    timeline: { boot_loop_detected: false },
    changes: { recent_hotfixes: [], recent_drivers: [] },
    integrity: { codeintegrity_events_by_id: [] },
    memory_diagnostics: { ran: false, last_result: "unknown", last_time: null, passed: 0, errors: 0 },
    storage: {
      disks: [{ device: "NVMe SSD", media_type: "SSD", health: "Warning", operational: "Degraded", wear_pct: 92, temperature_c: 55, power_on_hours: 30000, read_errors_uncorrected: 3, write_errors_uncorrected: 0 }],
      reliability_counters_available: true,
    },
    collection_meta: { time_window_days: 30, skipped: [], errors: [] },
    _raw_bugcheck_times: [],
    _raw_whea_times: [],
  });
  assert.ok(s.notes.some((n) => n.toLowerCase().includes("storage health concern")));
});

test("timed-out collection lowers confidence and adds a caveat", () => {
  const base = load("driver.json");
  base.collection_meta.timed_out = true;
  const s = computeSignals(base);
  assert.ok(s.caveats.some((c) => c.toLowerCase().includes("timed out")));
  assert.notEqual(s.confidence, "high", "a partial collection must not stay high-confidence");
});

test("REGRESSION: a single BSOD coinciding with corrected WHEA is not 'strong' correlation nor hardware-high", () => {
  // The dangerous over-trust path: one real crash + benign corrected WHEA in the
  // 15-min window must NOT become hardware:high + confidence:high on a 1/1 ratio.
  const t = "2026-06-10T12:00:00Z";
  const s = computeSignals({
    bugchecks: { total: 1, by_code: [{ code: "0x0000001e", name: "KMODE_EXCEPTION_NOT_HANDLED", count: 1, first: t, last: t }], events: [] },
    whea: {
      total: 3, by_day: [{ date: "2026-06-10", count: 3 }], decoded_sample: [], component_classification: "cache",
      severity_summary: { corrected: 3, fatal: 0, recoverable: 0, info: 0, other: 0 },
    },
    timeline: { boot_loop_detected: false },
    changes: { recent_hotfixes: [], recent_drivers: [] },
    integrity: { codeintegrity_events_by_id: [] },
    collection_meta: { time_window_days: 30, skipped: [], errors: [] },
    _raw_bugcheck_times: [t],
    _raw_whea_times: ["2026-06-10T11:50:00Z"],
  });
  assert.notEqual(s.whea_bsod_time_correlation, "strong", "a 1/1 coincidence must not be 'strong'");
  assert.notEqual(s.hardware_indicator, "high", "corrected-only + single coincidence must not be hardware-high");
});

test("REGRESSION: an info-level WHEA day spike must not inflate the hardware volume score", () => {
  const s = computeSignals({
    bugchecks: { total: 1, by_code: [{ code: "0x0000001e", name: "KMODE_EXCEPTION_NOT_HANDLED", count: 1, first: null, last: null }], events: [] },
    whea: {
      total: 9999, by_day: [{ date: "2026-06-01", count: 9999 }], decoded_sample: [], component_classification: "unknown",
      severity_summary: { corrected: 3, fatal: 0, recoverable: 0, info: 9996, other: 0 },
    },
    timeline: { boot_loop_detected: false },
    changes: { recent_hotfixes: [], recent_drivers: [] },
    integrity: { codeintegrity_events_by_id: [] },
    collection_meta: { time_window_days: 30, skipped: [], errors: [] },
    _raw_bugcheck_times: [],
    _raw_whea_times: [],
  });
  // actionable = 3 (corrected); the 9996 info records must not trigger the burst boost.
  assert.ok(!s.evidence_basis.some((e) => /peak 9999/.test(e)), "must not report a peak exceeding actionable");
  assert.equal(s.hardware_indicator, "low", "info-only WHEA spike must not push hardware up");
});

test("CodeIntegrity blocked images surface a note but do NOT change the indicators", () => {
  const base = {
    bugchecks: { total: 1, by_code: [{ code: "0x000000d1", name: "DRIVER_IRQL_NOT_LESS_OR_EQUAL", count: 1, first: null, last: null }], events: [] },
    whea: { total: 0, by_day: [], decoded_sample: [], component_classification: "unknown" },
    timeline: { boot_loop_detected: false },
    changes: { recent_hotfixes: [], recent_drivers: [] },
    integrity: { codeintegrity_events_by_id: [] },
    collection_meta: { time_window_days: 30, skipped: [], errors: [] },
    _raw_bugcheck_times: [],
    _raw_whea_times: [],
  };
  const without = computeSignals(base);
  const withBlk = computeSignals({ ...base, integrity: { codeintegrity_events_by_id: [], blocked_images: ["baddrv.sys", "evil.dll"] } });
  assert.equal(withBlk.driver_indicator, without.driver_indicator, "a blocked image must not move the driver indicator");
  assert.equal(withBlk.hardware_indicator, without.hardware_indicator);
  assert.ok(withBlk.notes.some((n) => n.includes("CodeIntegrity blocked 2 image(s)") && n.includes("baddrv.sys")));
  assert.ok(!without.notes.some((n) => n.includes("CodeIntegrity blocked")));
});

test("GPU TDR and LiveKernelReports surface notes but do NOT change indicators", () => {
  const base = {
    bugchecks: { total: 0, by_code: [], events: [] },
    whea: { total: 0, by_day: [], decoded_sample: [], component_classification: "unknown" },
    timeline: { boot_loop_detected: false },
    changes: { recent_hotfixes: [], recent_drivers: [] },
    integrity: { codeintegrity_events_by_id: [] },
    collection_meta: { time_window_days: 30, skipped: [], errors: [] },
    _raw_bugcheck_times: [],
    _raw_whea_times: [],
  };
  const without = computeSignals(base);
  const withTdr = computeSignals({
    ...base,
    live_recovery: {
      gpu_tdr: { total: 3, recovered: 3, not_recovered: 0, first: null, last: null, drivers: ["nvlddmkm"] },
      live_kernel_reports: [{ category: "WATCHDOG", file: "x.dmp", time: null }],
    },
  });
  assert.equal(withTdr.hardware_indicator, without.hardware_indicator, "TDR must not move the hardware indicator");
  assert.equal(withTdr.driver_indicator, without.driver_indicator);
  assert.ok(withTdr.notes.some((n) => /GPU TDR: 3 timeout-recovery/.test(n) && n.includes("nvlddmkm")));
  assert.ok(withTdr.notes.some((n) => /LiveKernelReports dump\(s\)/.test(n) && n.includes("WATCHDOG")));
});

test("suspect_drivers: cross-references no-admin signals and corroborates by normalized name", () => {
  const t = "2026-06-10T12:00:00Z";
  const s = computeSignals({
    bugchecks: { total: 1, by_code: [{ code: "0x000000d1", name: "DRIVER_IRQL_NOT_LESS_OR_EQUAL", count: 1, first: t, last: t }], events: [] },
    whea: { total: 0, by_day: [], decoded_sample: [], component_classification: "unknown" },
    timeline: { boot_loop_detected: false },
    changes: { recent_hotfixes: [], recent_drivers: [{ device: "NVIDIA GeForce RTX 4080", version: "551.23", date: "2026-06-08T00:00:00Z" }] },
    integrity: { codeintegrity_events_by_id: [], blocked_images: ["nvlddmkm.sys"] },
    live_recovery: { gpu_tdr: { total: 3, recovered: 3, not_recovered: 0, first: null, last: null, drivers: ["nvlddmkm"] }, live_kernel_reports: [] },
    collection_meta: { time_window_days: 30, skipped: [], errors: [] },
    _raw_bugcheck_times: [t],
    _raw_whea_times: [],
  });
  // "nvlddmkm" (TDR) and "nvlddmkm.sys" (CI block) MERGE into one corroborated suspect.
  const nv = s.suspect_drivers.find((d) => d.name === "nvlddmkm");
  assert.ok(nv, "nvlddmkm should be a suspect");
  assert.deepEqual([...nv.sources].sort(), ["codeintegrity_block", "gpu_tdr"]);
  // The recently-changed device that precedes the crash is a separate suspect.
  assert.ok(s.suspect_drivers.some((d) => d.name.includes("NVIDIA GeForce") && d.sources.includes("recent_change_before_crash")));
  assert.match(s.card, /suspect drivers \(no-admin, not confirmed\):/);
  assert.ok(s.notes.some((n) => /Suspect driver\(s\) from no-admin/.test(n) && n.includes("corroborated")));
});

test("suspect_drivers: empty when no no-admin driver signals are present", () => {
  const s = computeSignals(load("clean.json"));
  assert.deepEqual(s.suspect_drivers, []);
});

test("non-fatal-only machine is a watch item, NOT 'nothing to diagnose' (no self-contradiction)", () => {
  const s = computeSignals({
    bugchecks: { total: 0, by_code: [], events: [] },
    whea: { total: 0, by_day: [], decoded_sample: [], component_classification: "unknown" },
    timeline: { boot_loop_detected: false },
    changes: { recent_hotfixes: [], recent_drivers: [] },
    integrity: { codeintegrity_events_by_id: [], blocked_images: ["evilthing.sys"] },
    live_recovery: { gpu_tdr: { total: 5, recovered: 4, not_recovered: 1, first: null, last: null, drivers: ["nvlddmkm"] }, live_kernel_reports: [] },
    collection_meta: { time_window_days: 30, skipped: [], errors: [] },
    _raw_bugcheck_times: [],
    _raw_whea_times: [],
  });
  assert.match(s.card, /NON-FATAL ISSUES \(no BSOD\)/);
  assert.ok(!/NOTHING TO DIAGNOSE/.test(s.card), "must not declare nothing to diagnose while naming suspects/TDR");
  assert.ok(!s.caveats.some((c) => /nothing to diagnose/i.test(c)), "the 'nothing to diagnose' caveat must not fire");
  assert.match(s.card, /suspect drivers \(no-admin, not confirmed\)/);
});

test("verdict card: code-derived plain-text summary reflects the indicators", () => {
  const hw = computeSignals(load("hardware-cache.json"));
  assert.match(hw.card, /VERDICT.*HARDWARE-leaning.*confidence high/i);
  assert.match(hw.card, /hardware=high/);
  assert.match(hw.card, /WHEA->BSOD correlation=strong/);
  assert.match(hw.card, /^caveat: /m, "should surface the first caveat");

  const driver = computeSignals(load("driver.json"));
  assert.match(driver.card, /DRIVER-leaning/);

  const clean = computeSignals(load("clean.json"));
  assert.match(clean.card, /NOTHING TO DIAGNOSE/);
});

test("DRIFT GUARD: signals code sets agree with the bugcheck-codes table categories", () => {
  // The classifier's hardware/driver sets and the lookup table's `category` field
  // must not contradict each other (the 0x7F-style inconsistency the review found).
  // Every classified code must be documented AND sit in a matching category bucket.
  const table = JSON.parse(
    readFileSync(resolve(here, "..", "dist", "resources", "bugcheck-codes.json"), "utf8"),
  );
  const codes = table.codes ?? table;
  const catOf = (n) => codes["0x" + n.toString(16).padStart(8, "0")]?.category ?? null;
  const HW_CATS = new Set(["hardware", "memory", "disk", "power", "firmware"]);
  const DRV_CATS = new Set(["driver", "gpu-driver"]);

  for (const n of [...HARDWARE_CODES, ...HARDWARE_CODES_WITH_WHEA]) {
    const c = catOf(n);
    assert.ok(c, `0x${n.toString(16)} must be documented in bugcheck-codes.json`);
    assert.ok(HW_CATS.has(c), `0x${n.toString(16)} is classified hardware-leaning but the table says '${c}'`);
  }
  for (const n of DRIVER_CODES) {
    const c = catOf(n);
    assert.ok(c, `0x${n.toString(16)} must be documented in bugcheck-codes.json`);
    assert.ok(DRV_CATS.has(c), `0x${n.toString(16)} is classified driver-leaning but the table says '${c}'`);
  }
});
