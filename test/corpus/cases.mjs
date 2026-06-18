// Labeled calibration corpus for the deterministic signal scorer.
//
// Each case pairs a RawCollection (golden fixture or synthetic) with the EXPECTED
// deterministic outputs under the default thresholds — the design intent the scorer
// must reproduce. The regression test (test/calibration.test.mjs) locks `expect`;
// the sweep (scripts/calibrate.mjs) reports how sensitive each case is to each
// threshold knob.
//
// HONESTY NOTE: these are curated / synthetic cases, NOT independently triaged real
// crashes. This corpus therefore measures the STABILITY of the encoded design intent
// under threshold changes — it is NOT a ground-truth accuracy benchmark. Real labeled
// crash data is required to truly calibrate the thresholds. See calibration/README.md.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const fixture = (n) => JSON.parse(readFileSync(resolve(here, "..", "fixtures", n), "utf8"));

// Minimal RawCollection with the sections computeSignals reads; `over` fills the rest.
function ev(over) {
  return {
    bugchecks: { total: 0, by_code: [], events: [] },
    whea: { total: 0, by_day: [], decoded_sample: [], component_classification: "unknown" },
    timeline: { boot_loop_detected: false },
    changes: { recent_hotfixes: [], recent_drivers: [] },
    integrity: { codeintegrity_events_by_id: [] },
    collection_meta: { time_window_days: 30, skipped: [], errors: [] },
    _raw_bugcheck_times: [],
    _raw_whea_times: [],
    ...over,
  };
}

export const CORPUS = [
  {
    name: "golden:hardware-cache",
    source: "golden-fixture",
    label: "hardware",
    note: "608 WHEA, cache component, strong WHEA-before-BSOD correlation; a 0xD1 + recent driver change also lift driver to medium (a real mixed case), but hardware dominates.",
    evidence: fixture("hardware-cache.json"),
    expect: { hardware_indicator: "high", driver_indicator: "medium", confidence: "high", whea_bsod_time_correlation: "strong" },
  },
  {
    name: "golden:driver",
    source: "golden-fixture",
    label: "driver",
    note: "Repeated 0xD1, no WHEA.",
    evidence: fixture("driver.json"),
    expect: { hardware_indicator: "low", driver_indicator: "high", confidence: "high", whea_bsod_time_correlation: "none" },
  },
  {
    name: "golden:clean",
    source: "golden-fixture",
    label: "inconclusive",
    note: "No crashes, no WHEA.",
    evidence: fixture("clean.json"),
    expect: { hardware_indicator: "low", driver_indicator: "low", confidence: "low", whea_bsod_time_correlation: "none" },
  },
  {
    name: "memtest-errors",
    source: "synthetic",
    label: "hardware",
    note: "Windows Memory Diagnostic reported errors (definitive DRAM fault).",
    evidence: ev({
      bugchecks: { total: 2, by_code: [{ code: "0x0000001a", name: "MEMORY_MANAGEMENT", count: 2, first: null, last: null }], events: [] },
      memory_diagnostics: { ran: true, last_result: "errors", last_time: "2026-06-10T00:00:00Z", passed: 0, errors: 1 },
    }),
    expect: { hardware_indicator: "high", driver_indicator: "low", confidence: "high", whea_bsod_time_correlation: "none" },
  },
  {
    name: "degraded-storage",
    source: "synthetic",
    label: "inconclusive",
    note: "0x7A + degraded SMART surfaces a disk watch-item, but there is no dedicated disk indicator.",
    evidence: ev({
      bugchecks: { total: 1, by_code: [{ code: "0x0000007a", name: "KERNEL_DATA_INPAGE_ERROR", count: 1, first: null, last: null }], events: [] },
      storage: { disks: [{ device: "NVMe SSD", media_type: "SSD", health: "Warning", operational: "Degraded", wear_pct: 92, read_errors_uncorrected: 3, write_errors_uncorrected: 0 }], reliability_counters_available: true },
    }),
    expect: { hardware_indicator: "low", driver_indicator: "low", confidence: "low", whea_bsod_time_correlation: "none" },
  },
  {
    name: "single-corrected-whea",
    source: "synthetic",
    label: "inconclusive",
    note: "One corrected WHEA, no crash — a watch item, not a fault.",
    evidence: ev({
      whea: { total: 1, by_day: [{ date: "2026-06-01", count: 1 }], decoded_sample: [], component_classification: "cache", severity_summary: { corrected: 1, fatal: 0, recoverable: 0, info: 0, other: 0 } },
    }),
    expect: { hardware_indicator: "low", driver_indicator: "low", confidence: "low", whea_bsod_time_correlation: "none" },
  },
  {
    name: "single-bsod-corrected-whea-coincidence",
    source: "synthetic",
    label: "hardware (weak)",
    note: "One crash coinciding with benign corrected WHEA — a weak (medium) hardware lean, must NOT reach strong/high.",
    evidence: ev({
      bugchecks: { total: 1, by_code: [{ code: "0x0000001e", name: "KMODE_EXCEPTION_NOT_HANDLED", count: 1, first: "2026-06-10T12:00:00Z", last: "2026-06-10T12:00:00Z" }], events: [] },
      whea: { total: 3, by_day: [{ date: "2026-06-10", count: 3 }], decoded_sample: [], component_classification: "cache", severity_summary: { corrected: 3, fatal: 0, recoverable: 0, info: 0, other: 0 } },
      _raw_bugcheck_times: ["2026-06-10T12:00:00Z"],
      _raw_whea_times: ["2026-06-10T11:50:00Z"],
    }),
    expect: { hardware_indicator: "medium", driver_indicator: "low", confidence: "medium", whea_bsod_time_correlation: "weak" },
  },
  {
    name: "info-whea-spike",
    source: "synthetic",
    label: "inconclusive",
    note: "9999 info-level WHEA in a day — noise, must not inflate the hardware volume score.",
    evidence: ev({
      bugchecks: { total: 1, by_code: [{ code: "0x0000001e", name: "KMODE_EXCEPTION_NOT_HANDLED", count: 1, first: null, last: null }], events: [] },
      whea: { total: 9999, by_day: [{ date: "2026-06-01", count: 9999 }], decoded_sample: [], component_classification: "unknown", severity_summary: { corrected: 3, fatal: 0, recoverable: 0, info: 9996, other: 0 } },
    }),
    expect: { hardware_indicator: "low", driver_indicator: "low", confidence: "low", whea_bsod_time_correlation: "none" },
  },
  {
    name: "three-driver-codes",
    source: "synthetic",
    label: "driver",
    note: "Three distinct driver-class codes; driver-leaning, hardware must NOT inflate.",
    evidence: ev({
      bugchecks: { total: 9, by_code: [
        { code: "0x000000d1", name: "DRIVER_IRQL_NOT_LESS_OR_EQUAL", count: 3, first: null, last: null },
        { code: "0x00000133", name: "DPC_WATCHDOG_VIOLATION", count: 3, first: null, last: null },
        { code: "0x0000009f", name: "DRIVER_POWER_STATE_FAILURE", count: 3, first: null, last: null },
      ], events: [] },
    }),
    expect: { hardware_indicator: "low", driver_indicator: "medium", confidence: "medium", whea_bsod_time_correlation: "none" },
  },
  {
    name: "concentrated-driver",
    source: "synthetic",
    label: "driver",
    note: "One driver code dominates (>=60%) with crashes + a recent driver change — strong single-driver signal.",
    evidence: ev({
      bugchecks: { total: 10, by_code: [
        { code: "0x000000d1", name: "DRIVER_IRQL_NOT_LESS_OR_EQUAL", count: 9, first: null, last: null },
        { code: "0x0000000a", name: "IRQL_NOT_LESS_OR_EQUAL", count: 1, first: null, last: null },
      ], events: [] },
      changes: { recent_hotfixes: [], recent_drivers: [{ device: "nicdrv", version: "2.1", date: "2026-06-01T00:00:00Z" }] },
    }),
    expect: { hardware_indicator: "low", driver_indicator: "high", confidence: "high", whea_bsod_time_correlation: "none" },
  },
  {
    name: "recent-driver-no-crash",
    source: "synthetic",
    label: "inconclusive",
    note: "Recent driver change but ZERO crashes — soft signals must not manufacture a fault.",
    evidence: ev({
      changes: { recent_hotfixes: [], recent_drivers: [{ device: "GPU", version: "1.0", date: "2026-06-01T00:00:00Z" }] },
    }),
    expect: { hardware_indicator: "low", driver_indicator: "low", confidence: "low", whea_bsod_time_correlation: "none" },
  },
];
