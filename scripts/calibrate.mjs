// Calibration harness for the deterministic signal scorer.
//   1) Reports each corpus case's outputs under DEFAULT_THRESHOLDS vs its locked
//      expectation (a drift check; non-zero exit on drift).
//   2) Sweeps each tunable threshold over a small range and reports how many cases
//      diverge from their default-threshold baseline — a SENSITIVITY analysis that
//      flags which thresholds are load-bearing and which cases sit on a boundary.
//
// This is sensitivity analysis over CURATED/synthetic cases, NOT a ground-truth
// accuracy benchmark — real labeled crash data is needed for true calibration.
// See calibration/README.md. Run: npm run calibrate
import { computeSignals, DEFAULT_THRESHOLDS } from "../dist/lib/signals.js";
import { CORPUS } from "../test/corpus/cases.mjs";

const FIELDS = ["hardware_indicator", "driver_indicator", "confidence", "whea_bsod_time_correlation"];
const pick = (s) => Object.fromEntries(FIELDS.map((f) => [f, s[f]]));
const eq = (a, b) => FIELDS.every((f) => a[f] === b[f]);

// --- 1) Default table + drift check -----------------------------------------
let drift = 0;
console.log("=== Corpus under DEFAULT_THRESHOLDS ===");
for (const c of CORPUS) {
  const got = pick(computeSignals(c.evidence, DEFAULT_THRESHOLDS));
  const ok = c.expect ? eq(got, c.expect) : null;
  if (ok === false) drift++;
  const tag = ok === null ? "(no expect)" : ok ? "ok" : "DRIFT";
  console.log(
    `${c.name.padEnd(42)} hw=${got.hardware_indicator.padEnd(6)} drv=${got.driver_indicator.padEnd(6)} ` +
      `conf=${got.confidence.padEnd(6)} corr=${got.whea_bsod_time_correlation.padEnd(6)} [${tag}]`,
  );
}
console.log(`\n${CORPUS.length} cases, ${drift} drifted from expectation.\n`);

// --- 2) Threshold sweep (sensitivity) ---------------------------------------
const baseline = CORPUS.map((c) => pick(computeSignals(c.evidence, DEFAULT_THRESHOLDS)));
const SWEEPS = {
  hwHighAt: [3, 4, 5],
  hwMediumAt: [1, 2, 3],
  drvHighAt: [2, 3, 4],
  wheaVolumeHigh: [30, 50, 80],
  wheaBurstPerDay: [10, 20, 30],
  wheaMinForComponent: [3, 5, 10],
  correlationStrongFraction: [0.34, 0.5, 0.67],
  dominantDriverShare: [0.5, 0.6, 0.75],
};
console.log("=== Threshold sensitivity (count of cases that change vs the default baseline) ===");
for (const [knob, values] of Object.entries(SWEEPS)) {
  const cells = values.map((v) => {
    const th = { ...DEFAULT_THRESHOLDS, [knob]: v };
    const changed = CORPUS.filter((c, i) => !eq(pick(computeSignals(c.evidence, th)), baseline[i]));
    const mark = v === DEFAULT_THRESHOLDS[knob] ? "*" : " ";
    return `${mark}${v}=>${changed.length}`;
  });
  console.log(`${knob.padEnd(26)} ${cells.join("   ")}`);
}
console.log(
  "\n(* = current default. A higher change-count means the knob is more load-bearing /\n" +
    " the corpus has cases near that boundary. With only synthetic cases this is a\n" +
    " stability map, not an accuracy measure — add real labeled cases to calibrate.)",
);
process.exitCode = drift > 0 ? 1 : 0;
