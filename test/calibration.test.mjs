// Living spec: the default thresholds must reproduce each labeled corpus case's
// expected deterministic outputs. A threshold or scoring change that shifts any
// case surfaces here. Run `npm run calibrate` for the full table + a threshold
// sensitivity sweep, then update test/corpus/cases.mjs intentionally if a shift
// is correct (it is the encoded design intent, not an arbitrary snapshot).
import test from "node:test";
import assert from "node:assert/strict";
import { computeSignals } from "../dist/lib/signals.js";
import { CORPUS } from "./corpus/cases.mjs";

const FIELDS = ["hardware_indicator", "driver_indicator", "confidence", "whea_bsod_time_correlation"];

for (const c of CORPUS) {
  test(`corpus: ${c.name} (${c.label})`, () => {
    const s = computeSignals(c.evidence);
    const got = Object.fromEntries(FIELDS.map((f) => [f, s[f]]));
    assert.deepEqual(got, c.expect, `${c.name} drifted — ${c.note}`);
  });
}
