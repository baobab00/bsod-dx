# Signal threshold calibration

The deterministic scorer in `src/lib/signals.ts` turns counted evidence into the
hardware/driver indicators and the confidence ceiling. Its thresholds (score cut
points, WHEA volume/burst, correlation window, dominant-code share, …) are
**documented but UNVALIDATED heuristics** — there is no labeled corpus of real,
triaged crashes to fit them to. This directory is the apparatus to change that as
real data accrues.

## What exists today

- **Injectable thresholds.** `DEFAULT_THRESHOLDS` (exported from `signals.ts`) holds
  every tunable knob; `computeSignals(raw, thresholds)` takes an override, so a sweep
  can vary them without touching the scorer.
- **Labeled corpus.** `test/corpus/cases.mjs` — the three golden fixtures plus curated
  synthetic cases, each with the EXPECTED deterministic outputs (the design intent).
- **Regression / living spec.** `test/calibration.test.mjs` asserts the default
  thresholds reproduce every case's expectation (runs as part of `npm test`). A scoring
  or threshold change that shifts a case fails here.
- **Sensitivity sweep.** `npm run calibrate` prints the corpus table (a drift check)
  and, for each threshold, how many cases change as it moves — flagging which knobs are
  load-bearing and which cases sit on a boundary.

## Honest status and limits

The corpus is **synthetic and small**. So `npm run calibrate` measures the *stability
of the encoded design intent* under threshold changes — it is **not a ground-truth
accuracy benchmark**. Several knobs (WHEA volume/burst, min-for-component, correlation
fraction, dominant share) show zero corpus sensitivity today simply because no
synthetic case sits near their boundary — that gap is itself a finding. True
calibration (precision/recall, defensible threshold values) requires **real,
independently triaged crash cases**.

## Adding a case

Append an entry to `CORPUS` in `test/corpus/cases.mjs`: a `name`, a `source`
(`real` once you have genuine triaged data), a human `label`/`note`, the `evidence`
(a `RawCollection` — a redacted `collect_crash_evidence` payload works), and `expect`
(run `npm run calibrate`, confirm the computed outputs are correct, then lock them).
Prefer real, triaged crashes and mark synthetic ones as such; the value of this
corpus grows directly with the share of real cases in it.
