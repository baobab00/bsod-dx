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

## Contributed cases: what a label can and cannot calibrate

Community cases arrive via the [issue form](../.github/ISSUE_TEMPLATE/calibration-case.yml)
and the `calibration-intake` workflow as a **whitelist projection + a confirmed
`root_cause` label**, landing in `test/corpus/contributed/` with a paste-ready draft
entry (`case-<n>.draft.md`). Two structural limits bound how far that label can move a
threshold — know them before promoting a case:

- **Label → indicator is many-to-two.** The contributor picks one of 11 `root_cause`
  values, but the scorer only emits a **hardware** and a **driver** indicator (plus a
  confidence ceiling and the WHEA↔BSOD correlation). The draft maps
  `cpu / cpu_cache / memory_dimm / firmware_microcode / psu / storage / thermal` →
  `hardware`, `gpu_driver / other_driver` → `driver`, `software_os` → `software`,
  `unresolved` → `inconclusive`. There is **no dedicated signal for thermal, psu,
  storage, or software_os today**, so a case with one of those labels can only confirm
  the coarse hardware/driver lean — it cannot tune a thermal/psu/etc. detector because
  none exists. Treat those labels as markers for *future* signal work, not as something
  the current thresholds can be fit to.

- **The projection is lossy by design, so some knobs are un-sweepable from it.** To stay
  PII-safe the projection drops raw per-event timestamps (`_raw_*_times`) and per-day
  WHEA counts (`whea.by_day`). The `correlationStrongFraction` and `wheaBurstPerDay`
  knobs read exactly those dropped fields, so a case reconstructed from a projection
  **cannot** exercise them — the draft's reconstructed `evidence` reproduces only the
  volume/severity/component and bugcheck-code signals. Re-deriving `expect` for such a
  case (the manual promotion step) reflects this gap; do not expect the contributor's
  reported correlation/burst values to reproduce.
