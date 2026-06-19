# Contributed calibration cases (inbox)

Each `case-<issue>.json` here is a community-submitted calibration case: a
**whitelist projection** of the signal vector (from `build_support_bundle` with
`purpose: "calibration"`) merged with the confirmed root-cause label from the
[Calibration case issue form](../../../.github/ISSUE_TEMPLATE/calibration-case.yml).
Only known-safe fields are copied, so direct identifiers (PC name, account,
paths, serials) are structurally absent — but a few whitelisted fields are free
text, so the leak scan is a bounded check, not a guarantee.

They arrive via the `calibration-intake` workflow, which **re-projects** the
pasted JSON through the whitelist, leak-scans and schema-validates each
submission, and opens a PR — **no auto-merge**.

This directory is an **inbox**, not the scored corpus. Files here are reference
data only; they are **not** loaded by `test/corpus/cases.mjs` or
`npm run calibrate`. Promotion is a deliberate maintainer step:

1. Review the case (label plausibility, confirmation strength, the projection).
2. If it should drive thresholds, add a curated entry to `test/corpus/cases.mjs`
   with the expected deterministic outputs, and let the regression test +
   `npm run calibrate` weigh it.

Higher-value cases: `confirmation: errors_stopped_after_change` with a long
`observation_window_days`. `unconfirmed` cases are kept but weighted low.
