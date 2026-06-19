# Contributing to bsod-dx

Thanks for helping improve bsod-dx.

## Two ways to contribute

- **Code** — features and fixes via a pull request (everything below).
- **Calibration cases (no code).** The deterministic thresholds are unvalidated heuristics
  for lack of real labeled crashes. If bsod-dx diagnosed your machine and you later confirmed
  the root cause, you can share a **PII-safe signal projection + the confirmed label** via the
  [Calibration case issue form](.github/ISSUE_TEMPLATE/calibration-case.yml) — generate the
  projection with `build_support_bundle` (`purpose: "calibration"`); nothing is sent
  automatically, so review it first. The intake leak-scans + schema-validates it and opens a
  PR for human review (no auto-merge). See [calibration/README.md](calibration/README.md).

## Prerequisites

- Node.js >= 18 (CI uses 20)
- Windows for the full test suite (PowerShell collectors + Pester). The node
  tests run cross-platform.
- PowerShell 7+ (`pwsh`) recommended; Windows PowerShell 5.1 works as a fallback.

## Build & test

```bash
npm install
npm run build        # tsc + copy ps/resources to dist + stamp manifest version
npm run lint         # eslint (src TS + test/script mjs)
npm test             # node tests auto-discovered from test/**/*.test.mjs (signals / redact / util / tools / server smoke)
npm run test:ps      # Pester: CPER decoder golden fixtures (Windows)
npm run test:all     # both
npx tsc --noEmit     # typecheck
npm run schemas      # regenerate schemas/*.json from the zod input schemas
```

New test files are picked up automatically by `npm test` (name them `*.test.mjs`
under `test/`). If you change a tool's zod input schema, run `npm run schemas` and
commit the regenerated `schemas/*.json` — CI fails on drift.

## Design invariants (please preserve)

1. **Read-only, no-admin, no-network.** No system writes (except the requested
   support bundle), no implicit elevation, no outbound calls.
2. **Deterministic-first.** Bugcheck/WHEA meaning comes from the local lookup
   tables and coded signals, not model memory. The CPER decoder lives in one
   place (`src/ps/Cper.ps1`); add fixtures to `test/Cper.Tests.ps1` when you
   touch it.
3. **Never recommend disabling security features.**
4. **Summary-first output.** `collect_*` returns compact summaries; raw records
   go through `drill_down`.

## Pull requests

- Keep changes focused; update `README.md` / `ARCHITECTURE.md` (and `CHANGELOG.md`
  under `[Unreleased]`) when the tool surface or schema changes.
- Ensure `npm run lint`, `npm run test:all`, and `npx tsc --noEmit` pass, and that
  `schemas/` has no drift. CI runs them on `windows-latest`.

## Releasing (maintainers)

1. Bump `version` in `package.json` (single source of truth).
2. `git tag vX.Y.Z && git push origin vX.Y.Z`.
3. The Release workflow builds, tests, packs `bsod-dx.mcpb`, attaches it with a
   SHA-256, and publishes a GitHub Release.
