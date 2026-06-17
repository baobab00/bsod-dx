# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project aims to follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-06-17

Initial release.

### Tools
- `collect_crash_evidence` — normalized crash/hardware-error summary (environment,
  BugCheck distribution, WHEA summary with full-population component distribution,
  summarized timeline, recent changes, code-integrity, Windows Memory Diagnostic
  results, storage/SMART health) plus deterministic `derived_signals` with a
  server-computed `confidence` and `evidence_basis`.
- `decode_whea` — WHEA CPER decode to the failing component with a
  `component_distribution`; same time window as collect by default.
- `analyze_minidump` — single or batch (`all`) with a typed `status`
  (analyzed_full / header_only / unavailable_no_admin / unavailable_no_debugger /
  no_dump), admin awareness, and guidance; batch reports the recurring culprit.
- `build_support_bundle` — two-phase (`dry_run` default) with a per-file SHA-256
  leak manifest and PII redaction of the text summary.
- `drill_down` — paged raw records per stream.

### Notes
- Read-only, no-admin, no-network. Windows-only.
- Shared CPER decoder (`Cper.ps1`); GUID map driven by the shipped resource table.
- Verified the memory CPER PhysicalAddress offset (+0x10, not the ErrorStatus at
  +0x08) and crash-gated indicators with golden CPER Pester fixtures + node tests.
- Server smoke test boots `dist/index.js` over stdio and asserts the registered
  tools / prompt / resources.
- Packaging: `@anthropic-ai/mcpb`; lean `.mcpb` (~2 MB) — devDependencies pruned
  and `src/`, `test/`, dev tooling excluded via `.mcpbignore`.
- CI on `windows-latest` (typecheck/build/node/Pester/pack); tag-driven Release
  workflow attaches a version-named, SHA-256-checksummed `.mcpb`. Dependabot runs
  weekly (semver-major bumps ignored).

### Known limitations
- `analyze_minidump` is limited without admin (minidumps are admin-only); it
  returns a typed `status` + guidance rather than failing.
- Deterministic signal thresholds are heuristics, tempered by a server-computed
  `confidence` / `evidence_basis` / `caveats`.
- `collect_crash_evidence` output is not redacted in-session (analysis needs it);
  use `build_support_bundle` for external handoff.

[Unreleased]: https://github.com/baobab00/bsod-dx/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/baobab00/bsod-dx/releases/tag/v0.1.0
