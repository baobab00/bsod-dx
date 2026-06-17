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
- Golden CPER Pester fixtures + node tests; CI on `windows-latest`; tag-driven
  Release workflow that attaches a checksummed `.mcpb`.

[Unreleased]: https://github.com/baobab00/bsod-dx/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/baobab00/bsod-dx/releases/tag/v0.1.0
