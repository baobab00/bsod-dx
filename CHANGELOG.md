# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project aims to follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.1] - 2026-06-19

### Added
- WHEA CPER decode surfaces `memory_error_type` (WHEA_MEMERRTYPE — e.g. "Single-bit ECC"
  vs "Multi-bit ECC") for memory error sections, and maps the `WHEA_XPF_MCA_SECTION` GUID
  (`8a1e1d01-…`, IA32/x64 Machine Check) to the `processor` component.

### Fixed
- WHEA component classification no longer counts an all-zero / placeholder memory error
  section (ValidationBits = 0, or ErrorType = No-error/Unknown) as a memory fault. A
  placeholder previously inflated `component_distribution` and biased a cache-dominant
  machine to `mixed`. The gate is real error data, NOT the physical-address bit, so a
  genuine DRAM error that merely omits the address is still counted. Also collapses the
  **cache←processor** hierarchy: a CPU cache error reported alongside its processor
  machine-check section in the *same* record now classifies as the specific `cache`, not
  `mixed`. (The per-record fault tally is now a single shared `Get-RecordFaultComponents`
  used by both `collect.ps1` and `decode-whea.ps1`.)

## [0.3.0] - 2026-06-19

### Added
- **Opt-in calibration-contribution pipeline** (no-network). `build_support_bundle`
  gains `purpose: "calibration"`: instead of a redacted `.zip` it emits a small
  calibration case — a **whitelist projection** (only the named hardware facts + the
  deterministic signal vector; raw logs / PC name / paths / serials are structurally
  absent, not blacklist-redacted), self-checked with `verifyNoLeak` (a bounded check,
  not an absolute "no PII" guarantee — a few whitelisted fields are free text). Nothing
  is sent anywhere; the user reviews it and chooses whether to share. The confirmed
  root-cause label (the scarce, valuable part) is collected separately via a new
  **Calibration case** GitHub issue form. A `calibration-intake` workflow **re-projects**
  the pasted JSON through the whitelist, leak-scans + schema-validates it, emits a
  paste-ready draft corpus entry, and opens a PR into a contributed-case inbox
  (`test/corpus/contributed/`) for human review — never auto-merged, never promoted into
  the scored corpus automatically. New `src/lib/calibration.ts` (`projectCalibrationCase`
  / `reprojectCalibrationCase` / `validateCalibrationCase` / `draftCorpusEntry` /
  `caseValueTier`) with unit tests covering the projection, the leak gate, the re-projection
  boundary, the issue-form parser, and the draft generator.

### Changed
- `calibration-intake` runs **least-privilege + author-trust**: top-level
  `permissions: {}`; the job that processes the untrusted issue text has `contents: read`
  only and hands the validated case to a write-scoped publish job via an artifact (it never
  re-parses the body); a PR is auto-opened only for an OWNER/MEMBER/COLLABORATOR author
  (an anonymous-but-valid submission gets a "a maintainer will review" comment instead). The
  `GITHUB_OUTPUT` heredoc delimiter is randomized (output-injection hardening).
- **Calibration honesty.** The tool output, issue form, and inbox README describe the
  projection as a *bounded* whitelist check, not an absolute "PII-safe" guarantee; the
  free-text `action_taken` is kept in the issue but NOT stored in the committed case (the
  easiest regex-missable PII vector); a flagged (`needs_review`) projection is no longer
  written to disk. `calibration/README.md` documents what a contributed label can and
  cannot calibrate (11 root_causes map onto a hardware/driver scorer only; the lossy
  projection drops the raw timestamps/by_day the correlation + burst knobs need).

### Fixed
- Reject a non-finite **or blank** `observation_window_days` in calibration validation and
  intake — `Number("") === 0` no longer slips a missing required field through as `0`.
- Added two deterministic `derived_signals` notes so the host LLM cannot invent a verdict
  from raw adjacent fields: (1) **CPU microcode** — states the running-vs-BIOS-baseline
  relationship (`running >= baseline` means Windows already loaded it and no OS-level
  microcode update is pending; a newer upstream revision is not knowable offline, so it is
  never implied), instead of leaving two bare revision numbers that were misread as "a newer
  microcode is available, apply it first"; (2) **WHEA `component_distribution`** — clarifies
  that the counts are per-record presence (a record may carry several sections, so they can
  sum beyond the classified-record count), so `cache:N, memory:N` is not read as two separate
  faults; the binding classification is `component_classification` (e.g. `mixed`).

## [0.2.1] - 2026-06-18

### Fixed
- The packaged `.mcpb` failed to start in Claude Desktop with
  `ERR_MODULE_NOT_FOUND: zod-to-json-schema` (the extension showed as
  failed/disconnected). `zod-to-json-schema` is a runtime dependency of
  `@modelcontextprotocol/sdk`, but the bundle's ignore list excluded it as if it
  were dev-only tooling, so the shipped server died at startup. The dependency is
  now bundled. The bug was invisible locally because the dev install has the full
  dependency tree — only the packed bundle was missing it.

### Changed
- CI and the release workflow now smoke-test the **packed** `.mcpb` (extract → boot
  the server → complete an MCP `initialize` handshake) before it is accepted/published,
  so a bundle that cannot start can no longer ship. The previous smoke test booted the
  raw `dist/` against the full dependency tree and therefore could not catch a runtime
  dependency missing from the bundle.
- Dropped a stray `testResults.xml` (Pester output) that was being packed into the bundle.

## [0.2.0] - 2026-06-18

Hardening + capability release built on a multi-layer adversarial code review (and a
final adversarial review of the new work). No public tool was removed; changes are
additive or internal. Adds the `validate_report` tool (6 tools total).

### Added
- No-admin suspect-driver attribution (`derived_signals.suspect_drivers`): cross-references
  the driver-name signals available WITHOUT elevation — GPU TDR drivers, CodeIntegrity-blocked
  images, and an onset-correlated recent driver change — deduped by normalized name (so a TDR
  `nvlddmkm` and a blocked `nvlddmkm.sys` merge into one corroborated suspect). Lets the host
  name a likely driver culprit even when the faulting module (minidump) is admin-only. Surfaced
  in the verdict card and a note; aggregated facts, not a scored verdict.
- CPER decoder fuzz tests (400 random/malformed buffers + a SectionOffset sweep) asserting the
  decoder never throws and never fabricates a component or physical address — hardening the
  anti-hallucination core against adversarial RawData.
- `build_support_bundle` self-checks the redacted summary (verifyNoLeak): if a known
  local identifier or a raw email/IP/MAC/SID pattern survives, it forces `needs_review`
  and a "DO NOT SHARE" warning (including in the dry-run plan). Windows SIDs are now
  masked in redaction. The check is honestly scoped — it cannot certify free-text
  serials, GUIDs (kept for diagnostics), or peer hostnames/accounts, and the redaction
  note + bundle warning say so, so a passing check is not mistaken for a sharing clearance.
- DATA-FLOW.md documenting the source→stdio data path, and `test/no-network.test.mjs`
  which statically asserts the "no network" guarantee: no network imports/`fetch`/
  `WebSocket` in `src/`, no `Invoke-WebRequest`/`Net.WebClient`/`curl`/`wget`/etc. in the
  PowerShell collectors, and no permissions grant in the manifest.
- Non-fatal recovery collection (`live_recovery`): GPU TDR (Display events 4101/4102,
  with the driver name) and LiveKernelReports dumps — events the system survived without
  a BSOD, surfaced as notes (not scored).
- Expanded the bugcheck lookup table from 44 to 54 codes (added 0x18, 0x2E, 0x4C, 0x5C,
  0x77, 0x7B, 0xCA, 0xD8, 0x12B, 0xC000021A) for broader name/cause coverage.
- Plain-text verdict card (`derived_signals.card`): a code-derived, human-first summary
  (leaning, confidence + ceiling, indicators, top facts, first caveat) to lead the report.
- Bugcheck parameter decoder: parameter templates for common stop codes in the lookup
  table plus `bugcheck_params_decoded` in `analyze_minidump` (labels p1–p4 with meanings).
- CodeIntegrity driver-block decoding: events 3033/3077 surface the blocked image leaf
  names in `integrity.blocked_images` (note-only — not scored, since blocks are often benign).
- `validate_report` tool: re-derives the deterministic indicators and the confidence
  ceiling from a fresh collection and checks a draft verdict against them — clamping a
  confidence above the ceiling, or a hardware/driver classification not backed by at
  least a medium matching indicator, down to the allowed value. Turns the
  confidence-ceiling rule from a prompt-only instruction into a callable guard (the
  bsod-triage prompt now calls it before finalizing).
- Signal-threshold calibration apparatus: thresholds centralized in an injectable
  `DEFAULT_THRESHOLDS`, a labeled corpus (`test/corpus/`), a living-spec regression
  test, and `npm run calibrate` (drift check + threshold sensitivity sweep). Honestly
  framed as a stability map over synthetic cases — not ground-truth accuracy — pending
  real labeled crash data (see calibration/README.md).
- `drill_down` gains `time_window_days` (0 = all history) so its time-based streams
  agree with the `collect_crash_evidence` / `decode_whea` window.
- `build_support_bundle` reports `integrity_verified` / `needs_review` plus a
  self-described `bundle_manifest.json`; evtx/MEMORY.DMP are size-guarded against the
  2 GB zip-entry limit and a full-log fallback is labelled honestly.
- `analyze_minidump` adds an `unavailable_timeout` status (distinct from access-denied)
  and returns `bugcheck_params` / `arch` even on the cdb path.
- `collect_crash_evidence` surfaces `collection_meta.system_log_ok` and
  `whea.correlation_times_sampled`.
- `OUTPUT_TOO_LARGE` collector error code (output size cap).
- eslint flat config + `npm run lint`; stricter `tsconfig`; node-test auto-discovery
  (`scripts/run-tests.mjs`, fails on zero files); schema- and manifest-drift checks in CI.
- Tool/PowerShell/platform unit tests (`test/tools.test.mjs`) and expanded redaction
  regression tests incl. a PII-non-appearance invariant.

### Changed
- Redaction: unified case-insensitive `Users\` matcher (drive/forward/device/UNC/bare),
  normalized sensitive-key detection (snake_case `ip_address`/`mac_address`), dotted MAC,
  Unicode + conservative intranet email; report merged under reserved `redaction_report` key.
- Bugcheck-code parsing unified on a strict `parseBugcheckCode` (rejects malformed input,
  no 32-bit truncation) shared by `normalizeBugcheckCode` and the signals layer.
- Timestamps sort by instant (DST-correct) before ISO projection.
- Reconciled the bugcheck classifier with the lookup table's `category` field
  (0x7F now counts as hardware only alongside WHEA), guarded by a drift test that
  asserts the hardware/driver code sets do not contradict the table.
- Packaging: `.mcpb` slimmed (esbuild/eslint trees excluded); `@anthropic-ai/mcpb` pinned
  to 2.1.2; `prepack` now builds.
- A spec-legal tool call that omits `arguments` is accepted (all-default tools); required
  fields still validate.

### Security
- `analyze_minidump` `dump_path` validation rejects UNC/device/`..`/non-`.dmp` paths
  (blocks forced SMB/NTLM egress); cdb forced offline (`-y cache* -sins`, scrubbed
  `_NT_SYMBOL_PATH`), spaced dump paths quoted correctly.

### Fixed
- A final adversarial review of the above hardened several new features: `validate_report`
  with `time_window_days: 0` now scans all history (collect.ps1 summary mode honored 0 = all,
  matching drill-down/decode_whea — previously it scanned a zero-width window and spuriously
  clamped valid verdicts); `blocked_images` no longer captures the benign loader process
  (`.exe`), so a system loader is never surfaced as a suspect driver; the verdict card no
  longer says "NOTHING TO DIAGNOSE" while naming suspects (non-fatal-only machines read as a
  watch item); `validate_report` caps a confident firmware/os verdict that contradicts a
  high hardware/driver indicator, and an inconclusive-clamped verdict cannot stay
  high-confidence; suspect/onset wording no longer claims a driver "was changed" (it is the
  driver's build date); `blocked_images` is array-normalized; LiveKernelReports enumeration
  skips inaccessible subfolders instead of dropping all results.
- `classifyRun` reports `OUTPUT_TOO_LARGE` even when an overflow kill leaves stdout empty;
  `bugchecks.events` is now instant-sorted like `by_code`.
- PowerShell resilience: timeout/overflow always resolve (no hung pipe); the shell-probe
  cache is not poisoned by a transiently slow/indeterminate probe.
- CPER decoder bounds `SectionOffset` (no fabricated physical address) and de-dupes the
  per-record component tally.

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

[Unreleased]: https://github.com/baobab00/bsod-dx/compare/v0.3.1...HEAD
[0.3.1]: https://github.com/baobab00/bsod-dx/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/baobab00/bsod-dx/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/baobab00/bsod-dx/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/baobab00/bsod-dx/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/baobab00/bsod-dx/releases/tag/v0.1.0
