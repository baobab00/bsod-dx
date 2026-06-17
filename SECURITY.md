# Security Policy

## Reporting a vulnerability

Please report security issues **privately** — do not open a public issue.

Use [GitHub Security Advisories](https://github.com/baobab00/bsod-dx/security/advisories/new)
to report a vulnerability. We aim to acknowledge within a few days.

## Security model

bsod-dx is intentionally constrained:

- **Read-only.** It collects evidence and writes only a support-bundle `.zip` (on
  request). It never changes system state.
- **No admin by default.** Admin-only collectors are opt-in
  (`include_admin_collectors`) and fail with a graceful skip, never a silent
  elevation.
- **No network.** The manifest declares no network permission; the offline
  debugger path uses cache-only symbols.
- **No security-feature disablement.** It never recommends turning off HVCI/VBS/
  Secure Boot/Driver Verifier.

## Handling crash data

Crash artifacts contain PII. When sharing logs or bundles:

- Use `redact: true` (default) and review the redaction report.
- For `build_support_bundle`, run the default `dry_run` first and review the
  per-file **leak manifest** — binary artifacts (`.evtx`, `.dmp`, `.nfo`) cannot
  be masked and still contain identifiers. Share only via a trusted channel.

When filing issues, never paste raw, unredacted output.
