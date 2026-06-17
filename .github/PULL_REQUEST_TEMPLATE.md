<!-- Thanks for contributing to bsod-dx! -->

## What & why

<!-- What does this change and why? Link any related issue. -->

## Checklist

- [ ] `npm test` passes (node: signals / redact / util)
- [ ] `npm run test:ps` passes (Pester: CPER decoder fixtures) — if you touched `src/ps/`
- [ ] `npx tsc --noEmit` is clean
- [ ] Read-only / no-admin / no-network invariants preserved (no new elevation, network calls, or system writes)
- [ ] Docs updated (`README.md` / `ARCHITECTURE.md`) if the tool surface or schema changed
- [ ] No security feature is recommended to be disabled (HVCI/VBS/Secure Boot/Driver Verifier)
