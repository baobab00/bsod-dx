# Data flow & the "no network" guarantee

bsod-dx is **read-only, no-admin, and no-network**. This document traces every byte:
where data comes from, how it is processed, and where it goes — so the no-egress
claim is auditable rather than asserted. The static guard `test/no-network.test.mjs`
enforces the code-level parts below.

## Sources → processing → sink

```
Windows (local only)                bsod-dx server (Node)            Host
─────────────────────               ──────────────────────          ────────────
System/Application event logs  ┐
WMI / CIM (Win32_*, SMART)     ├─►  PowerShell collectors (.ps1)
Registry (microcode, OS ver)   │     │  ConvertTo-Json -Compress
Minidump headers / cdb         │     ▼  (child process stdout)
LiveKernelReports, CodeIntegrity ┘  Node normalizes + computes
                                     deterministic signals in TS
                                          │  MCP (stdio)
                                          ▼
                                     Host LLM (Claude) ── renders the report to the user
```

- **Inputs** are all local: event logs, WMI/CIM, the registry, minidump files, and
  (optionally, with a debugger present) `cdb`. Nothing is fetched.
- **Processing** happens in a PowerShell child process (JSON to stdout) and in the Node
  layer (normalization + `derived_signals`). No step opens a socket.
- **The only sink is the host LLM over stdio.** The server has no other output channel.
- **Nothing leaves the machine automatically.** Two artifacts *can* be shared — both
  written locally, never sent by the server: (1) the `build_support_bundle` `.zip`
  (redacted, with a per-file SHA-256 + leak manifest); (2) the `purpose:"calibration"`
  case — a tiny **whitelist projection** (only named hardware facts + the deterministic
  signal vector; identifiers are structurally absent rather than blacklist-redacted),
  self-checked with `verifyNoLeak`. The **user** reviews and transmits either one manually
  (the calibration case via the GitHub issue form; nothing is auto-sent).

## How "no network" is enforced (not just intended)

| Vector | Enforcement |
|---|---|
| Server code | No `http(s)`/`net`/`tls`/`dgram`/`fetch`/`WebSocket` import or call in `src/` — asserted by `test/no-network.test.mjs`. The MCP transport is **stdio**, not HTTP. |
| PowerShell collectors | No `Invoke-WebRequest`/`Invoke-RestMethod`/`Net.WebClient`/`Start-BitsTransfer`/`curl`/`wget`/`DownloadString` — asserted by the same test. |
| Debugger symbols | `cdb` runs offline: `-y cache*` (cache-only symbol path) + `-sins` (ignore `_NT_SYMBOL_PATH*`), and the child env scrubs `_NT_SYMBOL_PATH`/`_NT_ALT_SYMBOL_PATH`/`_NT_SYMBOL_SERVER`. A `srv*https://msdl…` symbol server can never be reached. |
| Minidump path (SMB egress) | `analyze_minidump`'s `dump_path` is validated to a local, absolute, drive-letter `.dmp` path; UNC/device paths are rejected, so opening a dump cannot trigger an outbound SMB connection (and an NTLM credential leak). |
| Manifest | Declares no network permission (no `permissions` block) — asserted by the test. |

**Scope of the guarantee.** "No network" is a property of the **local MCP server runtime**
— `src/` (TypeScript) and `src/ps/` (PowerShell collectors), which is exactly what the
static guard scans. It deliberately does **not** cover the CI contribution pipeline
(`scripts/calibration-intake.mjs`, `.github/workflows/calibration-intake.yml`): that code
runs on GitHub's infrastructure, never on the user's machine, and legitimately uses `git`
and `gh` (which are network calls) to open a review PR. The intake script itself only reads
the issue body and writes files; the network steps live in the workflow. Extending the
no-network scan to those paths would therefore be incorrect, not safer — the boundary is
intentional.

## Privacy boundary

- In-session `collect_crash_evidence` output is **not** redacted (analysis needs the raw
  identifiers) and flows only to the host over stdio.
- For external sharing, `decode_whea` / `analyze_minidump` / `drill_down` accept `redact`,
  and `build_support_bundle` masks text PII + emits a leak manifest. Binary artifacts
  (`.evtx` / `.dmp` / `.nfo`) cannot be masked and are flagged as such.
- The opt-in `purpose:"calibration"` mode shares **no raw artifacts** — only a whitelist
  projection (privacy by inclusion, not redaction), re-projected again at the public intake
  boundary so a hand-edited paste cannot smuggle extra fields in. See ARCHITECTURE.md
  ("보정 기여 파이프라인").

See [ARCHITECTURE.md](ARCHITECTURE.md) for the component design and the safety/privacy model.
