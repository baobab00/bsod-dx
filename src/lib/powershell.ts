// PowerShell invocation layer.
//
// Calling convention:
//   pwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File <script> ...args
// Falls back to Windows PowerShell (powershell.exe) when pwsh (7+) is absent.
// Collectors always end with `ConvertTo-Json -Compress`, so Node parses stdout
// only. A timeout with partial output is tolerated — the machine being
// diagnosed may itself be unstable, so we prefer "fast + partial" over hanging.
//
// Robustness notes:
//  - Multi-byte stdout (Korean JSON) is decoded with a streaming StringDecoder so
//    a character that straddles two stdout chunks is not corrupted.
//  - The shell is *probed* (LanguageMode) before being cached: the collectors
//    require FullLanguage (they cast [xml], use [Guid]::new / [BitConverter] /
//    New-Object). Under Constrained Language Mode / AppLocker a shell can start
//    but be unusable, so we prefer a FullLanguage candidate and surface the mode.
//  - On timeout the whole process *tree* is killed (taskkill /T), so grandchildren
//    (cdb, msinfo32, wevtutil) don't survive and pin handles on the staging dir.
import { spawn } from "node:child_process";
import { StringDecoder } from "node:string_decoder";

const SHELL_CANDIDATES = ["pwsh", "powershell.exe", "powershell"] as const;
const BASE_ARGS = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"];
const PROBE_TIMEOUT_MS = 8_000;

type LanguageMode = "FullLanguage" | "ConstrainedLanguage" | "RestrictedLanguage" | "NoLanguage" | "unknown";

interface ShellInfo {
  shell: string;
  languageMode: LanguageMode;
}

let cachedShell: ShellInfo | null = null;

export interface RunOptions {
  /** Hard timeout in ms. On expiry the process tree is killed and partial stdout returned. */
  timeoutMs?: number;
}

export interface RunResult {
  ok: boolean;
  shell: string | null;
  languageMode?: LanguageMode;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  /** Non-null when the shell could not be spawned at all (e.g. ENOENT). */
  spawnError?: string;
}

/** Kill the whole process tree on Windows; child.kill() alone leaves grandchildren. */
function killTree(pid: number | undefined): void {
  if (pid === undefined) return;
  if (process.platform === "win32") {
    try {
      // /T kills the tree, /F forces; detached + ignored stdio so it can't block.
      spawn("taskkill", ["/pid", String(pid), "/t", "/f"], {
        windowsHide: true,
        stdio: "ignore",
      }).unref();
    } catch {
      /* best effort */
    }
  }
}

interface SpawnArgs {
  shell: string;
  args: string[];
  timeoutMs: number;
}

/** Low-level single spawn with streaming UTF-8 decode and tree-kill on timeout. */
function spawnOnce({ shell, args, timeoutMs }: SpawnArgs): Promise<RunResult> {
  return new Promise((resolve) => {
    const child = spawn(shell, [...BASE_ARGS, ...args], { windowsHide: true });

    // Streaming decoders preserve multi-byte chars split across chunk boundaries.
    const outDec = new StringDecoder("utf8");
    const errDec = new StringDecoder("utf8");
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    let settled = false;

    const timer = setTimeout(() => {
      timedOut = true;
      killTree(child.pid);
      child.kill();
    }, timeoutMs);

    child.stdout.on("data", (d: Buffer) => {
      stdout += outDec.write(d);
    });
    child.stderr.on("data", (d: Buffer) => {
      stderr += errDec.write(d);
    });

    child.on("error", (err: NodeJS.ErrnoException) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      stdout += outDec.end();
      stderr += errDec.end();
      resolve({
        ok: false,
        shell,
        exitCode: null,
        stdout,
        stderr,
        timedOut,
        spawnError: err.code ?? err.message,
      });
    });

    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      stdout += outDec.end();
      stderr += errDec.end();
      resolve({
        ok: code === 0 && !timedOut,
        shell,
        exitCode: code,
        stdout,
        stderr,
        timedOut,
      });
    });
  });
}

/** Probe a candidate shell: does it launch, and in what LanguageMode? */
async function probeShell(shell: string): Promise<{ reachable: boolean; languageMode: LanguageMode }> {
  const res = await spawnOnce({
    shell,
    args: ["-Command", "$ExecutionContext.SessionState.LanguageMode"],
    timeoutMs: PROBE_TIMEOUT_MS,
  });
  if (res.spawnError === "ENOENT") return { reachable: false, languageMode: "unknown" };
  const mode = res.stdout.replace(/^﻿/, "").trim();
  const known: LanguageMode[] = [
    "FullLanguage",
    "ConstrainedLanguage",
    "RestrictedLanguage",
    "NoLanguage",
  ];
  const languageMode = (known.find((m) => m === mode) ?? "unknown") as LanguageMode;
  // Reachable if the process launched at all (even an empty/odd mode string).
  return { reachable: !res.spawnError, languageMode };
}

/**
 * Pick a usable shell, preferring a FullLanguage candidate. Cached after the
 * first successful selection. Returns null if no PowerShell can be launched.
 */
async function selectShell(): Promise<ShellInfo | null> {
  if (cachedShell) return cachedShell;
  let fallback: ShellInfo | null = null;
  for (const shell of SHELL_CANDIDATES) {
    const { reachable, languageMode } = await probeShell(shell);
    if (!reachable) continue;
    const info: ShellInfo = { shell, languageMode };
    if (languageMode === "FullLanguage") {
      cachedShell = info;
      return info;
    }
    // Reachable but constrained — remember as a last resort, keep probing.
    if (!fallback) fallback = info;
  }
  if (fallback) cachedShell = fallback;
  return cachedShell;
}

/**
 * Run a PowerShell script (-File), selecting/caching a usable shell first.
 */
export async function runPowerShell(
  scriptPath: string,
  args: string[] = [],
  opts: RunOptions = {},
): Promise<RunResult> {
  const timeoutMs = opts.timeoutMs ?? 60_000;
  const info = await selectShell();
  if (!info) {
    return {
      ok: false,
      shell: null,
      exitCode: null,
      stdout: "",
      stderr: "",
      timedOut: false,
      spawnError: "no PowerShell executable found (tried pwsh, powershell.exe)",
    };
  }
  const res = await spawnOnce({ shell: info.shell, args: ["-File", scriptPath, ...args], timeoutMs });
  res.languageMode = info.languageMode;
  return res;
}

export type CollectorErrorCode =
  | "NO_POWERSHELL"
  | "CONSTRAINED_LANGUAGE"
  | "COLLECTOR_TIMEOUT"
  | "PARSE_ERROR"
  | "COLLECTOR_NO_OUTPUT";

export interface JsonResult<T> {
  ok: boolean;
  data: T | null;
  raw: RunResult;
  parseError?: string;
  /** Stable machine-readable failure code (set only when ok=false). */
  code?: CollectorErrorCode;
}

/**
 * Run a collector and parse its stdout as JSON. PowerShell may write warnings
 * to stderr; only stdout is parsed. Errors distinguish timeout, constrained
 * language mode, and parse failures so callers can report a precise reason.
 */
export async function runPowerShellJson<T = unknown>(
  scriptPath: string,
  args: string[] = [],
  opts: RunOptions = {},
): Promise<JsonResult<T>> {
  const raw = await runPowerShell(scriptPath, args, opts);
  const text = raw.stdout.replace(/^﻿/, "").trim(); // strip any UTF-8 BOM
  if (!text) {
    const constrained = raw.languageMode && raw.languageMode !== "FullLanguage";
    return {
      ok: false,
      data: null,
      raw,
      code: raw.spawnError
        ? "NO_POWERSHELL"
        : constrained
          ? "CONSTRAINED_LANGUAGE"
          : raw.timedOut
            ? "COLLECTOR_TIMEOUT"
            : "COLLECTOR_NO_OUTPUT",
      parseError: raw.spawnError
        ? `PowerShell did not start: ${raw.spawnError}`
        : constrained
          ? `PowerShell is in ${raw.languageMode} (Constrained Language Mode / AppLocker); the collectors require FullLanguage and cannot run`
          : raw.timedOut
            ? "PowerShell timed out before producing output"
            : `PowerShell produced no output (exit ${raw.exitCode})`,
    };
  }
  try {
    return { ok: true, data: JSON.parse(text) as T, raw };
  } catch (err) {
    return {
      ok: false,
      data: null,
      raw,
      code: raw.timedOut ? "COLLECTOR_TIMEOUT" : "PARSE_ERROR",
      parseError: raw.timedOut
        ? `PowerShell timed out and returned partial/truncated output (${(err as Error).message})`
        : `Failed to parse PowerShell JSON output: ${(err as Error).message}`,
    };
  }
}
