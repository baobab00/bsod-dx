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
//  - Child processes get a scrubbed environment so the "no network" guarantee
//    holds: _NT_SYMBOL_PATH is forced to cache-only, so cdb/dbghelp can never be
//    seeded (via an inherited srv*https://msdl... var) to download symbols.
import { spawn } from "node:child_process";
import { StringDecoder } from "node:string_decoder";

const SHELL_CANDIDATES = ["pwsh", "powershell.exe"] as const;
const BASE_ARGS = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"];
const PROBE_TIMEOUT_MS = 8_000;
// Cap accumulated child output so a runaway collector/debugger cannot OOM the
// long-lived stdio server; on overflow the tree is killed and the call returns a
// bounded error instead of taking down every tool.
const MAX_OUTPUT_CHARS = 48 * 1024 * 1024;
// After a timeout/overflow kill, force-resolve even if 'close' never fires — a
// grandchild (cdb/msinfo32) that inherited the stdout pipe can delay it past the
// budget, which would otherwise hang the tool call indefinitely.
const KILL_GRACE_MS = 2_000;

/**
 * Environment for every spawned shell/grandchild. Inherits the parent env but
 * forces the debugger symbol path to cache-only so the offline guarantee is not
 * defeated by an ambient _NT_SYMBOL_PATH=srv*https://msdl.microsoft.com/... that
 * the user (or a corporate image) may have set. cdb reads these at startup, so
 * forcing them here is what actually keeps `analyze_minidump` offline.
 */
function childEnv(): NodeJS.ProcessEnv {
  const env = { ...process.env };
  env._NT_SYMBOL_PATH = "cache*";
  delete env._NT_ALT_SYMBOL_PATH;
  delete env._NT_SYMBOL_SERVER;
  return env;
}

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
  /** True when output exceeded MAX_OUTPUT_CHARS and the process was killed. */
  truncated?: boolean;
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
    const child = spawn(shell, [...BASE_ARGS, ...args], { windowsHide: true, env: childEnv() });

    // Streaming decoders preserve multi-byte chars split across chunk boundaries.
    const outDec = new StringDecoder("utf8");
    const errDec = new StringDecoder("utf8");
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    let overflowed = false;
    let settled = false;
    let graceTimer: ReturnType<typeof setTimeout> | undefined;

    const finish = (ok: boolean, exitCode: number | null, spawnError?: string): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (graceTimer) clearTimeout(graceTimer);
      try {
        stdout += outDec.end();
        stderr += errDec.end();
      } catch {
        /* decoder already finalized */
      }
      const result: RunResult = { ok, shell, exitCode, stdout, stderr, timedOut };
      if (overflowed) result.truncated = true;
      if (spawnError !== undefined) result.spawnError = spawnError;
      resolve(result);
    };

    // Kill the tree and force-resolve after a short grace, so a wedged grandchild
    // holding the stdout pipe can never keep the promise (and the tool call) pending
    // past the budget — 'close' may otherwise never fire.
    const killAndForceResolve = (): void => {
      killTree(child.pid);
      try {
        child.kill();
      } catch {
        /* already gone */
      }
      if (!graceTimer) {
        graceTimer = setTimeout(() => finish(false, null), KILL_GRACE_MS);
        graceTimer.unref?.();
      }
    };

    const timer = setTimeout(() => {
      timedOut = true;
      killAndForceResolve();
    }, timeoutMs);

    child.stdout.on("data", (d: Buffer) => {
      stdout += outDec.write(d);
      if (!overflowed && stdout.length + stderr.length > MAX_OUTPUT_CHARS) {
        overflowed = true;
        killAndForceResolve();
      }
    });
    child.stderr.on("data", (d: Buffer) => {
      stderr += errDec.write(d);
      if (!overflowed && stdout.length + stderr.length > MAX_OUTPUT_CHARS) {
        overflowed = true;
        killAndForceResolve();
      }
    });

    child.on("error", (err: NodeJS.ErrnoException) => finish(false, null, err.code ?? err.message));
    child.on("close", (code) => finish(code === 0 && !timedOut && !overflowed, code));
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
  const mode = res.stdout.replace(/^\uFEFF/, "").trim();
  const known: LanguageMode[] = [
    "FullLanguage",
    "ConstrainedLanguage",
    "RestrictedLanguage",
    "NoLanguage",
  ];
  const languageMode = (known.find((m) => m === mode) ?? "unknown") as LanguageMode;
  // Reachable only if it actually launched AND answered within the probe timeout.
  // A timed-out probe (no spawnError, no output) must NOT count as a usable shell,
  // or a transiently-slow pwsh could shadow a perfectly good powershell.exe.
  return { reachable: !res.spawnError && !res.timedOut, languageMode };
}

/**
 * Pick a usable shell, preferring a FullLanguage candidate. A definitive result
 * (FullLanguage, or a real constrained mode) is cached; an indeterminate
 * ('unknown') probe is used as a last resort but NOT cached, so a transient slow
 * probe cannot poison the cache with a sticky (wrong) CONSTRAINED_LANGUAGE verdict
 * for the rest of the process lifetime. Returns null if no PowerShell can launch.
 */
async function selectShell(): Promise<ShellInfo | null> {
  if (cachedShell) return cachedShell;
  let fallback: ShellInfo | null = null;
  let uncachedFallback: ShellInfo | null = null;
  for (const shell of SHELL_CANDIDATES) {
    const { reachable, languageMode } = await probeShell(shell);
    if (!reachable) continue;
    const info: ShellInfo = { shell, languageMode };
    if (languageMode === "FullLanguage") {
      cachedShell = info;
      return info;
    }
    if (languageMode === "unknown") {
      // Reachable but indeterminate mode — usable last resort, do NOT cache.
      if (!uncachedFallback) uncachedFallback = info;
    } else if (!fallback) {
      // A definitive constrained mode — cacheable as a real last resort.
      fallback = info;
    }
  }
  if (fallback) {
    cachedShell = fallback;
    return cachedShell;
  }
  return uncachedFallback;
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
  | "OUTPUT_TOO_LARGE"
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
 * Classify a completed RunResult into a parsed-JSON result or a precise error
 * code. Pure (no I/O) so the branch logic \u2014 constrained-language vs timeout vs
 * no-output vs parse-failure vs truncation, plus BOM stripping \u2014 is unit-testable
 * in isolation from the actual spawn.
 */
export function classifyRun<T = unknown>(raw: RunResult): JsonResult<T> {
  const text = raw.stdout.replace(/^\uFEFF/, "").trim(); // strip any UTF-8 BOM
  if (!text) {
    // Only a DEFINITIVE constrained mode is reported as such; an indeterminate
    // ('unknown') probe must not masquerade as AppLocker/Constrained Language.
    const constrained =
      raw.languageMode != null &&
      raw.languageMode !== "FullLanguage" &&
      raw.languageMode !== "unknown";
    return {
      ok: false,
      data: null,
      raw,
      // `truncated` is checked FIRST: an overflow kill can leave stdout empty when
      // the runaway output was on stderr, so this branch (not just the parse-error
      // branch) must surface OUTPUT_TOO_LARGE rather than a misleading "no output".
      code: raw.truncated
        ? "OUTPUT_TOO_LARGE"
        : raw.spawnError
          ? "NO_POWERSHELL"
          : constrained
            ? "CONSTRAINED_LANGUAGE"
            : raw.timedOut
              ? "COLLECTOR_TIMEOUT"
              : "COLLECTOR_NO_OUTPUT",
      parseError: raw.truncated
        ? "PowerShell output exceeded the size limit and the process was killed before producing parseable output"
        : raw.spawnError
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
      code: raw.truncated ? "OUTPUT_TOO_LARGE" : raw.timedOut ? "COLLECTOR_TIMEOUT" : "PARSE_ERROR",
      parseError: raw.truncated
        ? `PowerShell output exceeded the size limit and was truncated before it could be parsed (${(err as Error).message})`
        : raw.timedOut
          ? `PowerShell timed out and returned partial/truncated output (${(err as Error).message})`
          : `Failed to parse PowerShell JSON output: ${(err as Error).message}`,
    };
  }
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
  return classifyRun<T>(raw);
}
