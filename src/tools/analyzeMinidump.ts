// Tool: analyze_minidump
// Summarizes a kernel minidump via cdb/WinDbg if present, else reads the
// bugcheck from the dump header. Enriches the bugcheck name from the lookup.
import { win32 as winPath } from "node:path";
import { psScript } from "../lib/paths.js";
import { platformGuard } from "../lib/platform.js";
import { runPowerShellJson } from "../lib/powershell.js";
import { bugcheckEntry, bugcheckName, decodeBugcheckParams } from "../lib/lookup.js";
import { redactToolResult, withRedaction } from "../lib/redact.js";
import { jsonError, jsonResult, toArray } from "../lib/util.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";

export interface AnalyzeMinidumpArgs {
  dump_path?: string;
  all: boolean;
  redact: boolean;
}

/**
 * Validate a caller-supplied dump_path. The host LLM chooses tool arguments, so
 * an untrusted/prompt-injected value must not be able to (a) open a UNC path
 * (Windows would initiate an outbound SMB connection and auto-authenticate with
 * the user's NTLM credentials — a no-network violation + credential-leak vector),
 * (b) open a device-namespace path (\\?\, \\.\), or (c) point at a non-.dmp file.
 * Only a local, absolute, drive-letter .dmp path is accepted.
 */
export function validateDumpPath(input: string): { ok: true; path: string } | { ok: false; error: string } {
  const p = input.trim();
  if (!p) return { ok: false, error: "dump_path is empty." };
  // Reject UNC and device/namespace paths: \\server\share, //server/share, \\?\, \\.\
  if (/^[\\/]{2}/.test(p)) {
    return {
      ok: false,
      error: "dump_path must be a local path; UNC/network paths (\\\\host\\share) are not allowed.",
    };
  }
  // Require a Windows drive-letter absolute path (also excludes drive-relative C:foo).
  if (!/^[A-Za-z]:[\\/]/.test(p) || !winPath.isAbsolute(p)) {
    return {
      ok: false,
      error: "dump_path must be an absolute local path with a drive letter, e.g. C:\\Windows\\Minidump\\x.dmp.",
    };
  }
  // No path-traversal segments.
  if (/(^|[\\/])\.\.([\\/]|$)/.test(p)) {
    return { ok: false, error: "dump_path must not contain '..' path segments." };
  }
  if (!/\.dmp$/i.test(p)) {
    return { ok: false, error: `dump_path must point to a .dmp file (got: ${input}).` };
  }
  return { ok: true, path: p };
}

interface BatchBugcheck {
  code: string;
  count: number;
  name?: string;
}

interface MinidumpRaw {
  mode?: "single" | "batch";
  status?: string;
  is_admin?: boolean;
  dump_path?: string | null;
  dump_file?: string | null;
  exists?: boolean;
  debugger_used: boolean;
  debugger_path?: string;
  bugcheck_code?: string | null;
  bugcheck_params?: string[];
  bugcheck_params_decoded?: Array<{ value: string; meaning: string | null }>;
  image_name?: string | null;
  module_name?: string | null;
  failure_bucket_id?: string | null;
  process_name?: string | null;
  stack_summary?: string[];
  arch?: string | null;
  note?: string;
  suggestions?: string[];
  skipped?: unknown;
  bugcheck_name?: string;
  typical_causes?: string;
  timed_out?: boolean;
  // batch mode
  dumps_analyzed?: number;
  timed_out_dumps?: number;
  per_dump?: Array<Record<string, unknown>>;
  by_module?: Array<{ module: string; count: number }>;
  by_bugcheck?: BatchBugcheck[];
  recurring_module?: string | null;
}

export async function analyzeMinidump(args: AnalyzeMinidumpArgs): Promise<CallToolResult> {
  const unsupported = platformGuard();
  if (unsupported) return jsonError({ ok: false, code: "UNSUPPORTED_OS", ...unsupported });

  // Path guard: a caller-supplied dump_path must be a local, absolute, drive-letter
  // .dmp path. Rejecting UNC/device paths here is the primary defense against a
  // forced outbound SMB connection (NTLM credential theft) from a tool that is
  // advertised as read-only and no-network. The PS layer mirrors this guard.
  let validatedDumpPath: string | undefined;
  if (args.dump_path !== undefined) {
    const check = validateDumpPath(args.dump_path);
    if (!check.ok) {
      return jsonError({ ok: false, code: "INVALID_DUMP_PATH", error: check.error });
    }
    validatedDumpPath = check.path;
  }

  const psArgs: string[] = [];
  if (args.all) psArgs.push("-All");
  else if (validatedDumpPath) psArgs.push("-DumpPath", validatedDumpPath);

  // cdb is slow; batch runs it over several dumps, so allow a longer budget.
  const res = await runPowerShellJson<MinidumpRaw>(psScript("analyze-minidump.ps1"), psArgs, {
    timeoutMs: args.all ? 240_000 : 150_000,
  });

  if (!res.ok || !res.data) {
    return jsonError({
      ok: false,
      code: res.code ?? "COLLECTOR_FAILED",
      error: res.parseError ?? `analyze-minidump failed (exit ${res.raw.exitCode})`,
      stderr: res.raw.stderr.slice(0, 500),
    });
  }

  const d = res.data;
  if (res.raw.timedOut) d.timed_out = true;
  if (d.stack_summary) d.stack_summary = toArray(d.stack_summary);
  if (d.bugcheck_params) d.bugcheck_params = toArray(d.bugcheck_params);

  // Enrich bugcheck name/causes from the local table (deterministic).
  const entry = bugcheckEntry(d.bugcheck_code);
  if (entry) {
    d.bugcheck_name = entry.name;
    if (entry.typical_causes) d.typical_causes = entry.typical_causes;
  }
  // Label the dump's bugcheck parameters with their documented meanings (when this
  // code has a parameter template in the lookup table).
  const decodedParams = decodeBugcheckParams(d.bugcheck_code, d.bugcheck_params);
  if (decodedParams) d.bugcheck_params_decoded = decodedParams;

  // Batch mode: enrich the recurring bugcheck codes with names too.
  if (d.mode === "batch" && Array.isArray(d.by_bugcheck)) {
    for (const b of d.by_bugcheck) {
      if (b.code && !b.name) b.name = bugcheckName(b.code);
    }
  }

  const { value, redaction } = redactToolResult(d, args.redact);
  return jsonResult(withRedaction(value, redaction));
}
