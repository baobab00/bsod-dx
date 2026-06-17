// Tool: analyze_minidump
// Summarizes a kernel minidump via cdb/WinDbg if present, else reads the
// bugcheck from the dump header. Enriches the bugcheck name from the lookup.
import { psScript } from "../lib/paths.js";
import { platformGuard } from "../lib/platform.js";
import { runPowerShellJson } from "../lib/powershell.js";
import { bugcheckEntry, bugcheckName } from "../lib/lookup.js";
import { redactToolResult } from "../lib/redact.js";
import { jsonError, jsonResult, toArray } from "../lib/util.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";

export interface AnalyzeMinidumpArgs {
  dump_path?: string;
  all: boolean;
  redact: boolean;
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
  per_dump?: Array<Record<string, unknown>>;
  by_module?: Array<{ module: string; count: number }>;
  by_bugcheck?: BatchBugcheck[];
  recurring_module?: string | null;
}

export async function analyzeMinidump(args: AnalyzeMinidumpArgs): Promise<CallToolResult> {
  const unsupported = platformGuard();
  if (unsupported) return jsonError({ ok: false, code: "UNSUPPORTED_OS", ...unsupported });

  // Path guard: only accept .dmp files. The header parser would otherwise open
  // any path the caller supplies; require the crash-dump extension so the tool
  // can't be pointed at arbitrary files.
  if (args.dump_path && !/\.dmp$/i.test(args.dump_path.trim())) {
    return jsonError({
      ok: false,
      code: "INVALID_DUMP_PATH",
      error: `dump_path must point to a .dmp file (got: ${args.dump_path}).`,
    });
  }

  const psArgs: string[] = [];
  if (args.all) psArgs.push("-All");
  else if (args.dump_path) psArgs.push("-DumpPath", args.dump_path);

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

  // Batch mode: enrich the recurring bugcheck codes with names too.
  if (d.mode === "batch" && Array.isArray(d.by_bugcheck)) {
    for (const b of d.by_bugcheck) {
      if (b.code && !b.name) b.name = bugcheckName(b.code);
    }
  }

  const { value, redaction } = redactToolResult(d, args.redact);
  return jsonResult(redaction ? { ...value, redaction } : value);
}
