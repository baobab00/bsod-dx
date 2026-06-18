// Tool: drill_down
// Returns raw, paged records for a single evidence stream (collect.ps1 -Stream).
import { psScript } from "../lib/paths.js";
import { platformGuard } from "../lib/platform.js";
import { runPowerShellJson } from "../lib/powershell.js";
import { bugcheckName } from "../lib/lookup.js";
import { redactToolResult, withRedaction } from "../lib/redact.js";
import type { DrillDownStream } from "../lib/schema.js";
import { jsonError, jsonResult, toArray } from "../lib/util.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";

export interface DrillDownArgs {
  stream: DrillDownStream;
  filter?: string;
  limit: number;
  offset: number;
  redact: boolean;
  time_window_days: number;
}

interface DrillDownRaw {
  stream: string;
  total: number;
  offset: number;
  limit: number;
  returned: number;
  records: Array<Record<string, unknown>>;
  skipped?: unknown;
  errors?: unknown;
  timed_out?: boolean;
}

export async function drillDown(args: DrillDownArgs): Promise<CallToolResult> {
  const unsupported = platformGuard();
  if (unsupported) return jsonError({ ok: false, code: "UNSUPPORTED_OS", ...unsupported });

  const psArgs = [
    "-Stream",
    args.stream,
    "-Limit",
    String(args.limit),
    "-Offset",
    String(args.offset),
    "-TimeWindowDays",
    String(args.time_window_days),
  ];
  if (args.filter) psArgs.push("-Filter", args.filter);

  const res = await runPowerShellJson<DrillDownRaw>(psScript("collect.ps1"), psArgs, {
    timeoutMs: 90_000,
  });

  if (!res.ok || !res.data) {
    return jsonError({
      ok: false,
      code: res.code ?? "COLLECTOR_FAILED",
      error: res.parseError ?? `drill_down failed (exit ${res.raw.exitCode})`,
      stderr: res.raw.stderr.slice(0, 500),
    });
  }

  const d = res.data;
  if (res.raw.timedOut) d.timed_out = true;
  d.records = toArray(d.records);

  // Enrich bugcheck records with names from the local table.
  if (d.stream === "bugchecks") {
    for (const r of d.records) {
      if (typeof r.code === "string" && !r.name) r.name = bugcheckName(r.code);
    }
  }

  const { value, redaction } = redactToolResult(d, args.redact);
  return jsonResult(withRedaction(value, redaction));
}
