// Tool: decode_whea
// Decodes WHEA-Logger CPER records to the failing component (cache/memory/PCIe).
import { psScript } from "../lib/paths.js";
import { platformGuard } from "../lib/platform.js";
import { runPowerShellJson } from "../lib/powershell.js";
import { redactToolResult, withRedaction } from "../lib/redact.js";
import type { WheaDecodedRecord, WheaSeveritySummary } from "../lib/schema.js";
import { jsonError, jsonResult, toArray } from "../lib/util.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";

export interface DecodeWheaArgs {
  max_records: number;
  time_window_days: number;
  redact: boolean;
}

interface DecodeWheaRaw {
  total_records: number;
  decoded_count: number;
  time_window_days?: number;
  records: WheaDecodedRecord[];
  component_classification: string;
  component_distribution?: Record<string, number>;
  severity_summary: WheaSeveritySummary;
  skipped?: unknown;
  timed_out?: boolean;
}

export async function decodeWhea(args: DecodeWheaArgs): Promise<CallToolResult> {
  const unsupported = platformGuard();
  if (unsupported) return jsonError({ ok: false, code: "UNSUPPORTED_OS", ...unsupported });

  const res = await runPowerShellJson<DecodeWheaRaw>(
    psScript("decode-whea.ps1"),
    [
      "-MaxRecords",
      String(args.max_records),
      "-TimeWindowDays",
      String(args.time_window_days),
    ],
    { timeoutMs: 90_000 },
  );

  if (!res.ok || !res.data) {
    return jsonError({
      ok: false,
      code: res.code ?? "COLLECTOR_FAILED",
      error: res.parseError ?? `decode-whea failed (exit ${res.raw.exitCode})`,
      stderr: res.raw.stderr.slice(0, 500),
    });
  }

  const d = res.data;
  // Null-guard fields the PowerShell layer is expected to supply but might omit.
  d.records = toArray(d.records);
  for (const r of d.records) r.sections = toArray(r.sections);
  if (!d.severity_summary) {
    d.severity_summary = { corrected: 0, fatal: 0, recoverable: 0, info: 0, other: 0 };
  }
  if (!d.component_classification) d.component_classification = "unknown";
  if (res.raw.timedOut) d.timed_out = true;

  const payload =
    d.total_records === 0
      ? {
          ...d,
          note: "No WHEA-Logger records found. Absence of hardware-error records is itself a signal — it weakens the hardware hypothesis (see playbook §3).",
        }
      : d;

  const { value, redaction } = redactToolResult(payload, args.redact);
  return jsonResult(withRedaction(value, redaction));
}
