#!/usr/bin/env node
// bsod-dx — local MCP server (stdio). Collects & normalizes Windows crash /
// hardware-error evidence; the host LLM analyzes it. Read-only, no admin, no
// network. See ARCHITECTURE.md.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { readFileSync } from "node:fs";
import { resourceFile } from "./lib/paths.js";
import { serverVersion } from "./lib/version.js";
import {
  analyzeMinidumpInput,
  buildSupportBundleInput,
  collectCrashEvidenceInput,
  decodeWheaInput,
  drillDownInput,
  validateReportInput,
} from "./lib/schema.js";
import { collectCrashEvidence } from "./tools/collectCrashEvidence.js";
import { decodeWhea } from "./tools/decodeWhea.js";
import { analyzeMinidump } from "./tools/analyzeMinidump.js";
import { buildSupportBundle } from "./tools/buildSupportBundle.js";
import { drillDown } from "./tools/drillDown.js";
import { validateReport } from "./tools/validateReport.js";
import { bsodTriageMessages } from "./prompts/bsodTriage.js";

const server = new McpServer({ name: "bsod-dx", version: serverVersion() });

// ---------------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------------
server.registerTool(
  "collect_crash_evidence",
  {
    title: "Collect crash evidence",
    description:
      "Call FIRST when diagnosing a Windows crash/BSOD or suspected hardware " +
      "instability. Collects & normalizes (read-only, no admin) a compact " +
      "summary: environment, BugCheck distribution, WHEA summary, boot/shutdown " +
      "timeline, recent changes, code-integrity, and deterministic derived_signals " +
      "computed in code (anti-hallucination). Per-collector failures are reported " +
      "in collection_meta, not as errors. Use drill_down for raw records.",
    inputSchema: collectCrashEvidenceInput,
    annotations: { readOnlyHint: true, openWorldHint: false, idempotentHint: true },
  },
  async (args) => collectCrashEvidence(args),
);

server.registerTool(
  "decode_whea",
  {
    title: "Decode WHEA records",
    description:
      "Call when collect_crash_evidence shows whea.total > 0, to identify the " +
      "failing hardware component. Decodes WHEA-Logger CPER records → severity " +
      "(Corrected/Fatal) + section type (Processor/Cache, Memory, PCIe) + memory " +
      "physical address, and returns a component_distribution over the decoded " +
      "records. Scans the same time window as collect_crash_evidence by default " +
      "(time_window_days=30) so the two agree. WHEA errors are strong evidence of " +
      "real hardware faults.",
    inputSchema: decodeWheaInput,
    annotations: { readOnlyHint: true, openWorldHint: false, idempotentHint: true },
  },
  async (args) => decodeWhea(args),
);

server.registerTool(
  "analyze_minidump",
  {
    title: "Analyze minidump",
    description:
      "Call to identify the culprit module/driver from a kernel minidump. Uses " +
      "WinDbg/cdb (offline) for !analyze -v summary (IMAGE_NAME, MODULE_NAME, " +
      "FAILURE_BUCKET_ID, stack) if installed; otherwise reads the bugcheck code " +
      "from the dump header. Omit dump_path to analyze the newest minidump. " +
      "Set all=true to analyze ALL recent dumps and find the recurring culprit " +
      "module/bugcheck (the strongest driver signal). Returns a typed status " +
      "(analyzed_full | header_only | unavailable_no_admin | unavailable_no_debugger " +
      "| unavailable_timeout | no_dump) plus suggestions. IMPORTANT: C:\\Windows\\Minidump is " +
      "admin-readable only — without elevation this usually returns no module/stack " +
      "detail (the bugcheck code is already available from collect_crash_evidence).",
    inputSchema: analyzeMinidumpInput,
    annotations: { readOnlyHint: true, openWorldHint: false, idempotentHint: true },
  },
  async (args) => analyzeMinidump(args),
);

server.registerTool(
  "build_support_bundle",
  {
    title: "Build support bundle",
    description:
      "Call when the user wants to hand crash evidence to IT/support. TWO-PHASE: " +
      "dry_run=true (DEFAULT) returns a PLAN — what would be included, the per-type " +
      "leak profile, and the redaction summary — WITHOUT writing anything; show it " +
      "to the user, then call again with dry_run=false to build the .zip. The built " +
      "bundle includes a per-file SHA-256 + leak manifest (bundle_manifest.json). " +
      "redact=true (default) masks PII in the text summary; binary artifacts cannot " +
      "be masked. include_memory_dump=false by default (MEMORY.DMP is large/sensitive). " +
      "Set purpose='calibration' to instead emit a tiny, PII-safe 'calibration case' " +
      "(signals only, no .zip) the user may OPTIONALLY contribute to improve bsod-dx; " +
      "show it and let the user decide — never share automatically (no network).",
    inputSchema: buildSupportBundleInput,
    annotations: {
      readOnlyHint: false, // writes a .zip + staging files
      destructiveHint: false, // never modifies system state
      idempotentHint: false, // each call re-collects and writes a new timestamped bundle
      openWorldHint: false,
    },
  },
  async (args) => buildSupportBundle(args),
);

server.registerTool(
  "drill_down",
  {
    title: "Drill down into a stream",
    description:
      "Call when you need raw records beyond the collect_crash_evidence summary. " +
      "Returns paged raw records for one stream: bugchecks | whea | timeline | " +
      "drivers | hotfixes | codeintegrity. Supports filter (substring), limit, offset.",
    inputSchema: drillDownInput,
    annotations: { readOnlyHint: true, openWorldHint: false, idempotentHint: true },
  },
  async (args) => drillDown(args),
);

server.registerTool(
  "validate_report",
  {
    title: "Validate report verdict",
    description:
      "Call LAST, before finalizing the diagnostic report, to check the draft verdict " +
      "against the deterministic signals. Re-derives the hardware/driver indicators and " +
      "the confidence ceiling from a FRESH collection (the host cannot supply the numbers) " +
      "and returns valid/violations plus the clamped values the report must not exceed: a " +
      "confidence above the code-derived ceiling is lowered, and a hardware/driver " +
      "classification not backed by at least a medium matching indicator is clamped to " +
      "inconclusive. This makes the 'confidence is a ceiling' rule a checkable guard rather " +
      "than prose; apply the clamp and cite authoritative.evidence_basis.",
    inputSchema: validateReportInput,
    annotations: { readOnlyHint: true, openWorldHint: false, idempotentHint: true },
  },
  async (args) => validateReport(args),
);

// ---------------------------------------------------------------------------
// Resources (local lookup tables + playbook — keep meaning out of LLM memory)
// ---------------------------------------------------------------------------
server.registerResource(
  "playbook",
  "resource://bsod-dx/playbook",
  {
    title: "BSOD troubleshooting playbook",
    description: "Methodology: analysis order, hardware-vs-software decision logic, quick bugcheck table.",
    mimeType: "text/markdown",
  },
  async (uri) => ({
    contents: [{ uri: uri.href, mimeType: "text/markdown", text: readResource("playbook.md", "text/markdown") }],
  }),
);

server.registerResource(
  "bugcheck-codes",
  "resource://bsod-dx/bugcheck-codes",
  {
    title: "BugCheck code lookup",
    description: "BugCheck stop code → name + typical causes + category. Cite this instead of recalling from memory.",
    mimeType: "application/json",
  },
  async (uri) => ({
    contents: [{ uri: uri.href, mimeType: "application/json", text: readResource("bugcheck-codes.json", "application/json") }],
  }),
);

server.registerResource(
  "whea-section-guids",
  "resource://bsod-dx/whea-section-guids",
  {
    title: "WHEA CPER section GUID lookup",
    description: "CPER section type GUID → component (cache/memory/PCIe), plus severity & processor-error-type enums.",
    mimeType: "application/json",
  },
  async (uri) => ({
    contents: [{ uri: uri.href, mimeType: "application/json", text: readResource("whea-section-guids.json", "application/json") }],
  }),
);

// ---------------------------------------------------------------------------
// Prompt (→ /bsod-triage)
// ---------------------------------------------------------------------------
server.registerPrompt(
  "bsod-triage",
  {
    title: "BSOD triage",
    description: "Orchestrate collection → WHEA/minidump decoding → structured diagnostic report (facts/inference split, tiered recommendations, safety rules).",
    argsSchema: {},
  },
  async () => ({ messages: bsodTriageMessages() }),
);

function readResource(name: string, mimeType: string): string {
  try {
    return readFileSync(resourceFile(name), "utf8");
  } catch (err) {
    const msg = `failed to read resource ${name}: ${(err as Error).message}`;
    // Return an error body that matches the declared mimeType, so a failed read of
    // the markdown playbook does not emit a JSON object labelled as text/markdown.
    return mimeType === "application/json"
      ? JSON.stringify({ error: msg })
      : `# Resource unavailable\n\n${msg}\n`;
  }
}

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  // The MCP spec marks CallToolRequest.params.arguments OPTIONAL, but the SDK
  // validates it against z.object(shape), which rejects `undefined` even when
  // every field has a default — so a spec-legal call that omits `arguments`
  // (e.g. collect_crash_evidence with all defaults) would fail with a bogus
  // "Required" error. Protocol.connect() invokes any pre-existing
  // transport.onmessage BEFORE its own dispatch, so we use that seam to
  // normalize an omitted `arguments` to {}. Tools with a required field (e.g.
  // drill_down.stream) still fail validation as they should.
  transport.onmessage = (message) => {
    const m = message as { method?: unknown; params?: { arguments?: unknown } };
    if (m.method === "tools/call" && m.params && m.params.arguments == null) {
      m.params.arguments = {};
    }
  };
  await server.connect(transport);
  // stdout is reserved for the MCP protocol — log to stderr only.
  console.error("bsod-dx MCP server running on stdio");
}

main().catch((err) => {
  console.error("bsod-dx fatal:", err);
  process.exit(1);
});
