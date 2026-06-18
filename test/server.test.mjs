// Smoke test: boot the actual MCP server (dist/index.js) over stdio and verify
// it registers the expected tools, prompt, and resources. Catches registration
// typos / runtime import errors that the unit tests cannot. Cross-platform:
// listing does not invoke the PowerShell collectors (those run only on a call).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";

const here = dirname(fileURLToPath(import.meta.url));
const serverPath = resolve(here, "..", "dist", "index.js");

async function withClient(fn) {
  const transport = new StdioClientTransport({ command: process.execPath, args: [serverPath] });
  const client = new Client({ name: "bsod-dx-smoke", version: "0" }, { capabilities: {} });
  await client.connect(transport);
  try {
    return await fn(client);
  } finally {
    await client.close();
  }
}

test("server boots and registers the 6 tools", async () => {
  const names = await withClient(async (c) => (await c.listTools()).tools.map((t) => t.name).sort());
  assert.deepEqual(names, [
    "analyze_minidump",
    "build_support_bundle",
    "collect_crash_evidence",
    "decode_whea",
    "drill_down",
    "validate_report",
  ]);
});

test("manifest.json tools[] match the registered tools (no drift)", async () => {
  const registered = await withClient(async (c) => (await c.listTools()).tools.map((t) => t.name).sort());
  const manifest = JSON.parse(readFileSync(resolve(here, "..", "manifest.json"), "utf8"));
  const declared = (manifest.tools ?? []).map((t) => t.name).sort();
  assert.deepEqual(
    declared,
    registered,
    "manifest.json tools[] drifted from the server.registerTool calls — update one to match the other",
  );
});

test("server registers the bsod-triage prompt", async () => {
  const names = await withClient(async (c) => (await c.listPrompts()).prompts.map((p) => p.name));
  assert.ok(names.includes("bsod-triage"), `prompts: ${names.join(", ")}`);
});

test("server registers the 3 lookup/playbook resources", async () => {
  const uris = await withClient(async (c) => (await c.listResources()).resources.map((r) => r.uri).sort());
  assert.deepEqual(uris, [
    "resource://bsod-dx/bugcheck-codes",
    "resource://bsod-dx/playbook",
    "resource://bsod-dx/whea-section-guids",
  ]);
});

test("a tool with all-default inputs accepts an OMITTED `arguments` (spec-legal)", async () => {
  // Send a raw tools/call with NO `arguments` field (JSON omits undefined), the
  // way a spec-conformant client may call an all-defaults tool. This must reach
  // the handler and return a structured CallToolResult, not a protocol-level
  // "Input validation error".
  const res = await withClient(async (c) =>
    c.request({ method: "tools/call", params: { name: "collect_crash_evidence" } }, CallToolResultSchema, {
      timeout: 120_000,
    }),
  );
  assert.ok(Array.isArray(res.content), "expected a CallToolResult with a content array");
});

test("a tool with a REQUIRED input still fails on an omitted `arguments`", async () => {
  // The omitted-args normalization must not blanket-disable validation:
  // drill_down.stream has no default. The SDK surfaces a failed input
  // validation as an isError CallToolResult (not a JSON-RPC rejection).
  const res = await withClient(async (c) =>
    c.request({ method: "tools/call", params: { name: "drill_down" } }, CallToolResultSchema),
  );
  assert.equal(res.isError, true, "drill_down requires `stream`, so a no-arg call must fail");
  const text = res.content?.[0]?.text ?? "";
  assert.match(text, /validation|required|invalid|stream/i, `unexpected error text: ${text}`);
});

test("a resource reads back as valid content", async () => {
  const res = await withClient(async (c) =>
    c.readResource({ uri: "resource://bsod-dx/bugcheck-codes" }),
  );
  const text = res.contents?.[0]?.text ?? "";
  assert.ok(text.length > 0, "bugcheck-codes resource should return content");
  const parsed = JSON.parse(text);
  assert.ok(parsed.codes && Object.keys(parsed.codes).length > 0, "bugcheck table should have codes");
});
