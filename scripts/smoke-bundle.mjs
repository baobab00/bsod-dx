// Boot the PACKED bundle and verify it completes an MCP initialize handshake.
//
// The regular server smoke test boots the raw dist/ against the repo's full
// node_modules, so it cannot catch a runtime dependency that .mcpbignore (or a
// dev-prune) strips from the shipped .mcpb — that surfaces only when the packed
// bundle is booted. (A missing SDK runtime dep, e.g. zod-to-json-schema, makes the
// server die at startup with ERR_MODULE_NOT_FOUND and Claude Desktop reports the
// extension as "failed / disconnected".) CI extracts the .mcpb and runs this.
//
// Usage: node scripts/smoke-bundle.mjs <bundle-dir>   (dir containing dist/index.js)
import { spawn } from "node:child_process";
import { resolve } from "node:path";
import { existsSync } from "node:fs";

const bundleDir = process.argv[2];
if (!bundleDir) {
  console.error("usage: node scripts/smoke-bundle.mjs <bundle-dir>");
  process.exit(2);
}
const entry = resolve(bundleDir, "dist", "index.js");
if (!existsSync(entry)) {
  console.error(`smoke-bundle: entry not found: ${entry}`);
  process.exit(2);
}

const TIMEOUT_MS = 30_000;
const child = spawn(process.execPath, [entry], { stdio: ["pipe", "pipe", "pipe"] });

let stderr = "";
let sentInit = false;
let stdoutBuf = "";
let done = false;

function fail(reason) {
  if (done) return;
  done = true;
  console.error(`smoke-bundle: FAIL — ${reason}`);
  if (stderr.trim()) console.error("---- server stderr ----\n" + stderr.trim());
  try { child.kill(); } catch { /* ignore */ }
  process.exit(1);
}
function pass(info) {
  if (done) return;
  done = true;
  console.log(`smoke-bundle: PASS — server responded to initialize (${info})`);
  try { child.kill(); } catch { /* ignore */ }
  process.exit(0);
}

const initialize = {
  jsonrpc: "2.0", id: 0, method: "initialize",
  params: {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "smoke-bundle", version: "0.0.0" },
  },
};

child.on("error", (e) => fail(`spawn error: ${e.message}`));

child.stderr.on("data", (d) => {
  stderr += d.toString();
  // Our server logs this to stderr right after server.connect() resolves.
  if (!sentInit && stderr.includes("running on stdio")) {
    sentInit = true;
    child.stdin.write(JSON.stringify(initialize) + "\n");
  }
});

child.stdout.on("data", (d) => {
  stdoutBuf += d.toString();
  let nl;
  while ((nl = stdoutBuf.indexOf("\n")) >= 0) {
    const line = stdoutBuf.slice(0, nl).trim();
    stdoutBuf = stdoutBuf.slice(nl + 1);
    if (!line) continue;
    let msg;
    try { msg = JSON.parse(line); } catch { continue; }
    if (msg.id === 0 && msg.result && msg.result.serverInfo) {
      pass(`${msg.result.serverInfo.name}@${msg.result.serverInfo.version}, protocol ${msg.result.protocolVersion}`);
      return;
    }
    if (msg.id === 0 && msg.error) fail(`initialize returned an error: ${JSON.stringify(msg.error)}`);
  }
});

child.on("exit", (code, signal) => fail(`server process exited before responding (code=${code} signal=${signal})`));

setTimeout(() => fail(`timed out after ${TIMEOUT_MS}ms without an initialize response`), TIMEOUT_MS);
