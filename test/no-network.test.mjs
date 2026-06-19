// Enforces the "no network" headline guarantee in code: bsod-dx must never reach the
// network. This statically scans the SOURCE (not node_modules) for network primitives
// — a regression here means a future change quietly added an egress path. Pairs with
// DATA-FLOW.md, which documents why there is no sink other than the host over stdio.
//
// SCOPE: this covers the LOCAL MCP server runtime only — src/ (TS) + src/ps/ (.ps1) +
// the manifest. It intentionally does NOT scan scripts/ or .github/workflows/: the
// CI contribution pipeline runs on GitHub's infra (never the user's machine) and
// legitimately uses git/gh. See DATA-FLOW.md ("Scope of the guarantee").
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, resolve } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");

function walk(dir, exts) {
  const out = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...walk(p, exts));
    else if (exts.some((x) => e.name.endsWith(x))) out.push(p);
  }
  return out;
}

// Match actual USAGE (imports/calls), not the word "network" in a comment.
const TS_NET = [
  { re: /(?:from|require\s*\(|import\s*\()\s*["'](?:node:)?(?:https?|net|dgram|tls|http2)["']/, what: "a network core module" },
  { re: /(?:from|require\s*\(|import\s*\()\s*["'](?:axios|node-fetch|undici|got|ws)["']/, what: "a network library" },
  { re: /\bfetch\s*\(/, what: "fetch()" },
  { re: /\bnew\s+WebSocket\b/, what: "WebSocket" },
  { re: /\bXMLHttpRequest\b/, what: "XMLHttpRequest" },
];
const PS_NET = {
  re: /Invoke-WebRequest|Invoke-RestMethod|Net\.WebClient|System\.Net\.Http|Net\.Sockets|Start-BitsTransfer|DownloadString|DownloadFile|\bIwr\b|\bcurl\b|\bwget\b/i,
  what: "a web/network call",
};

test("no-network: src TypeScript imports no network primitives", () => {
  for (const f of walk(resolve(root, "src"), [".ts"])) {
    const text = readFileSync(f, "utf8");
    for (const { re, what } of TS_NET) {
      assert.ok(!re.test(text), `${f.slice(root.length + 1)} appears to use ${what} — bsod-dx must not access the network`);
    }
  }
});

test("no-network: PowerShell collectors make no web calls", () => {
  for (const f of walk(resolve(root, "src", "ps"), [".ps1"])) {
    const text = readFileSync(f, "utf8");
    assert.ok(!PS_NET.re.test(text), `${f.slice(root.length + 1)} appears to use ${PS_NET.what} — collectors must stay offline`);
  }
});

test("no-network: manifest declares no permissions grant", () => {
  const m = JSON.parse(readFileSync(resolve(root, "manifest.json"), "utf8"));
  assert.equal(m.permissions, undefined, "manifest must not declare a permissions block (no-network guarantee)");
});
