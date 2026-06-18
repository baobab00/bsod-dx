// Discover and run every test/**/*.test.mjs through the Node test runner instead
// of a hand-maintained file list. A renamed or newly added test silently dropping
// out of the list is exactly how a regression ships "green"; here a zero-file
// discovery is a hard failure, and new test files are picked up automatically.
import { readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const testDir = join(here, "..", "test");

function walk(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full));
    else if (entry.name.endsWith(".test.mjs")) out.push(full);
  }
  return out;
}

const files = walk(testDir).sort();
if (files.length === 0) {
  console.error("run-tests: no *.test.mjs files found under test/ — refusing to report success");
  process.exit(1);
}
console.error(`run-tests: discovered ${files.length} test file(s)`);
const res = spawnSync(process.execPath, ["--test", ...files], { stdio: "inherit" });
process.exit(res.status ?? 1);
