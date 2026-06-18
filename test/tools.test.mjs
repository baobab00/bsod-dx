// Unit tests for the tool/PowerShell/platform layers that the signals/redact
// suites do not reach: the pure RunResult->JsonResult classifier, the partial
// collector-payload normalizer, and the non-Windows platform guard. All import
// the built dist/ output (run `npm run build` first; `npm test` does).
import test from "node:test";
import assert from "node:assert/strict";
import { classifyRun } from "../dist/lib/powershell.js";
import { normalizeRaw } from "../dist/tools/collectCrashEvidence.js";
import { evaluateClaim } from "../dist/tools/validateReport.js";
import { decodeBugcheckParams } from "../dist/lib/lookup.js";

const BOM = String.fromCharCode(0xfeff);

function mkRun(overrides) {
  return {
    ok: false,
    shell: "pwsh",
    exitCode: 0,
    stdout: "",
    stderr: "",
    timedOut: false,
    ...overrides,
  };
}

// --- classifyRun: success + BOM ---------------------------------------------
test("classifyRun parses valid JSON stdout", () => {
  const r = classifyRun(mkRun({ ok: true, stdout: '{"a":1,"b":"x"}' }));
  assert.equal(r.ok, true);
  assert.deepEqual(r.data, { a: 1, b: "x" });
  assert.equal(r.code, undefined);
});

test("classifyRun strips a leading UTF-8 BOM before parsing", () => {
  const r = classifyRun(mkRun({ stdout: BOM + '{"v":2}' }));
  assert.equal(r.ok, true);
  assert.deepEqual(r.data, { v: 2 });
});

// --- classifyRun: empty-output branches -------------------------------------
test("classifyRun: empty output + definitive constrained mode -> CONSTRAINED_LANGUAGE", () => {
  const r = classifyRun(mkRun({ stdout: "", languageMode: "ConstrainedLanguage" }));
  assert.equal(r.ok, false);
  assert.equal(r.code, "CONSTRAINED_LANGUAGE");
});

test("classifyRun: empty output + 'unknown' mode is NOT reported as constrained", () => {
  // A transiently-slow/indeterminate probe must not masquerade as AppLocker.
  const r = classifyRun(mkRun({ stdout: "", languageMode: "unknown" }));
  assert.equal(r.code, "COLLECTOR_NO_OUTPUT");
});

test("classifyRun: empty output + timeout -> COLLECTOR_TIMEOUT", () => {
  const r = classifyRun(mkRun({ stdout: "", timedOut: true }));
  assert.equal(r.code, "COLLECTOR_TIMEOUT");
});

test("classifyRun: spawn error -> NO_POWERSHELL", () => {
  const r = classifyRun(mkRun({ stdout: "", spawnError: "ENOENT" }));
  assert.equal(r.code, "NO_POWERSHELL");
});

test("classifyRun: empty output, full language, nonzero exit -> COLLECTOR_NO_OUTPUT", () => {
  const r = classifyRun(mkRun({ stdout: "", languageMode: "FullLanguage", exitCode: 1 }));
  assert.equal(r.code, "COLLECTOR_NO_OUTPUT");
});

// --- classifyRun: non-empty but unparseable ---------------------------------
test("classifyRun: garbage stdout -> PARSE_ERROR", () => {
  const r = classifyRun(mkRun({ stdout: "not json at all" }));
  assert.equal(r.ok, false);
  assert.equal(r.code, "PARSE_ERROR");
});

test("classifyRun: truncated partial JSON -> OUTPUT_TOO_LARGE", () => {
  const r = classifyRun(mkRun({ stdout: '{"partial":', truncated: true }));
  assert.equal(r.code, "OUTPUT_TOO_LARGE");
});

test("classifyRun: timed-out partial JSON -> COLLECTOR_TIMEOUT (over PARSE_ERROR)", () => {
  const r = classifyRun(mkRun({ stdout: '{"partial":', timedOut: true }));
  assert.equal(r.code, "COLLECTOR_TIMEOUT");
});

test("classifyRun: overflow kill with EMPTY stdout -> OUTPUT_TOO_LARGE (not COLLECTOR_NO_OUTPUT)", () => {
  // The overflow guard sums stdout+stderr, so a stderr flood can trip it with an
  // empty stdout; that must still be classified as truncation, not "no output".
  const r = classifyRun(mkRun({ stdout: "", truncated: true }));
  assert.equal(r.code, "OUTPUT_TOO_LARGE");
  assert.match(r.parseError, /exceeded the size limit/i);
});

test("classifyRun: truncated takes precedence over timeout on empty stdout", () => {
  const r = classifyRun(mkRun({ stdout: "", truncated: true, timedOut: true }));
  assert.equal(r.code, "OUTPUT_TOO_LARGE");
});

// --- normalizeRaw: partial payload completion -------------------------------
test("normalizeRaw fills a minimal/empty payload to a complete shape", () => {
  const out = normalizeRaw({});
  assert.equal(out.bugchecks.total, 0);
  assert.deepEqual(out.bugchecks.by_code, []);
  assert.deepEqual(out.bugchecks.events, []);
  assert.equal(out.whea.total, 0);
  assert.equal(out.whea.component_classification, "unknown");
  assert.equal(typeof out.timeline.boots.count, "number");
  assert.equal(out.timeline.boot_loop_detected, false);
  assert.deepEqual(out.changes.recent_drivers, []);
  assert.deepEqual(out.changes.recent_hotfixes, []);
  assert.deepEqual(out.integrity.codeintegrity_events_by_id, []);
  assert.deepEqual(out.storage.disks, []);
  // collection_meta arrays must exist even when the collector omitted the section.
  assert.deepEqual(out.collection_meta.skipped, []);
  assert.deepEqual(out.collection_meta.errors, []);
});

test("normalizeRaw coerces single-object array fields and derives bugcheck total", () => {
  const out = normalizeRaw({
    system_env: { ram_modules: { gb: 16 } }, // PowerShell single object -> [obj]
    bugchecks: { events: { code: "0x1" } }, // single object -> [obj]; total derived
    whea: { decoded_sample: { sections: { component: "cache" } } },
  });
  assert.equal(Array.isArray(out.system_env.ram_modules), true);
  assert.equal(out.system_env.ram_modules.length, 1);
  assert.equal(out.bugchecks.events.length, 1);
  assert.equal(out.bugchecks.total, 1); // derived from events.length when missing
  assert.equal(Array.isArray(out.whea.decoded_sample), true);
  assert.equal(Array.isArray(out.whea.decoded_sample[0].sections), true);
});

test("normalizeRaw coerces a scalar integrity.blocked_images into an array", () => {
  // PowerShell can emit a single-element collection as a bare string; the consumer
  // (signals) calls .slice/.join and iterates it, so it must be an array.
  const out = normalizeRaw({ integrity: { codeintegrity_events_by_id: [], blocked_images: "baddrv.sys" } });
  assert.deepEqual(out.integrity.blocked_images, ["baddrv.sys"]);
});

// --- platformGuard: non-Windows refusal -------------------------------------
test("platformGuard returns a structured refusal on a non-Windows platform", async () => {
  // platform.js caches `isWindows` at module load, so override process.platform
  // and re-import a fresh instance (query string busts the ESM module cache).
  const original = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { value: "linux", configurable: true });
  try {
    const url = new URL("../dist/lib/platform.js", import.meta.url);
    const { platformGuard } = await import(`${url.href}?nonwin=1`);
    const r = platformGuard();
    assert.ok(r, "expected a refusal payload on non-Windows");
    assert.equal(r.os_supported, false);
    assert.equal(r.platform, "linux");
    assert.match(r.message, /only supports Windows/i);
  } finally {
    if (original) Object.defineProperty(process, "platform", original);
  }
});

test("platformGuard returns null on win32", async () => {
  const original = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { value: "win32", configurable: true });
  try {
    const url = new URL("../dist/lib/platform.js", import.meta.url);
    const { platformGuard } = await import(`${url.href}?win=1`);
    assert.equal(platformGuard(), null);
  } finally {
    if (original) Object.defineProperty(process, "platform", original);
  }
});

// --- evaluateClaim (validate_report enforcement core) -----------------------
const sig = (over = {}) => ({
  confidence: "medium",
  hardware_indicator: "medium",
  driver_indicator: "low",
  ...over,
});

test("evaluateClaim: a claim within bounds is valid with no violations", () => {
  const r = evaluateClaim({ classification: "hardware", confidence: "medium" }, sig());
  assert.equal(r.valid, true);
  assert.deepEqual(r.violations, []);
  assert.deepEqual(r.clamped, { classification: "hardware", confidence: "medium" });
});

test("evaluateClaim: confidence above the ceiling is clamped down", () => {
  const r = evaluateClaim({ classification: "hardware", confidence: "high" }, sig({ confidence: "medium" }));
  assert.equal(r.valid, false);
  assert.equal(r.clamped.confidence, "medium");
  assert.ok(r.violations.some((v) => v.field === "confidence" && v.allowed === "medium"));
});

test("evaluateClaim: confidence BELOW the ceiling is allowed (may go lower)", () => {
  const r = evaluateClaim({ classification: "hardware", confidence: "low" }, sig({ confidence: "high" }));
  assert.equal(r.valid, true);
  assert.equal(r.clamped.confidence, "low");
});

test("evaluateClaim: a hardware verdict without a medium+ hardware indicator clamps to inconclusive", () => {
  const r = evaluateClaim({ classification: "hardware", confidence: "low" }, sig({ hardware_indicator: "low" }));
  assert.equal(r.valid, false);
  assert.equal(r.clamped.classification, "inconclusive");
  assert.ok(r.violations.some((v) => v.field === "classification"));
});

test("evaluateClaim: a driver verdict without a medium+ driver indicator clamps to inconclusive", () => {
  const r = evaluateClaim({ classification: "driver", confidence: "low" }, sig({ driver_indicator: "low" }));
  assert.equal(r.clamped.classification, "inconclusive");
});

test("evaluateClaim: inconclusive and firmware/os are not classification-flagged", () => {
  assert.equal(evaluateClaim({ classification: "inconclusive", confidence: "low" }, sig({ hardware_indicator: "low" })).valid, true);
  assert.equal(evaluateClaim({ classification: "firmware", confidence: "low" }, sig({ hardware_indicator: "low", driver_indicator: "low" })).valid, true);
  assert.equal(evaluateClaim({ classification: "os", confidence: "low" }, sig({ hardware_indicator: "low", driver_indicator: "low" })).valid, true);
});

test("evaluateClaim: confidence and classification violations stack", () => {
  const r = evaluateClaim({ classification: "hardware", confidence: "high" }, sig({ confidence: "low", hardware_indicator: "low" }));
  assert.equal(r.violations.length, 2);
  assert.deepEqual(r.clamped, { classification: "inconclusive", confidence: "low" });
});

test("evaluateClaim: a confident firmware/os verdict contradicted by a high hardware/driver indicator is capped to low", () => {
  const r = evaluateClaim({ classification: "firmware", confidence: "high" }, sig({ confidence: "high", hardware_indicator: "high", driver_indicator: "low" }));
  assert.equal(r.valid, false);
  assert.equal(r.clamped.classification, "firmware", "not reclassified — host may have out-of-band firmware evidence");
  assert.equal(r.clamped.confidence, "low", "but cannot stay high-confidence over a contradicting hardware indicator");
  // firmware/os with all-low indicators is still allowed (no contradiction):
  assert.equal(evaluateClaim({ classification: "os", confidence: "low" }, sig({ hardware_indicator: "low", driver_indicator: "low" })).valid, true);
});

test("evaluateClaim: an inconclusive-clamped verdict cannot stay high-confidence", () => {
  // hardware claimed, but hw=low so it clamps to inconclusive; the ceiling is high
  // (earned by the driver indicator) — confidence must cap to medium, not stay high.
  const r = evaluateClaim({ classification: "hardware", confidence: "high" }, sig({ confidence: "high", hardware_indicator: "low", driver_indicator: "high" }));
  assert.equal(r.clamped.classification, "inconclusive");
  assert.equal(r.clamped.confidence, "medium");
});

// --- decodeBugcheckParams (bugcheck parameter decoder) ----------------------
test("decodeBugcheckParams labels params for a code that has a template", () => {
  const d = decodeBugcheckParams("0x000000d1", ["0xffff", "0x2", "0x0", "0xfffff800abcd"]);
  assert.ok(Array.isArray(d) && d.length === 4);
  assert.equal(d[0].meaning, "memory referenced");
  assert.equal(d[1].meaning, "IRQL at time of reference");
  assert.equal(d[2].meaning, "access type (0=read, 1=write, 8=execute)");
  assert.equal(d[3].value, "0xfffff800abcd");
});

test("decodeBugcheckParams returns null without a template, params, or a known code", () => {
  assert.equal(decodeBugcheckParams("0x0000001a", ["0x1"]), null); // 0x1A has no param template
  assert.equal(decodeBugcheckParams("0x000000d1", []), null); // no params
  assert.equal(decodeBugcheckParams(null, ["0x1"]), null);
  assert.equal(decodeBugcheckParams("0xdeadbeef", ["0x1"]), null); // unknown code
});

test("decodeBugcheckParams leaves params beyond the template unlabeled", () => {
  const d = decodeBugcheckParams("0x000000d1", ["a", "b", "c", "d", "e"]);
  assert.equal(d.length, 5);
  assert.equal(d[4].meaning, null);
});
