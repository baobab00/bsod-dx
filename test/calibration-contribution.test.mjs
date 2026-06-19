// Calibration-contribution pipeline: the projection is PII-safe by whitelist,
// validation enforces the resolution label, and the issue-form intake parses +
// merges + gates a submission.
import test from "node:test";
import assert from "node:assert/strict";
import {
  projectCalibrationCase,
  validateCalibrationCase,
  CALIBRATION_SCHEMA_VERSION,
} from "../dist/lib/calibration.js";
import { verifyNoLeak } from "../dist/lib/redact.js";
import {
  parseIssueForm,
  extractJson,
  buildCaseFromForm,
  intakeCheck,
} from "../scripts/calibration-intake.mjs";

const SECRET = "HQ-DT-SECRET";

function sampleEvidence() {
  return {
    schema_version: "1",
    collected_at: "2026-06-18T12:00:00Z",
    system_env: {
      pc_name: SECRET, // must NOT survive into the projection
      board: "ASUS PRIME Z390-A",
      bios_version: "2801",
      bios_date: "2023-01-01",
      cpu: "Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz",
      cpu_cores: 8,
      cpu_threads: 8,
      microcode_current: "0xde",
      microcode_bios: "0xd6",
      ram_total_gb: 32,
      ram_modules: [
        { manufacturer: "Corsair", part: "CMK16GX4", gb: 16, speed: 3200, configured: 3200, slot: "DIMM_A2", ecc: false },
      ],
      os_caption: "Windows 10 Pro",
      os_display_version: "22H2",
      os_build: "19045",
      os_install_date: null,
      vbs_status: null,
      hvci_running: null,
      hypervisor_present: true,
    },
    bugchecks: { total: 22, by_code: [{ code: "0x00020001", name: "HYPERVISOR_ERROR", count: 22, first: "a", last: "b" }], events: [] },
    whea: {
      total: 333,
      provider: "WHEA-Logger",
      event_id: 17,
      level: "Warning",
      by_day: [],
      decoded_sample: [],
      component_classification: "cache",
      component_distribution: { cache: 333, memory: 333 },
      classified_records: 333,
      severity_summary: { corrected: 333, fatal: 0, recoverable: 0, info: 0, other: 0 },
    },
    timeline: {
      boots: { count: 0, first: null, last: null },
      crashes: { count: 22, first: null, last: null },
      clean_shutdowns: { count: 0, first: null, last: null },
      dirty_shutdowns: { count: 27, first: null, last: null },
      boot_loop_detected: false,
    },
    changes: { recent_hotfixes: [], recent_drivers: [], os_install_date: null },
    integrity: { codeintegrity_events_by_id: [], blocked_images: [] },
    memory_diagnostics: { ran: false, last_result: "unknown", last_time: null, passed: 0, errors: 0 },
    storage: { disks: [], reliability_counters_available: false },
    live_recovery: { gpu_tdr: { total: 0, recovered: 0, not_recovered: 0, first: null, last: null, drivers: [] }, live_kernel_reports: [] },
    derived_signals: {
      distinct_bugcheck_codes: 1,
      whea_present: true,
      whea_bsod_time_correlation: "strong",
      hardware_indicator: "high",
      driver_indicator: "low",
      confidence: "high",
      evidence_basis: ["WHEA actionable=333 over 30d (+2 hardware)"],
      notes: [],
      caveats: [],
      suspect_drivers: [{ name: "nvlddmkm", sources: ["gpu_tdr"] }],
      card: "VERDICT: HARDWARE-leaning",
    },
    collection_meta: { os_supported: true, is_admin: false, time_window_days: 30, skipped: [], errors: [] },
  };
}

test("projection: whitelists signals, no PC name survives", () => {
  const proj = projectCalibrationCase(sampleEvidence(), "0.2.1");
  assert.equal(proj.schema_version, CALIBRATION_SCHEMA_VERSION);
  assert.equal(proj.tool_version, "0.2.1");
  assert.equal(proj.collected_at, "2026-06-18"); // date only
  assert.equal(proj.env.cpu_vendor, "Intel");
  assert.match(proj.env.cpu_model, /i7-9700K/);
  assert.equal(proj.signals.whea.total, 333);
  assert.equal(proj.signals.derived.leaning, "hardware");
  assert.equal(proj.signals.timeline.crashes, 22);
  assert.equal(proj.resolution, null); // resolution comes from the form
  assert.equal(proj.consent, false);
  // The PC name (and anything not whitelisted) must be structurally absent.
  assert.ok(!JSON.stringify(proj).includes(SECRET), "PC name leaked into projection");
});

test("projection passes the leak self-check even knowing the PC name", () => {
  const proj = projectCalibrationCase(sampleEvidence(), "0.2.1");
  const leak = verifyNoLeak(proj, { pcName: SECRET, userName: "jdoe", domain: "CORP" });
  assert.equal(leak.ok, true, JSON.stringify(leak.leaks));
});

test("validate: accepts a fully-resolved case", () => {
  const proj = projectCalibrationCase(sampleEvidence(), "0.2.1");
  const merged = {
    ...proj,
    resolution: {
      root_cause: "cpu_cache",
      confirmation: "errors_stopped_after_change",
      observation_window_days: 21,
      self_confidence: "high",
      action_taken: "reapplied BIOS microcode",
    },
    consent: true,
  };
  assert.deepEqual(validateCalibrationCase(merged), { ok: true, errors: [] });
});

test("validate: rejects bad enum / missing consent / missing resolution", () => {
  const proj = projectCalibrationCase(sampleEvidence(), "0.2.1");
  const base = {
    root_cause: "cpu_cache",
    confirmation: "errors_stopped_after_change",
    observation_window_days: 21,
    self_confidence: "high",
    action_taken: "",
  };
  assert.equal(validateCalibrationCase({ ...proj, resolution: { ...base, root_cause: "nonsense" }, consent: true }).ok, false);
  assert.equal(validateCalibrationCase({ ...proj, resolution: base, consent: false }).ok, false);
  assert.equal(validateCalibrationCase({ ...proj, resolution: null, consent: true }).ok, false);
  // NaN must be rejected (typeof NaN === "number" would otherwise slip through).
  assert.equal(validateCalibrationCase({ ...proj, resolution: { ...base, observation_window_days: NaN }, consent: true }).ok, false);
});

test("intake: rejects a non-numeric observation window", () => {
  const body = sampleBody().replace("\n21\n", "\nsoon\n");
  const r = intakeCheck(body);
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => /observation_window_days/.test(e)), JSON.stringify(r.errors));
});

// --- Issue-form intake ----------------------------------------------------
function sampleBody(projOverride) {
  const proj = projObj(projOverride);
  return [
    "### Signals JSON",
    "",
    "```json",
    JSON.stringify(proj, null, 2),
    "```",
    "",
    "### Confirmed root cause",
    "",
    "cpu_cache",
    "",
    "### How was it confirmed?",
    "",
    "errors_stopped_after_change",
    "",
    "### Observation window (days)",
    "",
    "21",
    "",
    "### Your confidence in this label",
    "",
    "high",
    "",
    "### What did you change?",
    "",
    "_No response_",
    "",
    "### Consent",
    "",
    "- [X] I reviewed the JSON, it contains no personal/identifying data, and I consent to it being published in this public repository.",
  ].join("\n");
}

function projObj(over) {
  return { ...projectCalibrationCase(sampleEvidence(), "0.2.1"), ...over };
}

test("intake: parses headings, extracts fenced JSON", () => {
  const fields = parseIssueForm(sampleBody());
  assert.ok(fields["Signals JSON"]);
  assert.equal(fields["Confirmed root cause"], "cpu_cache");
  assert.equal(fields["What did you change?"], ""); // _No response_ -> empty
  const parsed = extractJson(fields["Signals JSON"]);
  assert.equal(parsed.signals.whea.total, 333);
});

test("intake: merges resolution + consent from the form", () => {
  const merged = buildCaseFromForm(parseIssueForm(sampleBody()));
  assert.equal(merged.resolution.root_cause, "cpu_cache");
  assert.equal(merged.resolution.observation_window_days, 21);
  assert.equal(merged.consent, true);
});

test("intake: accepts a clean submission end-to-end", () => {
  const r = intakeCheck(sampleBody());
  assert.equal(r.ok, true, JSON.stringify(r.errors));
  assert.equal(r.case.resolution.root_cause, "cpu_cache");
});

test("intake: rejects unparseable JSON", () => {
  const body = sampleBody().replace(/```json[\s\S]*?```/, "```json\nnot json\n```");
  const r = intakeCheck(body);
  assert.equal(r.ok, false);
  assert.match(r.errors[0], /could not parse/i);
});

test("intake: rejects a submission with residual PII (email) in the JSON", () => {
  // Splice an email into a whitelisted free-text field (evidence_basis) to prove
  // the stateless leak scan still catches it.
  const proj = projObj();
  proj.signals.derived.evidence_basis = ["contact admin@corp.example.com"];
  const body = sampleBody().replace(/```json[\s\S]*?```/, "```json\n" + JSON.stringify(proj, null, 2) + "\n```");
  const r = intakeCheck(body);
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => /PII/i.test(e)), JSON.stringify(r.errors));
});
