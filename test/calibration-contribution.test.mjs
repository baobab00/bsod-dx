// Calibration-contribution pipeline: the projection is PII-safe by whitelist,
// validation enforces the resolution label, and the issue-form intake parses +
// merges + gates a submission.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import {
  projectCalibrationCase,
  reprojectCalibrationCase,
  validateCalibrationCase,
  draftCorpusEntry,
  caseValueTier,
  CALIBRATION_SCHEMA_VERSION,
} from "../dist/lib/calibration.js";
import { verifyNoLeak } from "../dist/lib/redact.js";
import { buildCalibrationCase } from "../dist/tools/buildSupportBundle.js";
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

test("reproject: round-trips a fresh projection unchanged (no shape drift)", () => {
  // The intake re-applies the whitelist to an already-projected case; re-projecting
  // a clean projection must be a no-op, which also pins the two field lists together
  // so projectCalibrationCase and reprojectCalibrationCase cannot silently diverge.
  const proj = projectCalibrationCase(sampleEvidence(), "0.2.1");
  assert.deepEqual(reprojectCalibrationCase(proj), proj);
});

test("reproject: round-trip holds for empty / null component_distribution (no {} -> null drift)", () => {
  // A healthy machine with no classifiable WHEA projects component_distribution: {}
  // and a missing one projects null; re-projection must preserve BOTH verbatim, or
  // the documented no-op invariant is false for the common (healthy) shape.
  const proj = projectCalibrationCase(sampleEvidence(), "0.2.1");
  for (const dist of [{}, null]) {
    const variant = {
      ...proj,
      signals: { ...proj.signals, whea: { ...proj.signals.whea, component_distribution: dist } },
    };
    assert.deepEqual(reprojectCalibrationCase(variant), variant);
  }
});

test("reproject: drops hand-added fields the whitelist does not name", () => {
  const proj = projectCalibrationCase(sampleEvidence(), "0.2.1");
  // A contributor edits the pasted JSON: an extra top-level field, an extra env
  // field carrying a bare hostname, and a junk component key. None are structural
  // PII (no email/IP/MAC/SID), so the stateless leak scan would not catch them.
  const tampered = {
    ...proj,
    note: "machine HQ-DT-HNPARK owned by Jane",
    env: { ...proj.env, internal_hostname: "DESKTOP-PII1234" },
    signals: {
      ...proj.signals,
      whea: { ...proj.signals.whea, component_distribution: { cache: 333, DESKTOP_PII: 9 } },
    },
  };
  const clean = reprojectCalibrationCase(tampered);
  const json = JSON.stringify(clean);
  assert.ok(!json.includes("HQ-DT-HNPARK"), "extra top-level field survived");
  assert.ok(!json.includes("DESKTOP-PII1234"), "extra env field survived");
  assert.ok(!("note" in clean), "non-whitelisted key survived");
  assert.ok(!("internal_hostname" in clean.env), "non-whitelisted env key survived");
  assert.deepEqual(clean.signals.whea.component_distribution, { cache: 333 });
  // Whitelisted signal values are preserved.
  assert.equal(clean.signals.whea.total, 333);
  assert.equal(clean.env.cpu_model, proj.env.cpu_model);
});

test("reproject: resets resolution/consent (those come from the form)", () => {
  const proj = projectCalibrationCase(sampleEvidence(), "0.2.1");
  const withRes = { ...proj, resolution: { root_cause: "memory_dimm" }, consent: true };
  const clean = reprojectCalibrationCase(withRes);
  assert.equal(clean.resolution, null);
  assert.equal(clean.consent, false);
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
  // action_taken (free text) is intentionally NOT stored (P1-2).
  assert.equal(merged.resolution.action_taken, undefined);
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

test("intake: re-projects the pasted JSON, dropping hand-added fields (P1-1)", () => {
  // A bare hostname in an extra field is not structural PII, so the stateless leak
  // scan would pass it — re-projection must drop it before the case is committed.
  const proj = projObj();
  proj.env.internal_hostname = "DESKTOP-PII1234";
  proj.note = "owner Jane @ HQ-DT-HNPARK";
  const body = sampleBody().replace(/```json[\s\S]*?```/, "```json\n" + JSON.stringify(proj, null, 2) + "\n```");
  const r = intakeCheck(body);
  assert.equal(r.ok, true, JSON.stringify(r.errors));
  const json = JSON.stringify(r.case);
  assert.ok(!json.includes("DESKTOP-PII1234"), "hand-added env field survived intake");
  assert.ok(!json.includes("HQ-DT-HNPARK"), "hand-added top-level field survived intake");
});

test("intake: does not store the free-text action_taken (P1-2)", () => {
  const body = sampleBody().replace(
    "### What did you change?\n\n_No response_",
    "### What did you change?\n\nreplaced DIMM; ask Jane at DESKTOP-PII",
  );
  const r = intakeCheck(body);
  assert.equal(r.ok, true, JSON.stringify(r.errors));
  assert.equal(r.case.resolution.action_taken, undefined);
  assert.ok(!JSON.stringify(r.case).includes("DESKTOP-PII"), "action_taken leaked into the case");
});

test("intake: rejects a blank observation window (Number('') === 0 guard) (P1-4)", () => {
  // A required field bypassed on an API-created / edited issue renders empty.
  // Number("") === 0 would silently pass as 0; the /^\d+$/ guard must reject it.
  const body = sampleBody().replace("\n21\n", "\n_No response_\n");
  const r = intakeCheck(body);
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => /observation_window_days/.test(e)), JSON.stringify(r.errors));
});

// --- P2-2: draft corpus-entry generation ----------------------------------
function mergedCase(over) {
  return {
    ...projObj(),
    resolution: {
      root_cause: "cpu_cache",
      confirmation: "errors_stopped_after_change",
      observation_window_days: 21,
      self_confidence: "high",
      ...over,
    },
    consent: true,
  };
}

test("draftCorpusEntry: maps root_cause->label, expect is a TODO, lost signals flagged (P2-2)", () => {
  const md = draftCorpusEntry(mergedCase(), 7);
  assert.match(md, /contributed:case-7/);
  assert.match(md, /"source": "contributed"/);
  assert.match(md, /"label": "hardware"/); // cpu_cache -> hardware
  assert.match(md, /"expect": "TODO/); // never auto-filled
  assert.match(md, /cannot\b.*\breproduce/i); // lost-signal caveat is present
  assert.match(md, /"total": 22/); // reconstructed bugcheck total (sample = 22)
});

test("draftCorpusEntry: label mapping covers driver / software / inconclusive classes", () => {
  assert.match(draftCorpusEntry(mergedCase({ root_cause: "gpu_driver" }), 1), /"label": "driver"/);
  assert.match(draftCorpusEntry(mergedCase({ root_cause: "software_os" }), 1), /"label": "software"/);
  assert.match(draftCorpusEntry(mergedCase({ root_cause: "unresolved" }), 1), /"label": "inconclusive"/);
});

test("draftCorpusEntry: omits severity_summary when the projection lacks one (no fabricated zeros)", () => {
  // A fabricated all-zero tally would make computeSignals score WHEA actionable=0
  // instead of falling back to wheaTotal — silently zeroing the hardware signal.
  const withSev = mergedCase(); // the sample projection carries a severity_summary
  assert.match(draftCorpusEntry(withSev, 4), /"severity_summary"/);
  const nullSev = mergedCase();
  nullSev.signals.whea.severity_summary = null;
  nullSev.signals.whea.total = 60;
  assert.ok(
    !/"severity_summary"/.test(draftCorpusEntry(nullSev, 3)),
    "fabricated a zeroed severity_summary for a null-severity projection",
  );
});

test("caseValueTier: tiers by confirmation + observation window (P3-2b)", () => {
  assert.equal(
    caseValueTier(mergedCase({ confirmation: "errors_stopped_after_change", observation_window_days: 21 })),
    "gold",
  );
  // errors_stopped but only briefly observed -> not yet gold
  assert.equal(
    caseValueTier(mergedCase({ confirmation: "errors_stopped_after_change", observation_window_days: 5 })),
    "confirmed",
  );
  assert.equal(
    caseValueTier(mergedCase({ confirmation: "vendor_diagnostic", observation_window_days: 30 })),
    "confirmed",
  );
  assert.equal(
    caseValueTier(mergedCase({ confirmation: "unconfirmed", observation_window_days: 0 })),
    "weak",
  );
});

// --- P2-3: build_support_bundle calibration mode skips writing a flagged case --
test("buildCalibrationCase: a flagged (needs_review) projection is NOT written to disk (P2-3)", async () => {
  const ev = sampleEvidence();
  // Force the leak self-check to trip by letting the PC name survive into a
  // whitelisted field (board). The file must then be skipped, not written.
  ev.system_env.pc_name = "ZZZSECRETHOST";
  ev.system_env.board = "ZZZSECRETHOST Mainboard";
  const res = await buildCalibrationCase(ev, /* dryRun */ false);
  const out = res.structuredContent;
  assert.equal(out.needs_review, true, JSON.stringify(out.leak_check));
  assert.equal(out.written, false);
  assert.match(out.warning, /NOT WRITTEN/);
});

test("buildCalibrationCase: a clean projection IS written to a temp dir (P2-3 positive path)", async () => {
  // Neutralize ambient identifiers so the leak self-check is deterministic
  // regardless of the runner's USERNAME/USERDOMAIN (contextFromEnv reads them).
  const saved = {
    u: process.env.USERNAME,
    d: process.env.USERDOMAIN,
    dns: process.env.USERDNSDOMAIN,
  };
  delete process.env.USERNAME;
  delete process.env.USERDOMAIN;
  delete process.env.USERDNSDOMAIN;
  let outDir;
  try {
    const ev = sampleEvidence();
    ev.system_env.pc_name = "UNIQUEHOSTZZZ"; // not a substring of the projection
    const res = await buildCalibrationCase(ev, /* dryRun */ false);
    const out = res.structuredContent;
    assert.equal(out.needs_review, false, JSON.stringify(out.leak_check));
    assert.equal(out.written, true);
    outDir = out.out_dir;
    assert.ok(outDir, "out_dir should be set on a clean write");
    const written = JSON.parse(readFileSync(join(outDir, "calibration-case.json"), "utf8"));
    assert.equal(written.signals.whea.total, 333);
  } finally {
    if (saved.u === undefined) delete process.env.USERNAME;
    else process.env.USERNAME = saved.u;
    if (saved.d === undefined) delete process.env.USERDOMAIN;
    else process.env.USERDOMAIN = saved.d;
    if (saved.dns === undefined) delete process.env.USERDNSDOMAIN;
    else process.env.USERDNSDOMAIN = saved.dns;
    if (outDir) rmSync(outDir, { recursive: true, force: true });
  }
});
