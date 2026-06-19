#!/usr/bin/env node
// Calibration-case intake: parse a "Calibration case" GitHub issue form, merge
// the form-supplied resolution into the pasted signal projection, leak-scan and
// validate it, and (on success) write it to the contributed-case inbox. Pure
// parsing/merge functions are exported for unit tests; main() runs in CI and
// emits machine-readable outputs for the workflow to open a PR.
//
// No network, no auto-merge: this only produces a file + a PR for human review.
import { readFileSync, writeFileSync, mkdirSync, appendFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import {
  validateCalibrationCase,
  reprojectCalibrationCase,
  draftCorpusEntry,
  caseValueTier,
} from "../dist/lib/calibration.js";
import { verifyNoLeak } from "../dist/lib/redact.js";

const here = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(here, "..");
const CONTRIBUTED_DIR = resolve(REPO_ROOT, "test", "corpus", "contributed");

// Headings come from .github/ISSUE_TEMPLATE/calibration-case.yml `label:` values.
const FIELD = {
  signals: "Signals JSON",
  rootCause: "Confirmed root cause",
  confirmation: "How was it confirmed?",
  window: "Observation window (days)",
  selfConfidence: "Your confidence in this label",
  // `action` is parsed for completeness but intentionally NOT stored (see
  // buildCaseFromForm): free text is the easiest PII-leak vector into the corpus.
  action: "What did you change?",
  consent: "Consent",
};

/**
 * Parse a GitHub issue-FORM body (rendered markdown) into { heading -> rawValue }.
 * The renderer emits each field as "### <label>\n\n<value>\n\n". Empty optional
 * fields render as the literal "_No response_".
 */
export function parseIssueForm(body) {
  const out = {};
  const text = String(body ?? "").replace(/\r\n/g, "\n");
  let current = null;
  let buf = [];
  const flush = () => {
    if (current === null) return;
    let v = buf.join("\n").trim();
    if (v === "_No response_") v = "";
    out[current] = v;
  };
  for (const line of text.split("\n")) {
    const h = line.match(/^### (.+)$/);
    if (h) {
      flush();
      current = h[1].trim();
      buf = [];
    } else if (current !== null) {
      buf.push(line);
    }
  }
  flush();
  return out;
}

/** Extract the JSON object from a fenced or bare ```json block (or raw JSON). */
export function extractJson(raw) {
  let s = String(raw ?? "").trim();
  const fence = s.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fence) s = fence[1].trim();
  return JSON.parse(s);
}

function checkboxChecked(raw) {
  return /- \[[xX]\]/.test(String(raw ?? ""));
}

/**
 * Build a merged calibration case from parsed form fields. Throws on unparseable
 * JSON. Does NOT validate enums/consent — validateCalibrationCase does that.
 */
export function buildCaseFromForm(fields) {
  // Re-apply the whitelist at the PUBLIC boundary. The pasted JSON is untrusted
  // (a contributor can hand-edit it or add fields, and the stateless CI leak scan
  // only catches structural patterns — a bare hostname/asset tag in an added
  // field would slip through), so rebuild the projection from ONLY the known-safe
  // fields and graft the form-supplied resolution onto that clean base.
  const projection = reprojectCalibrationCase(extractJson(fields[FIELD.signals]));
  const windowRaw = (fields[FIELD.window] ?? "").trim();
  // Number("") === 0, so a blank REQUIRED field would silently pass as 0 (the
  // form's required:true is bypassed on API-created / edited issues). Require an
  // explicit non-negative integer; anything else -> NaN -> validation rejects it.
  const windowNum = /^\d+$/.test(windowRaw) ? Number(windowRaw) : NaN;
  const merged = {
    ...projection,
    resolution: {
      root_cause: (fields[FIELD.rootCause] ?? "").trim(),
      confirmation: (fields[FIELD.confirmation] ?? "").trim(),
      observation_window_days: windowNum,
      self_confidence: (fields[FIELD.selfConfidence] ?? "").trim(),
      // action_taken (free text) is intentionally NOT stored: it is the easiest
      // place for regex-missable PII (names, hostnames, asset tags) to enter the
      // public corpus. It stays in the issue for human reviewers (linked from the PR).
    },
    consent: checkboxChecked(fields[FIELD.consent]),
  };
  return merged;
}

/**
 * Full intake check: parse -> merge -> leak-scan -> validate. Returns
 * { ok, errors, case }. Pure (no I/O) so it is unit-tested directly.
 */
export function intakeCheck(body) {
  const errors = [];
  let merged;
  const fields = parseIssueForm(body);
  try {
    merged = buildCaseFromForm(fields);
  } catch (err) {
    return { ok: false, errors: [`could not parse Signals JSON: ${err.message}`], case: null };
  }
  // Stateless leak scan (no local-identifier ctx in CI — pattern scan only:
  // email/IP/MAC/SID). A whitelist projection should never trip this.
  const leak = verifyNoLeak(merged, {});
  if (!leak.ok) errors.push(`possible PII in submission: ${leak.leaks.join("; ")}`);
  const v = validateCalibrationCase(merged);
  if (!v.ok) errors.push(...v.errors);
  return { ok: errors.length === 0, errors, case: merged };
}

function setOutput(key, value) {
  const f = process.env.GITHUB_OUTPUT;
  if (!f) return;
  // Multiline-safe heredoc form. The delimiter is randomized per call so a value
  // can never embed it to terminate the heredoc early and inject extra outputs
  // (GitHub's recommended pattern). Today every value here is bounded/validated,
  // so this is latent-footgun hardening, not a live fix.
  const delim = `ghadelim_${randomUUID()}`;
  appendFileSync(f, `${key}<<${delim}\n${value}\n${delim}\n`);
}

function main() {
  const issueNumber = process.env.ISSUE_NUMBER || "0";
  let body = process.env.ISSUE_BODY ?? "";
  // Fall back to the raw event payload if ISSUE_BODY was not wired in.
  if (!body && process.env.GITHUB_EVENT_PATH) {
    try {
      const ev = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, "utf8"));
      body = ev?.issue?.body ?? "";
    } catch {
      /* ignore */
    }
  }

  const result = intakeCheck(body);
  if (!result.ok) {
    setOutput("ok", "false");
    setOutput("reason", result.errors.map((e) => `- ${e}`).join("\n"));
    console.error("intake rejected:\n" + result.errors.join("\n"));
    return;
  }

  mkdirSync(CONTRIBUTED_DIR, { recursive: true });
  const rel = `test/corpus/contributed/case-${issueNumber}.json`;
  writeFileSync(resolve(REPO_ROOT, rel), JSON.stringify(result.case, null, 2) + "\n", "utf8");
  // Also emit a paste-ready DRAFT cases.mjs entry to cut maintainer transcription
  // toil. `expect` is left as a TODO and promotion stays manual (see draftCorpusEntry).
  const draftRel = `test/corpus/contributed/case-${issueNumber}.draft.md`;
  writeFileSync(resolve(REPO_ROOT, draftRel), draftCorpusEntry(result.case, issueNumber), "utf8");
  setOutput("ok", "true");
  setOutput("path", rel);
  setOutput("draft_path", draftRel);
  setOutput("tier", caseValueTier(result.case));
  setOutput(
    "summary",
    `root_cause=${result.case.resolution.root_cause}, confirmation=${result.case.resolution.confirmation}, window=${result.case.resolution.observation_window_days}d`,
  );
  console.error(`intake accepted -> ${rel} (+ ${draftRel})`);
}

// Run only as a CLI, not when imported by tests.
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
