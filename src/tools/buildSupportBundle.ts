// Tool: build_support_bundle
// Collects evidence, writes a (redacted) summary + redaction report into a
// staging dir, then calls build-bundle.ps1 to add evtx/minidumps/msinfo and zip.
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { psScript } from "../lib/paths.js";
import { platformGuard } from "../lib/platform.js";
import { runPowerShellJson } from "../lib/powershell.js";
import { collectEvidence } from "./collectCrashEvidence.js";
import type { CrashEvidence } from "../lib/schema.js";
import { contextFromEnv, redactObject, verifyNoLeak, type RedactionReport } from "../lib/redact.js";
import { projectCalibrationCase } from "../lib/calibration.js";
import { serverVersion } from "../lib/version.js";
import { jsonError, jsonResult, toArray } from "../lib/util.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";

export interface BuildBundleArgs {
  purpose: "support" | "calibration";
  redact: boolean;
  include_memory_dump: boolean;
  dry_run: boolean;
}

// What the contributor is told to do with the emitted calibration case. Kept in
// the result (and written next to the file) so the privacy contract and the
// no-network rule travel WITH the data, not just in the docs.
const HOW_TO_CONTRIBUTE = [
  "bsod-dx — calibration case (OPTIONAL contribution)",
  "",
  "This file is a WHITELIST PROJECTION: only the hardware facts and the",
  "deterministic signal vector named in calibration.ts were copied out, so raw",
  "logs, PC name, account, paths, and serials are structurally absent. A few of",
  "the whitelisted fields are free text (driver leaf names, evidence notes), so a",
  "bounded self-check is run over the result — but that check is not a proof of",
  "zero residual identifiers; review the JSON yourself. Nothing was sent anywhere",
  "— bsod-dx never makes network calls. Sharing is entirely up to you.",
  "",
  "If you want to help calibrate bsod-dx's thresholds:",
  "  1. Open the project's GitHub issues -> 'Calibration case' template.",
  "  2. Paste the JSON from calibration-case.json into the 'Signals JSON' field.",
  "  3. Fill in what actually fixed the machine (root cause / how you confirmed it).",
  "     The confirmed root cause is the valuable part — a guess is low-value; a",
  "     'errors stopped after I changed X, and stayed gone for N days' is gold.",
  "  4. Review the JSON yourself first and submit only if you consent to it being",
  "     public. Do not add anything the projection did not include.",
].join("\n");

interface ManifestEntry {
  file: string;
  bytes: number;
  sha256: string | null;
  redactable: boolean;
  leaks: string[];
}

interface BundleRaw {
  ok: boolean;
  zip_path: string | null;
  staging_dir: string;
  size_bytes: number | null;
  included: string[];
  skipped: Array<{ artifact: string; reason: string }>;
  manifest?: ManifestEntry[];
  integrity_verified?: boolean;
  needs_review?: boolean;
}

// Static leak profile shown in a dry-run plan (the real per-file manifest with
// checksums is produced by build-bundle.ps1 over the actual staged files).
const DRY_RUN_PLAN = [
  { artifact: "System.evtx + Application.evtx (last 30 days)", leaks: ["usernames", "file paths", "hostnames", "per-event detail"], included: "always" },
  { artifact: "minidumps/*.dmp", leaks: ["kernel stack/memory excerpt", "driver names", "paths"], included: "if present (admin-readable only)" },
  { artifact: "MEMORY.DMP", leaks: ["FULL kernel memory (may contain passwords/keys)", "paths"], included: "only if include_memory_dump=true" },
  { artifact: "msinfo32.nfo", leaks: ["machine serial", "SMBIOS UUID", "MAC/IP", "installed software", "logged-on user"], included: "always" },
  { artifact: "summary.json", leaks: ["text PII masked when redact=true (see redaction_report.json)"], included: "always" },
];

/**
 * Calibration mode: project the collection to a PII-safe case, self-check it
 * with verifyNoLeak (whitelist is the primary guarantee; this is a second gate),
 * return it inline, and — unless dry_run — also write it to a temp dir with the
 * contribution instructions. Never zips, never touches the network.
 */
export async function buildCalibrationCase(
  evidence: CrashEvidence,
  dryRun: boolean,
): Promise<CallToolResult> {
  const projection = projectCalibrationCase(evidence, serverVersion());
  const ctx = contextFromEnv(evidence.system_env?.pc_name ?? null);
  const leak_check = verifyNoLeak(projection, ctx);
  const needs_review = !leak_check.ok;
  const baseWarning =
    "Whitelist projection: only the fields named in calibration.ts were copied, so " +
    "raw logs and direct identifiers are structurally absent. The self-check below " +
    "is a BOUNDED scan, not a guarantee — a few whitelisted fields are free text, " +
    "so review the JSON yourself and contribute it ONLY if you consent to it being " +
    "public. Nothing was sent anywhere — bsod-dx makes no network calls. The " +
    "resolution (what actually fixed it) is supplied via the issue form, not by this tool.";
  const reviewPrefix = needs_review
    ? `SELF-CHECK FLAGGED possible residual identifiers (${leak_check.leaks.join("; ")}); DO NOT SHARE until reviewed. `
    : "";

  if (dryRun) {
    return jsonResult({
      ok: true,
      purpose: "calibration",
      dry_run: true,
      needs_review,
      leak_check,
      calibration_case: projection,
      how_to_contribute: HOW_TO_CONTRIBUTE,
      warning:
        reviewPrefix +
        baseWarning +
        " DRY RUN — nothing was written. Call again with dry_run=false to also save calibration-case.json to a temp folder.",
    });
  }

  // P2-3: if the self-check flagged the projection, do NOT persist a file. The
  // HOW-TO-CONTRIBUTE.txt describes the output as reviewed-and-shareable, so
  // writing it for a flagged case would leave a reassuring file on disk that
  // contradicts the gate. Stay consistent with dry-run (never writes) and the CI
  // intake (rejects on a leak); return the flagged projection inline for review.
  if (needs_review) {
    return jsonResult({
      ok: true,
      purpose: "calibration",
      dry_run: false,
      written: false,
      needs_review: true,
      leak_check,
      calibration_case: projection,
      how_to_contribute: HOW_TO_CONTRIBUTE,
      warning:
        reviewPrefix +
        baseWarning +
        " NOT WRITTEN — the self-check flagged the projection, so nothing was saved to disk; resolve the flagged identifiers before contributing.",
    });
  }

  let outDir: string;
  try {
    outDir = await mkdtemp(join(tmpdir(), "bsod-dx-calibration-"));
    await writeFile(
      join(outDir, "calibration-case.json"),
      JSON.stringify(projection, null, 2),
      "utf8",
    );
    await writeFile(join(outDir, "HOW-TO-CONTRIBUTE.txt"), HOW_TO_CONTRIBUTE, "utf8");
  } catch (err) {
    // Writing failed, but the projection itself is safe to return inline.
    return jsonResult({
      ok: true,
      purpose: "calibration",
      dry_run: false,
      written: false,
      needs_review,
      leak_check,
      calibration_case: projection,
      how_to_contribute: HOW_TO_CONTRIBUTE,
      warning:
        reviewPrefix +
        baseWarning +
        ` (Could not write a file: ${(err as Error).message}; use the inline calibration_case above.)`,
    });
  }

  return jsonResult({
    ok: true,
    purpose: "calibration",
    dry_run: false,
    written: true,
    out_dir: outDir,
    files: ["calibration-case.json", "HOW-TO-CONTRIBUTE.txt"],
    needs_review,
    leak_check,
    calibration_case: projection,
    how_to_contribute: HOW_TO_CONTRIBUTE,
    warning: reviewPrefix + baseWarning,
  });
}

export async function buildSupportBundle(args: BuildBundleArgs): Promise<CallToolResult> {
  const unsupported = platformGuard();
  if (unsupported) return jsonError({ ok: false, code: "UNSUPPORTED_OS", ...unsupported });

  // 1) Collect evidence (reuse the same normalized output).
  const outcome = await collectEvidence({ time_window_days: 30, include_admin_collectors: false });
  if (!outcome.ok || !outcome.evidence) {
    return jsonError({
      ok: false,
      code: outcome.code ?? "COLLECTOR_FAILED",
      error: outcome.error ?? "collection failed",
    });
  }

  // 1a) CALIBRATION MODE — emit a tiny, PII-safe signal projection instead of a
  // zip. No raw artifacts, no network. The JSON is returned inline (the primary
  // path: the user pastes it into the issue form) and, when dry_run=false, also
  // written to a temp dir alongside HOW-TO-CONTRIBUTE.txt.
  if (args.purpose === "calibration") {
    return buildCalibrationCase(outcome.evidence, args.dry_run);
  }

  // 2) Compute the redaction up front (needed for both the dry-run plan and the
  // real summary).
  let summaryObj: unknown = outcome.evidence;
  let redaction: RedactionReport;
  if (args.redact) {
    const ctx = contextFromEnv(outcome.evidence.system_env.pc_name);
    const { value, report } = redactObject(outcome.evidence, ctx);
    summaryObj = value;
    redaction = report;
    // Self-check the redacted summary before it can be shared: confirm no known local
    // identifier or raw PII pattern survived. A failure flags the bundle for review.
    redaction.leak_check = verifyNoLeak(value, ctx);
  } else {
    redaction = {
      redacted: false,
      categories: {},
      identifiers_masked: [],
      note: "REDACTION DISABLED (redact=false): the summary and all artifacts contain raw internal identifiers. Share only via a trusted IT/support channel.",
    };
  }

  // 2a) DRY RUN (default): show what WOULD be bundled + the leak profile + the
  // redaction summary, WITHOUT writing or zipping anything. Call dry_run=false
  // to actually build.
  if (args.dry_run) {
    const dryLeaked = redaction.leak_check ? !redaction.leak_check.ok : false;
    return jsonResult({
      ok: true,
      dry_run: true,
      needs_review: dryLeaked,
      plan: {
        would_include: DRY_RUN_PLAN,
        memory_dump_included: args.include_memory_dump,
        redaction,
      },
      warning:
        (dryLeaked
          ? `REDACTION SELF-CHECK FAILED — possible residual PII (${redaction.leak_check?.leaks.join("; ")}); fix before building. `
          : "") +
        "DRY RUN — nothing was written. Binary artifacts (.evtx, .dmp, .nfo) " +
        "cannot be PII-masked, and the text summary may still carry free-text " +
        "identifiers the masker cannot catch (peer hostnames, other accounts, " +
        "GUIDs) — review redaction.note. Call again with dry_run=false to create " +
        "the .zip (a per-file SHA-256 + leak manifest is included).",
    });
  }

  // 3) Prepare a unique staging dir. mkdtemp guarantees a fresh directory even
  // under concurrent invocations (a fixed second-resolution timestamp could
  // collide and cross-contaminate two bundles); the bsod-dx-bundle- prefix
  // satisfies build-bundle.ps1's OutDir confinement guard.
  let stagingDir: string;
  try {
    stagingDir = await mkdtemp(join(tmpdir(), "bsod-dx-bundle-"));
  } catch (err) {
    return jsonError({
      ok: false,
      code: "STAGING_DIR_FAILED",
      error: `failed to create staging dir: ${(err as Error).message}`,
    });
  }

  // The staging dir accumulates the raw, UN-redactable artifacts (a second copy
  // of the .evtx/.dmp/.nfo). The .zip is written as a SIBLING (<stagingDir>.zip),
  // never inside staging, so staging can always be removed afterwards. We clean
  // it in a finally on EVERY path (success or error) so raw PII never lingers in
  // %TEMP%; a leftover path is only reported if cleanup itself fails.
  let result: BundleRaw | null = null;
  let errorPayload: Record<string, unknown> | null = null;
  let stagingCleaned = false;
  let stagingCleanupError = "unknown";

  try {
    try {
      await writeFile(join(stagingDir, "summary.json"), JSON.stringify(summaryObj, null, 2), "utf8");
      await writeFile(
        join(stagingDir, "redaction_report.json"),
        JSON.stringify(redaction, null, 2),
        "utf8",
      );
    } catch (err) {
      errorPayload = {
        ok: false,
        code: "STAGING_WRITE_FAILED",
        error: `failed to write summary: ${(err as Error).message}`,
      };
    }

    if (!errorPayload) {
      const psArgs = ["-OutDir", stagingDir, "-Days", "30"];
      if (args.include_memory_dump) psArgs.push("-IncludeMemoryDump");
      if (args.redact) psArgs.push("-Redacted");
      const res = await runPowerShellJson<BundleRaw>(psScript("build-bundle.ps1"), psArgs, {
        timeoutMs: 240_000,
      });
      if (!res.ok || !res.data) {
        errorPayload = {
          ok: false,
          code: res.code ?? "BUNDLE_FAILED",
          error: res.parseError ?? `build-bundle failed (exit ${res.raw.exitCode})`,
          stderr: res.raw.stderr.slice(0, 500),
        };
      } else {
        result = res.data;
      }
    }
  } catch (err) {
    errorPayload = {
      ok: false,
      code: "BUNDLE_FAILED",
      error: `unexpected failure building bundle: ${(err as Error).message}`,
    };
  } finally {
    try {
      await rm(stagingDir, { recursive: true, force: true });
      stagingCleaned = true;
    } catch (e) {
      stagingCleanupError = (e as Error).message;
    }
  }

  const leftoverNote = stagingCleaned
    ? ""
    : ` The staging dir ${stagingDir} could not be removed (${stagingCleanupError}) and may hold raw unredacted artifacts — delete it manually.`;

  if (errorPayload || !result) {
    return jsonError({
      ...(errorPayload ?? { ok: false, code: "BUNDLE_FAILED", error: "bundle not produced" }),
      staging_cleaned: stagingCleaned,
      staging_dir: stagingCleaned ? null : stagingDir,
      ...(leftoverNote ? { warning: leftoverNote.trim() } : {}),
    });
  }

  // If the PowerShell manifest could not fully verify the bundle (a hash failed
  // or some artifact had an unknown leak profile), lead the warning with an
  // explicit do-not-share-yet notice so the gap is not buried.
  const leaked = redaction.leak_check ? !redaction.leak_check.ok : false;
  const needsReview = Boolean(result.needs_review) || leaked;
  const reviewPrefix = leaked
    ? `REDACTION SELF-CHECK FAILED — possible residual PII (${redaction.leak_check?.leaks.join("; ")}); DO NOT SHARE until reviewed. `
    : result.needs_review
      ? "BUNDLE NOT FULLY VERIFIED — the manifest flagged missing checksums or " +
        "unknown leak profiles (see bundle_manifest.json.problems); review before sharing. "
      : "";
  return jsonResult({
    ok: result.ok,
    zip_path: result.zip_path,
    size_bytes: result.size_bytes,
    included: toArray(result.included),
    skipped: toArray(result.skipped),
    manifest: toArray(result.manifest),
    integrity_verified: result.integrity_verified ?? null,
    needs_review: needsReview,
    staging_cleaned: stagingCleaned,
    staging_dir: stagingCleaned ? null : stagingDir,
    redaction,
    warning:
      reviewPrefix +
      "Binary artifacts (.evtx, .dmp, .nfo) cannot be PII-masked and still " +
      "contain internal identifiers (PC name, accounts, paths). Share this " +
      "bundle only through a trusted IT/support channel." +
      leftoverNote,
  });
}
