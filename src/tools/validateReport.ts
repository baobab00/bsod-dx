// Tool: validate_report
// Re-derives the deterministic signal ceiling from a FRESH collection and checks a
// draft verdict against it — turning "confidence is a ceiling the host cannot exceed"
// from a prompt-only instruction into a callable, code-computed guard. It cannot
// force the host to honor the result (a stdio server never sees the host's final
// message), so the bsod-triage prompt instructs the host to call this before
// finalizing and to apply the clamp.
import { platformGuard } from "../lib/platform.js";
import { collectEvidence } from "./collectCrashEvidence.js";
import { jsonError, jsonResult } from "../lib/util.js";
import type { DerivedSignals, Indicator } from "../lib/schema.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";

export type Classification = "hardware" | "driver" | "firmware" | "os" | "inconclusive";

export interface ValidateReportArgs {
  classification: Classification;
  confidence: Indicator;
  component?: string;
  time_window_days: number;
  include_admin_collectors: boolean;
}

// low < medium < high — a claim may go lower than the ceiling, never higher.
const RANK: Record<Indicator, number> = { low: 0, medium: 1, high: 2 };

export interface ClaimViolation {
  field: "confidence" | "classification";
  claimed: string;
  allowed: string;
  detail: string;
}

export interface ClaimEvaluation {
  valid: boolean;
  violations: ClaimViolation[];
  clamped: { classification: Classification; confidence: Indicator };
}

/**
 * Pure: compare a draft verdict against the code-derived signals. No I/O, so the
 * enforcement rules are unit-testable in isolation. A claimed confidence above the
 * ceiling is clamped down; a hardware/driver classification not backed by at least a
 * medium indicator is clamped to inconclusive. firmware/os have no deterministic
 * indicator to contradict, so they are not flagged here (the caller notes that).
 */
export function evaluateClaim(
  claim: { classification: Classification; confidence: Indicator },
  signals: Pick<DerivedSignals, "confidence" | "hardware_indicator" | "driver_indicator">,
): ClaimEvaluation {
  const violations: ClaimViolation[] = [];

  let confidence = claim.confidence;
  if (RANK[claim.confidence] > RANK[signals.confidence]) {
    violations.push({
      field: "confidence",
      claimed: claim.confidence,
      allowed: signals.confidence,
      detail: `The code-derived confidence ceiling is '${signals.confidence}'; the report must not exceed it (it may go lower).`,
    });
    confidence = signals.confidence;
  }

  let classification = claim.classification;
  if (claim.classification === "hardware" && RANK[signals.hardware_indicator] < RANK.medium) {
    violations.push({
      field: "classification",
      claimed: "hardware",
      allowed: "inconclusive",
      detail: `hardware_indicator is '${signals.hardware_indicator}'; a 'hardware' verdict needs at least a medium hardware indicator.`,
    });
    classification = "inconclusive";
  } else if (claim.classification === "driver" && RANK[signals.driver_indicator] < RANK.medium) {
    violations.push({
      field: "classification",
      claimed: "driver",
      allowed: "inconclusive",
      detail: `driver_indicator is '${signals.driver_indicator}'; a 'driver' verdict needs at least a medium driver indicator.`,
    });
    classification = "inconclusive";
  }

  return { valid: violations.length === 0, violations, clamped: { classification, confidence } };
}

export async function validateReport(args: ValidateReportArgs): Promise<CallToolResult> {
  const unsupported = platformGuard();
  if (unsupported) return jsonError({ ok: false, code: "UNSUPPORTED_OS", ...unsupported });

  // Re-derive the signals from a fresh collection: the ceiling must come from the
  // machine and the code, never from numbers the host supplies (which it could fudge).
  const outcome = await collectEvidence({
    time_window_days: args.time_window_days,
    include_admin_collectors: args.include_admin_collectors,
  });
  if (!outcome.ok || !outcome.evidence) {
    return jsonError({
      ok: false,
      code: outcome.code ?? "COLLECTOR_FAILED",
      error: outcome.error ?? "could not re-derive signals to validate the report",
    });
  }

  const s = outcome.evidence.derived_signals;
  const result = evaluateClaim(
    { classification: args.classification, confidence: args.confidence },
    s,
  );

  const firmwareOrOs = args.classification === "firmware" || args.classification === "os";

  return jsonResult({
    ok: true,
    valid: result.valid,
    claimed: {
      classification: args.classification,
      confidence: args.confidence,
      ...(args.component ? { component: args.component } : {}),
    },
    authoritative: {
      confidence_ceiling: s.confidence,
      hardware_indicator: s.hardware_indicator,
      driver_indicator: s.driver_indicator,
      whea_bsod_time_correlation: s.whea_bsod_time_correlation,
      evidence_basis: s.evidence_basis,
      caveats: s.caveats,
    },
    clamped: result.clamped,
    violations: result.violations,
    note: result.valid
      ? firmwareOrOs
        ? "Within the code-derived bounds. Note: there is no deterministic firmware/os indicator, so this classification is not code-corroborated — justify it with explicit evidence_refs."
        : "The draft verdict is within the bounds derived from a fresh, code-computed collection."
      : "The draft verdict exceeds the code-derived bounds. Use the clamped values (or lower) and cite authoritative.evidence_basis.",
    enforcement_note:
      "validate_report re-derives the ceiling from a fresh collection (the host cannot supply the numbers). It is a checkable guard, not a hard intercept: a stdio server never sees the host's final message, so honoring the clamp is the host's responsibility — the bsod-triage prompt instructs it.",
  });
}
