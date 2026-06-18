// Small shared helpers used across tools.
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";

/**
 * Coerce a value that *should* be an array into one. PowerShell's ConvertTo-Json
 * serializes a single-element collection as a bare object (and $null as absent),
 * so JSON from collectors can arrive as an object or undefined where an array is
 * expected. This normalizes all those cases.
 */
export function toArray<T>(v: unknown): T[] {
  if (Array.isArray(v)) return v as T[];
  if (v === null || v === undefined) return [];
  return [v as T];
}

/**
 * Strictly parse a bugcheck stop code (HEX). Accepts an optional `0x` prefix and
 * 1–16 hex digits; a bare value is hex (NOT decimal), so "124" -> 0x124. Returns
 * the numeric value only when the whole string is valid hex AND the result is a
 * safe integer; returns null for malformed input (e.g. "124xyz", which a lenient
 * parseInt would silently truncate to 0x124) or values too large to represent
 * exactly. Single source of truth for both normalizeBugcheckCode and signals.ts.
 */
export function parseBugcheckCode(code: string | null | undefined): number | null {
  if (!code) return null;
  const t = String(code).trim().toLowerCase();
  if (!/^(?:0x)?[0-9a-f]{1,16}$/.test(t)) return null;
  const hex = t.startsWith("0x") ? t.slice(2) : t;
  if (hex.length === 0) return null;
  const n = parseInt(hex, 16);
  return Number.isSafeInteger(n) ? n : null;
}

/**
 * Normalize a bugcheck code to canonical `0x` + 8 lowercase hex digits.
 * Bugcheck stop codes are HEX: "0x124", or a bare "124"/"133" is interpreted as
 * hex too (NOT decimal) so a non-0x-prefixed code maps to the right name. A code
 * that is malformed or wider than a real 32-bit stop code is returned verbatim
 * (trimmed/lowercased) rather than truncated — truncating 0x100000000 to
 * 0x00000000 would mis-map it to a completely different bugcheck name.
 */
export function normalizeBugcheckCode(code: string | null | undefined): string | null {
  if (!code) return null;
  const t = String(code).trim().toLowerCase();
  const n = parseBugcheckCode(t);
  if (n === null || n > 0xffffffff) return t;
  return "0x" + n.toString(16).padStart(8, "0");
}

/**
 * Build a successful MCP tool result. Carries the payload BOTH as pretty text
 * (for display) and as structuredContent (typed data the host can consume
 * without re-parsing the text — the fragile re-interpretation deterministic-first
 * is meant to avoid). Only objects become structuredContent (the MCP field is an
 * object map).
 */
export function jsonResult(obj: unknown): CallToolResult {
  const result: CallToolResult = {
    content: [{ type: "text", text: JSON.stringify(obj, null, 2) }],
  };
  if (obj && typeof obj === "object" && !Array.isArray(obj)) {
    result.structuredContent = obj as Record<string, unknown>;
  }
  return result;
}

/** Build an MCP tool error result carrying a JSON payload as text + structured. */
export function jsonError(obj: unknown): CallToolResult {
  const result: CallToolResult = {
    content: [{ type: "text", text: JSON.stringify(obj, null, 2) }],
    isError: true,
  };
  if (obj && typeof obj === "object" && !Array.isArray(obj)) {
    result.structuredContent = obj as Record<string, unknown>;
  }
  return result;
}
