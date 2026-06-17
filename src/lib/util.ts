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
 * Normalize a bugcheck code to canonical `0x` + 8 lowercase hex digits.
 * Bugcheck stop codes are HEX: "0x124", or a bare "124"/"133" is interpreted as
 * hex too (NOT decimal) so a non-0x-prefixed code maps to the right name.
 */
export function normalizeBugcheckCode(code: string | null | undefined): string | null {
  if (!code) return null;
  const t = String(code).trim().toLowerCase();
  const n = t.startsWith("0x") ? Number(t) : parseInt(t, 16);
  if (!Number.isFinite(n) || n < 0) return t;
  return "0x" + (n >>> 0).toString(16).padStart(8, "0");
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
