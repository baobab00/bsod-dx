// Loads the local lookup tables (bugcheck codes, WHEA section GUIDs) used to
// enrich collector output with names, keeping meaning out of the LLM's memory
// (deterministic-first). Tables are read once and cached.
import { readFileSync } from "node:fs";
import { resourceFile } from "./paths.js";
import { normalizeBugcheckCode } from "./util.js";

export interface BugcheckEntry {
  name: string;
  typical_causes?: string;
  category?: string;
}

let bugcheckTable: Record<string, BugcheckEntry> | null = null;

function loadJson<T>(file: string): T {
  return JSON.parse(readFileSync(resourceFile(file), "utf8")) as T;
}

function getBugcheckTable(): Record<string, BugcheckEntry> {
  if (!bugcheckTable) {
    try {
      const raw = loadJson<{ codes?: Record<string, BugcheckEntry> } | Record<string, BugcheckEntry>>(
        "bugcheck-codes.json",
      );
      bugcheckTable = (raw as { codes?: Record<string, BugcheckEntry> }).codes ?? (raw as Record<string, BugcheckEntry>);
    } catch {
      bugcheckTable = {};
    }
  }
  return bugcheckTable;
}

export function bugcheckEntry(code: string | null | undefined): BugcheckEntry | null {
  const key = normalizeBugcheckCode(code);
  if (!key) return null;
  return getBugcheckTable()[key] ?? null;
}

export function bugcheckName(code: string | null | undefined): string {
  return bugcheckEntry(code)?.name ?? "";
}

// NOTE: WHEA CPER section-GUID -> component resolution lives in the PowerShell
// decoder (src/ps/Cper.ps1), which builds its map directly from
// whea-section-guids.json (single source of truth). There is intentionally no
// TS-side guidComponent() — it would be a second, drift-prone copy.
