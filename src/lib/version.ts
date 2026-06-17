// Single source of truth for the server/collector version: package.json.
// Read once at runtime so the version is never hardcoded in more than one place.
// package.json sits at the package root (one level above dist/ or src/), and npm
// always includes it in the published tarball.
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url)); // <root>/lib (dist or src)
const pkgPath = resolve(here, "..", "..", "package.json"); // <root>/package.json

let cached: string | null = null;

/** The version string from package.json (e.g. "0.1.0"); "0.0.0" if unreadable. */
export function serverVersion(): string {
  if (cached) return cached;
  try {
    const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as { version?: string };
    cached = pkg.version ?? "0.0.0";
  } catch {
    cached = "0.0.0";
  }
  return cached;
}
