// Stamps manifest.json's version from package.json so the two never drift.
// package.json is the single source of truth (see src/lib/version.ts for the
// runtime read). Runs as part of `build` and `prepack`. Writes only on change.
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");

const pkg = JSON.parse(readFileSync(resolve(root, "package.json"), "utf8"));
const manifestPath = resolve(root, "manifest.json");
const manifestText = readFileSync(manifestPath, "utf8");
const manifest = JSON.parse(manifestText);

if (manifest.version !== pkg.version) {
  manifest.version = pkg.version;
  // Preserve 2-space indentation and trailing newline.
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n", "utf8");
  console.error(`sync-version: manifest.json version -> ${pkg.version}`);
} else {
  console.error(`sync-version: manifest.json already at ${pkg.version}`);
}
