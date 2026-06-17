// Resolves the location of runtime assets (PowerShell collectors, MCP
// resources) relative to the compiled file. Works in both dev (tsx running
// from src/) and prod (node running from dist/): in both layouts the `ps/` and
// `resources/` folders sit one level up from `lib/`.
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url)); // <root>/lib
const base = resolve(here, ".."); // <root> = src (dev) or dist (prod)

export const PS_DIR = resolve(base, "ps");
export const RESOURCES_DIR = resolve(base, "resources");

export function psScript(name: string): string {
  return resolve(PS_DIR, name);
}

export function resourceFile(name: string): string {
  return resolve(RESOURCES_DIR, name);
}
