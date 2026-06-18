// Exports the MCP tool INPUT schemas as JSON Schema into schemas/ for docs and
// external validation. Best-effort: zod-to-json-schema ships transitively with
// the MCP SDK, but if it is ever absent this script skips cleanly rather than
// breaking the build. Run: npm run schemas
import { writeFileSync, mkdirSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

let zodToJsonSchema, z, schema;
try {
  ({ zodToJsonSchema } = await import("zod-to-json-schema"));
  ({ z } = await import("zod"));
  schema = await import("../dist/lib/schema.js");
} catch (err) {
  console.error(`export-schemas: skipped (${err.message}). Run \`npm run build\` first; zod-to-json-schema is optional.`);
  process.exit(0);
}

const outDir = resolve(root, "schemas");
mkdirSync(outDir, { recursive: true });

const inputs = {
  collect_crash_evidence: schema.collectCrashEvidenceInput,
  decode_whea: schema.decodeWheaInput,
  analyze_minidump: schema.analyzeMinidumpInput,
  build_support_bundle: schema.buildSupportBundleInput,
  drill_down: schema.drillDownInput,
  validate_report: schema.validateReportInput,
};

for (const [name, shape] of Object.entries(inputs)) {
  const js = zodToJsonSchema(z.object(shape), name);
  writeFileSync(resolve(outDir, `${name}.input.json`), JSON.stringify(js, null, 2) + "\n", "utf8");
  console.error(`wrote schemas/${name}.input.json`);
}
