// Copies non-TypeScript runtime assets (PowerShell collectors + MCP resources)
// from src/ into dist/ after `tsc`. The compiled server resolves these paths
// relative to its own location (see src/lib/paths.ts), so the dist tree must
// mirror src for `ps/` and `resources/`.
import { cp, mkdir } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");

const assets = [
  ["src/ps", "dist/ps"],
  ["src/resources", "dist/resources"],
];

await mkdir(resolve(root, "dist"), { recursive: true });

for (const [from, to] of assets) {
  const src = resolve(root, from);
  const dst = resolve(root, to);
  await cp(src, dst, { recursive: true });
  console.error(`copied ${from} -> ${to}`);
}
