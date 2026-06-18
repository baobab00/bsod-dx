// Flat ESLint config. Lints the TypeScript source with typescript-eslint's
// recommended rules and the .mjs test/script helpers with the JS recommended
// rules + Node globals. Build output and generated artifacts are ignored.
import js from "@eslint/js";
import tseslint from "typescript-eslint";
import globals from "globals";

export default tseslint.config(
  {
    ignores: ["dist/**", "node_modules/**", "schemas/**", "**/*.mcpb"],
  },
  // TypeScript source.
  {
    files: ["src/**/*.ts"],
    extends: [js.configs.recommended, ...tseslint.configs.recommended],
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: "module",
      globals: { ...globals.node },
    },
    rules: {
      // The MCP/PowerShell boundary deals in unknown-shaped JSON; allow a
      // deliberate `any` at those seams when it is explicitly annotated.
      "@typescript-eslint/no-explicit-any": "off",
      // Allow intentionally-unused args/vars when prefixed with `_`.
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],
    },
  },
  // Plain-JS test + build helpers (ESM, Node runtime).
  {
    files: ["test/**/*.mjs", "scripts/**/*.mjs"],
    extends: [js.configs.recommended],
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: "module",
      globals: { ...globals.node },
    },
  },
);
