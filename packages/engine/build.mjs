// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Bundle the engine's public entry points (the `exports` map) into `dist/`, as plain
 * ESM with shared code split into `dist/chunks/`. `tsc -p tsconfig.build.json` writes
 * the matching `.d.ts` beside them (the `build` script runs both).
 *
 * Only `zod` stays external: it is the engine's one declared dependency. Anything else
 * would be bundled, and `tests/engine-dist.test.ts` fails if any other bare specifier
 * survives in `dist/`.
 */

import { readFileSync, rmSync } from "node:fs";
import { join } from "node:path";

import { build } from "esbuild";

const root = import.meta.dirname;
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));

rmSync(join(root, "dist"), { recursive: true, force: true });

await build({
  absWorkingDir: root,
  entryPoints: Object.values(pkg.exports),
  outbase: "src",
  outdir: "dist",
  entryNames: "[name]",
  chunkNames: "chunks/[name]-[hash]",
  bundle: true,
  splitting: true,
  format: "esm",
  platform: "neutral",
  target: "es2024",
  external: Object.keys(pkg.dependencies ?? {}),
// REUSE-IgnoreStart
  banner: { js: "// SPDX-License-Identifier: AGPL-3.0-only" },
// REUSE-IgnoreEnd
  logLevel: "info",
});
