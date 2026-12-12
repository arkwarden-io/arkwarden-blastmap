// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Bundle the CLI into one file, `dist/arkwarden-blastmap.mjs`, with the engine and zod inside it.
 * Nothing is left external, so the file runs on a bare Node 24: no node_modules, no
 * registry.
 *
 * zod is MIT-licensed, so its licence notice goes at the end of the file.
 *
 * Not minified: the file is what a user is asked to trust, so it should be readable.
 */

import { appendFileSync, chmodSync, mkdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";

import { build } from "esbuild";

const root = import.meta.dirname;
const outfile = join(root, "dist", "arkwarden-blastmap.mjs");

rmSync(join(root, "dist"), { recursive: true, force: true });
mkdirSync(join(root, "dist"), { recursive: true });

await build({
  absWorkingDir: root,
  entryPoints: ["src/main.ts"],
  outfile,
  bundle: true,
  format: "esm",
  platform: "node",
  target: "node24",
  banner: {
    js: [
      "#!/usr/bin/env node",
// REUSE-IgnoreStart
      "// SPDX-License-Identifier: AGPL-3.0-only",
// REUSE-IgnoreEnd
    ].join("\n"),
  },
  logLevel: "info",
});

const zodLicense = readFileSync(join(createRequire(import.meta.url).resolve("zod/package.json"), "..", "LICENSE"), "utf8");
appendFileSync(outfile, `\n/* zod, bundled above:\n\n${zodLicense.replaceAll("*/", "* /").trimEnd()}\n*/\n`);

chmodSync(outfile, 0o755);
console.log(`arkwarden-blastmap.mjs: ${(statSync(outfile).size / 1024).toFixed(0)} KiB`);
