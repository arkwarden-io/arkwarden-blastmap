// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { renderHtml } from "@arkwarden/blastmap-engine/html";

import { readExample } from "./helpers.ts";

/**
 * What a host that vendors the engine as a library gets: ESM and a `.d.ts` for every
 * subpath of its `exports` map, importing nothing but zod and its own files. Skipped
 * until `npm run build:packages` has run (CI's Packages job runs it first).
 */
const root = fileURLToPath(new URL("..", import.meta.url));
const dist = join(root, "packages/engine/dist");
const pkg = JSON.parse(readFileSync(join(root, "packages/engine/package.json"), "utf8")) as {
  exports: Record<string, string>;
};
const subpaths = Object.keys(pkg.exports).map((entry) => entry.slice(2));

/** Every module specifier a JS or .d.ts file imports, whatever the form. */
function importSpecifiers(source: string): string[] {
  const found = new Set<string>();
  const patterns = [
    // `import ... from "x"` and `export ... from "x"`, over as many lines as the names take.
    /^\s*(?:import|export)\b[^"'`;]*?\bfrom\s*["']([^"']+)["']/gm,
    /^\s*import\s*["']([^"']+)["']/gm,
    /\bimport\s*\(\s*["']([^"']+)["']\s*\)/g,
    /\brequire\s*\(\s*["']([^"']+)["']\s*\)/g,
  ];
  for (const pattern of patterns) for (const m of source.matchAll(pattern)) found.add(m[1] ?? "");
  return [...found];
}

function filesUnder(dir: string, extension: string): string[] {
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile() && e.name.endsWith(extension))
    .map((e) => join(e.parentPath, e.name));
}

describe("the engine library build", { skip: existsSync(dist) ? false : "not built" }, () => {
  it("writes ESM and declarations for every subpath, and each one imports", async () => {
    assert.ok(subpaths.length > 0);
    for (const name of subpaths) {
      assert.ok(statSync(join(dist, `${name}.d.ts`)).isFile(), `${name}.d.ts`);
      const mod = (await import(pathToFileURL(join(dist, `${name}.js`)).href)) as Record<string, unknown>;
      assert.ok(Object.keys(mod).length > 0, `${name}.js exports nothing`);
    }
  });

  it("imports only zod and its own files, by specifiers a consumer can resolve", () => {
    const files = [...filesUnder(dist, ".js"), ...filesUnder(dist, ".d.ts")];
    for (const file of files) {
      for (const specifier of importSpecifiers(readFileSync(file, "utf8"))) {
        if (specifier.startsWith(".")) {
          assert.ok(specifier.endsWith(".js"), `${file} imports ${specifier}, which a consumer cannot resolve`);
        } else {
          assert.ok(specifier === "zod" || specifier.startsWith("zod/"), `${file} imports ${specifier}`);
        }
      }
    }
  });

  it("renders the same map as the source it was built from", async () => {
    const built = (await import(pathToFileURL(join(dist, "html.js")).href)) as typeof import("@arkwarden/blastmap-engine/html");
    const doc = readExample("checkout-platform.blast.json");
    assert.equal(built.renderHtml(doc), renderHtml(doc));
  });
});
