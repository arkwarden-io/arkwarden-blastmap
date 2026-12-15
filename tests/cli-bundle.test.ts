// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

/**
 * What a user gets from the built CLI rather than the repo: one file that runs on a bare
 * Node, from a directory with no node_modules, and imports nothing but Node's own modules.
 * Skipped until `npm run build:packages` has run (CI's Packages job runs it first).
 */
const root = fileURLToPath(new URL("..", import.meta.url));
const bundle = join(root, "packages/cli/dist/arkwarden-blastmap.mjs");
const scratch = mkdtempSync(join(tmpdir(), "blastmap-bundle-test-"));
after(() => rmSync(scratch, { recursive: true, force: true }));

describe("the CLI bundle", { skip: existsSync(bundle) ? false : "not built" }, () => {
  it("imports only node: modules", () => {
    const source = readFileSync(bundle, "utf8");
    const specifiers = [...source.matchAll(/^\s*import\b[^"'`;]*?\bfrom\s*["']([^"']+)["']/gm)].map((m) => m[1]);
    assert.ok(specifiers.length > 0);
    for (const s of specifiers) assert.match(s!, /^node:/, s);
  });

  it("redacts and digests a plan alone, and imports the digest", () => {
    const run = (...args: string[]) => spawnSync(process.execPath, ["cli.mjs", ...args], { cwd: scratch, encoding: "utf8" });
    copyFileSync(bundle, join(scratch, "cli.mjs"));
    copyFileSync(join(root, "tests/fixtures/plan/orders.plan.json"), join(scratch, "plan.json"));
    copyFileSync(join(root, "tests/fixtures/plan/orders.arch.json"), join(scratch, "arch.json"));
    const digest = run("plan-digest", "plan.json", "-o", "plan.digest.json");
    assert.equal(digest.status, 0, digest.stderr);
    assert.equal(readFileSync(join(scratch, "plan.digest.json"), "utf8").includes("canary"), false);
    const imported = run("import", "arch.json", "--plan", "plan.digest.json", "-o", "orders.blast.json");
    assert.equal(imported.status, 0, imported.stderr);
    assert.equal(JSON.parse(readFileSync(join(scratch, "orders.blast.json"), "utf8")).changes.length, 12);
    const refused = run("plan-digest", "arch.json", "-o", "refused.json");
    assert.equal(refused.status, 1);
    assert.equal(existsSync(join(scratch, "refused.json")), false);
  });

  it("runs alone and builds a map", () => {
    copyFileSync(bundle, join(scratch, "cli.mjs"));
    copyFileSync(join(root, "examples/checkout-platform.blast.json"), join(scratch, "doc.json"));
    const result = spawnSync(process.execPath, ["cli.mjs", "build", "doc.json"], { cwd: scratch, encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);
    assert.match(readFileSync(join(scratch, "doc.html"), "utf8"), /^<!DOCTYPE html>/);
  });
});
