// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { closeSync, mkdirSync, mkdtempSync, openSync, rmSync, symlinkSync, writeFileSync, ftruncateSync } from "node:fs";
import { tmpdir } from "node:os";
import path, { join } from "node:path";
import { after, describe, it } from "node:test";

import { containedPath, FileTooLargeError, isInside, MAX_FILE_BYTES, readTextCapped } from "../packages/cli/src/contain.ts";
import { readJson, sourceReader } from "../packages/cli/src/io.ts";

/** A temporary tree: `root/` (the checkout) next to `outside/`, which holds a secret. */
const scratch = mkdtempSync(join(tmpdir(), "blastmap-contain-"));
after(() => rmSync(scratch, { recursive: true, force: true }));
const root = join(scratch, "root");
mkdirSync(join(root, "infra"), { recursive: true });
mkdirSync(join(root, "..data"), { recursive: true });
mkdirSync(join(scratch, "outside"));
writeFileSync(join(root, "infra", "main.tf"), 'resource "a" "b" {}\n');
writeFileSync(join(root, "..data", "x.tf"), "legit\n");
writeFileSync(join(scratch, "outside", "secret.tf"), "secret\n");

/** Symlinks need a privilege Windows may not grant; CI runs these on Linux. */
let linked = true;
try {
  symlinkSync(join(scratch, "outside", "secret.tf"), join(root, "infra", "file-link.tf"), "file");
  symlinkSync(join(scratch, "outside"), join(root, "dir-link"), "dir");
  symlinkSync(join(root, "infra", "main.tf"), join(root, "inner-link.tf"), "file");
} catch {
  linked = false;
}

describe("isInside, the lexical check", () => {
  it("lets names that merely start with two dots through, and nothing that climbs out", () => {
    assert.ok(isInside("/ws", "/ws"));
    assert.ok(isInside("/ws", "/ws/..foo"));
    assert.ok(isInside("/ws", "/ws/a/..b/c"));
    assert.ok(!isInside("/ws", "/ws/.."));
    assert.ok(!isInside("/ws", "/ws/../x"));
    assert.ok(!isInside("/ws", "/ws/a/../../x"));
    assert.ok(!isInside("/ws", "/wsx/y"));
  });

  it("refuses another drive on Windows, where relative() answers an absolute path", () => {
    const win = path.win32;
    // The check this replaces looked only for a leading "..": both of these passed it.
    assert.equal(win.relative("D:\\ws", "C:\\x.tf"), "C:\\x.tf");
    assert.ok(!isInside("D:\\ws", "C:\\x.tf", win));
    assert.ok(!isInside("D:\\ws", win.resolve("D:\\ws", "C:x.tf"), win));
    assert.ok(!isInside("D:\\ws", "\\\\server\\share\\x.tf", win));
    assert.ok(!isInside("D:\\ws", "D:\\ws\\..\\x", win));
    assert.ok(isInside("D:\\ws", "D:\\ws\\..foo\\x.tf", win));
    assert.ok(isInside("D:\\ws", "d:\\WS\\infra\\main.tf", win));
  });
});

describe("containedPath, the lexical check and then the real path", () => {
  it("resolves a path inside, existing or not", () => {
    assert.equal(containedPath(root, "infra/main.tf"), join(root, "infra", "main.tf"));
    assert.equal(containedPath(root, "infra/new.tf"), join(root, "infra", "new.tf"));
    assert.equal(containedPath(root, "..data/x.tf"), join(root, "..data", "x.tf"));
    assert.equal(containedPath(root, "../outside/secret.tf"), undefined);
  });

  it("refuses a symlink that leads out of the root, to a file or through a folder", { skip: !linked }, () => {
    assert.equal(containedPath(root, "infra/file-link.tf"), undefined);
    assert.equal(containedPath(root, "dir-link/secret.tf"), undefined);
    assert.equal(containedPath(root, "dir-link/not-there.tf"), undefined);
    assert.equal(containedPath(root, "inner-link.tf"), join(root, "inner-link.tf"));
  });
});

describe("the CLI's source reader", () => {
  const read = sourceReader(root);

  it("reads inside the root, names like ..data included, and nothing outside", () => {
    assert.equal(read("infra/main.tf"), 'resource "a" "b" {}\n');
    assert.equal(read("..data/x.tf"), "legit\n");
    assert.equal(read("../outside/secret.tf"), undefined);
    assert.equal(read(join(scratch, "outside", "secret.tf")), undefined);
    assert.equal(read("."), undefined);
  });

  it("does not follow a symlink out of the root", { skip: !linked }, () => {
    assert.equal(read("infra/file-link.tf"), undefined);
    assert.equal(read("dir-link/secret.tf"), undefined);
    assert.equal(read("inner-link.tf"), 'resource "a" "b" {}\n');
  });
});

describe("the read cap", () => {
  it("refuses a file over the cap, with a clear message", () => {
    writeFileSync(join(scratch, "big.json"), "x".repeat(2000));
    assert.throws(() => readTextCapped(join(scratch, "big.json"), { maxBytes: 1000 }), (e: unknown) => e instanceof FileTooLargeError && /larger than 1000 bytes/.test(e.message));
    assert.equal(readTextCapped(join(scratch, "big.json"), { maxBytes: 2000 }).length, 2000);
  });

  it("the CLI refuses an input over 64 MiB", () => {
    const file = join(scratch, "huge.json");
    const fd = openSync(file, "w");
    ftruncateSync(fd, MAX_FILE_BYTES + 1); // sparse: nothing is written
    closeSync(fd);
    assert.throws(() => readJson({ out: () => {}, err: () => {}, cwd: scratch }, "huge.json"), /cannot read huge\.json: larger than 64 MiB/);
  });
});
