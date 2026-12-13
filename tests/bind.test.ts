// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import * as fc from "fast-check";

import { compileGlob, manifestBlocks, terraformBlocks } from "@arkwarden/blastmap-engine/bind";

/** Milliseconds `f` takes. */
function timed(f: () => unknown): number {
  const start = performance.now();
  f();
  return performance.now() - start;
}

/** The regular-expression translation globs used to compile to: the reference semantics, safe on short inputs only. */
function referenceGlob(glob: string): RegExp {
  let re = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob.charAt(i);
    if (c === "*" && glob[i + 1] === "*") {
      i++;
      if (glob[i + 1] === "/") {
        i++;
        re += "(?:.*/)?";
      } else re += ".*";
    } else if (c === "*") re += "[^/]*";
    else if (c === "?") re += "[^/]";
    else re += c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }
  return new RegExp(`^${re}$`);
}

/** Short strings over `chars`: a small alphabet, so globs and paths often meet. */
const over = (chars: string, minLength: number, maxLength: number) =>
  fc.string({ unit: fc.constantFrom(...chars), minLength, maxLength });

/** Globs of `a`, `b`, `/`, `.` and the glob characters, with no run of three stars. */
const globs = over("ab/*?.", 1, 8).map((glob) => glob.replace(/\*\*\*+/g, "**"));
const paths = over("ab/.", 0, 10);

describe("globs", () => {
  it("** spans folders, * stays inside one, ? is one character", () => {
    assert.ok(compileGlob("api/**").matches("api/src/x.ts"));
    assert.ok(compileGlob("**/*.tf").matches("main.tf"));
    assert.ok(compileGlob("**/*.tf").matches("a/b/main.tf"));
    assert.ok(!compileGlob("api/*").matches("api/src/x.ts"));
    assert.ok(compileGlob("a?.ts").matches("ab.ts"));
    assert.ok(!compileGlob("a?.ts").matches("a/.ts"));
    assert.ok(compileGlob("CKV*").matches("CKV_AWS_20"));
    assert.ok(compileGlob("a.b").matches("a.b"));
    assert.ok(!compileGlob("a.b").matches("axb"));
    assert.ok(!compileGlob("api/**").matches("apix/y"));
  });

  it("matches exactly what the old regular-expression translation matched", () => {
    fc.assert(
      fc.property(globs, paths, (glob, text) => compileGlob(glob).matches(text) === referenceGlob(glob).test(text)),
      { numRuns: 3000 },
    );
  });

  it("never rules out a folder that holds a match", () => {
    fc.assert(
      fc.property(globs, paths, (glob, text) => {
        const compiled = compileGlob(glob);
        if (!compiled.matches(text)) return true;
        return text
          .split("/")
          .slice(0, -1)
          .every((_, i, folders) => compiled.couldMatchBelow(`${folders.slice(0, i + 1).join("/")}/`));
      }),
      { numRuns: 3000 },
    );
  });

  it("knows when nothing under a folder can match", () => {
    const glob = compileGlob("out/**/*.sarif");
    assert.ok(glob.couldMatchBelow("out/"));
    assert.ok(glob.couldMatchBelow("out/deep/"));
    assert.ok(!glob.couldMatchBelow("node_modules/"));
    assert.ok(!compileGlob("out/*.sarif").couldMatchBelow("out/deep/"));
  });

  it("takes linear time on patterns that make a backtracking matcher explode", () => {
    // Before: `*a*a*a*a*b` against 120 a's took about 3 s as a regular expression.
    const cases: [string, string][] = [
      ["*a*a*a*a*b", "a".repeat(120)],
      ["*a*a*a*a*a*a*a*a*b", "a".repeat(5000)],
      ["**a**a**a**a**a**b", `${"a/".repeat(2500)}a`],
      ["**/**/**/**/**/x", "a/".repeat(2500)],
      [`${"?*".repeat(50)}b`, "a".repeat(5000)],
    ];
    for (const [glob, text] of cases) {
      const ms = timed(() => assert.equal(compileGlob(glob).matches(text), false));
      assert.ok(ms < 1000, `${glob}: ${ms.toFixed(0)} ms`);
    }
  });
});

describe("terraform blocks", () => {
  it("are found with their line ranges", () => {
    const src = 'provider "aws" {}\n\nresource "aws_s3_bucket" "a" {\n  tags = { x = "}" }\n}\nmodule "net" {\n}\ndata "aws_iam_policy_document" "p" {\n}\n';
    assert.deepEqual(terraformBlocks(src), [
      { address: "aws_s3_bucket.a", start: 3, end: 5 },
      { address: "module.net", start: 6, end: 7 },
      { address: "data.aws_iam_policy_document.p", start: 8, end: 9 },
    ]);
  });

  it("does not count braces in comments, heredocs or interpolations", () => {
    const src = [
      'resource "aws_iam_policy" "p" {', // 1
      "  # a } in a comment", // 2
      "  // and { here", // 3
      "  /* a block", // 4
      "     comment } */", // 5
      "  policy = <<-EOF", // 6
      '    { "Statement": [ { } ] }}}', // 7
      "  EOF", // 8
      '  name = "${jsonencode({ a = "}" })}"', // 9
      '  text = "$${not {interpolated"', // 10
      "  doc = <<EOT", // 11
      "}", // 12
      "EOT", // 13
      "}", // 14
      'resource "aws_s3_bucket" "b" {', // 15
      "}", // 16
    ].join("\n");
    assert.deepEqual(terraformBlocks(src), [
      { address: "aws_iam_policy.p", start: 1, end: 14 },
      { address: "aws_s3_bucket.b", start: 15, end: 16 },
    ]);
  });

  it("ends an unclosed block at the next header, and a header with no brace at its own line", () => {
    assert.deepEqual(terraformBlocks('resource "a" "x" {\n  y = 1\nresource "b" "y" {\n}\nresource "c" "z"\n'), [
      { address: "a.x", start: 1, end: 2 },
      { address: "b.y", start: 3, end: 4 },
      { address: "c.z", start: 5, end: 5 },
    ]);
    assert.deepEqual(terraformBlocks('module "m" {\n  a = 1\n'), [{ address: "module.m", start: 1, end: 3 }]);
  });

  it("takes linear time on files that made the old scan quadratic", () => {
    // Before: 20,000 unclosed headers took about 39 s (each rescanned the file to its end),
    // and 20,000 escaped quotes about 1.1 s in the string-stripping regular expression.
    const headers = 'resource "a" "b"\n'.repeat(20_000);
    let blocks: unknown[] = [];
    let ms = timed(() => {
      blocks = terraformBlocks(headers);
    });
    assert.equal(blocks.length, 20_000);
    assert.ok(ms < 1000, `unclosed headers: ${ms.toFixed(0)} ms`);

    const quotes = `resource "a" "b" {\n  x = "${'\\"'.repeat(20_000)}\n}\n`;
    ms = timed(() => terraformBlocks(quotes));
    assert.ok(ms < 1000, `escaped quotes: ${ms.toFixed(0)} ms`);

    const opened = `resource "a" "b" {\n${"{\n".repeat(50_000)}`;
    ms = timed(() => terraformBlocks(opened));
    assert.ok(ms < 1000, `unbalanced braces: ${ms.toFixed(0)} ms`);

    const heredocs = `resource "a" "b" {\n${"x = <<<<<<<<".repeat(20_000)}\n}\n`;
    ms = timed(() => terraformBlocks(heredocs));
    assert.ok(ms < 1000, `heredoc openers: ${ms.toFixed(0)} ms`);
  });
});

describe("kubernetes manifests", () => {
  it("split on --- with or without a trailing comment", () => {
    const src = [
      "kind: Service",
      "metadata:",
      "  name: web",
      "--- # the deployment",
      "kind: Deployment",
      "metadata:",
      "  name: web",
      "---",
      "kind: ConfigMap",
      "metadata:",
      "  name: settings",
      "---not-a-separator",
    ].join("\n");
    assert.deepEqual(manifestBlocks(src), [
      { address: "Service/web", start: 1, end: 3 },
      { address: "Deployment/web", start: 5, end: 7 },
      { address: "ConfigMap/settings", start: 9, end: 12 },
    ]);
  });
});
