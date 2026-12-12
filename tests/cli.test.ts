// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { diffDocuments } from "@arkwarden/blastmap-engine/diff";
import { renderHtml } from "@arkwarden/blastmap-engine/html";
import { importSarif } from "@arkwarden/blastmap-engine/import";

import { run } from "../packages/cli/src/cli.ts";
import type { Io } from "../packages/cli/src/io.ts";
import { exampleRoot, readerFor, readExample } from "./helpers.ts";

/** The CLI run in-process, in a scratch copy of examples/, with its output captured. */
const scratch = mkdtempSync(join(tmpdir(), "blastmap-cli-test-"));
cpSync(fileURLToPath(new URL("../examples/", import.meta.url)), scratch, { recursive: true });
after(() => rmSync(scratch, { recursive: true, force: true }));

async function cli(...argv: string[]): Promise<{ code: number; out: string; err: string }> {
  let out = "";
  let err = "";
  const io: Io = {
    out: (t) => {
      out += t;
    },
    err: (t) => {
      err += t;
    },
    cwd: scratch,
  };
  return { code: await run(argv, io), out, err };
}
const read = (file: string) => readFileSync(join(scratch, file), "utf8");
const sarif = (dir: string) => ["semgrep", "trivy", "checkov"].map((t) => `checkout-platform/${dir}/${t}.sarif`);

describe("blastmap import, diff and build", () => {
  it("import writes what the engine writes, reading resources from the architecture's source", async () => {
    const { code, out } = await cli("import", "checkout-platform.arch.json", ...sarif("sarif"), "-o", "head.json");
    assert.equal(code, 0);
    assert.match(out, /wrote head\.json: 55 findings\n/);
    const engine = importSarif(readExample("checkout-platform.arch.json"), sarif("sarif").map((p) => readExample(p)), { readSource: readerFor(exampleRoot) });
    assert.equal(read("head.json"), `${JSON.stringify(engine, null, 2)}\n`);
  });

  it("diff and build write what the engine writes", async () => {
    assert.equal((await cli("import", "checkout-platform.arch.json", ...sarif("sarif-base"), "-o", "base.json")).code, 0);
    const { code, out } = await cli("diff", "base.json", "head.json", "--base-label", "main", "--head-label", "pr");
    assert.equal(code, 0);
    assert.match(out, /wrote head\.diff\.json: 6 new, 1 fixed, 49 unchanged/);
    const engine = diffDocuments(JSON.parse(read("base.json")), JSON.parse(read("head.json")), { baseLabel: "main", headLabel: "pr" });
    assert.equal(read("head.diff.json"), `${JSON.stringify(engine, null, 2)}\n`);

    assert.equal((await cli("build", "head.diff.json")).code, 0);
    assert.equal(read("head.diff.html"), renderHtml(engine));
  });

  it("the default output names follow the input", async () => {
    assert.match((await cli("build", "checkout-platform.blast.json")).out, /wrote checkout-platform\.html/);
    assert.match((await cli("import", "checkout-platform.arch.json", ...sarif("sarif"))).out, /wrote checkout-platform\.blast\.json/);
  });
});

describe("blastmap reports failures with an exit status", () => {
  it("help and version exit 0; no command exits 2", async () => {
    assert.equal((await cli("--help")).code, 0);
    assert.match((await cli("--version")).out, /^\d+\.\d+\.\d+\n$/);
    assert.equal((await cli()).code, 2);
    for (const command of ["import", "diff", "build"]) {
      const { code, out } = await cli(command, "--help");
      assert.equal(code, 0);
      assert.match(out, new RegExp(`^Usage: arkwarden-blastmap ${command}`));
    }
  });

  it("bad arguments exit 2 with a pointer to --help", async () => {
    for (const argv of [["nope"], ["import", "a.json"], ["diff", "a.json"], ["build"], ["build", "--bogus", "x.json"]]) {
      const { code, err } = await cli(...argv);
      assert.equal(code, 2, argv.join(" "));
      assert.match(err, /--help` for usage/);
    }
  });

  it("an unreadable file, bad JSON, an invalid document or a non-SARIF log exits 1", async () => {
    writeFileSync(join(scratch, "bad.json"), "{");
    writeFileSync(join(scratch, "empty.json"), "{}");
    const cases: [string[], RegExp][] = [
      [["build", "missing.json"], /cannot read missing\.json/],
      [["build", "bad.json"], /bad\.json is not JSON/],
      [["build", "empty.json"], /Invalid blast document/],
      [["import", "checkout-platform.arch.json", "empty.json"], /not a SARIF log/],
      [["import", "empty.json", ...sarif("sarif")], /Invalid architecture file/],
      [["build", "checkout-platform.blast.json", "-o", "no/such/dir/x.html"], /cannot write/],
    ];
    for (const [argv, message] of cases) {
      const { code, err } = await cli(...argv);
      assert.equal(code, 1, argv.join(" "));
      assert.match(err, message);
    }
  });

  it("a SARIF path outside the source root reads nothing", async () => {
    const log = { runs: [{ tool: { driver: { name: "Checkov" } }, results: [{ ruleId: "CKV_X", message: { text: "x" }, locations: [{ physicalLocation: { artifactLocation: { uri: "../checkout-platform.arch.json" }, region: { startLine: 1 } } }] }] }] };
    writeFileSync(join(scratch, "escape.sarif"), JSON.stringify(log));
    assert.equal((await cli("import", "checkout-platform.arch.json", "escape.sarif", "-o", "escape.json")).code, 0);
    assert.equal(JSON.parse(read("escape.json")).findings[0].resource, undefined);
  });
});
