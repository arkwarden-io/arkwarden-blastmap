// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { redactPlan } from "@arkwarden/core/planRedact";
import { importSarif } from "@arkwarden/blastmap-engine/import";
import { digestPlan } from "@arkwarden/blastmap-engine/plan-digest";

import { run } from "../packages/cli/src/cli.ts";
import type { Io } from "../packages/cli/src/io.ts";
import { planFixture } from "./helpers.ts";

/** `plan-digest` and `import --plan` run in-process, in a scratch directory holding the fixtures. */
const scratch = mkdtempSync(join(tmpdir(), "blastmap-cli-plan-test-"));
after(() => rmSync(scratch, { recursive: true, force: true }));
for (const file of ["orders.plan.json", "orders.arch.json"]) writeFileSync(join(scratch, file), readFileSync(fileURLToPath(new URL(`fixtures/plan/${file}`, import.meta.url))));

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
const digestOf = (root?: string) => digestPlan(redactPlan(planFixture("orders.plan.json")), root === undefined ? {} : { root });

describe("plan-digest", () => {
  it("writes what the engine writes, and says how many changes", async () => {
    const { code, out } = await cli("plan-digest", "orders.plan.json", "-o", "digest.json", "--root", "envs/prod");
    assert.equal(code, 0);
    assert.equal(out, "wrote digest.json: 11 changes, 1 drifted, incomplete plan\n");
    assert.equal(read("digest.json"), `${JSON.stringify(digestOf("envs/prod"), null, 2)}\n`);
    assert.equal(JSON.parse(read("digest.json")).root, "envs/prod");
  });

  it("defaults the output to <plan>.digest.json", async () => {
    assert.equal((await cli("plan-digest", "orders.plan.json")).code, 0);
    assert.equal(read("orders.plan.digest.json"), `${JSON.stringify(digestOf(), null, 2)}\n`);
  });

  it("leaves no secret in the file", async () => {
    await cli("plan-digest", "orders.plan.json", "-o", "digest.json");
    for (const canary of ["hunter2", "AKIA", "canary"]) assert.equal(read("digest.json").includes(canary), false, canary);
  });

  it("fails closed: a plan it cannot read writes nothing, and the error quotes nothing", async () => {
    writeFileSync(join(scratch, "bad.json"), '{"secret": "canary-value", ');
    writeFileSync(join(scratch, "unredactable.json"), '"canary-value"');
    writeFileSync(join(scratch, "oddaction.json"), JSON.stringify({ format_version: "1", resource_changes: [{ address: "a", change: { actions: ["canary-action"] } }] }));
    for (const file of ["bad.json", "unredactable.json", "oddaction.json", "missing.json"]) {
      const out = `${file}.digest`;
      const { code, err } = await cli("plan-digest", file, "-o", out);
      assert.equal(code, 1, file);
      assert.equal(existsSync(join(scratch, out)), false, file);
      assert.equal(err.includes("canary"), false, err);
      assert.match(err, /^arkwarden-blastmap: /);
    }
    const { err } = await cli("plan-digest", "oddaction.json", "-o", "x.json");
    assert.match(err, /nothing was written/);
    assert.match(err, /resource_changes\[0\]: an action this reader does not know/);
  });

  it("refuses bad arguments and an output that would overwrite the plan", async () => {
    assert.equal((await cli("plan-digest")).code, 2);
    assert.equal((await cli("plan-digest", "a.json", "b.json")).code, 2);
    const same = await cli("plan-digest", "orders.plan.json", "-o", "orders.plan.json");
    assert.equal(same.code, 2);
    assert.match(read("orders.plan.json"), /hunter2-canary-variable/);
  });

  it("prints its help", async () => {
    const { code, out } = await cli("plan-digest", "--help");
    assert.equal(code, 0);
    assert.match(out, /fails closed/);
    assert.match((await cli("--help")).out, /plan-digest /);
  });
});

describe("import --plan", () => {
  it("writes what the engine writes, with the digest's root as the label", async () => {
    await cli("plan-digest", "orders.plan.json", "-o", "digest.json", "--root", "envs/prod");
    const { code, out } = await cli("import", "orders.arch.json", "--plan", "digest.json", "-o", "orders.blast.json");
    assert.equal(code, 0);
    assert.equal(out, "wrote orders.blast.json: 0 findings, 11 planned changes\n");
    const engine = importSarif(planFixture("orders.arch.json"), [], { plans: [{ digest: digestOf("envs/prod"), label: "envs/prod" }] });
    assert.equal(read("orders.blast.json"), `${JSON.stringify(engine, null, 2)}\n`);
  });

  it("labels a digest with no root by its directory, and takes one digest per root", async () => {
    for (const dir of ["envs/dev", "envs/prod"]) {
      mkdirSync(join(scratch, dir), { recursive: true });
      await cli("plan-digest", "orders.plan.json", "-o", `${dir}/plan.digest.json`);
    }
    const { code } = await cli("import", "orders.arch.json", "--plan", "envs/prod/plan.digest.json", "--plan", "envs/dev/plan.digest.json", "-o", "multi.blast.json");
    assert.equal(code, 0);
    assert.deepEqual(JSON.parse(read("multi.blast.json")).plan.roots.map((r: { label: string }) => r.label), ["envs/prod", "envs/dev"]);
  });

  it("refuses two digests with one label, and an invalid digest, naming neither a value nor a secret", async () => {
    const same = await cli("import", "orders.arch.json", "--plan", "orders.plan.digest.json", "--plan", "orders.plan.digest.json", "-o", "x.blast.json");
    assert.equal(same.code, 1);
    assert.match(same.err, /share a root label/);
    writeFileSync(join(scratch, "notdigest.json"), '{"schema": "blast.plan-digest/v1"}');
    const bad = await cli("import", "orders.arch.json", "--plan", "notdigest.json", "-o", "x.blast.json");
    assert.equal(bad.code, 1);
    assert.match(bad.err, /Invalid plan digest/);
  });

  it("quotes nothing of a plan file that is not JSON", async () => {
    writeFileSync(join(scratch, "broken.digest.json"), '{"secret": "canary-value", ');
    const { code, err } = await cli("import", "orders.arch.json", "--plan", "broken.digest.json", "-o", "x.blast.json");
    assert.equal(code, 1);
    assert.match(err, /broken\.digest\.json is not JSON/);
    assert.equal(err.includes("canary"), false, err);
  });

  it("needs a SARIF log or a plan", async () => {
    assert.equal((await cli("import", "orders.arch.json")).code, 2);
  });
});
