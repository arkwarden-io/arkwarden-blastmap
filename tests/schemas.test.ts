// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

import { Ajv2020 } from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

import { redactPlan } from "@arkwarden/core/planRedact";
import { importSarif } from "@arkwarden/blastmap-engine/import";
import { digestPlan } from "@arkwarden/blastmap-engine/plan-digest";

import { planFixture, readExample } from "./helpers.ts";

/** The generated JSON Schemas accept the documents the engine writes and the architecture file a person writes. */
const schema = (file: string) => JSON.parse(readFileSync(new URL(`../schemas/${file}`, import.meta.url), "utf8"));
const ajv = new Ajv2020({ strict: false, allErrors: true });
addFormats.default(ajv);

describe("the JSON Schemas", () => {
  const document = ajv.compile(schema("document.v2.schema.json"));
  const architecture = ajv.compile(schema("architecture.v2.schema.json"));

  for (const file of ["checkout-platform.blast.json", "checkout-platform.base.blast.json", "checkout-platform.diff.json"]) {
    it(`accept examples/${file}`, () => assert.ok(document(readExample(file)), JSON.stringify(document.errors)));
  }

  it("accept the example architecture file", () => assert.ok(architecture(readExample("checkout-platform.arch.json")), JSON.stringify(architecture.errors)));

  it("accept a plan digest, and a document carrying the changes of one", () => {
    const planDigest = ajv.compile(schema("plan-digest.v1.schema.json"));
    const digest = digestPlan(redactPlan(planFixture("orders.plan.json")), { root: "envs/prod" });
    assert.ok(planDigest(JSON.parse(JSON.stringify(digest))), JSON.stringify(planDigest.errors));
    const withPlan = importSarif(planFixture("orders.arch.json"), [], { plans: [{ digest, label: "envs/prod" }] });
    assert.ok(document(JSON.parse(JSON.stringify(withPlan))), JSON.stringify(document.errors));
    assert.equal(planDigest({ ...digest, schema: "blast.plan-digest/v2" }), false);
    assert.equal(planDigest({ ...digest, changes: [{ address: "a", action: "explode" }] }), false);
  });

  it("refuse an unknown severity", () => {
    const doc = readExample("checkout-platform.blast.json") as { findings: { severity: string }[] };
    doc.findings[0]!.severity = "severe";
    assert.equal(document(doc), false);
  });
});
