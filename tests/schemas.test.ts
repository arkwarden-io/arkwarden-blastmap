// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

import { Ajv2020 } from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

import { readExample } from "./helpers.ts";

/** The generated JSON Schemas accept the documents the engine writes and the architecture file a person writes. */
const schema = (file: string) => JSON.parse(readFileSync(new URL(`../schemas/${file}`, import.meta.url), "utf8"));
const ajv = new Ajv2020({ strict: false, allErrors: true });
addFormats.default(ajv);

describe("the JSON Schemas", () => {
  const document = ajv.compile(schema("document.v1.schema.json"));
  const architecture = ajv.compile(schema("architecture.v1.schema.json"));

  for (const file of ["checkout-platform.blast.json", "checkout-platform.base.blast.json", "checkout-platform.diff.json"]) {
    it(`accept examples/${file}`, () => assert.ok(document(readExample(file)), JSON.stringify(document.errors)));
  }

  it("accept the example architecture file", () => assert.ok(architecture(readExample("checkout-platform.arch.json")), JSON.stringify(architecture.errors)));

  it("refuse an unknown severity", () => {
    const doc = readExample("checkout-platform.blast.json") as { findings: { severity: string }[] };
    doc.findings[0]!.severity = "severe";
    assert.equal(document(doc), false);
  });
});
