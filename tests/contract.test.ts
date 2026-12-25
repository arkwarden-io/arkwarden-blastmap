// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

import { parseDocument } from "@arkwarden/blastmap-engine/validate";

/** `contracts/plan-document.blast.json` is what a copy of the engine is held to (see contracts/README.md). */
const read = (path: string) => JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url), "utf8"));
const fixture = read("contracts/plan-document.blast.json");
const schema = read("schemas/document.v2.schema.json");

const shown = (items: object[]) => [...new Set(items.flatMap((item) => Object.keys(item)))].sort();

describe("the plan document contract", () => {
  it("is read without losing changes[], plan or partialDigest", () => {
    assert.deepStrictEqual(parseDocument(fixture), fixture);
  });

  it("shows every field of a change, a plan value and a plan root, and partialDigest", () => {
    const change = schema.properties.changes.items;
    const root = schema.properties.plan.properties.roots.items;
    assert.deepEqual(shown(fixture.changes), Object.keys(change.properties).sort());
    assert.deepEqual(shown(fixture.changes.flatMap((c: { values?: object[] }) => c.values ?? [])), Object.keys(change.properties.values.items.properties).sort());
    assert.deepEqual(shown(fixture.plan.roots), Object.keys(root.properties).sort());
    assert.ok(fixture.findings.some((f: { partialDigest?: string }) => f.partialDigest));
  });
});
