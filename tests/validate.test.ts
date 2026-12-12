// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { test } from "node:test";

import { type ArchitectureFile, type BlastDocument, DocumentError } from "@arkwarden/blastmap-engine/format";
import { parseArchitectureFile, parseDocument, validate } from "@arkwarden/blastmap-engine/validate";

import { readExample } from "./helpers.ts";

const sample = () => readExample("checkout-platform.blast.json") as BlastDocument;

test("the bundled sample is valid", () => {
  assert.deepEqual(validate(sample()), []);
});

test("reports a path through an unknown component", () => {
  const doc = sample();
  doc.findings[0].paths[0].nodes.push("nowhere");
  assert.deepEqual(validate(doc), ['findings[0].paths[0]: unknown component "nowhere"']);
});

test("rejects an unknown severity and evidence kind, saying where", () => {
  const doc = sample();
  Object.assign(doc.findings[0], { severity: "severe" });
  Object.assign(doc.findings[0].paths[0], { evidence: "guessed" });
  const problems = validate(doc);
  assert.equal(problems.length, 2);
  assert.match(problems[0], /^findings\[0\]\.severity: /);
  assert.match(problems[1], /^findings\[0\]\.paths\[0\]\.evidence: /);
});

test("refuses a document without its schema id", () => {
  const doc = sample();
  Reflect.deleteProperty(doc, "schema");
  assert.match(validate(doc)[0], /^schema: /);
});

test("allows a finding with no component (listed, not drawn)", () => {
  const doc = sample();
  doc.findings[0].component = null;
  assert.deepEqual(validate(doc), []);
});

test("duplicate ids and dangling references are each reported", () => {
  const doc = sample();
  doc.architecture.components.push({ ...doc.architecture.components[0] });
  doc.architecture.connections.push({ from: "internet", to: "ghost" });
  doc.architecture.boundaries[0].wraps.push("ghost");
  doc.findings[1].id = doc.findings[0].id;
  doc.findings[0].impact.push("ghost");
  doc.findings[2].component = "ghost";
  const problems = validate(doc);
  for (const want of [/components\[\d+\]: duplicate id "internet"/, /connections\[\d+\]: unknown component "ghost"/, /boundaries\[0\]: unknown component "ghost"/, /findings\[1\]: duplicate id/, /findings\[0\]\.impact: unknown component "ghost"/, /findings\[2\]: unknown component "ghost"/]) {
    assert.ok(problems.some((p) => want.test(p)), `${want} in ${problems.join("; ")}`);
  }
});

test("parseDocument fills in defaults and drops unknown properties", () => {
  const doc = sample();
  Object.assign(doc, { extra: true });
  Reflect.deleteProperty(doc.findings[0], "paths");
  const parsed = parseDocument(doc);
  assert.equal("extra" in parsed, false);
  assert.deepEqual(parsed.findings[0].paths, []);
  assert.throws(() => parseDocument({}), (e: unknown) => e instanceof DocumentError && e.problems.length > 0);
});

test("an architecture file must name real components in accept", () => {
  const arch = readExample("checkout-platform.arch.json") as ArchitectureFile;
  assert.equal(parseArchitectureFile(arch).accept.length, 3);
  arch.accept[0].component = "ghost";
  assert.throws(() => parseArchitectureFile(arch), /accept\[0\]: unknown component "ghost"/);
  assert.throws(() => parseArchitectureFile({ architecture: {} }), /Invalid architecture file/);
});
