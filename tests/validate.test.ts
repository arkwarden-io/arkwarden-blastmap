// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { type ArchitectureFile, type BlastDocument, DocumentError } from "@arkwarden/blastmap-engine/format";
import { parseArchitectureFile, parseDocument, validate } from "@arkwarden/blastmap-engine/validate";

import { readExample } from "./helpers.ts";

const readFixture = (name: string): unknown => JSON.parse(readFileSync(new URL(`fixtures/${name}`, import.meta.url), "utf8"));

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

test("a v1 document and a v1 architecture file are refused", () => {
  assert.match(validate({ ...sample(), schema: "blast.document/v1" })[0], /^schema: /);
  const arch = readExample("checkout-platform.arch.json") as ArchitectureFile;
  assert.throws(() => parseArchitectureFile({ ...arch, schema: "blast.architecture/v1" }), /schema: /);
});

test("the shape is bounded: tones, boundary kinds, ids, sizes, lines, lengths and list sizes", () => {
  const cases: [string, (doc: BlastDocument) => void, RegExp][] = [
    ["an unknown tone", (d) => Object.assign(d.architecture.components[0], { type: "mainframe" }), /^architecture\.components\[0\]\.type: /],
    ["an unknown boundary kind", (d) => Object.assign(d.architecture.boundaries[0], { kind: "vpc" }), /^architecture\.boundaries\[0\]\.kind: /],
    ["an id with the hop separator", (d) => Object.assign(d.architecture.components[0], { id: "a>b" }), /^architecture\.components\[0\]\.id: must start with a letter/],
    ["an id starting with a digit", (d) => Object.assign(d.findings[0], { id: "1" }), /^findings\[0\]\.id: /],
    ["an id of 129 characters", (d) => Object.assign(d.findings[0], { id: `F${"x".repeat(128)}` }), /^findings\[0\]\.id: /],
    ["a card of no width", (d) => Object.assign(d.architecture.components[0], { size: [0, 60] }), /^architecture\.components\[0\]\.size\[0\]: /],
    ["line 0", (d) => Object.assign(d.findings[0], { location: { file: "a.ts", line: 0 } }), /^findings\[0\]\.location\.line: /],
    ["no components", (d) => Object.assign(d, { architecture: { ...d.architecture, components: [], boundaries: [], connections: [] }, findings: [] }), /^architecture\.components: /],
    ["a label of 4097 characters", (d) => Object.assign(d.architecture.components[0], { label: "x".repeat(4097) }), /^architecture\.components\[0\]\.label: /],
    ["a note of 16385 characters", (d) => Object.assign(d.findings[0], { note: "x".repeat(16385) }), /^findings\[0\]\.note: /],
    ["10001 findings", (d) => Object.assign(d, { findings: Array.from({ length: 10001 }, () => d.findings[0]) }), /^findings: /],
    ["no fingerprint", (d) => Reflect.deleteProperty(d.findings[0], "fingerprint"), /^findings\[0\]\.fingerprint: /],
  ];
  for (const [what, edit, want] of cases) {
    const doc = sample();
    edit(doc);
    const problems = validate(doc);
    assert.ok(problems.some((p) => want.test(p)), `${what}: ${problems.slice(0, 3).join("; ")}`);
  }
});

test("fingerprints are unique within a document", () => {
  const doc = sample();
  doc.findings[1].fingerprint = doc.findings[0].fingerprint;
  assert.deepEqual(validate(doc), [`findings[1]: duplicate fingerprint "${doc.findings[0].fingerprint}"`]);
});

test("a comparison's counts must match the findings it marks", () => {
  const doc = readExample("checkout-platform.diff.json") as BlastDocument;
  assert.deepEqual(validate(doc), []);
  doc.compare!.new = 0;
  assert.deepEqual(validate(doc), ["compare.new: says 0, but 6 findings are marked new"]);
});

test("an Archify architecture diagram with every card placed reads as an architecture file", () => {
  const warnings: string[] = [];
  const file = parseArchitectureFile(readFixture("archify.architecture.json"), (w) => warnings.push(w));
  assert.equal(file.title, "Invoice service");
  assert.equal(file.subtitle, "drawn in Archify");
  assert.deepEqual(
    file.architecture.components.map((c) => [c.id, c.type, c.pos, c.size]),
    [
      ["users", "external", [40, 200], [120, 60]],
      ["gateway", "cloud", [220, 200], [130, 60]],
      ["invoices_api", "backend", [420, 200], [130, 60]],
      ["ledger", "database", [620, 200], [130, 60]],
      ["events", "messagebus", [420, 360], [130, 60]],
    ],
  );
  assert.deepEqual(file.architecture.boundaries[1], { kind: "security-group", label: "Private subnet", wraps: ["invoices_api", "ledger"] });
  assert.deepEqual(file.architecture.connections[3], { from: "invoices_api", to: "events" });
  for (const field of ["cards", "meta.output", "meta.visual_preset", "components[].tag", "boundaries[].pad", "connections[].variant", "connections[].via", "connections[].fromSide", "connections[].route", "connections[].labelAt"]) {
    assert.ok(warnings.some((w) => w.startsWith(`Archify field ${field} `)), `${field} in ${warnings.join("; ")}`);
  }
  assert.ok(warnings.includes("Archify field components[].tag is not used by blastmap and was dropped (2 of 5)"));
});

test("an Archify diagram laid out by Archify, or not an architecture diagram, is refused with the reason", () => {
  const diagram = readFixture("archify.architecture.json") as { layout?: object; components: { pos?: number[] }[]; diagram_type: string };
  diagram.layout = { mode: "grid" };
  delete diagram.components[1]!.pos;
  assert.throws(() => parseArchitectureFile(diagram), /components: gateway has no pos and size\. Archify grid\/auto layouts aren't supported; place components by hand or use arch-from/);
  diagram.diagram_type = "workflow";
  assert.throws(() => parseArchitectureFile(diagram), /diagram_type: only Archify "architecture" diagrams can be read/);
});

test("an Archify diagram's layout is dropped, with a warning, when every card is placed", () => {
  const warnings: string[] = [];
  parseArchitectureFile({ ...(readFixture("archify.architecture.json") as object), layout: { mode: "auto" } }, (w) => warnings.push(w));
  assert.ok(warnings.includes("Archify field layout is not used by blastmap and was dropped: every component's own pos and size are drawn"));
});
