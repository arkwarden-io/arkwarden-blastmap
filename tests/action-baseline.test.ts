// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { diffDocuments } from "@arkwarden/blastmap-engine/diff";
import { DocumentError, type BlastDocument, type Finding } from "@arkwarden/blastmap-engine/format";
import { importSarif } from "@arkwarden/blastmap-engine/import";

import { BASELINE_SCHEMA, compareWithBaseline, isBaseline, parseBaseline, redactDocument } from "../action/src/baseline.ts";
import { readExample } from "./helpers.ts";

const base = readExample("checkout-platform.base.blast.json") as BlastDocument;
const head = readExample("checkout-platform.blast.json") as BlastDocument;
const labels = { baseLabel: "main", headLabel: "#7" };

describe("the redacted base (baseline.ts)", () => {
  it("holds fingerprints, key hashes, digests and severities, and no finding's text", () => {
    const baseline = redactDocument(base);
    assert.equal(baseline.schema, BASELINE_SCHEMA);
    assert.equal(baseline.findings.length, base.findings.length);
    for (const entry of baseline.findings) {
      assert.deepEqual(
        Object.keys(entry).filter((k) => !["fingerprint", "key", "partialDigest", "severity", "accepted"].includes(k)),
        [],
      );
      assert.match(entry.key, /^[0-9a-f]{64}$/);
    }
    const text = JSON.stringify(baseline).toLowerCase();
    const secrets = new Set<string>();
    for (const f of base.findings) {
      secrets.add(f.title);
      if (f.rule) secrets.add(f.rule);
      if (f.location) secrets.add(f.location.file);
      if (f.resource) secrets.add(f.resource);
    }
    for (const c of base.architecture.components) secrets.add(c.label);
    assert.ok(secrets.size > 20);
    assert.deepEqual([...secrets].filter((s) => s.length >= 4 && text.includes(s.toLowerCase())), []);
    assert.ok(isBaseline(baseline));
    assert.ok(!isBaseline(base));
  });

  it("compares like the full base: the same findings are new, unchanged and fixed", () => {
    const full = diffDocuments(base, head, labels);
    const redacted = compareWithBaseline(redactDocument(base), head, labels);
    assert.deepEqual(redacted.compare, full.compare);
    assert.deepEqual(redacted.compare, { base: "main", head: "#7", new: 6, fixed: 1, unchanged: 49 });
    const marks = (doc: BlastDocument) => doc.findings.filter((f) => f.change !== "fixed").map((f) => [f.fingerprint, f.change]);
    assert.deepEqual(marks(redacted), marks(full));
  });

  it("shows a fixed finding by its severity alone, and keeps an accepted one accepted", () => {
    const fixedBefore = diffDocuments(base, head, labels).findings.find((f) => f.change === "fixed") as Finding;
    const redacted = compareWithBaseline(redactDocument(base), head, labels);
    const fixed = redacted.findings.filter((f) => f.change === "fixed");
    assert.equal(fixed.length, 1);
    assert.equal(fixed[0]?.severity, fixedBefore.severity);
    assert.equal(fixed[0]?.tool, "withheld");
    assert.equal(fixed[0]?.rule, undefined);
    assert.equal(fixed[0]?.location, undefined);
    assert.ok(!fixed[0]?.title.includes(fixedBefore.title));

    const accepted = structuredClone(base);
    const gone = accepted.findings[0] as Finding;
    gone.accepted = "known";
    const out = compareWithBaseline(redactDocument(accepted), { ...head, findings: head.findings.filter((f) => f.fingerprint !== gone.fingerprint) }, labels);
    assert.ok(out.findings.some((f) => f.change === "fixed" && f.accepted !== undefined));
  });

  it("reads a finding whose fingerprint was forged onto another's as new", () => {
    const [first, second] = base.findings as [Finding, Finding];
    const forged: BlastDocument = { ...head, findings: [{ ...structuredClone(second), id: "F98", fingerprint: first.fingerprint }] };
    const out = compareWithBaseline(redactDocument(base), forged, labels);
    assert.equal(out.compare?.new, 1);
    assert.equal(out.compare?.unchanged, 0);
  });

  it("holds a head and a fixed fingerprint apart when they would collide", () => {
    const only = redactDocument(base);
    const entry = only.findings[0];
    assert.ok(entry);
    const stranger: BlastDocument = { ...head, findings: [{ ...structuredClone(head.findings[0] as Finding), fingerprint: entry.fingerprint, id: "F99" }] };
    const out = compareWithBaseline(only, stranger, labels);
    assert.equal(new Set(out.findings.map((f) => f.fingerprint)).size, out.findings.length);
  });

  it("refuses a baseline that is not one, naming what is wrong", () => {
    const bad = (value: unknown) => assert.throws(() => parseBaseline(value), DocumentError);
    bad(null);
    bad({ schema: "other", findings: [] });
    bad({ schema: BASELINE_SCHEMA, findings: "no" });
    bad({ schema: BASELINE_SCHEMA, findings: [null] });
    const entry = { fingerprint: "abc", key: "a".repeat(64), severity: "high" };
    bad({ schema: BASELINE_SCHEMA, findings: [{ ...entry, fingerprint: "bad fingerprint" }] });
    bad({ schema: BASELINE_SCHEMA, findings: [{ ...entry, key: "xyz" }] });
    bad({ schema: BASELINE_SCHEMA, findings: [{ ...entry, partialDigest: "xyz" }] });
    bad({ schema: BASELINE_SCHEMA, findings: [{ ...entry, severity: "urgent" }] });
    bad({ schema: BASELINE_SCHEMA, findings: [entry, entry] });
    bad({ schema: BASELINE_SCHEMA, findings: Array.from({ length: 10001 }, (_, i) => ({ ...entry, fingerprint: `f${i}` })) });
    assert.deepEqual(parseBaseline({ schema: BASELINE_SCHEMA, findings: [{ ...entry, partialDigest: "a".repeat(16), accepted: true }] }).findings, [{ ...entry, partialDigest: "a".repeat(16), accepted: true }]);
  });

  it("refuses a comparison of more findings than one document holds", () => {
    const entries = Array.from({ length: 6000 }, (_, i) => ({ fingerprint: `f${i}`, key: "a".repeat(64), severity: "low" }));
    const many: BlastDocument = { ...head, findings: Array.from({ length: 6000 }, (_, i) => ({ ...(head.findings[0] as Finding), id: `F${i}`, fingerprint: `g${i}` })) };
    assert.throws(() => compareWithBaseline({ schema: BASELINE_SCHEMA, findings: entries }, many, labels), /at most 10000/);
  });

  it("re-matches one advisory on several packages by identity, as the full comparison does", () => {
    const arch = { schema: "blast.architecture/v2", architecture: { components: [{ id: "api", label: "API", kind: "service", pos: [0, 0], size: [100, 50], entry: true, match: { paths: ["**"] } }], boundaries: [], connections: [] } };
    const sarif = (...pkgs: string[]) => ({
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "Trivy", rules: [] } },
          results: pkgs.map((p) => ({
            ruleId: "CVE-2024-0001",
            level: "error",
            message: { text: `Package: ${p}\nInstalled Version: 1.0.0\nFixed Version: 2.0.0` },
            locations: [{ physicalLocation: { artifactLocation: { uri: "package-lock.json" } } }],
          })),
        },
      ],
    });
    const before = importSarif(arch, [sarif("pkgA", "pkgC")]);
    // pkgB sorts between the two, so it takes the second number and pkgC moves to the third.
    const after = importSarif(arch, [sarif("pkgA", "pkgB", "pkgC")]);
    const full = diffDocuments(before, after, labels);
    const redacted = compareWithBaseline(redactDocument(before), after, labels);
    assert.deepEqual(full.compare, { base: "main", head: "#7", new: 1, fixed: 0, unchanged: 2 });
    assert.deepEqual(redacted.compare, full.compare);
    const marks = (doc: BlastDocument) => doc.findings.map((f) => [f.title, f.change]).sort();
    assert.deepEqual(marks(redacted), marks(full));

    // And the other way: a package leaves, and the one fixed is the one that left.
    const back = compareWithBaseline(redactDocument(after), before, labels);
    assert.deepEqual(back.compare, diffDocuments(after, before, labels).compare);
    assert.deepEqual(back.compare, { base: "main", head: "#7", new: 0, fixed: 1, unchanged: 2 });
  });

  it("does not match a head finding to a baseline entry of another package", () => {
    const arch = { schema: "blast.architecture/v2", architecture: { components: [{ id: "api", label: "API", kind: "service", pos: [0, 0], size: [100, 50], entry: true, match: { paths: ["**"] } }], boundaries: [], connections: [] } };
    const sarif = (pkg: string) => ({
      version: "2.1.0",
      runs: [{ tool: { driver: { name: "Trivy", rules: [] } }, results: [{ ruleId: "CVE-2024-0001", level: "error", message: { text: `Package: ${pkg}\nInstalled Version: 1.0.0` }, locations: [{ physicalLocation: { artifactLocation: { uri: "package-lock.json" } } }] }] }],
    });
    const out = compareWithBaseline(redactDocument(importSarif(arch, [sarif("pkgA")])), importSarif(arch, [sarif("pkgB")]), labels);
    assert.deepEqual(out.compare, { base: "main", head: "#7", new: 1, fixed: 1, unchanged: 0 });
  });
});
