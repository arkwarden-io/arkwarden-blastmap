// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { test } from "node:test";

import { diffDocuments, fingerprint } from "@arkwarden/blastmap-engine/diff";
import type { BlastDocument, Finding } from "@arkwarden/blastmap-engine/format";
import { validate } from "@arkwarden/blastmap-engine/validate";

import { readExample } from "./helpers.ts";

const doc = (findings: Partial<Finding>[]): BlastDocument => ({
  schema: "blast.document/v1",
  architecture: {
    components: ["net", "db", "api"].map((id, i) => ({ id, label: id, pos: [i * 200, 0] as [number, number], size: [150, 60] as [number, number] })),
    boundaries: [],
    connections: [],
  },
  findings: findings.map((f, i) => ({ id: `F${i + 1}`, severity: "high", tool: "Trivy", title: "t", paths: [], impact: [], ...f })),
});

test("a moved line still matches; Trivy and Checkov ids for one check match", () => {
  assert.equal(
    fingerprint({ rule: "AWS-0180", component: "db", resource: "aws_db_instance.orders", title: "x", location: { file: "main.tf", line: 41 } }),
    fingerprint({ rule: "CKV_AWS_17", component: "db", resource: "aws_db_instance.orders", title: "x", location: { file: "main.tf", line: 44 } }),
  );
});

test("findings are marked new, unchanged or fixed", () => {
  const base = doc([{ rule: "A", component: "db" }, { rule: "B", component: "api", paths: [{ evidence: "reachable", nodes: ["net", "api"] }] }]);
  const head = doc([{ rule: "A", component: "db" }, { rule: "C", component: "api" }]);
  const out = diffDocuments(base, head, { baseLabel: "main", headLabel: "pr" });
  assert.deepEqual(
    out.findings.map((f) => [f.rule, f.change]),
    [
      ["A", "unchanged"],
      ["C", "new"],
      ["B", "fixed"],
    ],
  );
  assert.deepEqual(out.compare, { base: "main", head: "pr", new: 1, fixed: 1, unchanged: 1 });
  assert.equal(out.findings[2].id, "F2-fixed");
  assert.deepEqual(validate(out), []);
});

test("duplicates match one for one", () => {
  const out = diffDocuments(doc([{ rule: "A", component: "db" }]), doc([{ rule: "A", component: "db" }, { rule: "A", component: "db" }]));
  assert.deepEqual(
    out.findings.map((f) => f.change),
    ["unchanged", "new"],
  );
});

test("a fixed finding on a component the head no longer draws is listed, not drawn", () => {
  const base = doc([{ rule: "A", component: "api", paths: [{ evidence: "reachable", nodes: ["net", "api"] }], impact: ["api"] }]);
  const head = doc([]);
  head.architecture.components = head.architecture.components.filter((c) => c.id !== "api");
  const [fixed] = diffDocuments(base, head).findings;
  assert.equal(fixed.component, null);
  assert.deepEqual(fixed.paths, []);
  assert.deepEqual(fixed.impact, []);
});

test("an invalid side is named in the error", () => {
  assert.throws(() => diffDocuments({}, doc([])), /Invalid base document/);
  assert.throws(() => diffDocuments(doc([]), {}), /Invalid head document/);
});

test("the example comparison: the callback change adds six findings and closes the public database", () => {
  const out = readExample("checkout-platform.diff.json") as BlastDocument;
  assert.deepEqual({ ...out.compare }, { base: "main", head: "invoice callbacks", new: 6, fixed: 1, unchanged: 49 });
  assert.equal(out.findings.find((f) => f.change === "fixed")?.rule, "AWS-0180");
  assert.ok(out.findings.some((f) => f.change === "new" && f.rule?.endsWith("python-ssrf-from-queue-message")));
});
