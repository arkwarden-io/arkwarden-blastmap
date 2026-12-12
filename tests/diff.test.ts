// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { test } from "node:test";

import { diffDocuments } from "@arkwarden/blastmap-engine/diff";
import { withFingerprints } from "@arkwarden/blastmap-engine/fingerprint";
import type { BlastDocument, Finding } from "@arkwarden/blastmap-engine/format";
import { importSarif } from "@arkwarden/blastmap-engine/import";
import { validate } from "@arkwarden/blastmap-engine/validate";

import { readExample } from "./helpers.ts";

const doc = (findings: Partial<Finding>[]): BlastDocument => ({
  schema: "blast.document/v2",
  architecture: {
    components: ["net", "db", "api"].map((id, i) => ({ id, label: id, pos: [i * 200, 0] as [number, number], size: [150, 60] as [number, number] })),
    boundaries: [],
    connections: [],
  },
  findings: withFingerprints(findings.map((f, i) => ({ id: `F${i + 1}`, severity: "high" as const, tool: "Trivy", title: "t", paths: [], impact: [], ...f }))),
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

test("a fixed finding's id never collides with a head finding's", () => {
  const base = doc([{ rule: "A", component: "db" }]);
  const head = doc([{ rule: "B", component: "db" }]);
  head.findings[0].id = "F1-fixed";
  const out = diffDocuments(base, head);
  assert.deepEqual(
    out.findings.map((f) => [f.id, f.change]),
    [
      ["F1-fixed", "new"],
      ["F1-fixed-2", "fixed"],
    ],
  );
});

test("a forged fingerprint on a different check reads as new, not unchanged", () => {
  const base = doc([{ rule: "A", component: "db", location: { file: "main.tf" } }]);
  const head = doc([{ rule: "B", component: "api", location: { file: "evil.tf" } }]);
  head.findings[0].fingerprint = base.findings[0].fingerprint;
  const out = diffDocuments(base, head);
  assert.deepEqual(
    out.findings.map((f) => [f.rule, f.change]),
    [
      ["B", "new"],
      ["A", "fixed"],
    ],
  );
  assert.equal(out.findings[1].fingerprint, `${base.findings[0].fingerprint}-2`);
  assert.deepEqual(validate(out), []);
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

test("a v1 document is refused", () => {
  assert.throws(() => diffDocuments({ ...doc([]), schema: "blast.document/v1" }, doc([])), /Invalid base document:\n {2}schema: /);
});

// Two buckets bound to one component, scanned by Trivy and Checkov.
const TERRAFORM = 'resource "aws_s3_bucket" "a" {\n  bucket = "a"\n}\n\nresource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n';
const ARCH = {
  architecture: {
    components: [
      { id: "net", label: "Internet", pos: [0, 0], size: [100, 60], entry: true },
      { id: "buckets", label: "Buckets", pos: [200, 0], size: [100, 60], asset: true, match: { resources: ["aws_s3_bucket.a", "aws_s3_bucket.b"] } },
    ],
  },
};
const sarif = (tool: string, rule: string, title: string, lines: number[]) => ({
  version: "2.1.0",
  runs: [
    {
      tool: { driver: { name: tool, rules: [{ id: rule, shortDescription: { text: title } }] } },
      results: lines.map((line) => ({
        ruleId: rule,
        level: "error",
        message: { text: title },
        locations: [{ physicalLocation: { artifactLocation: { uri: "main.tf" }, region: { startLine: line } } }],
      })),
    },
  ],
});
const scan = (...logs: object[]) => importSarif(ARCH, logs, { readSource: (file) => (file === "main.tf" ? TERRAFORM : undefined) });

test("a pull request that makes a second bucket of one component public reads as new", () => {
  const base = scan(sarif("Trivy", "AWS-0092", "S3 Buckets not publicly accessible through ACL.", [2]));
  const head = scan(sarif("Trivy", "AWS-0092", "S3 Buckets not publicly accessible through ACL.", [2, 6]));
  assert.equal(head.findings.length, 2, "one finding per bucket");
  const out = diffDocuments(base, head);
  assert.deepEqual(
    out.findings.map((f) => [f.resource, f.change]),
    [
      ["aws_s3_bucket.a", "unchanged"],
      ["aws_s3_bucket.b", "new"],
    ],
  );
});

test("one check reported by Checkov on one side and Trivy on the other is unchanged, whatever the titles", () => {
  const base = scan(sarif("Checkov", "CKV_AWS_20", "S3 Bucket has an ACL defined which allows public READ access.", [2]));
  const head = scan(sarif("Trivy", "AWS-0092", "S3 Buckets not publicly accessible through ACL.", [3]));
  const out = diffDocuments(base, head);
  assert.deepEqual(out.compare, { base: "base", head: "head", new: 0, fixed: 0, unchanged: 1 });
});

test("the example comparison: the callback change adds six findings and closes the public database", () => {
  const out = readExample("checkout-platform.diff.json") as BlastDocument;
  assert.deepEqual({ ...out.compare }, { base: "main", head: "invoice callbacks", new: 6, fixed: 1, unchanged: 49 });
  assert.equal(out.findings.find((f) => f.change === "fixed")?.rule, "AWS-0180");
  assert.ok(out.findings.some((f) => f.change === "new" && f.rule?.endsWith("python-ssrf-from-queue-message")));
});
