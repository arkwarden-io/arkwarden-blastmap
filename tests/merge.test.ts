// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { test } from "node:test";

import { applyAccepted, canonicalRule, type DraftFinding, mergeEquivalent, subjectOf } from "@arkwarden/blastmap-engine/merge";

const finding = (tool: string, rule: string, severity: DraftFinding["severity"], component: string, extra: Partial<DraftFinding> = {}): DraftFinding => ({
  tool,
  rule,
  severity,
  component,
  title: rule,
  location: { file: "main.tf", line: 1 },
  paths: [],
  impact: [],
  ...extra,
});

test("old and new Trivy ids share a canonical id with their Checkov twin", () => {
  assert.equal(canonicalRule("AVD-AWS-0092"), "AWS-0092");
  assert.equal(canonicalRule("CKV_AWS_20"), "AWS-0092");
  assert.equal(canonicalRule("CKV_AWS_999"), "CKV_AWS_999");
});

test("the same check on the same component merges, keeping the worst severity", () => {
  const merged = mergeEquivalent([
    finding("Trivy", "AWS-0092", "medium", "bucket", { paths: [{ evidence: "inferred", nodes: ["net", "bucket"] }], impact: ["bucket"] }),
    finding("Checkov", "CKV_AWS_20", "high", "bucket", { paths: [{ evidence: "reachable", nodes: ["net", "bucket"] }] }),
  ]);
  assert.equal(merged.length, 1);
  assert.equal(merged[0].tool, "Checkov");
  assert.equal(merged[0].severity, "high");
  assert.deepEqual(merged[0].also, [{ tool: "Trivy", rule: "AWS-0092", location: { file: "main.tf", line: 1 } }]);
  assert.deepEqual(merged[0].paths, [{ evidence: "reachable", nodes: ["net", "bucket"] }]);
  assert.deepEqual(merged[0].impact, ["bucket"]);
});

test("equal severity: the primary reporter is the first tool by name", () => {
  const [merged] = mergeEquivalent([finding("Trivy", "AWS-0092", "high", "bucket"), finding("Checkov", "CKV_AWS_20", "high", "bucket")]);
  assert.equal(merged.tool, "Checkov");
});

test("the same check on different components stays separate", () => {
  assert.equal(mergeEquivalent([finding("Trivy", "AWS-0092", "high", "a"), finding("Checkov", "CKV_AWS_20", "high", "b")]).length, 2);
});

test("unpaired rules never merge", () => {
  assert.equal(mergeEquivalent([finding("Checkov", "CKV_AWS_288", "high", "role"), finding("Checkov", "CKV_AWS_289", "high", "role")]).length, 2);
});

test("accept matches a merged reporter's rule and can be scoped to a component", () => {
  const [merged] = mergeEquivalent([finding("Trivy", "AWS-0054", "high", "lb"), finding("Checkov", "CKV_AWS_2", "high", "lb")]);
  const [a, b] = applyAccepted(
    [merged!, finding("Trivy", "AWS-0053", "high", "other")],
    [{ rule: "CKV_AWS_2", reason: "redirect only" }, { rule: "AWS-0053", component: "lb" }],
  );
  assert.equal(a.accepted, "redirect only");
  assert.equal(b.accepted, undefined);
  assert.equal(applyAccepted([finding("Trivy", "AWS-0053", "high", "lb")], [{ rule: "AWS-*" }])[0].accepted, "accepted");
});

test("the same check on two resources of one component stays two findings", () => {
  const twoBuckets = mergeEquivalent([
    finding("Trivy", "AWS-0092", "high", "buckets", { resource: "aws_s3_bucket.a" }),
    finding("Trivy", "AWS-0092", "high", "buckets", { resource: "aws_s3_bucket.b" }),
  ]);
  assert.equal(twoBuckets.length, 2);
});

test("one bucket flagged through its bucket and its ACL block still merges", () => {
  const merged = mergeEquivalent([
    finding("Checkov", "CKV_AWS_20", "high", "invoices", { resource: "aws_s3_bucket.invoices" }),
    finding("Trivy", "AWS-0092", "high", "invoices", { resource: "aws_s3_bucket_acl.invoices" }),
  ]);
  assert.equal(merged.length, 1);
});

test("a finding's subject: its file and resource name, else its file", () => {
  assert.equal(subjectOf({ resource: "aws_s3_bucket_acl.invoices", location: { file: "main.tf", line: 9 } }), "main.tf#invoices");
  assert.equal(subjectOf({ resource: "Deployment/api.v2", location: { file: "k8s.yaml" } }), "k8s.yaml#api.v2");
  assert.equal(subjectOf({ location: { file: "api/x.ts" } }), "api/x.ts");
  assert.equal(subjectOf({}), "");
});

test("with no resource, hits of a paired check on different lines stay apart and scanners on one line merge", () => {
  const at = (line: number) => ({ location: { file: "main.tf", line } });
  const merged = mergeEquivalent([
    finding("Checkov", "CKV_AWS_20", "high", "buckets", at(3)),
    finding("Checkov", "CKV_AWS_20", "high", "buckets", at(40)),
    finding("Trivy", "AWS-0092", "high", "buckets", at(40)),
  ]);
  assert.deepEqual(
    merged.map((f) => [f.tool, f.location?.line, f.also?.map((a) => a.tool)]),
    [
      ["Checkov", 3, undefined],
      ["Checkov", 40, ["Trivy"]],
    ],
  );
});

test("a group larger than also can list is split, never written over the cap", () => {
  const hits = Array.from({ length: 150 }, (_, i) =>
    finding(i % 2 ? "Trivy" : "Checkov", i % 2 ? "AWS-0092" : "CKV_AWS_20", "high", "buckets", { resource: "aws_s3_bucket.a", location: { file: "main.tf", line: i + 1 } }),
  );
  const merged = mergeEquivalent(hits);
  assert.deepEqual(
    merged.map((f) => f.also?.length),
    [100, 48],
  );
  assert.deepEqual(mergeEquivalent(hits.toReversed()), merged, "the split does not depend on input order");
});
