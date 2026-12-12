// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { test } from "node:test";

import { applyAccepted, canonicalRule, type DraftFinding, mergeEquivalent } from "@arkwarden/blastmap-engine/merge";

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
