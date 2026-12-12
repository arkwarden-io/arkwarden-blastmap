// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { test } from "node:test";

import { manifestBlocks } from "@arkwarden/blastmap-engine/bind";
import { EQUIVALENT_RULES, EXPOSES, GRANTS, normalizeRuleId } from "@arkwarden/blastmap-engine/rules";
import { readSarif } from "@arkwarden/blastmap-engine/sarif";
import { createGraph, spread } from "@arkwarden/blastmap-engine/spread";
import { createBinder } from "@arkwarden/blastmap-engine/bind";

test("Trivy's id spellings normalise to one form", () => {
  assert.equal(normalizeRuleId("KSV017"), "KSV-0017");
  assert.equal(normalizeRuleId("AVD-AZU-0007"), "AZU-0007");
  assert.equal(normalizeRuleId("GCP-0001"), "GCP-0001");
  assert.equal(normalizeRuleId("CKV_K8S_16"), "CKV_K8S_16");
  assert.equal(normalizeRuleId("CVE-2020-14343"), "CVE-2020-14343");
});

test("every paired rule appears once, and pairs agree on exposure and grants", () => {
  const all = EQUIVALENT_RULES.flat();
  assert.equal(new Set(all).size, all.length);
  for (const [a, b] of EQUIVALENT_RULES) {
    assert.equal(EXPOSES.has(a), EXPOSES.has(b), `${a}/${b} exposure`);
    assert.equal(GRANTS.has(a), GRANTS.has(b), `${a}/${b} grants`);
  }
});

test("Kubernetes objects are addressed Kind/name with their lines", () => {
  const src =
    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  labels:\n    name: not-this\n  name: api\nspec:\n  template:\n    metadata:\n      name: inner\n---\nkind: Service\nmetadata:\n  name: \"api-svc\"\n";
  assert.deepEqual(manifestBlocks(src), [
    { address: "Deployment/api", start: 1, end: 10 },
    { address: "Service/api-svc", start: 12, end: 15 },
  ]);
});

test("Checkov results on a manifest are config, and a privileged pod spreads like a grant", () => {
  const [f] = readSarif({
    runs: [
      {
        tool: { driver: { name: "Checkov", rules: [{ id: "CKV_K8S_16" }] } },
        results: [
          { ruleId: "CKV_K8S_16", level: "error", message: { text: "privileged" }, locations: [{ physicalLocation: { artifactLocation: { uri: "k8s/api.yaml" }, region: { startLine: 3 } } }] },
        ],
      },
    ],
  });
  assert.equal(f.kind, "config");
  const graph = createGraph({
    components: [{ id: "pod" }, { id: "node" }, { id: "secrets", asset: true }],
    connections: [
      { from: "pod", to: "node" },
      { from: "node", to: "secrets" },
    ],
  });
  assert.deepEqual(spread(graph, { kind: "config", rule: "KSV017", severity: "high", component: "pod" }).impact, ["secrets"]);
});

test("a manifest object binds through its Kind/name", () => {
  const files: Record<string, string> = { "k8s/api.yaml": "kind: Deployment\nmetadata:\n  name: api\nspec:\n  replicas: 1\n" };
  const bind = createBinder(
    [
      { id: "cluster", match: { paths: ["k8s/**"] } },
      { id: "api", match: { resources: ["Deployment/api"] } },
    ],
    (file) => files[file],
  );
  assert.deepEqual(bind({ file: "k8s/api.yaml", line: 5 }), { component: "api", resource: "Deployment/api" });
  assert.deepEqual(bind({ file: "k8s/other.yaml", line: 5 }), { component: "cluster" });
});
