// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { test } from "node:test";

import { manifestBlocks } from "@arkwarden/blastmap-engine/bind";
import { EQUIVALENT_RULES, EXPOSES, GRANTS, normalizeRuleId } from "@arkwarden/blastmap-engine/rules";
import { readSarif } from "@arkwarden/blastmap-engine/sarif";
import { createGraph, spread } from "@arkwarden/blastmap-engine/spread";
import { createBinder } from "@arkwarden/blastmap-engine/bind";
import { importSarif } from "@arkwarden/blastmap-engine/import";

import { exampleRoot, readerFor, readExample } from "./helpers.ts";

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

test("ArkWarden's namespaced rule ids reach the rule lists", () => {
  for (const rule of [...EXPOSES, ...GRANTS]) {
    const ruleId = `${rule.startsWith("CKV") ? "checkov" : "trivy"}:${rule.startsWith("CKV") ? rule : `AVD-${rule}`}`;
    const [f] = readSarif({ runs: [{ tool: { driver: { name: "arkwarden" } }, results: [{ ruleId, message: { text: "x" } }] }] });
    const normal = normalizeRuleId(f?.rule ?? "");
    assert.equal(normal, rule, ruleId);
    assert.equal(EXPOSES.has(normal), EXPOSES.has(rule), ruleId);
    assert.equal(GRANTS.has(normal), GRANTS.has(rule), ruleId);
  }
});

test("trivy:AVD-AWS-0092 in ArkWarden's SARIF spreads exactly as Trivy's own AWS-0092", () => {
  const result = (ruleId: string) => ({
    ruleId,
    level: "error",
    message: { text: "x" },
    properties: { "security-severity": "8.0" },
    locations: [{ physicalLocation: { artifactLocation: { uri: "terraform/main.tf" }, region: { startLine: 92 } } }],
  });
  const options = { readSource: readerFor(exampleRoot) };
  const [ark] = importSarif(readExample("checkout-platform.arch.json"), [{ runs: [{ tool: { driver: { name: "arkwarden" } }, results: [result("trivy:AVD-AWS-0092")] }] }], options).findings;
  const [own] = importSarif(readExample("checkout-platform.arch.json"), [{ runs: [{ tool: { driver: { name: "Trivy" } }, results: [result("AWS-0092")] }] }], options).findings;
  assert.equal(ark?.tool, "Trivy");
  assert.equal(ark?.rule, "AVD-AWS-0092");
  assert.deepEqual({ ...ark, rule: own?.rule }, own);
  assert.deepEqual(ark?.paths, [{ evidence: "reachable", nodes: ["internet", "invoices"] }]);
});

test("a plain HTTP listener does not make a load balancer internet-facing", () => {
  // AWS-0054 and CKV_AWS_2 only say a listener is not HTTPS. An internal load balancer has
  // the same finding and must not be drawn as reached from the internet.
  for (const rule of ["AWS-0054", "CKV_AWS_2"]) assert.equal(EXPOSES.has(rule), false, rule);
  const graph = createGraph({
    components: [{ id: "internet", entry: true }, { id: "internal-lb" }, { id: "public-lb" }],
    connections: [{ from: "internet", to: "public-lb" }],
  });
  for (const rule of ["AWS-0054", "AVD-AWS-0054", "CKV_AWS_2"]) {
    assert.deepEqual(spread(graph, { kind: "config", rule, severity: "critical", component: "internal-lb" }).paths, [], rule);
  }
  // The check that says the load balancer is public still exposes it.
  assert.deepEqual(spread(graph, { kind: "config", rule: "AWS-0053", severity: "high", component: "internal-lb" }).paths, [
    { evidence: "reachable", nodes: ["internet", "internal-lb"] },
  ]);
});

test("every Checkov and Trivy check for a security group open to the world exposes it", () => {
  // CKV_AWS_24 (port 22), _25 (3389), _260 (80) and _277 (all ports) are Checkov's checks for one condition;
  // AWS-0107 is Trivy's for any port. There is no equivalence row: Trivy's flags every port, Checkov's one each.
  const graph = createGraph({ components: [{ id: "internet", entry: true }, { id: "net" }, { id: "db", asset: true }], connections: [{ from: "net", to: "db" }] });
  for (const rule of ["CKV_AWS_24", "CKV_AWS_25", "CKV_AWS_260", "CKV_AWS_277", "AWS-0107", "AVD-AWS-0107"]) {
    assert.deepEqual(spread(graph, { kind: "config", rule, severity: "high", component: "net" }).paths, [{ evidence: "reachable", nodes: ["internet", "net"] }], rule);
  }
  // A check about what a group does not allow is not an exposure.
  assert.deepEqual(spread(graph, { kind: "config", rule: "CKV_AWS_23", severity: "high", component: "net" }).paths, []);
});
