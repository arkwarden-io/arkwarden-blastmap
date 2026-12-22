// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";

import { importSarif } from "@arkwarden/blastmap-engine/import";

import { readerFor } from "./helpers.ts";

/** BLM-15 and BLM-16: a hostile architecture file and what the importer binds and spreads from it. */

const box = { pos: [0, 0] as [number, number], size: [100, 50] as [number, number] };
const arch = (components: object[], connections: [string, string][] = []) => ({
  schema: "blast.architecture/v2",
  title: "hostile",
  architecture: { components: components.map((c: { id?: string }) => ({ ...box, label: c.id, ...c })), boundaries: [], connections: connections.map(([from, to]) => ({ from, to })) },
});
const result = (ruleId: string, file?: string, line = 1, resource?: string, level = "error") => ({
  ruleId,
  level,
  message: { text: `${ruleId} finding` },
  ...(file
    ? {
        locations: [
          {
            physicalLocation: { artifactLocation: { uri: file }, region: { startLine: line } },
            ...(resource ? { logicalLocations: [{ fullyQualifiedName: resource, kind: "resource" }] } : {}),
          },
        ],
      }
    : {}),
});
const sarif = (...results: object[]) => ({ version: "2.1.0", runs: [{ tool: { driver: { name: "hostile", rules: [] } }, results }] });
const tree = (files: Record<string, string>) => {
  const root = mkdtempSync(join(tmpdir(), "blm15-"));
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, name)), { recursive: true });
    writeFileSync(join(root, name), text);
  }
  return readerFor(root);
};
const bound = (doc: ReturnType<typeof importSarif>) => Object.fromEntries(doc.findings.map((f) => [f.rule, f.component]));

const deployment = (namespace: string) => `apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  namespace: ${namespace}\nspec: {}\n`;
const bucket = 'resource "aws_s3_bucket" "logs" {\n  bucket = "one"\n}\n';

test("BLM-15: overlapping path globs bind to the longest match, whatever the component order", () => {
  const components = [
    { id: "svc", match: { paths: ["services/**"] } },
    { id: "orders", match: { paths: ["services/orders/**", "**/*.ts"] } },
  ];
  const logs = [sarif(result("R1", "services/orders/a.ts"), result("R2", "services/b.go"))];
  for (const order of [components, [...components].reverse()]) {
    assert.deepEqual(bound(importSarif(arch(order), logs)), { R1: "orders", R2: "svc" });
  }
});

test("BLM-15: a Terraform resource in two modules folds to one address and binds to the one component that lists it", () => {
  const readSource = tree({ "tf/main.tf": bucket });
  const doc = importSarif(
    arch([{ id: "logs", asset: true, match: { resources: ["aws_s3_bucket.logs"] } }, { id: "other", match: { paths: ["elsewhere/**"] } }]),
    [sarif(result("A", "tf/main.tf", 2, "module.a.aws_s3_bucket.logs"), result("B", "tf/main.tf", 2, "module.b.aws_s3_bucket.logs[0]"), result("C", "tf/main.tf", 2))],
    { readSource },
  );
  assert.deepEqual(bound(doc), { A: "logs", B: "logs", C: "logs" });
  for (const f of doc.findings) assert.equal(f.resource, "aws_s3_bucket.logs");
});

test("BLM-15: the same Kubernetes object in two namespaces, listed by two components, binds each file to its own component", () => {
  const readSource = tree({ "k8s/ns-a/web.yaml": deployment("ns-a"), "k8s/ns-b/web.yaml": deployment("ns-b") });
  const warnings: string[] = [];
  const components = [
    { id: "web_a", match: { resources: ["Deployment/web"], paths: ["k8s/ns-a/**"] } },
    { id: "web_b", match: { resources: ["Deployment/web"], paths: ["k8s/ns-b/**"] } },
  ];
  const logs = [sarif(result("A", "k8s/ns-a/web.yaml", 3), result("B", "k8s/ns-b/web.yaml", 3))];
  for (const order of [components, [...components].reverse()]) {
    const doc = importSarif(arch(order), logs, { readSource, onWarning: (w: string) => warnings.push(w) });
    assert.deepEqual(bound(doc), { A: "web_a", B: "web_b" });
  }
  // the conflict is said once per import, naming the address and the components
  assert.equal(warnings.length, 2);
  assert.match(warnings[0] as string, /more than one component lists Deployment\/web \(web_a, web_b\)/);
});

test("BLM-15: an address two components list binds to the first by id when no path says otherwise, whatever the component order", () => {
  const readSource = tree({ "k8s/other/web.yaml": deployment("other") });
  const components = [
    { id: "zeta", match: { resources: ["Deployment/web"], paths: ["k8s/ns-z/**"] } },
    { id: "alpha", match: { resources: ["Deployment/web"], paths: ["k8s/ns-a/**"] } },
  ];
  for (const order of [components, [...components].reverse()]) {
    const doc = importSarif(arch(order), [sarif(result("R", "k8s/other/web.yaml", 3))], { readSource });
    assert.deepEqual(bound(doc), { R: "alpha" });
  }
});

test("BLM-15: an address one component lists twice is not a conflict", () => {
  const warnings: string[] = [];
  importSarif(arch([{ id: "web", match: { resources: ["Deployment/web", "Deployment/web"] } }]), [sarif(result("R"))], { onWarning: (w: string) => warnings.push(w) });
  assert.deepEqual(warnings, []);
});

test("BLM-15: a finding with no location, a path that climbs out, or a file nothing matches is listed unbound, and counted", () => {
  const warnings: string[] = [];
  const doc = importSarif(
    arch([{ id: "web", match: { paths: ["web/**"] } }]),
    [sarif(result("NOLOC"), result("CLIMB", "../../etc/passwd"), result("NOMATCH", "docs/readme.md"), result("OK", "web/index.ts"))],
    { onWarning: (w: string) => warnings.push(w) },
  );
  assert.deepEqual(bound(doc), { NOLOC: null, CLIMB: null, NOMATCH: null, OK: "web" });
  assert.equal(doc.findings.filter((f) => f.component === null).length, 3);
  for (const f of doc.findings.filter((x) => x.component === null)) assert.deepEqual(f.paths, []);
});

test("BLM-15: spread follows the declared connections only, not the path globs", () => {
  const doc = importSarif(
    arch(
      [
        { id: "net", entry: true },
        { id: "app", match: { paths: ["app/**"] } },
        { id: "db", asset: true, match: { paths: ["db/**"] } },
        { id: "island", match: { paths: ["island/**"] } },
      ],
      [
        ["net", "app"],
        ["app", "db"],
      ],
    ),
    [sarif(result("APP", "app/x.ts"), result("ISLAND", "island/x.ts"))],
  );
  const by = Object.fromEntries(doc.findings.map((f) => [f.rule, f] as const));
  assert.deepEqual(by.APP?.paths.map((p: { nodes: string[] }) => p.nodes), [["net", "app", "db"]]);
  assert.deepEqual(by.APP?.impact, ["db"]);
  assert.deepEqual(by.ISLAND?.paths, []);
  assert.ok(!by.ISLAND?.impact.some((c: string) => c !== "island"), "an isolated component's blast stays inside it");
});

test("BLM-16: an isolated component's radius is itself; a connected one reaches the connected assets", () => {
  const components = [
    { id: "net", entry: true },
    { id: "api", match: { paths: ["api/**"] } },
    { id: "db", asset: true },
    { id: "alone", asset: true, match: { paths: ["alone/**"] } },
  ];
  const doc = importSarif(
    arch(components, [
      ["net", "api"],
      ["api", "db"],
    ]),
    [sarif(result("API", "api/x.ts"), result("ALONE", "alone/x.ts"))],
  );
  const by = Object.fromEntries(doc.findings.map((f) => [f.rule, f] as const));
  assert.deepEqual(by.API?.impact, ["db"]);
  assert.deepEqual(by.ALONE?.paths, []);
  assert.ok((by.ALONE?.impact ?? []).every((c: string) => c === "alone"));
  assert.ok(!(by.ALONE?.impact ?? []).includes("db") && !(by.ALONE?.impact ?? []).includes("api"));
});
