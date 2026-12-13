// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

// The SARIF that speaks for several scanners at once: ArkWarden's (one run, rule ids
// `<scanner>:<rule>`) and MegaLinter's aggregated report (one run per linter, or the runs
// merged into one). The fixtures are under tests/fixtures/sarif/.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

import { blockAddress, createBinder } from "@arkwarden/blastmap-engine/bind";
import { importSarif } from "@arkwarden/blastmap-engine/import";
import { mergeEquivalent } from "@arkwarden/blastmap-engine/merge";
import { type RawFinding, readSarif } from "@arkwarden/blastmap-engine/sarif";

import { exampleRoot, readerFor, readExample } from "./helpers.ts";

const fixture = (name: string): unknown => JSON.parse(readFileSync(new URL(`fixtures/sarif/${name}`, import.meta.url), "utf8"));
const arch = () => readExample("checkout-platform.arch.json");
const at = (line: number) => [{ physicalLocation: { artifactLocation: { uri: "terraform/main.tf" }, region: { startLine: line } } }];
const arkwarden = (results: object[], rules: object[] = []) => ({ version: "2.1.0", runs: [{ tool: { driver: { name: "arkwarden", rules } }, results }] });
const brief = (f: RawFinding) => `${f.tool} ${f.rule} ${f.kind} ${f.severity} ${f.location?.file}:${f.location?.line}`;

describe("ArkWarden SARIF as written today", () => {
  it("reads each result as its own scanner's, under the bare rule id", () => {
    assert.deepEqual(readSarif(fixture("arkwarden.sarif")).map(brief), [
      "Trivy AVD-AWS-0092 config high terraform/main.tf:92",
      "Checkov CKV_AWS_20 config high terraform/main.tf:78",
      "Trivy AVD-AWS-0054 config critical terraform/main.tf:31",
      "Checkov CKV_AWS_293 config medium terraform/main.tf:38",
      "tflint terraform_required_providers config low terraform/main.tf:1",
    ]);
  });

  it("keeps the lineage fingerprint", () => {
    const [f] = readSarif(fixture("arkwarden.sarif"));
    assert.match(f?.partialFingerprints ?? "", /^arkwarden\/lineage\/v1=[0-9a-f]{16}$/);
  });

  it("round-trips the severity ArkWarden writes as security-severity", () => {
    const scores = { "9.5": "critical", "8.0": "high", "5.0": "medium", "2.0": "low", "0.0": "low" } as const;
    const levels = { "9.5": "error", "8.0": "error", "5.0": "warning", "2.0": "note", "0.0": "note" } as const;
    const findings = readSarif(
      arkwarden(
        Object.keys(scores).map((score, i) => ({
          ruleId: "trivy:AVD-AWS-0089",
          level: levels[score as keyof typeof levels],
          message: { text: "x" },
          properties: { "security-severity": score },
          locations: at(i + 1),
        })),
      ),
    );
    assert.deepEqual(
      findings.map((f) => f.severity),
      Object.values(scores),
    );
  });

  it("merges Trivy's and Checkov's report of one check, and spreads it from the internet", () => {
    const doc = importSarif(arch(), [fixture("arkwarden.sarif")], { readSource: readerFor(exampleRoot) });
    const bucket = doc.findings.find((f) => f.component === "invoices");
    assert.equal(bucket?.rule, "CKV_AWS_20");
    assert.deepEqual(bucket?.also, [{ tool: "Trivy", rule: "AVD-AWS-0092", location: { file: "terraform/main.tf", line: 92 } }]);
    assert.deepEqual(bucket?.paths, [{ evidence: "reachable", nodes: ["internet", "invoices"] }]);
    const listener = doc.findings.find((f) => f.rule === "AVD-AWS-0054");
    assert.equal(listener?.component, "alb");
    assert.deepEqual(listener?.paths, [{ evidence: "reachable", nodes: ["internet", "alb"] }]);
  });

  it("strips only a scanner ArkWarden runs, and the properties win over the prefix", () => {
    const [plain, unknown, named, empty] = readSarif(
      arkwarden([
        { ruleId: "checkov:CKV_AWS_20", message: { text: "x" }, locations: at(1) },
        { ruleId: "custom:CKV_AWS_20", message: { text: "x" }, locations: at(2) },
        { ruleId: "trivy:whatever", message: { text: "x" }, properties: { "arkwarden/scanner": "checkov", "arkwarden/rule": "CKV_AWS_53" }, locations: at(3) },
        { ruleId: "trivy:", message: { text: "x" }, locations: at(4) },
      ]),
    );
    assert.deepEqual([plain?.tool, plain?.rule], ["Checkov", "CKV_AWS_20"]);
    assert.deepEqual([unknown?.tool, unknown?.rule], ["arkwarden", "custom:CKV_AWS_20"]);
    assert.deepEqual([named?.tool, named?.rule], ["Checkov", "CKV_AWS_53"]);
    assert.deepEqual([empty?.tool, empty?.rule], ["Trivy", "trivy:"]);
  });

  it("reads everything it scans as infrastructure, an advisory excepted", () => {
    const [manifest, advisory] = readSarif(
      arkwarden([
        { ruleId: "trivy:KSV017", message: { text: "x" }, locations: [{ physicalLocation: { artifactLocation: { uri: "k8s/api.yaml" }, region: { startLine: 3 } } }] },
        { ruleId: "trivy:CVE-2024-29041", message: { text: "x" }, locations: at(1) },
      ]),
    );
    assert.equal(manifest?.kind, "config");
    assert.equal(advisory?.kind, "dependency");
  });
});

describe("ArkWarden SARIF, enriched", () => {
  it("leaves out results that are not security findings, and says how many", () => {
    const warnings: string[] = [];
    const findings = readSarif(fixture("arkwarden-enriched.sarif"), (w) => warnings.push(w));
    assert.deepEqual(
      findings.map((f) => f.rule),
      ["AVD-AWS-0092", "CKV_AWS_20", "AVD-AWS-0054", "CKV_AWS_293"],
    );
    assert.deepEqual(warnings, ["left out 2 ArkWarden SARIF result(s) whose arkwarden/category is not security"]);
  });

  it("keeps a result whose category is security in any case, blank or absent", () => {
    const results = ["Security", " ", undefined].map((category, i) => ({
      ruleId: "trivy:AVD-AWS-0089",
      message: { text: "x" },
      ...(category === undefined ? {} : { properties: { "arkwarden/category": category } }),
      locations: at(i + 1),
    }));
    assert.equal(readSarif(arkwarden(results)).length, 3);
  });

  it("takes the title and CWE from the rule and the resource from the logical location", () => {
    const [acl] = readSarif(fixture("arkwarden-enriched.sarif"));
    assert.equal(acl?.title, "S3 Buckets not publicly accessible through ACL.");
    assert.equal(acl?.cwe, "CWE-284");
    assert.equal(acl?.resource, "aws_s3_bucket_acl.invoices");
  });

  it("binds through the resource address without reading the checkout", () => {
    const doc = importSarif(arch(), [fixture("arkwarden-enriched.sarif")]);
    assert.deepEqual(
      doc.findings.map((f) => [f.rule, f.component, f.resource, f.also?.map((a) => a.rule)]),
      [
        ["AVD-AWS-0054", "alb", "aws_lb_listener.http", undefined],
        ["CKV_AWS_20", "invoices", "aws_s3_bucket.invoices", ["AVD-AWS-0092"]],
        ["CKV_AWS_293", "orders-db", "aws_db_instance.orders", undefined],
      ],
    );
  });

  it("reads a resource from the run's table of logical locations, and only one of kind resource", () => {
    const log = arkwarden([
      { ruleId: "trivy:AVD-AWS-0089", message: { text: "x" }, locations: [{ ...at(1)[0], logicalLocations: [{ index: 1 }] }] },
      { ruleId: "trivy:AVD-AWS-0089", message: { text: "x" }, logicalLocations: [{ name: "aws_s3_bucket.logs", kind: "resource" }], locations: at(2) },
      { ruleId: "trivy:AVD-AWS-0089", message: { text: "x" }, locations: [{ ...at(3)[0], logicalLocations: [{ name: "main", kind: "function" }] }] },
    ]);
    (log.runs[0] as Record<string, unknown>).logicalLocations = [
      { name: "main", kind: "function" },
      { fullyQualifiedName: "module.store.aws_s3_bucket.invoices[0]", kind: "resource" },
    ];
    assert.deepEqual(
      readSarif(log).map((f) => f.resource),
      ["module.store.aws_s3_bucket.invoices[0]", "aws_s3_bucket.logs", undefined],
    );
  });
});

describe("a suppressed result", () => {
  const suppressed = (suppressions: unknown, line = 1, ruleId = "trivy:AVD-AWS-0092") => ({ ruleId, message: { text: "x" }, suppressions, locations: at(line) });

  it("is accepted with its justification, in ArkWarden's SARIF as in any other", () => {
    const [ark] = readSarif(fixture("arkwarden.sarif")).filter((f) => f.rule === "CKV_AWS_293");
    assert.equal(ark?.accepted, "Orders are restored from snapshots; the test database is recreated nightly.");
    const [semgrep] = readSarif({ runs: [{ tool: { driver: { name: "Semgrep OSS" } }, results: [suppressed([{ kind: "inSource" }])] }] });
    assert.equal(semgrep?.accepted, "Suppressed in the scanner's SARIF, with no justification given.");
    const doc = importSarif(arch(), [fixture("arkwarden.sarif")], { readSource: readerFor(exampleRoot) });
    assert.equal(doc.findings.find((f) => f.rule === "CKV_AWS_293")?.accepted, ark?.accepted);
  });

  it("stays open while a suppression is under review or rejected, or the list is empty", () => {
    const findings = readSarif(
      arkwarden([
        suppressed([{ kind: "external", status: "underReview", justification: "asked" }], 1),
        suppressed([{ kind: "external", justification: "fine" }, { kind: "inSource", status: "rejected" }], 2),
        suppressed([], 3),
        suppressed([{ kind: "external", status: 1 }], 4),
        suppressed([{ kind: "external", status: "accepted", justification: "  one\n line " }], 5),
      ]),
    );
    assert.deepEqual(
      findings.map((f) => f.accepted),
      [undefined, undefined, undefined, undefined, "one line"],
    );
  });

  it("does not hide a twin another scanner reports open", () => {
    const why = [{ kind: "inSource", justification: "known" }];
    const draft = (tool: string, rule: string, accepted?: string) => ({
      severity: "high" as const,
      tool,
      rule,
      title: rule,
      component: "invoices",
      resource: "aws_s3_bucket.invoices",
      location: { file: "terraform/main.tf", line: 78 },
      paths: [],
      impact: [],
      ...(accepted ? { accepted } : {}),
    });
    assert.equal(mergeEquivalent([draft("Checkov", "CKV_AWS_20"), draft("Trivy", "AWS-0092", "known")])[0]?.accepted, undefined);
    assert.equal(mergeEquivalent([draft("Checkov", "CKV_AWS_20", "known"), draft("Trivy", "AWS-0092")])[0]?.accepted, undefined);
    assert.equal(mergeEquivalent([draft("Checkov", "CKV_AWS_20", "known"), draft("Trivy", "AWS-0092", "also")])[0]?.accepted, "known");
    const doc = importSarif(arch(), [arkwarden([suppressed(why, 92), { ruleId: "checkov:CKV_AWS_20", message: { text: "x" }, locations: at(78) }])], {
      readSource: readerFor(exampleRoot),
    });
    assert.equal(doc.findings.length, 1);
    assert.equal(doc.findings[0]?.accepted, undefined);
  });
});

describe("a resource address the scanner names", () => {
  it("reads as the block it names", () => {
    assert.equal(blockAddress("aws_s3_bucket.invoices"), "aws_s3_bucket.invoices");
    assert.equal(blockAddress("module.store.aws_s3_bucket.invoices[0]"), "aws_s3_bucket.invoices");
    assert.equal(blockAddress('module.a["x.y"].module.b[1].data.aws_iam_policy_document.p["k]"]'), "data.aws_iam_policy_document.p");
    assert.equal(blockAddress('aws_s3_bucket.b["a\\"].b"]'), "aws_s3_bucket.b");
    assert.equal(blockAddress("module.store"), "module.store");
    assert.equal(blockAddress("module.store[0]"), "module.store");
    assert.equal(blockAddress("Deployment/api"), "Deployment/api");
  });

  it("binds before the block the line falls in, and before any glob", () => {
    const files: Record<string, string> = { "main.tf": 'resource "aws_s3_bucket" "a" {\n}\nresource "aws_s3_bucket" "b" {\n}\n' };
    const bind = createBinder(
      [
        { id: "a", match: { resources: ["aws_s3_bucket.a"] } },
        { id: "b", match: { resources: ["aws_s3_bucket.b"] } },
        { id: "mod", match: { resources: ["module.store.aws_s3_bucket.c"] } },
        { id: "files", match: { paths: ["**"] } },
      ],
      (file) => files[file],
    );
    assert.deepEqual(bind({ file: "main.tf", line: 1 }), { component: "a", resource: "aws_s3_bucket.a" });
    assert.deepEqual(bind({ file: "main.tf", line: 1 }, "module.x.aws_s3_bucket.b[0]"), { component: "b", resource: "aws_s3_bucket.b" });
    assert.deepEqual(bind({ file: "main.tf", line: 1 }, "module.store.aws_s3_bucket.c"), { component: "mod", resource: "aws_s3_bucket.c" });
    assert.deepEqual(bind({ file: "main.tf", line: 1 }, "aws_s3_bucket.z"), { component: "files", resource: "aws_s3_bucket.z" });
    assert.deepEqual(bind(null, "aws_s3_bucket.b"), { component: "b", resource: "aws_s3_bucket.b" });
    assert.deepEqual(bind(null, "aws_s3_bucket.z"), { resource: "aws_s3_bucket.z" });
  });
});

describe("MegaLinter's aggregated SARIF", () => {
  const expected = [
    "Checkov CKV_AWS_20 config high terraform/main.tf:78",
    "Trivy AWS-0054 config critical terraform/main.tf:27",
    "Trivy AWS-0092 config high terraform/main.tf:92",
    "tflint terraform_required_providers config medium terraform/main.tf:1",
  ];

  it("reads one run per linter under the linter's own name", () => {
    assert.deepEqual(readSarif(fixture("megalinter-runs.sarif")).map(brief), expected);
  });

  it("reads the runs merged into one by the linter key before each rule id", () => {
    assert.deepEqual(readSarif(fixture("megalinter.sarif")).map(brief), expected);
  });

  it("imports both forms to the same document, twins merged and the exposure drawn", () => {
    const options = { readSource: readerFor(exampleRoot) };
    const runs = importSarif(arch(), [fixture("megalinter-runs.sarif")], options);
    assert.deepEqual(importSarif(arch(), [fixture("megalinter.sarif")], options), runs);
    assert.deepEqual(
      runs.findings.map((f) => [f.tool, f.rule, f.component, f.also?.map((a) => `${a.tool} ${a.rule}`), f.paths]),
      [
        ["Trivy", "AWS-0054", "alb", undefined, [{ evidence: "reachable", nodes: ["internet", "alb"] }]],
        ["Checkov", "CKV_AWS_20", "invoices", ["Trivy AWS-0092"], [{ evidence: "reachable", nodes: ["internet", "invoices"] }]],
        ["tflint", "terraform_required_providers", null, undefined, []],
      ],
    );
  });

  it("names a linter with no driver name by its key, and leaves a rule of no listed linter as it is", () => {
    const findings = readSarif({
      runs: [
        {
          tool: { driver: { name: "MegaLinter" } },
          properties: { megalinterLinters: [{ key: "REPOSITORY_TRIVY" }, { key: "TERRAFORM_TFLINT", name: "tflint (MegaLinter TERRAFORM_TFLINT)" }] },
          results: [
            { ruleId: "REPOSITORY_TRIVY/AVD-AWS-0092", message: { text: "x" } },
            { ruleId: "TERRAFORM_TFLINT", message: { text: "x" } },
            { ruleId: "OTHER/rule", message: { text: "x" } },
          ],
        },
      ],
    });
    assert.deepEqual(
      findings.map((f) => `${f.tool} ${f.rule}`),
      ["Trivy AVD-AWS-0092", "tflint TERRAFORM_TFLINT", "MegaLinter OTHER/rule"],
    );
  });
});

describe("other SARIF", () => {
  it("reads the example's Semgrep, Trivy and Checkov logs result for result as before", () => {
    for (const [name, tool] of [
      ["semgrep", "Semgrep"],
      ["trivy", "Trivy"],
      ["checkov", "Checkov"],
    ] as const) {
      const log = readExample(`checkout-platform/sarif/${name}.sarif`) as { runs: { results: { ruleId: string }[] }[] };
      const findings = readSarif(log);
      assert.deepEqual(
        findings.map((f) => `${f.tool} ${f.rule}`),
        log.runs.flatMap((r) => r.results.map((x) => `${tool} ${x.ruleId}`)),
      );
      assert.ok(findings.every((f) => !("resource" in f) && !("accepted" in f)));
    }
  });

  it("keeps a namespaced rule id and ignores ArkWarden's properties under any other driver", () => {
    const findings = readSarif({
      runs: [
        {
          tool: { driver: { name: "Trivy" } },
          results: [{ ruleId: "trivy:AVD-AWS-0092", message: { text: "x" }, properties: { "arkwarden/category": "style", "arkwarden/rule": "AWS-0089" }, locations: at(1) }],
        },
      ],
    });
    assert.deepEqual(
      findings.map((f) => `${f.tool} ${f.rule}`),
      ["Trivy trivy:AVD-AWS-0092"],
    );
  });
});
