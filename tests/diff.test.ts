// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { test } from "node:test";

import { diffDocuments } from "@arkwarden/blastmap-engine/diff";
import { fingerprintKey, fnv1a64, withFingerprints } from "@arkwarden/blastmap-engine/fingerprint";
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

// Without the scanned checkout no resource is known: the component comes from a path glob.
const ARCH_BY_PATH = { architecture: { components: [{ id: "buckets", label: "Buckets", pos: [0, 0], size: [100, 60], match: { paths: ["*.tf"] } }] } };
const scanByPath = (...logs: object[]) => importSarif(ARCH_BY_PATH, logs);

test("two hits of a paired check with no resource: adding one reads as new", () => {
  const base = scanByPath(sarif("Checkov", "CKV_AWS_20", "S3 Bucket has an ACL defined which allows public READ access.", [3]));
  const head = scanByPath(sarif("Checkov", "CKV_AWS_20", "S3 Bucket has an ACL defined which allows public READ access.", [3, 40]));
  assert.equal(head.findings.length, 2, "one finding per hit");
  assert.deepEqual(diffDocuments(base, head).compare, { base: "base", head: "head", new: 1, fixed: 0, unchanged: 1 });
});

test("hits of a paired check with no resource read unchanged when their lines move", () => {
  const base = scanByPath(sarif("Checkov", "CKV_AWS_20", "t", [3, 40]));
  const head = scanByPath(sarif("Checkov", "CKV_AWS_20", "t", [5, 42]));
  assert.deepEqual(diffDocuments(base, head).compare, { base: "base", head: "head", new: 0, fixed: 0, unchanged: 2 });
});

const semgrep = (hits: [number, string][]) => ({
  version: "2.1.0",
  runs: [
    {
      tool: { driver: { name: "Semgrep", rules: [{ id: "js.xss" }] } },
      results: hits.map(([line, hash]) => ({
        ruleId: "js.xss",
        level: "error",
        message: { text: "xss" },
        locations: [{ physicalLocation: { artifactLocation: { uri: "api/a.ts" }, region: { startLine: line } } }],
        partialFingerprints: { primaryLocationLineHash: hash },
      })),
    },
  ],
});
const ARCH_API = { architecture: { components: [{ id: "api", label: "API", pos: [0, 0], size: [100, 60], match: { paths: ["api/**"] } }] } };

test("a fingerprint forged between two hits told apart only by partialFingerprints reads as new", () => {
  const base = importSarif(ARCH_API, [semgrep([[10, "one"], [30, "two"]])]);
  const head = structuredClone(base);
  const [first, second] = base.findings as [Finding, Finding];
  assert.ok(first.partialDigest && second.partialDigest && first.partialDigest !== second.partialDigest);
  head.findings = [{ ...structuredClone(second), id: "F98", fingerprint: first.fingerprint }];
  // It is the base's second hit under a wrong number, and matches that one: the first reads as fixed.
  assert.deepEqual(diffDocuments(base, head).compare, { base: "base", head: "head", new: 0, fixed: 1, unchanged: 1 });
  // With a digest no base hit has, the borrowed fingerprint matches nothing.
  const stranger = importSarif(ARCH_API, [semgrep([[10, "three"]])]).findings[0] as Finding;
  head.findings = [{ ...structuredClone(stranger), id: "F98", fingerprint: first.fingerprint }];
  assert.deepEqual(diffDocuments(base, head).compare, { base: "base", head: "head", new: 1, fixed: 2, unchanged: 0 });
});

test("a side written without partialDigest still matches on its fingerprint", () => {
  const base = importSarif(ARCH_API, [semgrep([[10, "one"]])]);
  const head = importSarif(ARCH_API, [semgrep([[12, "one"]])]);
  for (const f of base.findings) delete f.partialDigest;
  assert.deepEqual(diffDocuments(base, head).compare, { base: "base", head: "head", new: 0, fixed: 0, unchanged: 1 });
});

test("a fixed finding's id and fingerprint stay within 128 characters when suffixed", () => {
  const longId = `F${"x".repeat(127)}`;
  const fp = "a".repeat(128);
  const base = doc([]);
  base.findings = [{ ...doc([{ rule: "R1" }]).findings[0]!, id: longId, fingerprint: fp }];
  const head = doc([]);
  head.findings = [{ ...doc([{ rule: "R2" }]).findings[0]!, id: `${longId.slice(0, 122)}-fixed`, fingerprint: fp }];
  const out = diffDocuments(base, head);
  assert.deepEqual(
    out.findings.map((f) => [f.change, f.id.length, f.fingerprint.length]),
    [
      ["new", 128, 128],
      ["fixed", 128, 128],
    ],
  );
  assert.equal(out.findings[1]?.id, `${longId.slice(0, 120)}-fixed-2`);
  assert.equal(out.findings[1]?.fingerprint, `${fp.slice(0, 126)}-2`);
});

test("a comparison with more findings than one document holds is refused with a LimitError", () => {
  const many = (prefix: string) => doc(Array.from({ length: 5001 }, (_, i) => ({ rule: `${prefix}${i}`, location: { file: "a" } })));
  assert.throws(() => diffDocuments(many("B"), many("H")), { name: "LimitError", message: /holds 5001 head and 5001 fixed findings, and a blast document holds at most 10000$/ });
});

/** A Trivy-shaped log: one result per package, all under one advisory in one lockfile and, as Trivy writes it, with no line. */
const trivy = (packages: string[], version = "1.0.0") => ({
  version: "2.1.0",
  runs: [
    {
      tool: { driver: { name: "Trivy", rules: [{ id: "CVE-2024-0001", shortDescription: { text: "Prototype pollution" }, properties: { "security-severity": "8.1" } }] } },
      results: packages.map((pkg) => ({
        ruleId: "CVE-2024-0001",
        level: "error",
        message: { text: `Package: ${pkg}\nInstalled Version: ${version}\nVulnerability CVE-2024-0001\nFixed Version: 2.0.0` },
        locations: [{ physicalLocation: { artifactLocation: { uri: "api/package-lock.json" }, region: { startLine: 1 } } }],
      })),
    },
  ],
});
const deps = (packages: string[], version?: string) => importSarif(ARCH_API, [trivy(packages, version)]);

test("a second package hit by the same advisory in one lockfile is its own finding, and reads as new", () => {
  const base = deps(["foo"]);
  const head = deps(["foo", "bar"]);
  assert.equal(base.findings.length, 1);
  assert.equal(head.findings.length, 2);
  assert.deepEqual(diffDocuments(base, head).compare, { base: "base", head: "head", new: 1, fixed: 0, unchanged: 1 });
});

test("the package that is new is the one reported as new, wherever it sorts", () => {
  for (const added of ["aaa", "zzz"]) {
    const out = diffDocuments(deps(["foo"]), deps(["foo", added]));
    const [fresh] = out.findings.filter((f) => f.change === "new");
    assert.match(fresh?.title ?? "", new RegExp(`^${added} `), added);
    assert.equal(out.findings.filter((f) => f.change === "unchanged").length, 1);
  }
});

test("replacing one vulnerable package by another under the same advisory is one new and one fixed", () => {
  assert.deepEqual(diffDocuments(deps(["foo"]), deps(["bar"])).compare, { base: "base", head: "head", new: 1, fixed: 1, unchanged: 0 });
});

test("a package bumped to another still-vulnerable version stays unchanged", () => {
  assert.deepEqual(diffDocuments(deps(["foo"], "1.0.0"), deps(["foo"], "1.0.1")).compare, { base: "base", head: "head", new: 0, fixed: 0, unchanged: 1 });
});

test("a dependency finding's fingerprint is still its key's hash, so one that was unique before keeps it", () => {
  const [only] = deps(["foo"]).findings as [Finding];
  assert.equal(only.fingerprint, fnv1a64(fingerprintKey(only)));
  assert.ok(only.partialDigest, "the package is carried as the digest, outside the key");
  // Two packages under one advisory share the key and are numbered; the comparison above matches them by package.
  const both = deps(["foo", "bar"]).findings.map((f) => f.fingerprint);
  assert.deepEqual(both, [only.fingerprint, `${only.fingerprint}-2`]);
  // A base written before dependency findings carried a digest is not held to one.
  const older = deps(["foo"]);
  for (const f of older.findings) delete f.partialDigest;
  assert.deepEqual(diffDocuments(older, deps(["foo"])).compare, { base: "base", head: "head", new: 0, fixed: 0, unchanged: 1 });
});

test("the same result given twice (a log passed twice) is still one finding", () => {
  assert.equal(importSarif(ARCH_API, [trivy(["foo"]), trivy(["foo"])]).findings.length, 1);
});
