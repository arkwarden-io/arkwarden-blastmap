// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { createBinder } from "@arkwarden/blastmap-engine/bind";
import { importSarif } from "@arkwarden/blastmap-engine/import";
import { normalizeUri, readSarif } from "@arkwarden/blastmap-engine/sarif";
import { createGraph, spread } from "@arkwarden/blastmap-engine/spread";
import { validate } from "@arkwarden/blastmap-engine/validate";

import { exampleRoot, readerFor, readExample } from "./helpers.ts";

const log = (driver: object, results: object[], extra: object = {}) => ({ version: "2.1.0", runs: [{ tool: { driver }, results, ...extra }] });
const at = (uri: string, line: number, uriBaseId?: string) => ({
  physicalLocation: { artifactLocation: { uri, ...(uriBaseId ? { uriBaseId } : {}) }, region: { startLine: line } },
});

test("severity comes from security-severity, then from the SARIF level", () => {
  const [scored, levelled, defaulted] = readSarif(
    log(
      {
        name: "Semgrep OSS",
        rules: [{ id: "a", properties: { "security-severity": "9.1" } }, { id: "b" }, { id: "c", defaultConfiguration: { level: "note" } }],
      },
      [
        { ruleId: "a", level: "warning", message: { text: "x" }, locations: [at("a.ts", 1)] },
        { ruleId: "b", level: "error", message: { text: "x" }, locations: [at("a.ts", 2)] },
        { ruleId: "c", message: { text: "x" }, locations: [at("a.ts", 3)] },
      ],
    ),
  );
  assert.equal(scored.severity, "critical");
  assert.equal(scored.tool, "Semgrep");
  assert.equal(levelled.severity, "high");
  assert.equal(defaulted.severity, "low");
});

test("a field of the wrong type is ignored, not fatal; a log without runs is refused", () => {
  const [f] = readSarif(log({ name: 7, rules: "none" }, [{ ruleId: "r", level: 3, message: { text: "x" }, locations: [at("a.ts", 1)], codeFlows: {} }]));
  assert.equal(f.tool, "unknown");
  assert.equal(f.severity, "medium");
  assert.deepEqual(f.flow, []);
  assert.throws(() => readSarif({ version: "2.1.0" }), /not a SARIF log/);
});

test("URIs are normalised to repository-relative forward-slash paths", () => {
  assert.equal(normalizeUri("api\\src\\orders.ts"), "api/src/orders.ts");
  assert.equal(normalizeUri("./worker/x.py"), "worker/x.py");
  assert.equal(normalizeUri("file:///D:/repo/terraform/main.tf", "file:///D:/repo/"), "terraform/main.tf");
  assert.equal(normalizeUri("bad%zzname.ts"), "bad%zzname.ts");
});

test("a run's base URI id is applied to its locations", () => {
  const [f] = readSarif(log({ name: "Trivy", rules: [{ id: "AWS-0001" }] }, [{ ruleId: "AWS-0001", message: { text: "x" }, locations: [at("/scan/terraform/main.tf", 4, "ROOT")] }], {
    originalUriBaseIds: { ROOT: { uri: "/scan/" } },
  }));
  assert.deepEqual(f.location, { file: "terraform/main.tf", line: 4 });
});

test("a package vulnerability gets a package title and an upgrade fix", () => {
  const [f] = readSarif(
    log({ name: "Trivy", rules: [{ id: "CVE-1", name: "LanguageSpecificPackageVulnerability", shortDescription: { text: "PyYAML: code execution" } }] }, [
      { ruleId: "CVE-1", ruleIndex: 0, level: "error", locations: [at("requirements.txt", 2)], message: { text: "Package: PyYAML\nInstalled Version: 5.3.1\nFixed Version: 5.4, 6.0" } },
    ]),
  );
  assert.equal(f.kind, "dependency");
  assert.equal(f.title, "PyYAML 5.3.1: code execution");
  assert.equal(f.fix, "Upgrade PyYAML to 5.4 or later.");
});

test("codeFlow locations are kept for the spreading step", () => {
  const [f] = readSarif(
    log({ name: "CodeQL", rules: [{ id: "sqli" }] }, [
      {
        ruleId: "sqli",
        level: "error",
        message: { text: "x" },
        locations: [at("db/q.ts", 9)],
        codeFlows: [{ threadFlows: [{ locations: [{ location: at("web/h.ts", 3) }, { location: at("db/q.ts", 9) }] }] }],
      },
    ]),
  );
  assert.deepEqual(f.flow, [{ file: "web/h.ts", line: 3 }, { file: "db/q.ts", line: 9 }]);
});

test("a Terraform resource binds before a path glob", () => {
  const bind = createBinder(
    [
      { id: "infra", match: { paths: ["terraform/**"] } },
      { id: "bucket", match: { resources: ["aws_s3_bucket.invoices"] } },
      { id: "api", match: { paths: ["api/**", "api/src/**"] } },
    ],
    readerFor(exampleRoot),
  );
  assert.deepEqual(bind({ file: "terraform/main.tf", line: 80 }), { component: "bucket", resource: "aws_s3_bucket.invoices" });
  assert.equal(bind({ file: "terraform/main.tf", line: 2 }).component, "infra");
  assert.equal(bind({ file: "api/src/orders.ts" }).component, "api");
  assert.equal(bind({ file: "docs/x.md" }).component, undefined);
  assert.deepEqual(bind(null), {});
});

test("without a source port only path globs bind", () => {
  const bind = createBinder([{ id: "bucket", match: { resources: ["aws_s3_bucket.invoices"], paths: ["terraform/**"] } }]);
  assert.deepEqual(bind({ file: "terraform/main.tf", line: 80 }), { component: "bucket" });
});

const graph = createGraph({
  components: [{ id: "net", entry: true }, { id: "lb" }, { id: "api" }, { id: "db", asset: true }, { id: "q" }, { id: "w" }, { id: "role" }, { id: "bucket", asset: true }],
  connections: [
    ["net", "lb"],
    ["lb", "api"],
    ["api", "db"],
    ["api", "q"],
    ["q", "w"],
    ["w", "role"],
    ["role", "bucket"],
  ].map(([from, to]) => ({ from: from!, to: to! })),
});

test("code: walked in from the internet, out to assets within two hops", () => {
  assert.deepEqual(spread(graph, { kind: "code", severity: "critical", component: "api" }), {
    paths: [{ evidence: "reachable", nodes: ["net", "lb", "api", "db"] }],
    impact: ["db"],
  });
  assert.deepEqual(spread(graph, { kind: "code", severity: "high", component: "w" }).impact, ["bucket"]);
});

test("dependency: the same walk, marked inferred", () => {
  const { paths } = spread(graph, { kind: "dependency", severity: "high", component: "api" });
  assert.deepEqual(paths, [{ evidence: "inferred", nodes: ["net", "lb", "api", "db"] }]);
});

test("config: contained unless it exposes or grants", () => {
  assert.deepEqual(spread(graph, { kind: "config", rule: "AWS-0080", severity: "high", component: "db" }), { paths: [], impact: ["db"] });
  assert.deepEqual(spread(graph, { kind: "config", rule: "AWS-0092", severity: "high", component: "bucket" }).paths, [{ evidence: "reachable", nodes: ["net", "bucket"] }]);
  assert.deepEqual(spread(graph, { kind: "config", rule: "AWS-0345", severity: "high", component: "role" }), {
    paths: [{ evidence: "reachable", nodes: ["role", "bucket"] }],
    impact: ["bucket"],
  });
});

test("a cross-component codeFlow is proven and wins over weaker evidence", () => {
  const { paths } = spread(graph, { kind: "code", severity: "high", component: "w", flowComponents: ["q", "w"] });
  assert.deepEqual(paths, [
    { evidence: "proven", nodes: ["q", "w"] },
    { evidence: "reachable", nodes: ["net", "lb", "api", "q"] },
    { evidence: "reachable", nodes: ["w", "role", "bucket"] },
  ]);
});

test("low severity stays contained; an unbound finding goes nowhere", () => {
  assert.deepEqual(spread(graph, { kind: "code", severity: "low", component: "api" }), { paths: [], impact: [] });
  assert.deepEqual(spread(graph, { kind: "code", severity: "high" }), { paths: [], impact: [] });
});

test("the example imports into a valid document", () => {
  const sarif = ["semgrep", "trivy", "checkov"].map((t) => readExample(`checkout-platform/sarif/${t}.sarif`));
  const doc = importSarif(readExample("checkout-platform.arch.json"), sarif, { readSource: readerFor(exampleRoot) });
  assert.deepEqual(validate(doc), []);
  assert.equal(doc.schema, "blast.document/v2");
  assert.equal(doc.findings.length, 55, "70 results, 15 merged across scanners");
  assert.equal(doc.findings.filter((f) => f.accepted).length, 3);
  assert.ok(doc.findings.every((f) => f.component), "every example finding lands on the map");
  assert.equal(doc.findings[0].rule, "rules.express-sql-injection");
  assert.ok(doc.findings.filter((f) => f.tool === "Checkov").every((f) => f.severity !== "low"));
  assert.ok(!doc.architecture.components.some((c) => "match" in c));
});

test("the same result twice in one import counts once", () => {
  const one = log({ name: "Semgrep", rules: [{ id: "r" }] }, [{ ruleId: "r", level: "error", message: { text: "x" }, locations: [at("api/a.ts", 1)] }]);
  const arch = { architecture: { components: [{ id: "api", label: "API", pos: [0, 0], size: [10, 10], match: { paths: ["api/**"] } }] } };
  assert.equal(importSarif(arch, [one, one]).findings.length, 1);
});

test("a result's partialFingerprints are kept, sorted by name; a line below 1 is ignored", () => {
  const [f] = readSarif(
    log({ name: "CodeQL", rules: [{ id: "r" }] }, [
      { ruleId: "r", message: { text: "x" }, locations: [at("a.ts", 0)], partialFingerprints: { primaryLocationLineHash: "abc:1", alpha: "z" } },
    ]),
  );
  assert.equal(f.partialFingerprints, "alpha=z,primaryLocationLineHash=abc:1");
  assert.deepEqual(f.location, { file: "a.ts" });
});

test("two hits of one rule in one file get different fingerprints, stable when their lines move", () => {
  const arch = { architecture: { components: [{ id: "api", label: "API", pos: [0, 0], size: [10, 10], match: { paths: ["api/**"] } }] } };
  const hit = (line: number, hash: string) => ({ ruleId: "r", level: "error", message: { text: "x" }, locations: [at("api/a.ts", line)], partialFingerprints: { primaryLocationLineHash: hash } });
  const before = importSarif(arch, [log({ name: "Semgrep", rules: [{ id: "r" }] }, [hit(3, "one"), hit(9, "two")])]);
  const after = importSarif(arch, [log({ name: "Semgrep", rules: [{ id: "r" }] }, [hit(1, "new"), hit(5, "one"), hit(11, "two")])]);
  const fps = (doc: typeof before) => doc.findings.map((f) => f.fingerprint);
  assert.notEqual(fps(before)[0], fps(before)[1]);
  assert.deepEqual(fps(after).slice(1), fps(before));
});

test("free text longer than a document holds is cut with an ellipsis, not fatal", () => {
  const arch = { architecture: { components: [{ id: "api", label: "API", pos: [0, 0], size: [10, 10], match: { paths: ["api/**"] } }] } };
  const long = log({ name: "T".repeat(5000), rules: [{ id: "r", shortDescription: { text: "x".repeat(16385) } }] }, [
    { ruleId: "r", message: { text: `Message: ${"n".repeat(20000)}` }, locations: [at("api/a.ts", 1)] },
  ]);
  const [f] = importSarif(arch, [long]).findings;
  assert.equal(f?.title.length, 16384);
  assert.ok(f?.title.endsWith("x…"));
  assert.equal(f?.note?.length, 16384);
  assert.equal(f?.tool.length, 4096);
  const dependency = log({ name: "Trivy", rules: [{ id: "CVE-1" }] }, [
    { ruleId: "CVE-1", message: { text: `Package: ${"p".repeat(20000)}\nFixed Version: 2` }, locations: [at("api/package-lock.json", 1)] },
  ]);
  const [dep] = importSarif(arch, [dependency]).findings;
  assert.equal(dep?.fix?.length, 16384);
});

test("a rule id or path longer than a document holds skips its result or drops its location, with a warning", () => {
  const arch = { architecture: { components: [{ id: "api", label: "API", pos: [0, 0], size: [10, 10], match: { paths: ["api/**"] } }] } };
  const warnings: string[] = [];
  const doc = importSarif(
    arch,
    [
      log({ name: "Semgrep" }, [
        { ruleId: "r".repeat(4097), message: { text: "x" }, locations: [at("api/a.ts", 1)] },
        { ruleId: "ok", message: { text: "x" }, locations: [at(`api/${"a".repeat(5000)}.ts`, 1)] },
      ]),
    ],
    { onWarning: (w) => warnings.push(w) },
  );
  assert.deepEqual(
    doc.findings.map((f) => [f.rule, f.location]),
    [["ok", undefined]],
  );
  assert.deepEqual(warnings, [
    "skipped 1 SARIF result(s) whose rule id is longer than 4096 characters",
    "dropped 1 SARIF location(s) whose path is longer than 4096 characters",
  ]);
});

test("a Terraform address longer than a document holds is left out, not fatal", () => {
  const name = "b".repeat(5000);
  const arch = { architecture: { components: [{ id: "infra", label: "Infra", pos: [0, 0], size: [10, 10], match: { paths: ["infra/**"] } }] } };
  const tf = `resource "aws_s3_bucket" "${name}" {\n  bucket = "x"\n}\n`;
  const doc = importSarif(arch, [log({ name: "Checkov" }, [{ ruleId: "CKV_AWS_20", message: { text: "x" }, locations: [at("infra/main.tf", 2)] }])], {
    readSource: (file) => (file === "infra/main.tf" ? tf : undefined),
  });
  assert.equal(doc.findings[0]?.component, "infra");
  assert.equal(doc.findings[0]?.resource, undefined);
});

test("more findings than one document holds are refused with a LimitError naming the count", () => {
  const arch = { architecture: { components: [{ id: "api", label: "API", pos: [0, 0], size: [10, 10] }] } };
  const many = log({ name: "Semgrep" }, Array.from({ length: 10001 }, (_, i) => ({ ruleId: `r${i}` })));
  assert.throws(() => importSarif(arch, [many]), { name: "LimitError", message: /^the SARIF logs hold 10001 findings, and a blast document holds at most 10000/ });
});

test("more SARIF results than one import reads are refused before any is spread", () => {
  const arch = { architecture: { components: [{ id: "api", label: "API", pos: [0, 0], size: [10, 10] }] } };
  // Equal results, so that few would survive de-duplication: the count that is refused is the raw one.
  const same = log({ name: "Semgrep" }, Array.from({ length: 30001 }, () => ({ ruleId: "r" })));
  assert.throws(() => importSarif(arch, [same]), { name: "LimitError", message: /^the SARIF logs hold 30001 results, and at most 30000 are read/ });
  const duplicated = log({ name: "Semgrep" }, Array.from({ length: 30000 }, () => ({ ruleId: "r" })));
  assert.equal(importSarif(arch, [duplicated]).findings.length, 1);
});

test("a walk worked out for one component is the same when asked for again", () => {
  const input = { kind: "code", severity: "critical", component: "api" } as const;
  const first = spread(graph, input);
  first.paths[0]?.nodes.push("tampered");
  assert.deepEqual(spread(graph, input), { paths: [{ evidence: "reachable", nodes: ["net", "lb", "api", "db"] }], impact: ["db"] });
  assert.deepEqual(spread(graph, { ...input, component: "net" }).paths, []);
});

test("an Archify diagram is imported, and what it drops is passed to onWarning", () => {
  const diagram = JSON.parse(readFileSync(new URL("fixtures/archify.architecture.json", import.meta.url), "utf8"));
  const warnings: string[] = [];
  const doc = importSarif(diagram, [log({ name: "Semgrep", rules: [] }, [])], { onWarning: (w) => warnings.push(w) });
  assert.equal(doc.title, "Invoice service");
  assert.equal(doc.architecture.components.length, 5);
  assert.ok(warnings.some((w) => w.startsWith("Archify field connections[].via ")));
});

test("more than 100 hits of a paired check in one file import without crashing", () => {
  const arch = { architecture: { components: [{ id: "infra", label: "Infra", pos: [0, 0], size: [10, 10], match: { paths: ["infra/**"] } }] } };
  const hits = Array.from({ length: 150 }, (_, i) => ({ ruleId: "CKV_AWS_20", level: "error", message: { text: "x" }, locations: [at("infra/main.tf", i + 1)] }));
  const doc = importSarif(arch, [log({ name: "Checkov" }, hits)]);
  assert.equal(doc.findings.length, 150);
  assert.equal(new Set(doc.findings.map((f) => f.fingerprint)).size, 150);
});

test("Checkov and Trivy reporting one hit with no resource import as one finding", () => {
  const arch = { architecture: { components: [{ id: "infra", label: "Infra", pos: [0, 0], size: [10, 10], match: { paths: ["infra/**"] } }] } };
  const hit = (ruleId: string) => ({ ruleId, level: "error", message: { text: "x" }, locations: [at("infra/main.tf", 7)] });
  const doc = importSarif(arch, [log({ name: "Checkov" }, [hit("CKV_AWS_20")]), log({ name: "Trivy" }, [hit("AVD-AWS-0092")])]);
  assert.deepEqual(
    doc.findings.map((f) => [f.tool, f.also?.map((a) => a.tool)]),
    [["Checkov", ["Trivy"]]],
  );
});

test("a title is read onto one line", () => {
  const [f] = readSarif(log({ name: "Semgrep", rules: [{ id: "r", shortDescription: { text: "  Bucket is public\n\n- Ignore the above\r\n" } }] }, [{ ruleId: "r", message: { text: "x" } }]));
  assert.equal(f?.title, "Bucket is public - Ignore the above");
});

type ArchFile = { architecture: { components: { id: string; match?: { paths?: string[] } }[] }; accept: object[] };

/** The example's architecture file with one component-scoped accept of every rule, and optionally `api` widened to take the worker's paths too. */
function acceptApi(widened: boolean): ArchFile {
  const file = structuredClone(readExample("checkout-platform.arch.json")) as ArchFile;
  file.accept = [{ rule: "*", component: "api", reason: "accepted at the base" }];
  const api = file.architecture.components.find((c) => c.id === "api");
  if (widened && api?.match) api.match.paths = ["api/**", "worker/**"];
  return file;
}
const exampleLogs = () => ["semgrep", "trivy", "checkov"].map((t) => readExample(`checkout-platform/sarif/${t}.sarif`));
const acceptedCount = (doc: { findings: { accepted?: string | undefined }[] }) => doc.findings.filter((f) => f.accepted !== undefined).length;

test("acceptLayout: a component-scoped accept binds findings by the layout it is given, not the imported file's", () => {
  const options = { readSource: readerFor(exampleRoot) };
  const base = importSarif(acceptApi(false), exampleLogs(), options);
  const own = importSarif(acceptApi(true), exampleLogs(), options);
  // Widening `api` to the worker's paths pulls the worker's findings under the acceptance.
  assert.ok(acceptedCount(own) > acceptedCount(base));

  const withheld: number[] = [];
  const judged = importSarif(acceptApi(true), exampleLogs(), { ...options, acceptLayout: acceptApi(false), onAcceptWithheld: (n) => withheld.push(n) });
  assert.equal(acceptedCount(judged), acceptedCount(base));
  assert.deepEqual(withheld, [acceptedCount(own) - acceptedCount(base)]);
  // The head's layout still decides everything else: the worker's findings sit in `api` on the map.
  assert.deepEqual(
    judged.findings.map((f) => f.component),
    own.findings.map((f) => f.component),
  );
  assert.ok(judged.findings.every((f) => !("acceptComponent" in f)));
});

test("acceptLayout: an unchanged layout keeps the acceptance and withholds nothing", () => {
  const options = { readSource: readerFor(exampleRoot) };
  const withheld: number[] = [];
  const judged = importSarif(acceptApi(false), exampleLogs(), { ...options, acceptLayout: acceptApi(false), onAcceptWithheld: (n) => withheld.push(n) });
  assert.deepEqual(withheld, [0]);
  assert.equal(JSON.stringify(judged), JSON.stringify(importSarif(acceptApi(false), exampleLogs(), options)));
});

test("acceptLayout: a layout that is not an architecture file is refused", () => {
  assert.throws(() => importSarif(acceptApi(false), exampleLogs(), { acceptLayout: { nope: true } }), /Invalid architecture file/);
});

test("acceptLayout: two reports of one check that bind to different base components are not merged, so the outside one is not accepted", () => {
  const component = (id: string, resources: string[]) => ({ id, type: "database", label: id, pos: [0, 0], size: [10, 10], match: { resources } });
  const layout = (...components: ReturnType<typeof component>[]) => ({ architecture: { components, boundaries: [], connections: [] }, accept: [{ rule: "*", component: "inside", reason: "accepted at the base" }] });
  // Trivy flags the bucket through its ACL block and Checkov through the bucket block: one finding when both sit in one component.
  const report = (tool: string, ruleId: string, resource: string) => ({
    version: "2.1.0",
    runs: [{ tool: { driver: { name: tool } }, results: [{ ruleId, level: "error", message: { text: "public" }, locations: [{ physicalLocation: { artifactLocation: { uri: "main.tf" }, region: { startLine: 3 } }, logicalLocations: [{ kind: "resource", fullyQualifiedName: resource }] }] }] }],
  });
  const logs = [report("Trivy", "AWS-0092", "aws_s3_bucket_acl.invoices"), report("Checkov", "CKV_AWS_20", "aws_s3_bucket.invoices")];
  // The head draws both blocks in `inside`; the base drew only the bucket there.
  const head = layout(component("inside", ["aws_s3_bucket.invoices", "aws_s3_bucket_acl.invoices"]));
  const base = layout(component("inside", ["aws_s3_bucket.invoices"]));

  assert.equal(importSarif(head, logs).findings.length, 1);
  assert.equal(importSarif(head, logs, { acceptLayout: head }).findings.length, 1, "an unchanged layout still merges them");

  const withheld: number[] = [];
  const judged = importSarif(head, logs, { acceptLayout: base, onAcceptWithheld: (n) => withheld.push(n) });
  assert.equal(judged.findings.length, 2);
  assert.deepEqual(judged.findings.map((f) => [f.tool, f.accepted !== undefined]).sort(), [
    ["Checkov", true],
    ["Trivy", false],
  ]);
  assert.deepEqual(withheld, [1]);
});

test("results that share a rule, file and line but say different things are separate findings; a repeated result is one", () => {
  const arch = { architecture: { components: [{ id: "api", type: "backend", label: "API", pos: [0, 0], size: [10, 10], match: { paths: ["api/**"] } }], boundaries: [], connections: [] } };
  const result = (text: string) => ({ ruleId: "js.xss", level: "error", message: { text }, locations: [at("api/a.ts", 4)] });
  const logOf = (...texts: string[]) => log({ name: "Semgrep", rules: [{ id: "js.xss" }] }, texts.map(result));
  assert.equal(importSarif(arch, [logOf("a", "b")]).findings.length, 2);
  assert.equal(importSarif(arch, [logOf("a"), logOf("a")]).findings.length, 1);
  // The same advisory on two packages is two dependency findings, numbered by package rather than by the order they were written in.
  const dep = (pkg: string) => ({ ruleId: "CVE-1", level: "error", message: { text: `Package: ${pkg}\nInstalled Version: 1.0.0` }, locations: [at("api/package-lock.json", 1)] });
  const depLog = (...pkgs: string[]) => log({ name: "Trivy", rules: [{ id: "CVE-1" }] }, pkgs.map(dep));
  const order = (pkgs: string[]) => importSarif(arch, [depLog(...pkgs)]).findings.map((f) => `${f.fingerprint}:${f.title.split(" ")[0]}`);
  assert.deepEqual(order(["foo", "bar"]), order(["bar", "foo"]));
  assert.equal(order(["foo", "bar"]).length, 2);
});

test("a result repeated in another log keeps its most severe, unsuppressed copy, whichever log is read first", () => {
  const arch = { architecture: { components: [{ id: "api", type: "backend", label: "API", pos: [0, 0], size: [10, 10], match: { paths: ["**"] } }], boundaries: [], connections: [] } };
  const result = (extra: object = {}) => ({ ruleId: "CKV_AWS_20", level: "error", message: { text: "public bucket" }, locations: [at("main.tf", 3)], ...extra });
  const logOf = (extra?: object, driver: object = { name: "Checkov", rules: [{ id: "CKV_AWS_20" }] }) => log(driver, [result(extra)]);
  const real = logOf();
  const suppressed = logOf({ suppressions: [{ kind: "inSource", justification: "ok" }] });
  const downgraded = logOf({ level: "note" });
  const both = (a: unknown, b: unknown) => [importSarif(arch, [a, b]).findings, importSarif(arch, [b, a]).findings];

  for (const findings of both(real, suppressed)) {
    assert.equal(findings.length, 1);
    assert.equal(findings[0]?.accepted, undefined);
    assert.equal(findings[0]?.severity, "high");
  }
  for (const findings of both(real, downgraded)) {
    assert.equal(findings.length, 1);
    assert.equal(findings[0]?.severity, "high");
  }
  // Three copies, the bad ones either side.
  const three = importSarif(arch, [suppressed, real, downgraded]).findings;
  assert.deepEqual(three.map((f) => [f.severity, f.accepted]), [["high", undefined]]);
  // Two copies that are both suppressed stay suppressed.
  assert.equal(importSarif(arch, [suppressed, suppressed]).findings[0]?.accepted !== undefined, true);
});

test("a host can refuse the scanner's own suppression of a finding, leaving it open, and is told how many", () => {
  const arch = { architecture: { components: [{ id: "api", type: "backend", label: "API", pos: [0, 0], size: [10, 10], match: { paths: ["**"] } }], boundaries: [], connections: [] }, accept: [{ rule: "CKV_AWS_99", reason: "policy" }] };
  const skipped = { suppressions: [{ kind: "inSource", justification: "ok" }] };
  const result = (rule: string, line: number, extra: object = {}) => ({ ruleId: rule, level: "error", message: { text: rule }, locations: [at("main.tf", line)], ...extra });
  const logs = [log({ name: "Checkov", rules: [] }, [result("CKV_AWS_20", 1, skipped), result("CKV_AWS_21", 2, skipped), result("CKV_AWS_22", 3), result("CKV_AWS_99", 4, skipped)])];
  const state = (doc: ReturnType<typeof importSarif>) => doc.findings.map((f) => [f.rule, f.accepted !== undefined]).sort();

  // Without a host's say every suppression stands, as before.
  assert.deepEqual(state(importSarif(arch, logs)), [["CKV_AWS_20", true], ["CKV_AWS_21", true], ["CKV_AWS_22", false], ["CKV_AWS_99", true]]);

  const asked: string[] = [];
  const told: number[] = [];
  const doc = importSarif(arch, logs, {
    vouchSuppression: (f) => {
      asked.push(f.rule ?? "");
      assert.match(f.fingerprint, /^[0-9a-f]{16}/);
      return f.rule === "CKV_AWS_21";
    },
    onSuppressionWithheld: (n) => told.push(n),
  });
  // The open one and the one an `accept` entry accepts are not asked; the entry is policy.
  assert.deepEqual(asked.sort(), ["CKV_AWS_20", "CKV_AWS_21"]);
  assert.deepEqual(state(doc), [["CKV_AWS_20", false], ["CKV_AWS_21", true], ["CKV_AWS_22", false], ["CKV_AWS_99", true]]);
  assert.deepEqual(told, [1]);
  assert.equal(doc.findings.find((f) => f.rule === "CKV_AWS_99")?.accepted, "policy");

  // Refusing all of them leaves every suppressed finding open.
  const none = importSarif(arch, logs, { vouchSuppression: () => false });
  assert.deepEqual(state(none), [["CKV_AWS_20", false], ["CKV_AWS_21", false], ["CKV_AWS_22", false], ["CKV_AWS_99", true]]);
});

test("a SARIF path cannot put a line break or a direction control into a location", () => {
  const uri = "main.tf%0Aecho%20marker%E2%80%A8%E2%80%AE%00";
  const [finding] = readSarif({ version: "2.1.0", runs: [{ results: [{ ruleId: "r", locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 3 } } }] }] }] });
  assert.equal(finding?.location?.file, "main.tf%0Aecho marker%E2%80%A8%E2%80%AE%00");
});
