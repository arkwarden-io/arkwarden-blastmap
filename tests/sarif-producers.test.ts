// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { test } from "node:test";

import { importSarif } from "@arkwarden/blastmap-engine/import";

/** BLM-29: one log in the shape of each producer, and the SARIF features that change what counts. */

const arch = {
  schema: "blast.architecture/v2",
  title: "producers",
  architecture: {
    components: [
      { id: "net", label: "Internet", type: "external", entry: true, pos: [0, 0], size: [100, 50] },
      { id: "app", label: "App", type: "backend", pos: [200, 0], size: [100, 50], match: { paths: ["src/**", "my docs/**", "infra/**"] } },
      { id: "db", label: "DB", type: "database", asset: true, pos: [400, 0], size: [100, 50] },
    ],
    boundaries: [],
    connections: [
      { from: "net", to: "app" },
      { from: "app", to: "db" },
    ],
  },
};
const at = (uri: string, line: number, extra: object = {}) => ({ physicalLocation: { artifactLocation: { uri, ...extra }, region: { startLine: line } } });
const res = (ruleId: string, uri: string, line: number, extra: object = {}) => ({ ruleId, level: "error", message: { text: `${ruleId} at ${uri}` }, locations: [at(uri, line)], ...extra });
const log = (name: string, results: object[], run: object = {}) => ({ version: "2.1.0", runs: [{ tool: { driver: { name, rules: [] } }, results, ...run }] });
const open = (doc: ReturnType<typeof importSarif>) => doc.findings.filter((f) => !f.accepted);

const producers: [string, object][] = [
  ["Semgrep OSS", log("Semgrep OSS", [res("js.xss", "src/a.ts", 3), res("js.sqli", "src/b.ts", 9), res("js.sqli", "src/b.ts", 9)])],
  ["Trivy", log("Trivy", [res("AWS-0107", "infra/main.tf", 12), res("CVE-2024-1111", "package-lock.json", 1)])],
  ["Checkov", log("Checkov", [res("CKV_AWS_24", "infra/main.tf", 12), res("CKV_AWS_18", "infra/main.tf", 30)])],
  ["CodeQL", log("CodeQL", [res("js/sql-injection", "src/c.ts", 4, { partialFingerprints: { primaryLocationLineHash: "abc:1" } })])],
];

for (const [tool, input] of producers) {
  test(`BLM-29: ${tool} gives one finding per distinct result, named for the tool`, () => {
    const doc = importSarif(arch, [input]);
    const results = (input as { runs: { results: object[] }[] }).runs[0]?.results ?? [];
    const distinct = new Set(results.map((r) => JSON.stringify(r))).size;
    assert.equal(doc.findings.length, distinct);
    assert.ok(doc.findings.every((f) => f.tool.startsWith(tool.split(" ")[0] ?? tool)), tool);
  });
}

test("BLM-29: MegaLinter's aggregated log (one run per linter) counts every run's results", () => {
  const aggregated = {
    version: "2.1.0",
    runs: [
      { tool: { driver: { name: "Semgrep", rules: [] } }, results: [res("a", "src/a.ts", 1)] },
      { tool: { driver: { name: "Checkov", rules: [] } }, results: [res("b", "infra/main.tf", 2), res("c", "infra/main.tf", 5)] },
      { tool: { driver: { name: "Trivy", rules: [] } }, results: [] },
    ],
  };
  const doc = importSarif(arch, [aggregated]);
  assert.equal(doc.findings.length, 3);
  assert.deepEqual([...new Set(doc.findings.map((f) => f.tool))].sort(), ["Checkov", "Semgrep"]);
});

test("BLM-29: a suppressed result is accepted with its justification, an underReview or rejected one stays open", () => {
  const doc = importSarif(arch, [
    log("Semgrep OSS", [
      res("ok", "src/a.ts", 1, { suppressions: [{ kind: "inSource", justification: "reviewed by security" }] }),
      res("review", "src/a.ts", 2, { suppressions: [{ kind: "external", status: "underReview", justification: "not yet" }] }),
      res("rejected", "src/a.ts", 3, { suppressions: [{ kind: "external", status: "rejected" }] }),
      res("plain", "src/a.ts", 4),
    ]),
  ]);
  assert.equal(doc.findings.length, 4);
  assert.deepEqual(doc.findings.filter((f) => f.accepted).map((f) => f.rule), ["ok"]);
  assert.match(doc.findings.find((f) => f.rule === "ok")?.accepted ?? "", /reviewed by security/);
  assert.equal(open(doc).length, 3);
});

test("BLM-29: baselineState absent is not an open finding; new, updated and unchanged are", () => {
  const doc = importSarif(arch, [
    log("Semgrep OSS", [
      res("gone", "src/a.ts", 1, { baselineState: "absent" }),
      res("n", "src/a.ts", 2, { baselineState: "new" }),
      res("u", "src/a.ts", 3, { baselineState: "updated" }),
      res("same", "src/a.ts", 4, { baselineState: "unchanged" }),
    ]),
  ]);
  assert.deepEqual(doc.findings.map((f) => f.rule).sort(), ["n", "same", "u"]);
});

test("BLM-29: a percent-encoded or raw space and Unicode in a path binds the same way, with or without a uriBaseId", () => {
  const doc = importSarif(arch, [
    {
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "CodeQL", rules: [] } },
          originalUriBaseIds: { "%SRCROOT%": { uri: "file:///work/repo/" } },
          results: [
            { ...res("encoded", "my%20docs/%C3%BCn%C3%AF.ts", 1) },
            { ruleId: "based", level: "error", message: { text: "x" }, locations: [at("src/d.ts", 2, { uriBaseId: "%SRCROOT%" })] },
            { ...res("raw", "my docs/ünï.ts", 3) },
          ],
        },
      ],
    },
  ]);
  const by = Object.fromEntries(doc.findings.map((f) => [f.rule, f]));
  assert.equal(by.encoded?.component, "app");
  assert.equal(by.raw?.component, "app");
  assert.equal(by.based?.component, "app");
  assert.equal(by.encoded?.location?.file, "my docs/ünï.ts");
  assert.equal(by.raw?.location?.file, "my docs/ünï.ts");
  assert.equal(by.based?.location?.file, "src/d.ts");
});

test("BLM-29: fingerprints are stable when the same findings move down the file", () => {
  const before = importSarif(arch, [log("Semgrep OSS", [res("js.xss", "src/a.ts", 3), res("js.sqli", "src/b.ts", 9)])]);
  const after = importSarif(arch, [log("Semgrep OSS", [res("js.xss", "src/a.ts", 13), res("js.sqli", "src/b.ts", 40)])]);
  const keys = (d: typeof before) => d.findings.map((f) => f.fingerprint).sort();
  assert.deepEqual(keys(after), keys(before));
});
