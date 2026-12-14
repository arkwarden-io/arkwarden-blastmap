// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { normalizeUri, readSarif } from "@arkwarden/blastmap-engine/sarif";

const run = (results: unknown[], extra: Record<string, unknown> = {}) => ({ runs: [{ tool: { driver: { name: "Scanner" } }, results, ...extra }] });

describe("SARIF levels and scores from hostile logs", () => {
  it("a level named like an Object.prototype member reads as an unknown level", () => {
    const findings = readSarif(run(["constructor", "toString", "__proto__", "hasOwnProperty"].map((level) => ({ ruleId: "r", level, message: { text: "x" } }))));
    assert.deepEqual(
      findings.map((f) => f.severity),
      ["medium", "medium", "medium", "medium"],
    );
  });

  it("an empty or blank security-severity falls back to the next source, then the level", () => {
    const [empty, blank, ruleScore] = readSarif({
      runs: [
        {
          tool: { driver: { name: "Scanner", rules: [{ id: "scored", properties: { "security-severity": "9.1" } }] } },
          results: [
            { ruleId: "r", level: "error", properties: { "security-severity": "" }, message: { text: "x" } },
            { ruleId: "r", level: "note", properties: { "security-severity": "  " }, message: { text: "x" } },
            { ruleId: "scored", level: "note", properties: { "security-severity": "" }, message: { text: "x" } },
          ],
        },
      ],
    });
    assert.equal(empty?.severity, "high");
    assert.equal(blank?.severity, "low");
    assert.equal(ruleScore?.severity, "critical");
  });

  it("a uriBaseId named like an Object.prototype member resolves to no base", () => {
    const [f] = readSarif(
      run([{ ruleId: "r", message: { text: "x" }, locations: [{ physicalLocation: { artifactLocation: { uri: "src/a.ts", uriBaseId: "constructor" } } }] }], {
        originalUriBaseIds: { ROOT: { uri: "file:///scan/" } },
      }),
    );
    assert.deepEqual(f?.location, { file: "src/a.ts" });
  });
});

describe("normalizeUri", () => {
  it("strips a base with or without its trailing slash, on a folder boundary only", () => {
    assert.equal(normalizeUri("file:///src/app/x.ts", "file:///src/app"), "x.ts");
    assert.equal(normalizeUri("file:///src/app/x.ts", "file:///src/app/"), "x.ts");
    assert.equal(normalizeUri("/scan/terraform/main.tf", "/scan"), "terraform/main.tf");
    assert.equal(normalizeUri("file:///src/apps/x.ts", "file:///src/app"), undefined);
  });

  it("matches a Windows path against a file: base whatever the slashes and the drive letter's case", () => {
    assert.equal(normalizeUri("C:\\src\\api\\x.ts", "file:///C:/src/"), "api/x.ts");
    assert.equal(normalizeUri("file:///c:/src/api/x.ts", "C:\\src"), "api/x.ts");
    assert.equal(normalizeUri("file:///D:/repo/terraform/main.tf", "file:///D:/repo/"), "terraform/main.tf");
  });

  it("keeps a relative URI as it is, a base notwithstanding", () => {
    assert.equal(normalizeUri("api/x.ts", "file:///home/runner/work/repo/"), "api/x.ts");
    assert.equal(normalizeUri("./././api/x.ts"), "api/x.ts");
  });

  it("drops an absolute path no base accounts for, so the scanning machine's folders stay out of the document", () => {
    assert.equal(normalizeUri("file:///home/runner/work/shop/shop/api/x.ts"), undefined);
    assert.equal(normalizeUri("/home/alice/shop/api/x.ts"), undefined);
    assert.equal(normalizeUri("C:\\Users\\alice\\shop\\x.ts"), undefined);
    assert.equal(normalizeUri("file:///home/runner/x.ts", "file:///scan/"), undefined);

    const [f] = readSarif(
      run([
        {
          ruleId: "r",
          message: { text: "x" },
          locations: [{ physicalLocation: { artifactLocation: { uri: "file:///home/runner/work/shop/api/x.ts" }, region: { startLine: 3 } } }],
          codeFlows: [{ threadFlows: [{ locations: [{ location: { physicalLocation: { artifactLocation: { uri: "/home/runner/work/shop/web/y.ts" } } } }] }] }],
        },
      ]),
    );
    assert.equal(f?.location, null);
    assert.deepEqual(f?.flow, []);
    assert.doesNotMatch(JSON.stringify(f), /runner/);
  });
  it("refuses a base that is a filesystem root, so the runner's folders stay out of the path", () => {
    assert.equal(normalizeUri("/home/runner/x.ts", "/"), undefined);
    assert.equal(normalizeUri("/home/runner/x.ts", "file:"), undefined);
    assert.equal(normalizeUri("file:///home/runner/x.ts", "file:///"), undefined);
    assert.equal(normalizeUri("C:\\Users\\me\\x.ts", "file:///C:/"), undefined);
    assert.equal(normalizeUri("/scan/x.ts", "/scan/./"), "x.ts");
  });

  it("drops a path that climbs above where it starts", () => {
    assert.equal(normalizeUri("../../etc/passwd"), undefined);
    assert.equal(normalizeUri("a/../../x"), undefined);
    assert.equal(normalizeUri("/scan/../etc/passwd", "/scan"), undefined);
    const [f] = readSarif(run([{ ruleId: "r", message: { text: "x" }, locations: [{ physicalLocation: { artifactLocation: { uri: "../../etc/passwd" } } }] }]));
    assert.equal(f?.location, null);
  });

  it("collapses ./ and a/../ segments inside a path", () => {
    assert.equal(normalizeUri("./a/./b.ts"), "a/b.ts");
    assert.equal(normalizeUri("api/src/../lib/x.ts"), "api/lib/x.ts");
    assert.equal(normalizeUri("api//x.ts"), "api/x.ts");
    assert.equal(normalizeUri("/scan/api/../web/x.ts", "/scan"), "web/x.ts");
  });

  it("leaves out passes, checks that do not apply and results absent from the baseline, and says how many", () => {
    const warnings: string[] = [];
    const base = { message: { text: "x" }, locations: [{ physicalLocation: { artifactLocation: { uri: "main.tf" }, region: { startLine: 3 } } }] };
    const found = readSarif(
      run([
        { ...base, ruleId: "open" },
        { ...base, ruleId: "kept", kind: "fail", baselineState: "unchanged" },
        { ...base, ruleId: "new", baselineState: "new" },
        { ...base, ruleId: "gone", kind: "pass", level: "none", baselineState: "absent" },
        { ...base, ruleId: "absent-only", baselineState: "absent" },
        { ...base, ruleId: "pass-only", kind: "pass" },
        { ...base, ruleId: "n/a", kind: "notApplicable" },
      ]),
      (w) => warnings.push(w),
    );
    assert.deepEqual(
      found.map((f) => f.rule),
      ["open", "kept", "new"],
    );
    assert.deepEqual(warnings, ["left out 4 SARIF result(s) that are not open findings (a pass, not applicable, or absent from the baseline run)"]);
  });
});
