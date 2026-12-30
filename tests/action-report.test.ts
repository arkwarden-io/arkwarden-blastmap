// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { diffDocuments } from "@arkwarden/blastmap-engine/diff";
import type { BlastDocument, Finding } from "@arkwarden/blastmap-engine/format";

import { stickyMarker } from "../action/src/comment.ts";
import { countFindings, evaluateFailOn, failOnLine, md, renderComment, renderSummary } from "../action/src/report.ts";
import { md as engineMd } from "@arkwarden/blastmap-engine/text";
import { readExample } from "./helpers.ts";

const head = readExample("checkout-platform.blast.json") as BlastDocument;
const diff = diffDocuments(readExample("checkout-platform.base.blast.json"), head, { baseLabel: "main", headLabel: "#1" });
const compared = { compared: true, detail: "Compared with main." };
const alone = { compared: false, detail: "No base." };

const HOSTILE = "x | y\n## <img src=x onerror=alert(1)> [click](https://evil.example) ![i](https://evil.example/i.png) @admin `code` <!-- blastmap-action:sticky:000000000000 -->";

function hostileDocument(): BlastDocument {
  const finding: Finding = {
    id: "f1",
    fingerprint: "0123456789abcdef",
    severity: "high",
    tool: "Semgrep",
    rule: "rule|<b>",
    title: HOSTILE,
    component: "api",
    location: { file: "src/a|b\n<script>.ts", line: 3 },
    paths: [],
    impact: [],
    change: "new",
  };
  return {
    schema: "blast.document/v2",
    architecture: { components: [{ id: "api", label: "API @team | [x](y)", pos: [0, 0], size: [1, 1] }], boundaries: [], connections: [] },
    findings: [finding],
    compare: { base: "main", head: "#1", new: 1, fixed: 0, unchanged: 0 },
  };
}

describe("the Action's markdown escaping", () => {
  it("leaves nothing that opens HTML, a link, a mention or a table cell", () => {
    const out = md(HOSTILE, 1000);
    assert.doesNotMatch(out, /[<>|@\n]/);
    assert.doesNotMatch(out, /(?<!\\)[[\]()`!]/);
    assert.ok(out.includes("&#60;img"));
    assert.ok(out.includes("&#64;&#8203;admin"));
    // A zero-width space follows every "@": GitHub reads the entity back before it looks for mentions.
    assert.equal(md("@a @org/team"), "&#64;&#8203;a &#64;&#8203;org/team");
  });

  it("cuts long text", () => {
    assert.equal(md("a".repeat(500), 10), `${"a".repeat(9)}…`);
  });

  it("keeps a hostile finding inside its table row in the comment and the summary", () => {
    const doc = hostileDocument();
    const counts = countFindings(doc);
    const marker = stickyMarker("examples/a.arch.json");
    for (const text of [renderComment(doc, counts, compared, "full", true, marker), renderSummary(doc, counts, compared, true)]) {
      const rows = text.split("\n").filter((line) => line.startsWith("| high") && line.includes("Semgrep"));
      assert.equal(rows.length, 1);
      // Six cell borders: five cells, and no pipe from the finding itself.
      assert.equal(rows[0]!.split("|").length - 1, 6);
      assert.doesNotMatch(text, /<img|<script|<b>|\]\(https/);
      assert.doesNotMatch(text, /(^|[^;])@(admin|team)/);
      // The pasted marker is escaped, so only the real one can be found.
      assert.equal(text.split("<!-- blastmap-action:sticky:").length - 1, text.startsWith(marker) ? 1 : 0);
    }
  });
});

describe("the Action's counts and fail-on", () => {
  it("counts the comparison without accepted risks", () => {
    const counts = countFindings(diff);
    assert.equal(counts.compared, true);
    assert.equal(counts.new, 6);
    assert.equal(counts.fixed, 1);
    assert.equal(counts.unchanged, 46);
    assert.equal(counts.accepted, 3);
    assert.equal(counts.findings, 52);
    assert.equal(counts.newBySeverity.high, 1);
    assert.equal(counts.newBySeverity.critical, 0);
  });

  it("fails on a new finding at or above the threshold only", () => {
    const counts = countFindings(diff);
    assert.deepEqual(evaluateFailOn(counts, "new-high"), { evaluated: true, count: 1, failed: true });
    assert.deepEqual(evaluateFailOn(counts, "new-critical"), { evaluated: true, count: 0, failed: false });
    assert.deepEqual(evaluateFailOn(counts, "none"), { evaluated: false, count: 0, failed: false });
  });

  it("without a base, on-missing-base decides: warn does not evaluate, fail fails, treat-all-as-new counts every open finding", () => {
    const counts = countFindings(head);
    assert.deepEqual(evaluateFailOn(counts, "new-high"), { evaluated: false, count: 0, failed: false, missingBase: true });
    assert.deepEqual(evaluateFailOn(counts, "new-high", "warn"), { evaluated: false, count: 0, failed: false, missingBase: true });
    assert.deepEqual(evaluateFailOn(counts, "new-high", "fail"), { evaluated: false, count: 0, failed: true, missingBase: true });
    const all = evaluateFailOn(counts, "new-high", "treat-all-as-new");
    assert.deepEqual(all, { evaluated: true, count: counts.open.critical + counts.open.high, failed: counts.open.critical + counts.open.high > 0, missingBase: true });
    assert.ok(all.count > 0);
    assert.equal(evaluateFailOn(counts, "new-critical", "treat-all-as-new").count, counts.open.critical);
    assert.deepEqual(evaluateFailOn(counts, "none", "fail"), { evaluated: false, count: 0, failed: false });
  });

  it("shows the fail-on state as one fixed line, counts only", () => {
    const counts = countFindings(head);
    const line = (onMissing: "warn" | "fail" | "treat-all-as-new") => failOnLine("new-high", onMissing, evaluateFailOn(counts, "new-high", onMissing));
    assert.match(line("warn"), /^\*\*Gate \(fail-on `new-high`\): not evaluated\.\*\* .*not a pass/);
    assert.match(line("fail"), /^\*\*Gate \(fail-on `new-high`\): fail\.\*\* .*on-missing-base: fail/);
    assert.match(line("treat-all-as-new"), /^\*\*Gate \(fail-on `new-high`\): fail\.\*\* .*every open finding counts as new/);
    assert.match(failOnLine("new-high", "fail", evaluateFailOn(countFindings(diff), "new-critical")), /: pass\./);
    assert.match(failOnLine("new-high", "fail", evaluateFailOn(countFindings(diff), "new-high")), /: fail\.\*\* This change introduces 1 finding\(s\) at or above high/);
    assert.equal(failOnLine("none", "fail", evaluateFailOn(counts, "none")), "");
  });

  it("says when the findings gate is inconclusive: a fail line for fail, a not-a-pass sentence for warn", () => {
    const verdict = evaluateFailOn(countFindings(diff), "new-critical");
    const fail = failOnLine("new-critical", "fail", verdict, "fail");
    assert.match(fail, /^\*\*Gate \(fail-on `new-critical`\): fail\.\*\* The findings gate is inconclusive.*not a pass.*on-inconclusive: fail/);
    assert.doesNotMatch(fail, /: pass\./);
    const warn = failOnLine("new-critical", "fail", verdict, "warn");
    assert.match(warn, /^\*\*Gate \(fail-on `new-critical`\): pass\.\*\* .*findings gate is inconclusive.*not a pass.*on-inconclusive: warn/);
    assert.equal(failOnLine("new-critical", "fail", verdict, "none"), failOnLine("new-critical", "fail", verdict));
    assert.equal(failOnLine("none", "fail", evaluateFailOn(countFindings(diff), "none"), "fail"), "");
  });

  it("ignores an accepted new finding", () => {
    const doc = hostileDocument();
    doc.findings[0]!.accepted = "known";
    assert.equal(evaluateFailOn(countFindings(doc), "new-high").failed, false);
  });
});

describe("the Action's comment and job summary", () => {
  const marker = stickyMarker("examples/checkout-platform.arch.json");

  it("summary mode carries counts and no finding", () => {
    const counts = countFindings(diff);
    const body = renderComment(diff, counts, compared, "summary", true, marker);
    assert.ok(body.startsWith(marker));
    assert.match(body, /6 new, 1 fixed/);
    assert.match(body, /details are in the job summary for people with access/);
    for (const f of diff.findings) {
      assert.ok(!body.includes(f.title), f.title);
      if (f.location) assert.ok(!body.includes(f.location.file), f.location.file);
    }
    assert.match(renderComment(diff, counts, compared, "summary", false, marker), /withheld because this repository is public/);
  });

  it("full mode lists the new and fixed findings, worst first", () => {
    const body = renderComment(diff, countFindings(diff), compared, "full", true, marker);
    assert.ok(body.startsWith(marker));
    assert.match(body, /### New findings/);
    assert.match(body, /### Fixed findings/);
    const rows = body.split("\n").filter((l) => /^\| (critical|high|medium|low) /.test(l));
    assert.equal(rows.length, 7);
    assert.ok(rows[0]!.startsWith("| high"));
  });

  it("a summary without details names no finding", () => {
    const text = renderSummary(diff, countFindings(diff), compared, false);
    assert.match(text, /\| \*\*total\*\* \| 52 \| 6 \| 1 \|/);
    assert.match(text, /Finding details are withheld/);
    for (const f of diff.findings) assert.ok(!text.includes(md(f.title)), f.title);
    assert.doesNotMatch(text, /###/);
  });

  it("a summary without a base lists the top findings", () => {
    const text = renderSummary(head, countFindings(head), alone, true);
    assert.match(text, /\| Severity \| Findings \|\n/);
    assert.match(text, /### Top findings/);
    assert.match(text, /…and 42 more\./);
  });

  it("shows the findings gate near the top of the comment and the summary, with no count", () => {
    const counts = countFindings(diff);
    const expected = { pass: /\*\*Findings gate \(ArkWarden Scan\): pass\.\*\* /, fail: /\*\*Findings gate \(ArkWarden Scan\): fail\.\*\* /, inconclusive: /\*\*Findings gate \(ArkWarden Scan\): inconclusive\.\*\* .*This is not a pass\./ };
    for (const gate of ["pass", "fail", "inconclusive"] as const) {
      const full = renderComment(diff, counts, compared, "full", true, marker, gate);
      const summary = renderComment(diff, counts, compared, "summary", false, marker, gate);
      const job = renderSummary(diff, counts, compared, false, gate);
      for (const text of [full, summary, job]) {
        const lines = text.split("\n");
        const at = lines.findIndex((line) => expected[gate].test(line));
        assert.ok(at > 0 && at <= 3, `the gate line is near the top:\n${text}`);
        assert.doesNotMatch(lines[at]!, /\d/);
        assert.equal(lines.filter((line) => line.includes("Findings gate")).length, 1);
      }
      // The gate only adds its line: everything else is what it was.
      const strip = (text: string) => text.replace(/\n\*\*Findings gate [^\n]*\n/, "");
      assert.equal(strip(full), renderComment(diff, counts, compared, "full", true, marker));
      assert.equal(strip(summary), renderComment(diff, counts, compared, "summary", false, marker));
      assert.equal(strip(job), renderSummary(diff, counts, compared, false));
    }
  });

  it("without a gate the comment is what it always was", () => {
    const counts = countFindings(diff);
    assert.equal(
      renderComment(diff, counts, compared, "summary", true, marker, undefined),
      `${marker}\n**ArkWarden Blastmap ran:** 6 new, 1 fixed. Finding details are in the job summary for people with access.\n`,
    );
    for (const text of [renderComment(diff, counts, compared, "full", true, marker), renderSummary(diff, counts, compared, true)]) {
      assert.doesNotMatch(text, /gate/i);
    }
  });

  it("gives each architecture file its own marker", () => {
    assert.notEqual(stickyMarker("a.arch.json"), stickyMarker("b.arch.json"));
    assert.match(stickyMarker("a.arch.json"), /^<!-- blastmap-action:sticky:[0-9a-f]{12} -->$/);
  });
});

describe("the plan section", () => {
  const marker = stickyMarker("blastmap.arch.json");
  const plan = "**What this plan changes**: 1 replaced, 0 updated, 0 created, 0 deleted.\n";
  const counts = countFindings(diff);

  it("follows the counts in the job summary and in both comment modes, and is absent without a plan", () => {
    for (const text of [renderSummary(diff, counts, compared, true, undefined, "", plan), renderComment(diff, counts, compared, "full", true, marker, undefined, "", plan), renderComment(diff, counts, compared, "summary", true, marker, undefined, "", plan)]) {
      assert.match(text, /\n### Terraform plan\n\n\*\*What this plan changes\*\*: 1 replaced/);
    }
    const full = renderComment(diff, counts, compared, "full", true, marker, undefined, "", plan);
    assert.ok(full.indexOf("### Terraform plan") < full.indexOf("### New findings"));
    for (const text of [renderSummary(diff, counts, compared, true), renderComment(diff, counts, compared, "full", true, marker), renderComment(diff, counts, compared, "summary", true, marker)]) {
      assert.doesNotMatch(text, /Terraform plan/);
    }
  });

  it("is shown beside counts-only findings on a public repository", () => {
    assert.match(renderSummary(diff, counts, compared, false, undefined, "", plan), /### Terraform plan[\s\S]*Finding details are withheld/);
  });

  it("escapes with the engine's own escaper", () => {
    assert.equal(md, engineMd);
  });
});
