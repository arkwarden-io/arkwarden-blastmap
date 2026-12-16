// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { type BlastDocument, type Finding, SEVERITIES, type Severity } from "@arkwarden/blastmap-engine/format";
import { compareText, md } from "@arkwarden/blastmap-engine/text";

import type { FailOn, Gate, OnInconclusive, OnMissingBase } from "./inputs.ts";

/**
 * The job summary and the pull-request comment, from a blast document (a comparison when
 * there was a base, the head alone when there was not).
 *
 * Every string from a document (titles, rules, paths, component labels) is written by a
 * scanner reading the pull request's code, or by the pull request itself, so it reaches the
 * markdown through `md`: no table breaks, no links or images, no HTML and no @-mentions.
 * Accepted risks are left out of every count and list, as the map hides them by default.
 */

/**
 * How the base was found, or why there was none; `detail` is plain text and gets escaped here.
 * `notes` are further plain-text lines (counts only, never a finding's text) shown beside it,
 * such as a policy change in the pull request that this run did not apply.
 */
export type BaseState = { compared: boolean; detail: string; notes?: readonly string[] };

const noteLines = (base: BaseState): string[] => (base.notes ?? []).flatMap((note) => [md(note, 600), ""]);

type BySeverity = Record<Severity, number>;

export type Counts = {
  compared: boolean;
  /** Findings the head has (new and unchanged when compared), by severity. */
  open: BySeverity;
  newBySeverity: BySeverity;
  fixedBySeverity: BySeverity;
  findings: number;
  new: number;
  fixed: number;
  unchanged: number;
  accepted: number;
};

const zero = (): BySeverity => Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as BySeverity;
const sum = (by: BySeverity) => SEVERITIES.reduce((n, s) => n + by[s], 0);

export function countFindings(doc: BlastDocument): Counts {
  const counts: Counts = {
    compared: doc.compare !== undefined,
    open: zero(),
    newBySeverity: zero(),
    fixedBySeverity: zero(),
    findings: 0,
    new: 0,
    fixed: 0,
    unchanged: 0,
    accepted: 0,
  };
  for (const f of doc.findings) {
    if (f.accepted !== undefined) {
      counts.accepted++;
      continue;
    }
    if (f.change === "fixed") {
      counts.fixedBySeverity[f.severity]++;
      continue;
    }
    counts.open[f.severity]++;
    if (f.change === "new") counts.newBySeverity[f.severity]++;
    if (f.change === "unchanged") counts.unchanged++;
  }
  counts.findings = sum(counts.open);
  counts.new = sum(counts.newBySeverity);
  counts.fixed = sum(counts.fixedBySeverity);
  return counts;
}

const THRESHOLD: Record<Exclude<FailOn, "none">, readonly Severity[]> = {
  "new-critical": ["critical"],
  "new-high": ["critical", "high"],
};

export type FailOnVerdict = {
  evaluated: boolean;
  count: number;
  failed: boolean;
  /** Set when `fail-on` was asked for and there was no base to compare with. */
  missingBase?: true;
};

/**
 * What `fail-on` decides. Without a comparison nothing is new, so what happens is
 * `onMissingBase`'s to say: `warn` leaves it not evaluated (`evaluated: false`), `fail` fails with
 * `missingBase` set, and `treat-all-as-new` counts every open finding as new.
 */
export function evaluateFailOn(counts: Counts, failOn: FailOn, onMissingBase: OnMissingBase = "warn"): FailOnVerdict {
  if (failOn === "none") return { evaluated: false, count: 0, failed: false };
  if (!counts.compared) {
    if (onMissingBase === "treat-all-as-new") {
      const count = THRESHOLD[failOn].reduce((n, s) => n + counts.open[s], 0);
      return { evaluated: true, count, failed: count > 0, missingBase: true };
    }
    return { evaluated: false, count: 0, failed: onMissingBase === "fail", missingBase: true };
  }
  const count = THRESHOLD[failOn].reduce((n, s) => n + counts.newBySeverity[s], 0);
  return { evaluated: true, count, failed: count > 0 };
}

/**
 * The `fail-on` state as one line for the comment and the job summary: fixed text, a severity and
 * counts, no finding, so it is shown on a public repository too. Empty when `fail-on` is off.
 */
export function failOnLine(failOn: FailOn, onMissingBase: OnMissingBase, verdict: FailOnVerdict, inconclusive: "none" | OnInconclusive = "none"): string {
  if (failOn === "none") return "";
  const line = failOnVerdictLine(failOn, onMissingBase, verdict);
  if (inconclusive === "none") return line;
  const why = "The findings gate is inconclusive: the scan did not cover everything, so what it saw is not the whole change and this is not a pass";
  if (inconclusive === "warn") return `${line} ${why} (\`on-inconclusive: warn\`).`;
  const also = verdict.evaluated && verdict.failed ? ` This change also introduces ${verdict.count} finding(s) at or above ${failOn === "new-critical" ? "critical" : "high"}.` : "";
  return `**Gate (fail-on \`${failOn}\`): fail.** ${why} (\`on-inconclusive: fail\`). Fix the scan, or set \`on-inconclusive\` to \`warn\`.${also}`;
}

function failOnVerdictLine(failOn: Exclude<FailOn, "none">, onMissingBase: OnMissingBase, verdict: FailOnVerdict): string {
  const head = `**Gate (fail-on \`${failOn}\`)`;
  const floor = failOn === "new-critical" ? "critical" : "high";
  if (!verdict.missingBase) {
    return verdict.failed
      ? `${head}: fail.** This change introduces ${verdict.count} finding(s) at or above ${floor}.`
      : `${head}: pass.** This change introduces no finding at or above ${floor}.`;
  }
  const mode = `\`on-missing-base: ${onMissingBase}\``;
  if (onMissingBase === "warn") return `${head}: not evaluated.** There is no base to compare with, so nothing was checked (${mode}). This is not a pass.`;
  if (onMissingBase === "fail") {
    return `${head}: fail.** There is no base to compare with, so the gate cannot tell what is new (${mode}). Run the workflow on the default branch to save a base, or set \`on-missing-base\` to \`warn\` or \`treat-all-as-new\`.`;
  }
  return `${head}: ${verdict.failed ? "fail" : "pass"}.** There is no base to compare with, so every open finding counts as new (${mode}): ${verdict.count} at or above ${floor}.`;
}

export { md };

const RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, i])) as Record<Severity, number>;

function worstFirst(findings: readonly Finding[]): Finding[] {
  return [...findings].sort((a, b) => RANK[a.severity] - RANK[b.severity] || compareText(a.title, b.title) || compareText(a.id, b.id));
}

function where(f: Finding): string {
  if (f.location) return md(f.location.line === undefined ? f.location.file : `${f.location.file}:${f.location.line}`);
  return f.resource ? md(f.resource) : "";
}

function findingTable(doc: BlastDocument, findings: readonly Finding[], limit: number): string[] {
  const labels = new Map(doc.architecture.components.map((c) => [c.id, c.label || c.id]));
  const shown = worstFirst(findings).slice(0, limit);
  const lines = ["| Severity | Finding | Rule | Where | Component |", "| --- | --- | --- | --- | --- |"];
  for (const f of shown) {
    const rule = f.rule ? `${md(f.rule, 80)} (${md(f.tool, 40)})` : md(f.tool, 40);
    const component = f.component ? md(labels.get(f.component) ?? f.component, 80) : "not on the map";
    lines.push(`| ${f.severity} | ${md(f.title)} | ${rule} | ${where(f)} | ${component} |`);
  }
  if (findings.length > shown.length) lines.push("", `…and ${findings.length - shown.length} more.`);
  return lines;
}

const listed = (doc: BlastDocument, change: "new" | "fixed" | "open") =>
  doc.findings.filter((f) => f.accepted === undefined && (change === "open" ? f.change !== "fixed" : f.change === change));

/**
 * The findings gate's verdict as one line. It holds no count and names no finding, so it is
 * shown on a public repository too; the text is fixed per verdict, never the input's own.
 */
const GATE_LINE: Record<Gate, string> = {
  pass: "**Findings gate (ArkWarden Scan): pass.** No new finding is high or critical, and no open finding maps to a required control.",
  fail: "**Findings gate (ArkWarden Scan): fail.** A new finding is high or critical, or an open finding maps to a required control.",
  inconclusive:
    "**Findings gate (ArkWarden Scan): inconclusive.** The scan could not reach a verdict (a scanner did not run, a root could not be validated or initialised, or the scan crashed). This is not a pass.",
};

/** The Terraform plan's section (`renderPlanSummary`, already escaped), as lines; none when the document has no plan. */
const planBlock = (plan: string): string[] => (plan.trim() === "" ? [] : ["### Terraform plan", "", plan.trim(), ""]);

const WITHHELD =
  "_Finding details are withheld: this repository is public, and anyone can read a public run's job summary. " +
  "Set the Action's `comment` input to `full` to publish them._";

/** The job summary. With `details` false it carries counts only. A `gate` adds its verdict under the heading; a `plan` section follows the counts. */
export function renderSummary(doc: BlastDocument, counts: Counts, base: BaseState, details: boolean, gate?: Gate, failOnText = "", plan = ""): string {
  const out = ["## ArkWarden Blastmap", "", ...(gate ? [GATE_LINE[gate], ""] : []), ...(failOnText ? [failOnText, ""] : []), md(base.detail, 400), "", ...noteLines(base)];
  out.push(counts.compared ? "| Severity | Findings | New | Fixed |" : "| Severity | Findings |");
  out.push(counts.compared ? "| --- | ---: | ---: | ---: |" : "| --- | ---: |");
  for (const s of SEVERITIES) {
    out.push(counts.compared ? `| ${s} | ${counts.open[s]} | ${counts.newBySeverity[s]} | ${counts.fixedBySeverity[s]} |` : `| ${s} | ${counts.open[s]} |`);
  }
  out.push(counts.compared ? `| **total** | ${counts.findings} | ${counts.new} | ${counts.fixed} |` : `| **total** | ${counts.findings} |`);
  if (counts.accepted > 0) out.push("", `${counts.accepted} accepted risk(s) are not counted.`);
  out.push("", ...planBlock(plan));
  if (!details) {
    out.push(WITHHELD);
  } else if (counts.compared) {
    const added = listed(doc, "new");
    out.push("### New findings", "", ...(added.length ? findingTable(doc, added, 10) : ["None."]));
    const fixed = listed(doc, "fixed");
    if (fixed.length) out.push("", "### Fixed findings", "", ...findingTable(doc, fixed, 10));
  } else {
    const open = listed(doc, "open");
    out.push("### Top findings", "", ...(open.length ? findingTable(doc, open, 10) : ["None."]));
  }
  return out.join("\n");
}

/**
 * The pull-request comment: `marker` first, then the findings (`full`) or counts only
 * (`summary`). A `gate` adds its verdict near the top, in either mode, and a `plan` section follows the counts in both.
 */
export function renderComment(
  doc: BlastDocument,
  counts: Counts,
  base: BaseState,
  mode: "full" | "summary",
  details: boolean,
  marker: string,
  gate?: Gate,
  failOnText = "",
  plan = "",
): string {
  const tally = counts.compared ? `${counts.new} new, ${counts.fixed} fixed` : `${counts.findings} finding(s), with no base to compare against`;
  if (mode === "summary") {
    const pointer = details
      ? "details are in the job summary for people with access."
      : "details are withheld because this repository is public (see the Action's `comment` input).";
    const notes = noteLines(base).join("\n");
    return `${marker}\n**ArkWarden Blastmap ran:** ${tally}. Finding ${pointer}\n${gate ? `\n${GATE_LINE[gate]}\n` : ""}${failOnText ? `\n${failOnText}\n` : ""}${notes ? `\n${notes}` : ""}${plan.trim() ? `\n${planBlock(plan).join("\n")}` : ""}`;
  }
  const out = [marker, "## ArkWarden Blastmap", "", ...(gate ? [GATE_LINE[gate], ""] : []), ...(failOnText ? [failOnText, ""] : []), md(base.detail, 400), "", ...noteLines(base), `**${tally}.**`, "", ...planBlock(plan)];
  if (counts.compared) {
    const added = listed(doc, "new");
    out.push("### New findings", "", ...(added.length ? findingTable(doc, added, 20) : ["None."]));
    const fixed = listed(doc, "fixed");
    if (fixed.length) out.push("", "### Fixed findings", "", ...findingTable(doc, fixed, 20));
  } else {
    const open = listed(doc, "open");
    out.push("### Top findings", "", ...(open.length ? findingTable(doc, open, 20) : ["None."]));
  }
  return `${out.join("\n")}\n`;
}
