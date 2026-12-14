// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Folds findings that report the same check on the same resource (or, with no resource, the
 * same line) of the same component into one, so a public bucket flagged by Trivy and Checkov
 * is one finding with two reporters rather than two findings. Then marks the ones the
 * architecture file accepts.
 */

import { compileGlob } from "./bind.ts";
import { type Accept, type Finding, MAX_ALSO, SEVERITIES, type Severity } from "./format.ts";
import { EQUIVALENT_RULES, normalizeRuleId } from "./rules.ts";
import { mergePaths } from "./spread.ts";
import { compareText } from "./text.ts";

/** A finding before it has an id and a fingerprint. */
export type DraftFinding = Omit<Finding, "id" | "fingerprint">;

const CANONICAL = new Map(EQUIVALENT_RULES.flatMap((row) => row.map((id) => [id, row[0]] as const)));
const RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, i])) as Record<Severity, number>;

/** The id a check goes by whichever scanner reported it: Trivy's, for a paired check. */
export function canonicalRule(rule: string): string {
  const id = normalizeRuleId(rule);
  return CANONICAL.get(id) ?? id;
}

/**
 * What a finding is about, for merging and fingerprints: its file and the name of the
 * resource it sits in, else its file alone. The resource type is left out because scanners
 * flag one bucket through different blocks (Checkov on `aws_s3_bucket.invoices`, Trivy on
 * `aws_s3_bucket_acl.invoices`); a Kubernetes `Kind/name` gives its name.
 */
export function subjectOf(f: Pick<Finding, "resource" | "location">): string {
  const file = f.location?.file ?? "";
  if (!f.resource) return file;
  const name = f.resource.includes("/") ? f.resource.slice(f.resource.lastIndexOf("/") + 1) : f.resource.slice(f.resource.lastIndexOf(".") + 1);
  return `${file}#${name}`;
}

/**
 * What one scanner result is, to tell two of them apart where they share a rule, file and line:
 * the same advisory on two packages of one lockfile, say. Everything a result carries that the
 * fingerprint does not read is here (resource, partialFingerprints, package, title and note), so
 * only a result repeated in full, as when a log is given twice, is the same one.
 */
export function occurrenceKey(f: {
  tool: string;
  rule?: string | undefined;
  location?: { file: string; line?: number | undefined } | null | undefined;
  resource?: string | undefined;
  partialFingerprints?: string | undefined;
  identity?: string | undefined;
  title: string;
  note?: string | undefined;
}): string {
  return [f.tool, f.rule, f.location?.file, f.location?.line, f.resource, f.partialFingerprints, f.identity, f.title, f.note].join("\u0000");
}

export function mergeEquivalent<T extends DraftFinding & { partialFingerprints?: string; identity?: string; acceptComponent?: string | null }>(findings: readonly T[]): T[] {
  const groups = new Map<string, T[]>();
  for (const f of findings) {
    const canon = canonicalRule(f.rule ?? "");
    // One check on two resources of one component (two buckets behind one card) is two
    // findings: merging them would hide the second bucket's change behind the first's. With
    // no resource the line stands in for it, so two hits in one file stay two findings and
    // an added hit can read as new; only scanners reporting the same line merge.
    const key =
      CANONICAL.has(canon) && f.component
        ? `${f.component}|${canon}|${subjectOf(f)}${f.resource ? "" : `|${f.location?.line ?? ""}`}`
        : occurrenceKey(f);
    // Reports that bind to different components in the layout a component-scoped accept reads (`acceptComponent`)
    // are not one finding: one inside an accepted component must not carry another outside it with it.
    const groupKey = "acceptComponent" in f ? `${key}\u0000${f.acceptComponent ?? ""}` : key;
    const group = groups.get(groupKey);
    if (group) group.push(f);
    else groups.set(groupKey, [f]);
  }
  // A group larger than one finding can list under `also` is split, in a fixed order, rather
  // than written over the cap.
  return [...groups.values()].flatMap((group) => {
    group.sort(
      (a, b) =>
        RANK[a.severity] - RANK[b.severity] ||
        compareText(a.tool, b.tool) ||
        (a.location?.line ?? 0) - (b.location?.line ?? 0) ||
        compareText(a.rule ?? "", b.rule ?? ""),
    );
    const chunks: T[][] = [];
    for (let i = 0; i < group.length; i += MAX_ALSO + 1) chunks.push(group.slice(i, i + MAX_ALSO + 1));
    return chunks.map(fold);
  });
}

/**
 * One finding from a group: the first is primary, the rest go under `also`. It is accepted
 * (a scanner suppressed it) only when every report in the group is: one scanner silencing a
 * check does not hide another scanner's open report of it.
 */
function fold<T extends DraftFinding>(group: T[]): T {
  if (group.length === 1) return group[0] as T;
  const [primary, ...others] = group as [T, ...T[]];
  const { accepted, ...rest } = primary;
  return {
    ...(rest as T),
    ...(accepted !== undefined && others.every((o) => o.accepted !== undefined) ? { accepted } : {}),
    also: others.map((o) => ({ tool: o.tool, rule: o.rule ?? "", ...(o.location ? { location: o.location } : {}) })),
    paths: mergePaths(group.flatMap((g) => g.paths)),
    impact: [...new Set(group.flatMap((g) => g.impact))],
  };
}

/**
 * Marks findings matched by an `accept` entry. A rule glob matches the finding's own rule or any merged reporter's rule.
 * An entry scoped to a component matches the component `componentOf` names for the finding, by default the one it is
 * bound to.
 */
export function applyAccepted<T extends DraftFinding>(
  findings: readonly T[],
  accept: readonly Accept[] = [],
  componentOf: (f: T) => string | null | undefined = (f) => f.component,
): T[] {
  const rules = accept.map((a) => ({ ...a, glob: compileGlob(a.rule) }));
  return findings.map((f) => {
    const ids = [f.rule ?? "", ...(f.also ?? []).map((a) => a.rule)];
    const hit = rules.find((a) => ids.some((id) => a.glob.matches(id)) && (!a.component || a.component === componentOf(f)));
    return hit ? { ...f, accepted: hit.reason ?? "accepted" } : f;
  });
}
