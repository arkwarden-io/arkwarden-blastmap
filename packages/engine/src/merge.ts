// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Folds findings that report the same check on the same resource (or file) of the same
 * component into one, so a public bucket flagged by Trivy and Checkov is one finding with two reporters rather than two
 * findings. Then marks the ones the architecture file accepts.
 */

import { compileGlob } from "./bind.ts";
import { type Accept, type Finding, SEVERITIES, type Severity } from "./format.ts";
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

export function mergeEquivalent<T extends DraftFinding>(findings: readonly T[]): T[] {
  const groups = new Map<string, T[]>();
  for (const f of findings) {
    const canon = canonicalRule(f.rule ?? "");
    // One check on two resources of one component (two buckets behind one card) is two
    // findings: merging them would hide the second bucket's change behind the first's.
    const key =
      CANONICAL.has(canon) && f.component
        ? `${f.component}|${canon}|${subjectOf(f)}`
        : `${f.tool}|${f.rule}|${f.location?.file}|${f.location?.line}`;
    const group = groups.get(key);
    if (group) group.push(f);
    else groups.set(key, [f]);
  }
  return [...groups.values()].map((group) => {
    if (group.length === 1) return group[0] as T;
    group.sort((a, b) => RANK[a.severity] - RANK[b.severity] || compareText(a.tool, b.tool));
    const [primary, ...others] = group as [T, ...T[]];
    return {
      ...primary,
      also: others.map((o) => ({ tool: o.tool, rule: o.rule ?? "", ...(o.location ? { location: o.location } : {}) })),
      paths: mergePaths(group.flatMap((g) => g.paths)),
      impact: [...new Set(group.flatMap((g) => g.impact))],
    };
  });
}

/** Marks findings matched by an `accept` entry. A rule glob matches the finding's own rule or any merged reporter's rule. */
export function applyAccepted<T extends DraftFinding>(findings: readonly T[], accept: readonly Accept[] = []): T[] {
  const rules = accept.map((a) => ({ ...a, glob: compileGlob(a.rule) }));
  return findings.map((f) => {
    const ids = [f.rule ?? "", ...(f.also ?? []).map((a) => a.rule)];
    const hit = rules.find((a) => ids.some((id) => a.glob.matches(id)) && (!a.component || a.component === f.component));
    return hit ? { ...f, accepted: hit.reason ?? "accepted" } : f;
  });
}
