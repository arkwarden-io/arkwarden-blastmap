// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Compares two blast documents, such as the default branch and a pull request. The result
 * is the head document with every finding marked new or unchanged, plus the base findings
 * that no longer appear, marked fixed.
 */

import type { BlastDocument, Change, Finding } from "./format.ts";
import { canonicalRule } from "./merge.ts";
import { parseDocument } from "./validate.ts";

/**
 * What makes two findings the same finding. Line numbers are left out: they move whenever
 * code above them changes. The canonical rule id means a check reported by Trivy on one
 * side and Checkov on the other still matches.
 */
export function fingerprint(f: Pick<Finding, "rule" | "component" | "resource" | "location" | "title">): string {
  return [canonicalRule(f.rule ?? ""), f.component ?? "", f.resource ?? f.location?.file ?? "", f.title].join("|");
}

export type DiffLabels = { baseLabel?: string; headLabel?: string };

/** Throws a DocumentError when either side is not a valid blast document. */
export function diffDocuments(base: unknown, head: unknown, { baseLabel = "base", headLabel = "head" }: DiffLabels = {}): BlastDocument {
  const before = parseDocument(base, "Invalid base document");
  const after = parseDocument(head, "Invalid head document");

  // Several findings can share a fingerprint (two identical results), so match them as a
  // multiset.
  const pool = new Map<string, Finding[]>();
  for (const f of before.findings) {
    const key = fingerprint(f);
    const same = pool.get(key);
    if (same) same.push(f);
    else pool.set(key, [f]);
  }
  const findings: Finding[] = after.findings.map((f) => ({ ...f, change: pool.get(fingerprint(f))?.shift() ? "unchanged" : "new" }));

  // A fixed finding keeps its place only if its component is still drawn.
  const known = new Set(after.architecture.components.map((c) => c.id));
  const onMap = (id: string | null | undefined) => id == null || known.has(id);
  for (const rest of pool.values()) {
    for (const f of rest) {
      findings.push({
        ...f,
        id: `${f.id}-fixed`,
        change: "fixed",
        component: onMap(f.component) ? f.component : null,
        paths: f.paths.filter((p) => p.nodes.every(onMap)),
        impact: f.impact.filter(onMap),
      });
    }
  }

  const count = (c: Change) => findings.filter((f) => f.change === c).length;
  return {
    ...after,
    compare: { base: baseLabel, head: headLabel, new: count("new"), fixed: count("fixed"), unchanged: count("unchanged") },
    findings,
  };
}
