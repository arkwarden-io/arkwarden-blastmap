// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Compares two blast documents, such as the default branch and a pull request. The result
 * is the head document with every finding marked new or unchanged, plus the base findings
 * that no longer appear, marked fixed.
 *
 * Findings match by their `fingerprint` (fingerprint.ts): the canonical rule, component and
 * resource or file, never the line or the title. So a moved line still matches, and so does
 * a check that Trivy reported on one side and Checkov on the other. A fingerprint is a hash
 * anyone can aim at (a pull request controls its file paths and resource names), so a match
 * counts only when the key it hashes (rule, component, subject, and the title where the key
 * uses it) agrees too, and so does `partialDigest` when both sides carry one; a forged
 * collision reads as new. A finding that matches no fingerprint but has a base finding with the same key
 * and `partialDigest` under another number (one advisory on two packages, with one added) matches that one.
 * A side without `partialDigest` (written before it existed, or by
 * hand) is not held to it, so upgrading the engine does not turn every such finding new.
 */

import { fingerprintKey } from "./fingerprint.ts";
import { type BlastDocument, type Change, type Finding, LimitError, MAX_FINDINGS } from "./format.ts";
import { parseDocument } from "./validate.ts";

export type DiffLabels = { baseLabel?: string; headLabel?: string };

/** Ids and fingerprints are at most 128 characters. */
const MAX_ID = 128;

/** `base` then `suffix`, the base cut short so the whole stays within 128 characters. */
const suffixed = (base: string, suffix: string) => base.slice(0, MAX_ID - suffix.length) + suffix;

/**
 * `base` + `suffix`, or with `-2`, `-3`… after it, whichever is first not in `taken`; adds it
 * to `taken`. Used for ids and fingerprints; the base is cut short to make room, so the result
 * keeps their pattern whatever their length.
 */
function freshId(base: string, suffix: string, taken: Set<string>): string {
  let id = suffixed(base, suffix);
  for (let n = 2; taken.has(id); n++) id = suffixed(base, `${suffix}-${n}`);
  taken.add(id);
  return id;
}

/**
 * Throws a DocumentError when either side is not a valid blast document, and a LimitError when
 * the head's findings and the fixed ones are more than one document holds. The result is read
 * back through `parseDocument`, so a document the engine cannot read again is never returned.
 */
export function diffDocuments(base: unknown, head: unknown, { baseLabel = "base", headLabel = "head" }: DiffLabels = {}): BlastDocument {
  const before = parseDocument(base, "Invalid base document");
  const after = parseDocument(head, "Invalid head document");

  // Fingerprints are unique within a document, so each finding has at most one match by fingerprint.
  const pool = new Map(before.findings.map((f) => [f.fingerprint, f]));
  const matched = after.findings.map((f) => {
    const match = pool.get(f.fingerprint);
    const same =
      match !== undefined &&
      fingerprintKey(match) === fingerprintKey(f) &&
      (match.partialDigest === undefined || f.partialDigest === undefined || match.partialDigest === f.partialDigest);
    if (same) pool.delete(f.fingerprint);
    return same;
  });

  // Findings with one key (one advisory on two packages of a lockfile) are numbered by their order, which
  // an added finding can shift. A head finding with no match by fingerprint therefore also looks for a base
  // finding that has its key and its `partialDigest` under another number, so the one that is new is the
  // one that is new, rather than its neighbour.
  const byIdentity = new Map<string, Finding[]>();
  for (const f of pool.values()) {
    if (f.partialDigest === undefined) continue;
    const key = `${fingerprintKey(f)}\u0001${f.partialDigest}`;
    byIdentity.set(key, [...(byIdentity.get(key) ?? []), f]);
  }
  const findings: Finding[] = after.findings.map((f, i) => {
    let same = matched[i] as boolean;
    if (!same && f.partialDigest !== undefined) {
      const key = `${fingerprintKey(f)}\u0001${f.partialDigest}`;
      const candidate = byIdentity.get(key)?.shift();
      if (candidate !== undefined) {
        pool.delete(candidate.fingerprint);
        same = true;
      }
    }
    return { ...f, change: same ? "unchanged" : "new" };
  });

  // Refused rather than cut: a comparison missing findings would misreport what changed.
  if (findings.length + pool.size > MAX_FINDINGS) {
    throw new LimitError(
      `the comparison holds ${findings.length} head and ${pool.size} fixed findings, and a blast document holds at most ${MAX_FINDINGS}`,
    );
  }

  // A fixed finding keeps its place only if its component is still drawn.
  const known = new Set(after.architecture.components.map((c) => c.id));
  const onMap = (id: string | null | undefined) => id == null || known.has(id);
  const ids = new Set(after.findings.map((f) => f.id));
  // A head finding can carry a fixed one's fingerprint (a forged collision), so a fixed
  // finding's fingerprint is made unique the same way as its id.
  const fingerprints = new Set(after.findings.map((f) => f.fingerprint));
  for (const f of pool.values()) {
    findings.push({
      ...f,
      id: freshId(f.id, "-fixed", ids),
      fingerprint: freshId(f.fingerprint, "", fingerprints),
      change: "fixed",
      component: onMap(f.component) ? f.component : null,
      paths: f.paths.filter((p) => p.nodes.every(onMap)),
      impact: f.impact.filter(onMap),
    });
  }

  const count = (c: Change) => findings.filter((f) => f.change === c).length;
  return parseDocument(
    {
      ...after,
      compare: { base: baseLabel, head: headLabel, new: count("new"), fixed: count("fixed"), unchanged: count("unchanged") },
      findings,
    },
    "The comparison is not a valid blast document",
  );
}
