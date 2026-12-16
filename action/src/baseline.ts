// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { createHash } from "node:crypto";

import { fingerprintKey } from "@arkwarden/blastmap-engine/fingerprint";
import { type BlastDocument, DocumentError, type Finding, LimitError, MAX_FINDINGS, SEVERITIES, type Severity } from "@arkwarden/blastmap-engine/format";
import { parseDocument } from "@arkwarden/blastmap-engine/validate";

/**
 * The base document of a public repository, redacted.
 *
 * A pull request is compared with the blast document a push to the default branch saved as an
 * artifact, and on a public repository any signed-in GitHub user can download an artifact.
 * The full document names every finding's title, rule, file and component, which is the map
 * of where the repository is weak that the comment and the job summary withhold. So on a
 * public repository the Action saves a baseline instead: for each finding only its
 * fingerprint, a SHA-256 of the key behind that fingerprint, its `partialDigest`, its
 * severity and whether it is accepted. That is enough to say which findings of a pull request
 * are new, unchanged or fixed and how severe, and nothing a reader could list.
 *
 * Hashes are opaque, not secret: someone who can guess a rule, a file and a component can
 * confirm that guess against them. They cannot read the findings out.
 */

export const BASELINE_SCHEMA = "blastmap.baseline/v1";

type Entry = { fingerprint: string; key: string; partialDigest?: string; severity: Severity; accepted?: true };
export type Baseline = { schema: typeof BASELINE_SCHEMA; findings: Entry[] };

const sha256 = (text: string) => createHash("sha256").update(text).digest("hex");

/** The hash of the key behind a finding's fingerprint: what a comparison checks besides the fingerprint itself. */
const keyOf = (f: Finding) => sha256(fingerprintKey(f));

export function redactDocument(doc: BlastDocument): Baseline {
  return {
    schema: BASELINE_SCHEMA,
    findings: doc.findings.map((f) => ({
      fingerprint: f.fingerprint,
      key: keyOf(f),
      ...(f.partialDigest ? { partialDigest: f.partialDigest } : {}),
      severity: f.severity,
      ...(f.accepted !== undefined ? { accepted: true as const } : {}),
    })),
  };
}

export const isBaseline = (value: unknown): boolean => typeof value === "object" && value !== null && (value as { schema?: unknown }).schema === BASELINE_SCHEMA;

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);

/** One entry of a baseline: the entry, or what is wrong with it (starting `: ` or `.field: `). */
function entryProblem(raw: unknown, seen: Set<string>): Entry | string {
  if (!isRecord(raw)) return ": not an object";
  const { fingerprint, key, partialDigest, severity, accepted } = raw;
  if (typeof fingerprint !== "string" || !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(fingerprint)) return ".fingerprint: invalid";
  if (seen.has(fingerprint)) return ".fingerprint: not unique";
  seen.add(fingerprint);
  if (typeof key !== "string" || !/^[0-9a-f]{64}$/.test(key)) return ".key: must be 64 lowercase hex digits";
  if (partialDigest !== undefined && (typeof partialDigest !== "string" || !/^[0-9a-f]{16}$/.test(partialDigest))) return ".partialDigest: invalid";
  if (typeof severity !== "string" || !(SEVERITIES as readonly string[]).includes(severity)) return ".severity: invalid";
  return {
    fingerprint,
    key,
    ...(typeof partialDigest === "string" ? { partialDigest } : {}),
    severity: severity as Severity,
    ...(accepted === true ? { accepted: true as const } : {}),
  };
}

/** Checks a baseline the way the engine checks a document; throws a DocumentError listing what is wrong. */
export function parseBaseline(value: unknown): Baseline {
  const problems: string[] = [];
  if (!isRecord(value) || value.schema !== BASELINE_SCHEMA || !Array.isArray(value.findings)) {
    throw new DocumentError("Invalid base baseline", [`schema: expected ${BASELINE_SCHEMA} with a findings list`]);
  }
  if (value.findings.length > MAX_FINDINGS) throw new DocumentError("Invalid base baseline", [`findings: more than ${MAX_FINDINGS}`]);
  const seen = new Set<string>();
  const findings: Entry[] = [];
  for (const [i, raw] of value.findings.entries()) {
    const problem = entryProblem(raw, seen);
    if (typeof problem === "string") {
      problems.push(`findings[${i}]${problem}`);
      continue;
    }
    findings.push(problem);
  }
  if (problems.length > 0) throw new DocumentError("Invalid base baseline", problems.slice(0, 20));
  return { schema: BASELINE_SCHEMA, findings };
}

/** `base` then `suffix`, or with `-2`, `-3`… after it, whichever is first not in `taken`; adds it to `taken`. */
function fresh(base: string, taken: Set<string>): string {
  let value = base;
  for (let n = 2; taken.has(value); n++) value = `${base.slice(0, 120)}-${n}`;
  taken.add(value);
  return value;
}

/**
 * Whether a head finding the scanner suppressed in its SARIF stays accepted, judged by the base document (a full
 * document or a baseline): only when the base has the same finding accepted. A pull request writes the code that
 * carries an inline skip, so a skip the base did not have is not an acceptance until it is merged, which is how
 * ArkWarden Scan treats one. The match is the comparison's own (fingerprint, key and `partialDigest`, or the same
 * key and `partialDigest` under another number), and one-to-one like it: each accepted entry vouches for one head
 * finding, the first it is asked about, so a second suppressed copy of an accepted finding (a new resource hitting
 * the same rule, a duplicated block) stays open. It is asked once for each suppressed finding, in the importer's
 * order, and prefers the entry with the finding's own fingerprint. A base that cannot be read vouches for nothing.
 */
export function suppressionVouchedBy(baseValue: unknown): (f: Finding | Omit<Finding, "id">) => boolean {
  let accepted: Entry[];
  try {
    accepted = (isBaseline(baseValue) ? parseBaseline(baseValue).findings : redactDocument(parseDocument(baseValue, "Invalid base document")).findings).filter((e) => e.accepted);
  } catch (error) {
    if (error instanceof DocumentError) return () => false;
    throw error;
  }
  const agrees = (e: Entry, f: Omit<Finding, "id">) => e.key === keyOf(f as Finding) && (e.partialDigest === undefined || f.partialDigest === undefined || e.partialDigest === f.partialDigest);
  return (f) => {
    let i = accepted.findIndex((e) => e.fingerprint === f.fingerprint && agrees(e, f));
    if (i < 0 && f.partialDigest !== undefined) i = accepted.findIndex((e) => e.partialDigest === f.partialDigest && e.key === keyOf(f as Finding));
    if (i < 0) return false;
    accepted.splice(i, 1);
    return true;
  };
}

/**
 * The comparison of `head` with a baseline, as `diffDocuments` writes one for two documents:
 * the head's findings marked new or unchanged, and each baseline entry with no match added as a
 * fixed finding. A fixed finding has nothing but its severity (and whether it was accepted) to
 * show: the baseline kept no more. A head finding matches an entry by fingerprint, and only
 * when the hash of its key agrees too (so a forged fingerprint reads as new) and its
 * `partialDigest` does when both sides carry one. One with no match by fingerprint still matches an entry
 * with its key and `partialDigest` under another number, as in `diffDocuments`.
 */
export function compareWithBaseline(baselineValue: unknown, head: BlastDocument, labels: { baseLabel: string; headLabel: string }): BlastDocument {
  const baseline = parseBaseline(baselineValue);
  const pool = new Map(baseline.findings.map((e) => [e.fingerprint, e]));
  const heads = head.findings.map((f) => {
    const match = pool.get(f.fingerprint);
    const same = match !== undefined && match.key === keyOf(f) && (match.partialDigest === undefined || f.partialDigest === undefined || match.partialDigest === f.partialDigest);
    if (same) pool.delete(f.fingerprint);
    return same;
  });
  // As in `diffDocuments`: findings with one key (one advisory on two packages of a lockfile) are numbered by
  // their order, which an added finding can shift. A head finding with no match by fingerprint looks for an
  // entry with its key and its `partialDigest` under another number, so the one that is new is the one that is new.
  const byIdentity = new Map<string, Entry[]>();
  for (const e of pool.values()) {
    if (e.partialDigest === undefined) continue;
    const id = `${e.key}\u0001${e.partialDigest}`;
    byIdentity.set(id, [...(byIdentity.get(id) ?? []), e]);
  }
  const findings: Finding[] = head.findings.map((f, i) => {
    let same = heads[i] as boolean;
    if (!same && f.partialDigest !== undefined) {
      const candidate = byIdentity.get(`${keyOf(f)}\u0001${f.partialDigest}`)?.shift();
      if (candidate !== undefined) {
        pool.delete(candidate.fingerprint);
        same = true;
      }
    }
    return { ...f, change: same ? "unchanged" : "new" };
  });
  if (findings.length + pool.size > MAX_FINDINGS) {
    throw new LimitError(`the comparison holds ${findings.length} head and ${pool.size} fixed findings, and a blast document holds at most ${MAX_FINDINGS}`);
  }
  const ids = new Set(head.findings.map((f) => f.id));
  const fingerprints = new Set(head.findings.map((f) => f.fingerprint));
  let n = 0;
  for (const entry of pool.values()) {
    n++;
    findings.push({
      id: fresh(`fixed-${n}`, ids),
      fingerprint: fresh(entry.fingerprint, fingerprints),
      severity: entry.severity,
      tool: "withheld",
      title: "A fixed finding: its details are not kept on a public repository",
      component: null,
      paths: [],
      impact: [],
      ...(entry.accepted ? { accepted: "Accepted risk" } : {}),
      change: "fixed",
    });
  }
  const count = (c: string) => findings.filter((f) => f.change === c).length;
  return parseDocument(
    { ...head, compare: { base: labels.baseLabel, head: labels.headLabel, new: count("new"), fixed: count("fixed"), unchanged: count("unchanged") }, findings },
    "The comparison is not a valid blast document",
  );
}
