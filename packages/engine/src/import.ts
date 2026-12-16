// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/** Turns an architecture file plus SARIF logs, and optionally Terraform plan digests, into a blast document. */

import { compileGlob, createBinder, type SourceReader } from "./bind.ts";
import { withFingerprints } from "./fingerprint.ts";
import { type BlastDocument, DOCUMENT_SCHEMA, LINE, LimitError, MAX_FINDINGS, SEVERITIES, type Severity } from "./format.ts";
import { applyAccepted, type DraftFinding, mergeEquivalent, occurrenceKey } from "./merge.ts";
import { bindPlans, type PlanInput } from "./plan.ts";
import { readSarif } from "./sarif.ts";
import { createGraph, spread } from "./spread.ts";
import { compareText } from "./text.ts";
import { parseArchitectureFile, parseDocument } from "./validate.ts";

const RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, i])) as Record<Severity, number>;

export type ImportOptions = {
  /** Reads a file of the scanned checkout, to find the Terraform or Kubernetes block a result falls in. Without it only path globs bind. */
  readSource?: SourceReader;
  /** Told what the architecture file held that is not used, such as an Archify diagram's routing, and what a SARIF log held that was too long to keep. */
  onWarning?: (warning: string) => void;
  /**
   * An architecture file whose components' `match` rules decide which component a finding belongs to
   * for an `accept` entry scoped to a component, in place of the file being imported. A host judging
   * a pull request passes the base branch's file here, so a pull request that widens a component's
   * `match` cannot bring new findings under an acceptance the base gave that component.
   */
  acceptLayout?: unknown;
  /** Told how many findings the imported file's `accept` entries would accept but `acceptLayout` does not, when it is given. */
  onAcceptWithheld?: (count: number) => void;
  /**
   * Terraform plan digests (`digestPlan`), one per root, each labelled with its directory. Their changes
   * are bound to components and written as the document's `changes` and `plan`; the document stays
   * `blast.document/v2`, which a reader that does not know them drops.
   */
  plans?: readonly PlanInput[];
};

/** The most SARIF results, before duplicates are dropped, one import reads: several scanners may report the same finding, so more than a document holds. */
const MAX_RAW_RESULTS = 3 * MAX_FINDINGS;

/** Whether result `a` weighs more in a gate than `b`, a copy of the same result: open over suppressed, then more severe. */
function countsMore(a: { accepted?: string | undefined; severity: Severity }, b: { accepted?: string | undefined; severity: Severity }): boolean {
  if ((a.accepted === undefined) !== (b.accepted === undefined)) return a.accepted === undefined;
  return RANK[a.severity] < RANK[b.severity];
}

/** A draft plus what only the fingerprint reads (its scanner's SARIF partialFingerprints and, for a dependency, its package) and the component it binds to in the `acceptLayout`. */
type Draft = DraftFinding & { partialFingerprints?: string; identity?: string; acceptComponent?: string | null };

/**
 * `architectureFile` is an architecture file (docs/FORMAT.md, "Importing SARIF") and `logs`
 * are parsed SARIF documents. Throws a DocumentError for an invalid architecture file or plan digest, an
 * Error for a log that is not SARIF, and a LimitError when the findings, once merged, are more
 * than one document holds. The result is read back through `parseDocument`, so a document the
 * engine cannot read again is never returned.
 */
export function importSarif(architectureFile: unknown, logs: readonly unknown[], options: ImportOptions = {}): BlastDocument {
  const arch = parseArchitectureFile(architectureFile, options.onWarning);
  const components = arch.architecture.components;
  const bind = createBinder(components, options.readSource);
  const bindAccept = options.acceptLayout === undefined ? undefined : createBinder(parseArchitectureFile(options.acceptLayout).architecture.components, options.readSource);
  const graph = createGraph(arch.architecture);
  const overrides = arch.severity.map((o) => ({ glob: compileGlob(o.rule), tool: o.tool, severity: o.severity }));

  const raws = logs.flatMap((log) => readSarif(log, options.onWarning));
  // Refused before any is bound and spread, which costs a walk of the graph each: a
  // pull request controls the logs, so the work is bounded by what one document can hold.
  if (raws.length > MAX_RAW_RESULTS) {
    throw new LimitError(`the SARIF logs hold ${raws.length} results, and at most ${MAX_RAW_RESULTS} are read: scan less at once, or with fewer rules`);
  }

  // Two results of one rule in one file and line are one finding only if they are the same result
  // (a log given twice): one advisory on two packages of a lockfile is two. Of the copies the one that
  // counts most is kept, whatever order the logs came in: an open copy over a suppressed one, then the
  // more severe. A log a pull request adds beside the scanner's own must not be able to shadow the real
  // result with a suppressed or down-rated copy of it.
  const kept = new Map<string, (typeof raws)[number]>();
  for (const raw of raws) {
    const key = occurrenceKey(raw);
    const seen = kept.get(key);
    if (seen === undefined || countsMore(raw, seen)) kept.set(key, raw);
  }

  const drafts: Draft[] = [];
  for (const raw of kept.values()) {
    const override = overrides.find((o) => o.glob.matches(raw.rule) && (!o.tool || o.tool === raw.tool));
    const severity = override?.severity ?? raw.severity;
    const { component, resource } = bind(raw.location, raw.resource);
    const acceptComponent = bindAccept ? (bindAccept(raw.location, raw.resource).component ?? null) : undefined;
    const flowComponents: string[] = [];
    for (const loc of raw.flow) {
      const id = bind(loc).component;
      if (id && flowComponents.at(-1) !== id) flowComponents.push(id);
    }
    const { paths, impact } = spread(graph, { kind: raw.kind, rule: raw.rule, severity, component, flowComponents });

    drafts.push({
      severity,
      tool: raw.tool,
      rule: raw.rule,
      kind: raw.kind,
      title: raw.title,
      ...(raw.cwe ? { cwe: raw.cwe } : {}),
      component: component ?? null,
      // An address longer than a document holds is left out; the component it bound to stays.
      ...(resource && resource.length <= LINE ? { resource } : {}),
      ...(raw.location ? { location: raw.location } : {}),
      ...(raw.note ? { note: raw.note } : {}),
      ...(raw.fix ? { fix: raw.fix } : {}),
      paths,
      impact,
      ...(raw.accepted ? { accepted: raw.accepted } : {}),
      ...(raw.partialFingerprints ? { partialFingerprints: raw.partialFingerprints } : {}),
      ...(acceptComponent !== undefined ? { acceptComponent } : {}),
      ...(raw.identity ? { identity: raw.identity } : {}),
    });
  }

  const merged = mergeEquivalent(drafts);
  const findings = bindAccept ? applyAccepted(merged, arch.accept, (f) => f.acceptComponent) : applyAccepted(merged, arch.accept);
  if (bindAccept) {
    const byOwn = applyAccepted(merged, arch.accept);
    options.onAcceptWithheld?.(findings.filter((f, i) => f.accepted === undefined && byOwn[i]?.accepted !== undefined).length);
  }
  // Refused rather than cut: a finding left out could be the one a gate should fail on.
  if (findings.length > MAX_FINDINGS) {
    throw new LimitError(`the SARIF logs hold ${findings.length} findings, and a blast document holds at most ${MAX_FINDINGS}: scan less at once, or with fewer rules`);
  }
  findings.sort(
    (a, b) =>
      RANK[a.severity] - RANK[b.severity] ||
      compareText(a.tool, b.tool) ||
      compareText(a.location?.file ?? "", b.location?.file ?? "") ||
      (a.location?.line ?? 0) - (b.location?.line ?? 0) ||
      compareText(a.rule ?? "", b.rule ?? "") ||
      // Findings that share a fingerprint are told apart by their place in this order, so it must not
      // depend on the order the scanner wrote them in.
      compareText(a.identity ?? "", b.identity ?? "") ||
      compareText(a.title, b.title),
  );
  const width = Math.max(2, String(findings.length).length);
  const fingerprinted = withFingerprints(
    findings,
    (f) => f.partialFingerprints,
    (f) => f.identity,
  );

  const planned = options.plans?.length ? bindPlans(options.plans, (address) => bind(undefined, address).component, graph) : undefined;

  return parseDocument({
    schema: DOCUMENT_SCHEMA,
    ...(arch.title ? { title: arch.title } : {}),
    ...(arch.subtitle ? { subtitle: arch.subtitle } : {}),
    architecture: {
      components: components.map(({ match: _match, ...c }) => c),
      boundaries: arch.architecture.boundaries,
      connections: arch.architecture.connections,
    },
    findings: fingerprinted.map(({ partialFingerprints: _partial, identity: _identity, acceptComponent: _accept, ...f }, i) => ({ id: `F${String(i + 1).padStart(width, "0")}`, ...f })),
    ...(planned ? { changes: planned.changes, plan: planned.plan } : {}),
  }, "The importer wrote an invalid blast document");
}
