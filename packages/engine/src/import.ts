// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/** Turns an architecture file plus SARIF logs into a blast document. */

import { compileGlob, createBinder, type SourceReader } from "./bind.ts";
import { withFingerprints } from "./fingerprint.ts";
import { type BlastDocument, DOCUMENT_SCHEMA, LINE, LimitError, MAX_FINDINGS, SEVERITIES, type Severity } from "./format.ts";
import { applyAccepted, type DraftFinding, mergeEquivalent } from "./merge.ts";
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
};

/** A draft plus its scanner's SARIF partialFingerprints, which only the fingerprint reads. */
type Draft = DraftFinding & { partialFingerprints?: string };

/**
 * `architectureFile` is an architecture file (docs/FORMAT.md, "Importing SARIF") and `logs`
 * are parsed SARIF documents. Throws a DocumentError for an invalid architecture file, an
 * Error for a log that is not SARIF, and a LimitError when the findings, once merged, are more
 * than one document holds. The result is read back through `parseDocument`, so a document the
 * engine cannot read again is never returned.
 */
export function importSarif(architectureFile: unknown, logs: readonly unknown[], options: ImportOptions = {}): BlastDocument {
  const arch = parseArchitectureFile(architectureFile, options.onWarning);
  const components = arch.architecture.components;
  const bind = createBinder(components, options.readSource);
  const graph = createGraph(arch.architecture);
  const overrides = arch.severity.map((o) => ({ glob: compileGlob(o.rule), tool: o.tool, severity: o.severity }));

  const seen = new Set<string>();
  const drafts: Draft[] = [];
  for (const raw of logs.flatMap((log) => readSarif(log, options.onWarning))) {
    const key = [raw.tool, raw.rule, raw.location?.file, raw.location?.line].join("|");
    if (seen.has(key)) continue;
    seen.add(key);

    const override = overrides.find((o) => o.glob.matches(raw.rule) && (!o.tool || o.tool === raw.tool));
    const severity = override?.severity ?? raw.severity;
    const { component, resource } = bind(raw.location, raw.resource);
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
    });
  }

  const findings = applyAccepted(mergeEquivalent(drafts), arch.accept);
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
      compareText(a.rule ?? "", b.rule ?? ""),
  );
  const width = Math.max(2, String(findings.length).length);
  const fingerprinted = withFingerprints(findings, (f) => f.partialFingerprints);

  return parseDocument({
    schema: DOCUMENT_SCHEMA,
    ...(arch.title ? { title: arch.title } : {}),
    ...(arch.subtitle ? { subtitle: arch.subtitle } : {}),
    architecture: {
      components: components.map(({ match: _match, ...c }) => c),
      boundaries: arch.architecture.boundaries,
      connections: arch.architecture.connections,
    },
    findings: fingerprinted.map(({ partialFingerprints: _partial, ...f }, i) => ({ id: `F${String(i + 1).padStart(width, "0")}`, ...f })),
  }, "The importer wrote an invalid blast document");
}
