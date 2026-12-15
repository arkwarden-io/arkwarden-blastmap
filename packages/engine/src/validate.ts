// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Reads a blast document or an architecture file: the zod shape first, then every id the
 * document names (a connection's ends, a boundary's members, a finding's component, path
 * and impact) against the components it draws. A problem reads `where: what`, with `where`
 * a path into the document such as `findings[3].paths[0]`.
 *
 * Beyond ids: fingerprints are unique, and a comparison's counts match the findings it marks.
 * An architecture file may also be an Archify diagram (archify.ts).
 */

import type { z } from "zod";

import { fromArchify, isArchify } from "./archify.ts";
import {
  type Architecture,
  type ArchitectureFile,
  architectureFileSchema,
  type BlastDocument,
  blastDocumentSchema,
  type Change,
  DocumentError,
} from "./format.ts";

function where(path: readonly PropertyKey[]): string {
  let out = "";
  for (const key of path) out += typeof key === "number" ? `[${key}]` : `${out ? "." : ""}${String(key)}`;
  return out || "document";
}

function shapeProblems(error: z.ZodError): string[] {
  return error.issues.map((issue) => `${where(issue.path)}: ${issue.message}`);
}

function architectureProblems(architecture: Architecture): { ids: Set<string>; problems: string[] } {
  const problems: string[] = [];
  const ids = new Set<string>();
  architecture.components.forEach((c, i) => {
    if (ids.has(c.id)) problems.push(`architecture.components[${i}]: duplicate id "${c.id}"`);
    ids.add(c.id);
  });
  architecture.connections.forEach((e, i) => {
    for (const end of [e.from, e.to]) if (!ids.has(end)) problems.push(`architecture.connections[${i}]: unknown component "${end}"`);
  });
  architecture.boundaries.forEach((b, i) => {
    for (const id of b.wraps) if (!ids.has(id)) problems.push(`architecture.boundaries[${i}]: unknown component "${id}"`);
  });
  return { ids, problems };
}

function referenceProblems(doc: BlastDocument): string[] {
  const { ids, problems } = architectureProblems(doc.architecture);
  const findingIds = new Set<string>();
  const fingerprints = new Set<string>();
  doc.findings.forEach((f, i) => {
    const at = `findings[${i}]`;
    if (findingIds.has(f.id)) problems.push(`${at}: duplicate id "${f.id}"`);
    findingIds.add(f.id);
    if (fingerprints.has(f.fingerprint)) problems.push(`${at}: duplicate fingerprint "${f.fingerprint}"`);
    fingerprints.add(f.fingerprint);
    if (f.component != null && !ids.has(f.component)) problems.push(`${at}: unknown component "${f.component}"`);
    f.paths.forEach((p, j) => {
      for (const id of p.nodes) if (!ids.has(id)) problems.push(`${at}.paths[${j}]: unknown component "${id}"`);
    });
    for (const id of f.impact) if (!ids.has(id)) problems.push(`${at}.impact: unknown component "${id}"`);
  });
  const roots = new Set<string>();
  doc.plan?.roots.forEach((r, i) => {
    if (roots.has(r.label)) problems.push(`plan.roots[${i}]: duplicate label "${r.label}"`);
    roots.add(r.label);
  });
  doc.changes?.forEach((c, i) => {
    const at = `changes[${i}]`;
    if (!roots.has(c.root)) problems.push(`${at}: root "${c.root}" is not in plan.roots`);
    if (c.component != null && !ids.has(c.component)) problems.push(`${at}: unknown component "${c.component}"`);
    for (const id of [...(c.affected ?? []), ...(c.reaches ? [c.reaches.entry, ...c.reaches.assets] : [])]) if (!ids.has(id)) problems.push(`${at}: unknown component "${id}"`);
  });
  if (doc.compare) {
    for (const change of ["new", "fixed", "unchanged"] as const satisfies readonly Change[]) {
      const marked = doc.findings.filter((f) => f.change === change).length;
      if (doc.compare[change] !== marked) problems.push(`compare.${change}: says ${doc.compare[change]}, but ${marked} findings are marked ${change}`);
    }
  }
  return problems;
}

type Read<T> = { ok: true; value: T } | { ok: false; problems: string[] };

function readDocument(value: unknown): Read<BlastDocument> {
  const parsed = blastDocumentSchema.safeParse(value);
  if (!parsed.success) return { ok: false, problems: shapeProblems(parsed.error) };
  const problems = referenceProblems(parsed.data);
  return problems.length ? { ok: false, problems } : { ok: true, value: parsed.data };
}

/** Every problem with a blast document; an empty list means it is usable. */
export function validate(value: unknown): string[] {
  const read = readDocument(value);
  return read.ok ? [] : read.problems;
}

/** A blast document, with defaults filled in and unknown properties dropped; throws a {@link DocumentError}. */
export function parseDocument(value: unknown, what = "Invalid blast document"): BlastDocument {
  const read = readDocument(value);
  if (!read.ok) throw new DocumentError(what, read.problems);
  return read.value;
}

/**
 * An architecture file, read the same way; throws a {@link DocumentError}. An Archify
 * architecture diagram is read too, when every component is placed: `onWarning` hears about
 * each Archify field that is dropped.
 */
export function parseArchitectureFile(value: unknown, onWarning?: (warning: string) => void): ArchitectureFile {
  let input = value;
  if (isArchify(value)) {
    const read = fromArchify(value);
    if (!read.ok) throw new DocumentError("Unsupported Archify diagram", read.problems);
    input = read.file;
    for (const warning of read.warnings) onWarning?.(warning);
  }
  const parsed = architectureFileSchema.safeParse(input);
  if (!parsed.success) throw new DocumentError("Invalid architecture file", shapeProblems(parsed.error));
  const { ids, problems } = architectureProblems(parsed.data.architecture);
  parsed.data.accept.forEach((a, i) => {
    if (a.component !== undefined && !ids.has(a.component)) problems.push(`accept[${i}]: unknown component "${a.component}"`);
  });
  if (problems.length) throw new DocumentError("Invalid architecture file", problems);
  return parsed.data;
}
