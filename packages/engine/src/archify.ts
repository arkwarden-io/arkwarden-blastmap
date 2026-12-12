// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Reads an Archify architecture diagram (`schema_version: 1`, `diagram_type: "architecture"`)
 * as an architecture file. The two share their components, boundaries and connections, but
 * Archify keeps them at the top level with the title under `meta`, and can place cards
 * itself (`layout: grid` or `auto`), which blastmap cannot: a diagram is read only when
 * every component has its own `pos` and `size`.
 *
 * What blastmap does not draw (connection routing, variants, tags, icons, drilldowns, the
 * page's output settings…) is dropped, and each dropped field is reported as a warning,
 * never silently. A field an architecture file knows (`match`, `entry`, `asset` on a
 * component; `source`, `severity`, `accept` at the top) is kept, so a diagram can carry its
 * bindings, though Archify's own validator refuses fields it does not know.
 */

import { compareText } from "./text.ts";

type Json = Record<string, unknown>;

/** A field name as a warning shows it: quoted and cut short unless it is a plain name. */
const named = (key: string) => (/^[A-Za-z0-9_$-]{1,64}$/.test(key) ? key : JSON.stringify(key.slice(0, 64)));

const isObject = (value: unknown): value is Json => typeof value === "object" && value !== null && !Array.isArray(value);

/** Fields an architecture file reads, per part of the diagram. Everything else is dropped. */
const KEEP = {
  top: new Set(["schema_version", "diagram_type", "meta", "components", "boundaries", "connections", "source", "severity", "accept"]),
  meta: new Set(["title", "subtitle"]),
  components: new Set(["id", "label", "sublabel", "type", "kind", "pos", "size", "entry", "asset", "match"]),
  boundaries: new Set(["label", "kind", "wraps"]),
  connections: new Set(["from", "to", "label"]),
} as const;

/** True for a document in Archify's envelope rather than an architecture file's. */
export function isArchify(value: unknown): value is Json {
  return isObject(value) && "schema_version" in value && !("architecture" in value);
}

type ArchifyRead = { ok: true; file: Json; warnings: string[] } | { ok: false; problems: string[] };

/** The fields of `items` outside `keep`, as `name (n part)` warnings; returns the items with only kept fields. */
function pick(items: unknown, keep: ReadonlySet<string>, where: string, warnings: string[]): unknown {
  if (!Array.isArray(items)) return items;
  const dropped = new Map<string, number>();
  const kept = items.map((item) => {
    if (!isObject(item)) return item;
    const out: Json = {};
    for (const [key, value] of Object.entries(item)) {
      if (keep.has(key)) out[key] = value;
      else dropped.set(key, (dropped.get(key) ?? 0) + 1);
    }
    return out;
  });
  for (const [key, n] of [...dropped].sort(([a], [b]) => compareText(a, b))) {
    warnings.push(`Archify field ${where}[].${named(key)} is not used by blastmap and was dropped (${n} of ${items.length})`);
  }
  return kept;
}

/** The architecture file an Archify diagram describes, the fields dropped on the way, or why it cannot be read. */
export function fromArchify(diagram: Json): ArchifyRead {
  const problems: string[] = [];
  if (diagram.schema_version !== 1) problems.push(`schema_version: expected 1, got ${JSON.stringify(diagram.schema_version) ?? "nothing"}`);
  if (diagram.diagram_type !== "architecture") {
    problems.push(`diagram_type: only Archify "architecture" diagrams can be read, got ${JSON.stringify(diagram.diagram_type) ?? "nothing"}`);
  }
  const components = Array.isArray(diagram.components) ? diagram.components : [];
  const unplaced = components.flatMap((c, i) => (isObject(c) && Array.isArray(c.pos) && Array.isArray(c.size) ? [] : [isObject(c) && typeof c.id === "string" ? c.id : `#${i}`]));
  if (unplaced.length) {
    const shown = unplaced.slice(0, 10).join(", ") + (unplaced.length > 10 ? ` and ${unplaced.length - 10} more` : "");
    problems.push(
      `components: ${shown} ${unplaced.length === 1 ? "has" : "have"} no pos and size. Archify grid/auto layouts aren't supported; place components by hand or use arch-from`,
    );
  }
  if (problems.length) return { ok: false, problems };

  const warnings: string[] = [];
  for (const key of Object.keys(diagram).sort(compareText)) {
    if (!KEEP.top.has(key)) {
      warnings.push(
        key === "layout"
          ? "Archify field layout is not used by blastmap and was dropped: every component's own pos and size are drawn"
          : `Archify field ${named(key)} is not used by blastmap and was dropped`,
      );
    }
  }
  const meta = isObject(diagram.meta) ? diagram.meta : {};
  for (const key of Object.keys(meta).sort(compareText)) if (!KEEP.meta.has(key)) warnings.push(`Archify field meta.${named(key)} is not used by blastmap and was dropped`);

  const file: Json = {
    ...(typeof meta.title === "string" ? { title: meta.title } : {}),
    ...(typeof meta.subtitle === "string" ? { subtitle: meta.subtitle } : {}),
    ...("source" in diagram ? { source: diagram.source } : {}),
    ...("severity" in diagram ? { severity: diagram.severity } : {}),
    ...("accept" in diagram ? { accept: diagram.accept } : {}),
    architecture: {
      components: pick(diagram.components, KEEP.components, "components", warnings),
      ...("boundaries" in diagram ? { boundaries: pick(diagram.boundaries, KEEP.boundaries, "boundaries", warnings) } : {}),
      ...("connections" in diagram ? { connections: pick(diagram.connections, KEEP.connections, "connections", warnings) } : {}),
    },
  };
  return { ok: true, file, warnings };
}
