// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Works out how a bound finding spreads across the architecture graph.
 *
 * - code and dependency findings: the shortest walk in from an entry component, plus every
 *   asset within BLAST_HOPS outward. A dependency's way in is "inferred": nothing shows the
 *   vulnerable function is called.
 * - config findings stay put, unless the rule is known to expose the resource to the
 *   internet (an arc from the entry) or to grant broad access (outward to assets, like
 *   code). The rule lists live in rules.ts.
 * - a SARIF codeFlow that crosses components becomes a "proven" path and wins over any
 *   weaker evidence for the same hop.
 * - low-severity findings are left contained to keep the map quiet.
 */

import type { Evidence, FindingKind, Path, Severity } from "./format.ts";
import { EXPOSES, GRANTS, normalizeRuleId } from "./rules.ts";
import { compareText } from "./text.ts";

const BLAST_HOPS = 2;

const RANK: Readonly<Record<Evidence, number>> = { proven: 0, reachable: 1, inferred: 2 };

export type Graph = {
  out: Map<string, string[]>;
  into: Map<string, string[]>;
  entries: string[];
  assets: Set<string>;
};

export function createGraph(architecture: {
  components: readonly { id: string; entry?: boolean | undefined; asset?: boolean | undefined }[];
  connections?: readonly { from: string; to: string }[] | undefined;
}): Graph {
  const out = new Map<string, string[]>();
  const into = new Map<string, string[]>();
  for (const c of architecture.components) {
    out.set(c.id, []);
    into.set(c.id, []);
  }
  for (const e of architecture.connections ?? []) {
    out.get(e.from)?.push(e.to);
    into.get(e.to)?.push(e.from);
  }
  const entries = architecture.components.filter((c) => c.entry).map((c) => c.id);
  const assets = new Set(architecture.components.filter((c) => c.asset).map((c) => c.id));
  return { out, into, entries, assets };
}

/** Walks back from `end` along `prev` and returns the nodes in walk order. */
function trace(prev: Map<string, string | null>, end: string, reverse: boolean): string[] {
  const nodes: string[] = [];
  for (let n: string | null | undefined = end; n != null; n = prev.get(n)) nodes.push(n);
  return reverse ? nodes.toReversed() : nodes;
}

/**
 * Walks already worked out, per graph and starting component: a scan of thousands of results
 * mostly lands on few components, and each walk costs a pass over the graph. The node lists
 * are only read, never changed, by their callers.
 */
const walks = new WeakMap<Graph, { in: Map<string, string[] | null>; out: Map<string, string[][]> }>();
function walksOf(graph: Graph) {
  const known = walks.get(graph);
  if (known) return known;
  const fresh = { in: new Map<string, string[] | null>(), out: new Map<string, string[][]>() };
  walks.set(graph, fresh);
  return fresh;
}

/** The shortest walk from any entry to `target`, as a node list, or null. */
function pathFromEntry(graph: Graph, target: string): string[] | null {
  const cache = walksOf(graph).in;
  if (!cache.has(target)) cache.set(target, searchFromEntry(graph, target));
  return cache.get(target) ?? null;
}

function searchFromEntry(graph: Graph, target: string): string[] | null {
  if (graph.entries.includes(target)) return null;
  const prev = new Map<string, string | null>([[target, null]]);
  const queue = [target];
  for (let head = 0; head < queue.length; head++) {
    const id = queue[head] as string;
    if (graph.entries.includes(id)) return trace(prev, id, false);
    for (const from of graph.into.get(id) ?? []) {
      if (!prev.has(from)) {
        prev.set(from, id);
        queue.push(from);
      }
    }
  }
  return null;
}

/** The entry that reaches `origin` directly: one with a connection to it, else the first entry. Undefined for an entry itself, or when the graph has none. */
function entryFor(graph: Graph, origin: string): string | undefined {
  if (graph.entries.includes(origin)) return undefined;
  return graph.entries.find((id) => graph.out.get(id)?.includes(origin)) ?? graph.entries[0];
}

/** Walks outward from `origin` up to `hops` steps, stopping at assets. One node list per asset reached. */
function pathsToAssets(graph: Graph, origin: string, hops = BLAST_HOPS): string[][] {
  const cache = walksOf(graph).out;
  const key = `${hops}|${origin}`;
  if (!cache.has(key)) cache.set(key, searchToAssets(graph, origin, hops));
  return cache.get(key) ?? [];
}

function searchToAssets(graph: Graph, origin: string, hops: number): string[][] {
  const prev = new Map<string, string | null>([[origin, null]]);
  let frontier = [origin];
  const found: string[][] = [];
  for (let depth = 0; depth < hops && frontier.length; depth++) {
    const next: string[] = [];
    for (const id of frontier) {
      for (const to of graph.out.get(id) ?? []) {
        if (prev.has(to)) continue;
        prev.set(to, id);
        if (graph.assets.has(to)) found.push(trace(prev, to, true));
        else next.push(to);
      }
    }
    frontier = next;
  }
  return found;
}

/** Collapses paths so each hop keeps its strongest evidence, then joins consecutive hops of equal evidence back into paths. */
export function mergePaths(paths: readonly Path[]): Path[] {
  const best = new Map<string, { from: string; to: string; evidence: Evidence }>();
  for (const p of paths) {
    for (let i = 0; i < p.nodes.length - 1; i++) {
      const from = p.nodes[i] as string;
      const to = p.nodes[i + 1] as string;
      const key = `${from}>${to}`;
      const known = best.get(key);
      if (!known) best.set(key, { from, to, evidence: p.evidence });
      else if (RANK[p.evidence] < RANK[known.evidence]) known.evidence = p.evidence;
    }
  }
  const merged: Path[] = [];
  for (const { from, to, evidence } of best.values()) {
    const last = merged.at(-1);
    if (last && last.evidence === evidence && last.nodes.at(-1) === from) last.nodes.push(to);
    else merged.push({ evidence, nodes: [from, to] });
  }
  return merged;
}

/** What spreading needs to know about a bound finding. */
export type SpreadInput = {
  kind: FindingKind;
  rule?: string | undefined;
  severity: Severity;
  component?: string | undefined;
  /** The components a SARIF codeFlow passes through, in order, without repeats in a row. */
  flowComponents?: readonly string[] | undefined;
};

export function spread(graph: Graph, finding: SpreadInput): { paths: Path[]; impact: string[] } {
  const origin = finding.component;
  if (!origin) return { paths: [], impact: [] };
  const paths: Path[] = [];
  const impact = new Set<string>();
  const flow = finding.flowComponents ?? [];
  if (flow.length > 1) paths.push({ evidence: "proven", nodes: [...flow] });

  const outward = (evidence: Evidence) => {
    for (const nodes of pathsToAssets(graph, flow.at(-1) ?? origin)) {
      paths.push({ evidence, nodes });
      impact.add(nodes.at(-1) as string);
    }
  };

  if (finding.severity !== "low") {
    if (finding.kind === "config") {
      const rule = normalizeRuleId(finding.rule ?? "");
      // Exposure is direct: the internet reaches the resource itself, not by walking
      // through the services in front of it. The viewer draws an arc when no connection
      // joins the two.
      const entry = EXPOSES.has(rule) ? entryFor(graph, origin) : undefined;
      if (entry) paths.push({ evidence: "reachable", nodes: [entry, origin] });
      if (GRANTS.has(rule)) outward("reachable");
    } else {
      const evidence = finding.kind === "dependency" ? "inferred" : "reachable";
      const walk = pathFromEntry(graph, flow[0] ?? origin);
      if (walk) paths.push({ evidence, nodes: walk });
      outward(evidence);
    }
  }
  // A config finding on an asset weakens the asset itself (encryption, backups), whatever
  // its severity.
  if (graph.assets.has(origin) && (finding.kind === "config" || finding.severity !== "low")) impact.add(origin);

  return { paths: mergePaths(paths), impact: [...impact] };
}

/** The components one hop from `id`, along a connection either way, in id order. What a deleted or replaced component takes with it. */
export function connected(graph: Graph, id: string): string[] {
  const near = new Set([...(graph.out.get(id) ?? []), ...(graph.into.get(id) ?? [])]);
  near.delete(id);
  return [...near].sort(compareText);
}

/**
 * What a change that opens `origin` to anyone who can reach it exposes, worked out as a config
 * finding on an exposing rule is: the entry reaches the component directly, and from there every
 * asset within BLAST_HOPS outward (the component itself when it is one). Null when the graph
 * has no entry, or `origin` is one.
 */
export function exposure(graph: Graph, origin: string): { entry: string; assets: string[] } | null {
  const entry = entryFor(graph, origin);
  if (!entry) return null;
  const assets = new Set(pathsToAssets(graph, origin).map((nodes) => nodes.at(-1) as string));
  if (graph.assets.has(origin)) assets.add(origin);
  return { entry, assets: [...assets].sort(compareText) };
}
