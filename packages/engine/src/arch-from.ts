// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Generates a first architecture file from a document another tool writes, so nobody has
 * to place every card by hand:
 *
 * - an ArkWarden Diagram model (`diagram.model/v1`, from `arkwarden-diagram parse`): its
 *   nodes become components, toned by their kind, and its edges connections. The model
 *   names no Terraform address, so `match.resources` comes from the addresses the host
 *   found in the scanned checkout, joined to a node through the Terraform name its id is
 *   built from.
 * - an ArkWarden Graph export (`arkwarden-import/graph/v1`): one component per resource,
 *   module call and principal, toned by resource type, with the export's addresses as
 *   `match.resources` and one boundary per account and region when there is more than one.
 *
 * Only the fields read here are checked; anything else in the input is ignored. Positions
 * are the model's own when every node has one, else a layered layout: columns by the
 * longest path from a node nothing points at, rows ordered by their neighbours. The same
 * input always gives the same file.
 */

import { z } from "zod";

import { ARCHITECTURE_SCHEMA, type ArchitectureFile, DocumentError } from "./format.ts";
import { compareText } from "./text.ts";
import { parseArchitectureFile } from "./validate.ts";

const DIAGRAM_SCHEMA = "diagram.model/v1";
const GRAPH_SCHEMA = "arkwarden-import/graph/v1";

/** The part of a Diagram model read here. */
const diagramModelSchema = z.object({
  schema: z.literal(DIAGRAM_SCHEMA).optional(),
  nodes: z.array(
    z.object({
      id: z.string().min(1),
      category: z.string(),
      kind: z.string().min(1),
      label: z.string(),
      flag: z.object({ reason: z.string() }).nullable().optional(),
      position: z.object({ x: z.number(), y: z.number() }).optional(),
    }),
  ),
  edges: z.array(
    z.object({
      source: z.string().min(1),
      target: z.string().min(1),
      access: z.string().optional(),
      conditional: z.boolean().optional(),
    }),
  ),
});

/** The part of a Graph export read here. */
const graphExportSchema = z.object({
  schema: z.literal(GRAPH_SCHEMA),
  nodes: z.array(
    z.object({
      kind: z.string(),
      principal: z.string().optional(),
      type: z.string().optional(),
      id: z.string().optional(),
      account: z.string().optional(),
      region: z.string().optional(),
      address: z.string().optional(),
      root: z.string().optional(),
      module_address: z.string().optional(),
    }),
  ),
  edges: z.array(z.object({ from: z.number().int().min(0), to: z.number().int().min(0), kind: z.string().optional() })),
  redaction: z.object({ addresses: z.string().optional() }).optional(),
});

export type ArchFromOptions = {
  /** The scanned checkout, relative to where the file is written: becomes its `source`. */
  source?: string;
  /**
   * The Terraform addresses in the scanned checkout (`aws_s3_bucket.invoices`, `module.vpc`),
   * as `terraformBlocks` reads them. Only a Diagram model uses them: it names none itself.
   */
  addresses?: readonly string[];
};

export type ArchFromResult = {
  file: ArchitectureFile;
  /** What could not be generated and is left to the person: addresses no component took, a layout replaced. */
  notes: string[];
};

type Tone = { type: string; entry?: true; asset?: true };

type Draft = {
  id: string;
  label: string;
  sublabel?: string;
  tone: Tone;
  resources: string[];
  group?: string;
  pinned?: { x: number; y: number };
};

type Edge = { from: string; to: string; label?: string };

/** A card's size, and the gaps the layout leaves between columns and rows. */
const CARD: [number, number] = [160, 60];
const COLUMN = CARD[0] + 70;
const ROW = CARD[1] + 40;
const MARGIN = 40;
/** The space between two boundaries' bands, room for their outlines and labels. */
const BAND_GAP = 80;

/** Diagram's kinds, by the tone the card is drawn in. A kind not listed falls back to its category. */
const DIAGRAM_KINDS: Record<string, Tone> = {
  internet: { type: "external", entry: true },
  external: { type: "external" },
  "static-site": { type: "frontend" },
  "app-service": { type: "backend" },
  containers: { type: "backend" },
  functions: { type: "backend" },
  kubernetes: { type: "backend" },
  "virtual-machine": { type: "backend" },
  queue: { type: "messagebus" },
  "key-vault": { type: "security", asset: true },
};
const DIAGRAM_CATEGORIES: Record<string, Tone> = {
  compute: { type: "backend" },
  network: { type: "cloud" },
  storage: { type: "database", asset: true },
  identity: { type: "security" },
  observability: { type: "cloud" },
  edge: { type: "external" },
};

/** Terraform resource types (AWS, Azure, Google Cloud) by tone; the first pattern that matches wins, and anything else is cloud. */
const RESOURCE_TYPES: [RegExp, Tone][] = [
  [/secret|_kms_|key_vault/, { type: "security", asset: true }],
  [/_iam_|_role|_policy|identity|service_account|security_group|firewall|_waf|network_security/, { type: "security" }],
  [/_db_|_rds_|dynamodb|_s3_bucket$|storage_account|storage_container|storage_bucket|_sql|cosmosdb|redis|elasticache|bigquery|spanner|firestore|bigtable|docdb|neptune|redshift|_efs_|_ebs_volume/, { type: "database", asset: true }],
  [/_sqs_|_sns_|eventbridge|cloudwatch_event|kinesis|_msk_|servicebus|eventhub|pubsub|_mq_/, { type: "messagebus" }],
  [/amplify|static_site|static_web/, { type: "frontend" }],
  [/_instance$|lambda|_ecs_|_eks_|_function|container|app_service|web_app|kubernetes|cloud_run|virtual_machine|beanstalk|_batch_/, { type: "backend" }],
];

/** What a Diagram edge's access type is drawn as. */
const ACCESS_LABELS: Record<string, string> = { "runs-as": "runs as", read: "read", write: "write", admin: "admin", unscoped: "unscoped" };

/** `table[key]` when `table` has it as its own key: a key such as "constructor" or "__proto__" must not read Object.prototype. */
const own = <T>(table: Readonly<Record<string, T>>, key: string): T | undefined => (Object.hasOwn(table, key) ? table[key] : undefined);

const slug = (text: string) => text.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean).join("-");

/** The address `terraformBlocks` finds a resource's block under: no module path, no index. */
function localAddress(address: string): string {
  let bare = "";
  let depth = 0;
  for (const ch of address) {
    if (ch === "[") depth++;
    else if (ch === "]") depth = Math.max(0, depth - 1);
    else if (depth === 0) bare += ch;
  }
  const parts = bare.split(".");
  while (parts[0] === "module" && parts.length >= 4) parts.splice(0, 2);
  return parts.join(".");
}

/** The architecture file a Diagram model or a Graph export describes; throws a {@link DocumentError} for anything else. */
export function architectureFrom(input: unknown, options: ArchFromOptions = {}): ArchFromResult {
  const schema = typeof input === "object" && input !== null && "schema" in input ? input.schema : undefined;
  const notes: string[] = [];
  let drafts: Draft[];
  let edges: Edge[];
  let boundaries: { label: string; wraps: string[] }[] = [];
  if (schema === GRAPH_SCHEMA) ({ drafts, edges, boundaries } = fromGraph(read(graphExportSchema, input, "Invalid graph export"), notes));
  else if (schema === undefined || schema === DIAGRAM_SCHEMA) ({ drafts, edges } = fromDiagram(read(diagramModelSchema, input, "Invalid Diagram model"), options.addresses ?? [], notes));
  else throw new DocumentError("Unsupported input", [`schema: expected "${DIAGRAM_SCHEMA}" or "${GRAPH_SCHEMA}", got ${JSON.stringify(schema)}`]);

  drafts.sort((a, b) => compareText(a.id, b.id));
  const positions = place(drafts, edges, notes);
  const file = {
    schema: ARCHITECTURE_SCHEMA,
    ...(options.source === undefined ? {} : { source: options.source }),
    architecture: {
      components: drafts.map((d) => ({
        id: d.id,
        label: d.label,
        ...(d.sublabel === undefined ? {} : { sublabel: d.sublabel }),
        type: d.tone.type,
        pos: positions.get(d.id) as [number, number],
        size: CARD,
        ...(d.tone.entry ? { entry: true } : {}),
        ...(d.tone.asset ? { asset: true } : {}),
        ...(d.resources.length ? { match: { resources: [...d.resources].sort(compareText) } } : {}),
      })),
      boundaries: boundaries.map((b) => ({ label: b.label, kind: "region", wraps: [...b.wraps].sort(compareText) })),
      connections: edges,
    },
  };
  return { file: parseArchitectureFile(file), notes };
}

function read<T extends z.ZodType>(schema: T, input: unknown, what: string): z.infer<T> {
  const parsed = schema.safeParse(input);
  if (!parsed.success) throw new DocumentError(what, parsed.error.issues.map((i) => `${i.path.map(String).join(".") || "document"}: ${i.message}`));
  return parsed.data;
}

/** One connection per ordered pair (a label beats none, then text order), sorted, with no loops. */
function unique(edges: Edge[]): Edge[] {
  const sorted = edges.filter((e) => e.from !== e.to).sort((a, b) => compareText(a.from, b.from) || compareText(a.to, b.to) || compareText(a.label ?? "\uffff", b.label ?? "\uffff"));
  return sorted.filter((e, i) => i === 0 || e.from !== sorted[i - 1]?.from || e.to !== sorted[i - 1]?.to);
}

function fromDiagram(model: z.infer<typeof diagramModelSchema>, addresses: readonly string[], notes: string[]): { drafts: Draft[]; edges: Edge[] } {
  const problems: string[] = [];
  const ids = new Set<string>();
  model.nodes.forEach((n, i) => {
    if (ids.has(n.id)) problems.push(`nodes.${i}: duplicate id "${n.id}"`);
    ids.add(n.id);
  });
  model.edges.forEach((e, i) => {
    for (const end of [e.source, e.target]) if (!ids.has(end)) problems.push(`edges.${i}: unknown node "${end}"`);
  });
  if (problems.length) throw new DocumentError("Invalid Diagram model", problems);

  const drafts = model.nodes.map(
    (n): Draft => ({
      id: n.id,
      label: n.label,
      tone: own(DIAGRAM_KINDS, n.kind) ?? own(DIAGRAM_CATEGORIES, n.category) ?? { type: "cloud" },
      resources: [],
      ...(n.position ? { pinned: n.position } : {}),
    }),
  );
  const byId = new Map(drafts.map((d) => [d.id, d]));

  // A node drawn on its own for a block Diagram could not translate is labelled "<type> <name>".
  const exact = new Map<string, string>();
  for (const n of model.nodes) {
    const m = n.kind === "external" && n.flag ? /^([a-z][a-z0-9_]*) ([^\s]+)$/.exec(n.label) : null;
    if (m) exact.set(m[1] === "module" ? `module.${m[2]}` : `${m[1]}.${m[2]}`, n.id);
  }
  // Every other node's id is its kind and the slug of the Terraform name of the block it was read from.
  const named = model.nodes.filter((n) => n.kind !== "external" && n.kind !== "internet");
  const unclaimed: string[] = [];
  const ambiguous: string[] = [];
  for (const address of [...new Set(addresses)].sort(compareText)) {
    const name = slug(address.split(".").at(-1) ?? "");
    const owners = exact.has(address)
      ? [exact.get(address) as string]
      : named.filter((n) => n.id === `${n.kind}-${name}` || (n.id === name && (name === n.kind || name.startsWith(`${n.kind}-`)))).map((n) => n.id);
    if (owners.length === 1) byId.get(owners[0] as string)?.resources.push(address);
    else (owners.length ? ambiguous : unclaimed).push(address);
  }
  if (unclaimed.length) notes.push(`no component took ${unclaimed.join(", ")}: add each to a component's match.resources by hand`);
  if (ambiguous.length) notes.push(`more than one component could take ${ambiguous.join(", ")}: add each to a component's match.resources by hand`);
  // The shortest address is the primary block (aws_s3_bucket.invoices before aws_s3_bucket_acl.invoices).
  for (const d of drafts) d.sublabel = [...d.resources].sort((a, b) => a.length - b.length || compareText(a, b))[0] ?? d.id;

  const edges = model.edges.map((e): Edge => {
    const access = e.access === undefined ? undefined : (own(ACCESS_LABELS, e.access) ?? e.access);
    return { from: e.source, to: e.target, ...(access ? { label: e.conditional ? `${access}, conditional` : access } : {}) };
  });
  return { drafts, edges: unique(edges) };
}

function fromGraph(graph: z.infer<typeof graphExportSchema>, notes: string[]): { drafts: Draft[]; edges: Edge[]; boundaries: { label: string; wraps: string[] }[] } {
  const problems = graph.edges.flatMap((e, i) => [e.from, e.to].filter((end) => end >= graph.nodes.length).map((end) => `edges.${i}: no node ${end}`));
  if (problems.length) throw new DocumentError("Invalid graph export", problems);
  const plain = (graph.redaction?.addresses ?? "plain") === "plain";
  if (!plain) notes.push(`the export's addresses are ${graph.redaction?.addresses}: match.resources is left empty`);

  // A node's own description, then ids handed out in that order, so an id never depends on where the export lists a node.
  const described = graph.nodes.map((n, index) => {
    const address = plain ? (n.kind === "module" ? n.module_address : n.address) : undefined;
    const name = n.kind === "principal" ? [n.principal ?? "principal", n.id].filter(Boolean).join(" ") : (address ?? `${n.type ?? n.kind} ${n.id ?? index}`);
    // A principal is not in a region, so it sits outside every boundary.
    const region = n.kind === "principal" ? "" : [n.account, n.region].filter(Boolean).join(" ");
    const sort = [region, n.root ?? "", name].join("\n");
    return { n, index, address, name, region, sort };
  });
  const ids = new Map<number, string>();
  const taken = new Set<string>();
  for (const d of [...described].sort((a, b) => compareText(a.sort, b.sort) || a.index - b.index)) {
    // A component id starts with a letter and is at most 128 characters, room left for a suffix.
    const text = (slug(d.name) || slug(d.n.kind) || "node").slice(0, 100).replace(/-$/, "");
    const base = /^[a-z]/.test(text) ? text : `n-${text}`;
    let id = base;
    for (let i = 2; taken.has(id); i++) id = `${base}-${i}`;
    taken.add(id);
    ids.set(d.index, id);
  }

  // A boundary per account and region, only when the export spans more than one.
  const banded = new Set(described.flatMap((d) => (d.region ? [d.region] : []))).size > 1;
  const claims = new Map<string, Draft[]>();
  const drafts = described.map(({ n, index, address, name, region }): Draft => {
    const tone: Tone =
      n.kind === "principal"
        ? n.principal === "public"
          ? { type: "external", entry: true }
          : { type: ["role", "user", "group", "service_account"].includes(n.principal ?? "") ? "security" : "external" }
        : n.kind === "module"
          ? { type: "cloud" }
          : (RESOURCE_TYPES.find(([re]) => re.test(n.type ?? ""))?.[1] ?? { type: "cloud" });
    const draft: Draft = { id: ids.get(index) as string, label: name, sublabel: n.kind === "resource" ? (n.type ?? n.kind) : n.kind, tone, resources: [], ...(banded && region ? { group: region } : {}) };
    if (address) {
      const local = localAddress(address);
      const owners = claims.get(local);
      if (owners) owners.push(draft);
      else claims.set(local, [draft]);
    }
    return draft;
  });
  const ambiguous: string[] = [];
  for (const [address, owners] of [...claims].sort(([a], [b]) => compareText(a, b))) {
    if (owners.length === 1) owners[0]?.resources.push(address);
    else ambiguous.push(address);
  }
  if (ambiguous.length) notes.push(`more than one component has ${ambiguous.join(", ")}: add each to a component's match.resources by hand`);

  const edges = unique(
    graph.edges.map((e): Edge => {
      const label = e.kind && e.kind !== "reference" ? e.kind.replace(/^can_/, "can ") : undefined;
      return { from: ids.get(e.from) as string, to: ids.get(e.to) as string, ...(label ? { label } : {}) };
    }),
  );

  const groups = new Map<string, string[]>();
  for (const d of drafts) {
    if (!d.group) continue;
    const wraps = groups.get(d.group);
    if (wraps) wraps.push(d.id);
    else groups.set(d.group, [d.id]);
  }
  const boundaries = [...groups].sort(([a], [b]) => compareText(a, b)).map(([label, wraps]) => ({ label, wraps }));
  return { drafts, edges, boundaries };
}

/** Every card's top-left corner: the model's own positions when all have one, else a layered layout, one band per group. */
function place(drafts: Draft[], edges: Edge[], notes: string[]): Map<string, [number, number]> {
  const pinned = drafts.filter((d) => d.pinned).length;
  if (drafts.length && pinned === drafts.length) {
    return new Map(drafts.map((d) => [d.id, [Math.round(d.pinned?.x ?? 0), Math.round(d.pinned?.y ?? 0)]]));
  }
  if (pinned) notes.push(`${pinned} of ${drafts.length} nodes had a position: all were laid out afresh`);

  const out = new Map<string, [number, number]>();
  const bands = new Map<string, Draft[]>();
  for (const d of drafts) {
    const band = bands.get(d.group ?? "");
    if (band) band.push(d);
    else bands.set(d.group ?? "", [d]);
  }
  let top = MARGIN;
  for (const [, members] of [...bands].sort(([a], [b]) => compareText(a, b))) {
    const inBand = new Set(members.map((d) => d.id));
    const height = layered(
      members.map((d) => d.id),
      edges.filter((e) => inBand.has(e.from) && inBand.has(e.to)),
      top,
      out,
    );
    top += height + BAND_GAP;
  }
  return out;
}

/**
 * A left-to-right layered layout of `ids` (sorted) under `edges`, from `top` down; returns the
 * height it took. Cycles are broken by depth-first search in id order, each node's column is
 * the longest path to it, and rows are ordered by a few barycentre sweeps. A node with no
 * edge goes in a grid under the rest, so it does not stretch the first column.
 */
function layered(ids: string[], edges: Edge[], top: number, out: Map<string, [number, number]>): number {
  const succ = new Map<string, string[]>(ids.map((id) => [id, []]));
  const pred = new Map<string, string[]>(ids.map((id) => [id, []]));
  for (const e of edges) {
    succ.get(e.from)?.push(e.to);
    pred.get(e.to)?.push(e.from);
  }
  const linked = ids.filter((id) => succ.get(id)?.length || pred.get(id)?.length);
  const alone = ids.filter((id) => !succ.get(id)?.length && !pred.get(id)?.length);

  // Back edges, found from the nodes nothing points at first, are left out of the ranking.
  // The search keeps its own stack, so a long chain of connections cannot overflow the call stack.
  const state = new Map<string, 1 | 2>();
  const back = new Set<string>();
  const order: string[] = []; // every node after all it points at (forward edges only)
  for (const root of [...linked.filter((n) => !pred.get(n)?.length), ...linked]) {
    if (state.has(root)) continue;
    state.set(root, 1);
    const stack: { id: string; next: number }[] = [{ id: root, next: 0 }];
    while (stack.length > 0) {
      const frame = stack[stack.length - 1] as { id: string; next: number };
      const targets = succ.get(frame.id) ?? [];
      if (frame.next < targets.length) {
        const next = targets[frame.next++] as string;
        if (state.get(next) === 1) back.add(`${frame.id}\n${next}`);
        else if (!state.has(next)) {
          state.set(next, 1);
          stack.push({ id: next, next: 0 });
        }
      } else {
        state.set(frame.id, 2);
        order.push(frame.id);
        stack.pop();
      }
    }
  }
  const forward = (from: string, to: string) => !back.has(`${from}\n${to}`);

  // Each node's column is the longest forward path to it: in reverse finishing order every
  // node comes after everything that points at it.
  const rank = new Map<string, number>();
  for (const id of order.toReversed()) {
    let r = 0;
    for (const p of pred.get(id) ?? []) if (forward(p, id)) r = Math.max(r, (rank.get(p) ?? 0) + 1);
    rank.set(id, r);
  }
  const columns: string[][] = [];
  for (const id of linked) {
    const r = rank.get(id) ?? 0;
    const column = columns[r];
    if (column) column.push(id);
    else columns[r] = [id];
  }

  const row = new Map<string, number>();
  for (const column of columns) for (const [i, id] of column.entries()) row.set(id, i);
  const sweep = (column: string[], neighbours: Map<string, string[]>) => {
    const centre = (id: string) => {
      const rows = (neighbours.get(id) ?? []).flatMap((n) => (row.has(n) && rank.get(n) !== rank.get(id) ? [row.get(n) as number] : []));
      return rows.length ? rows.reduce((a, b) => a + b, 0) / rows.length : (row.get(id) as number);
    };
    const keyed = column.map((id) => ({ id, key: centre(id), was: row.get(id) as number }));
    keyed.sort((a, b) => a.key - b.key || a.was - b.was);
    for (const [i, k] of keyed.entries()) {
      column[i] = k.id;
      row.set(k.id, i);
    }
  };
  for (let pass = 0; pass < 4; pass++) {
    for (const column of columns.slice(1)) sweep(column, pred);
    for (const column of columns.slice(0, -1).toReversed()) sweep(column, succ);
  }

  const tallest = columns.reduce((most, c) => Math.max(most, c.length), 0);
  for (const [c, column] of columns.entries()) {
    const offset = ((tallest - column.length) * ROW) / 2;
    for (const [r, id] of column.entries()) out.set(id, [MARGIN + c * COLUMN, Math.round(top + offset + r * ROW)]);
  }
  const perRow = Math.max(4, columns.length);
  const gridTop = top + tallest * ROW;
  for (const [i, id] of alone.entries()) out.set(id, [MARGIN + (i % perRow) * COLUMN, gridTop + Math.floor(i / perRow) * ROW]);
  const rows = tallest + Math.ceil(alone.length / perRow);
  return Math.max(0, rows * ROW - (ROW - CARD[1]));
}
