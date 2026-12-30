// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The blastmap viewer: renders an Archify-style architecture map from the embedded blast
 * document and traces how each finding spreads across it. All data text goes in through
 * textContent or SVG attributes, never through innerHTML.
 *
 * Only types come from the engine: this file is bundled alone into the page
 * (`npm run viewer:gen`), so the constants it needs are its own.
 */

import type { BlastDocument, Change, Component, Evidence, Finding, PlanChange, Severity } from "@arkwarden/blastmap-engine/format";

import { ACTION_SIGN, actionWord, changeSections, componentMarks, type LiveAction, planWarnings, tagText, valueText } from "./changes.ts";
import { bounds, midpoint, nestLevels, pathData, type Pt, type Rect, routeLinks } from "./layout.ts";
import { estimateWidth, fixTaskText, plainText, toneLabel, toneOf, truncate, weakestEvidence } from "./text.ts";

const SVG_NS = "http://www.w3.org/2000/svg";
const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low"];
const EVIDENCE: readonly Evidence[] = ["proven", "reachable", "inferred"];
const CHANGES: readonly Change[] = ["new", "fixed", "unchanged"];
const SEV_LETTER: Record<Severity, string> = { critical: "C", high: "H", medium: "M", low: "L" };
const SEV_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
// In a comparison, what changed comes first.
const CHANGE_RANK: Record<Change, number> = { new: 0, fixed: 1, unchanged: 2 };

type ViewFinding = Finding & { exposed: boolean };
type Hop = { from: string; to: string; evidence: Evidence };
type Box = { x: number; y: number; w: number; h: number; cx: number; cy: number };
type Attrs = Record<string, string | number | ((event: Event) => void)>;

const $ = <T extends Element = HTMLElement>(selector: string): T => {
  const found = document.querySelector<T>(selector);
  if (!found) throw new Error(`the page has no ${selector}`);
  return found;
};

const data = JSON.parse($("#blastmap-data").textContent ?? "{}") as BlastDocument;
const arch = data.architecture;
const byId = new Map(arch.components.map((c) => [c.id, c]));
const entryIds = new Set(arch.components.filter((c) => c.entry).map((c) => c.id));
const findings: ViewFinding[] = data.findings
  .map((f) => ({ ...f, exposed: f.paths.some((p) => entryIds.has(p.nodes[0] ?? "")) }))
  .sort(
    (a, b) =>
      (a.change ? CHANGE_RANK[a.change] : 0) - (b.change ? CHANGE_RANK[b.change] : 0) ||
      SEV_RANK[a.severity] - SEV_RANK[b.severity] ||
      (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
  );
const toolsOf = (f: Finding) => [f.tool, ...(f.also ?? []).map((a) => a.tool)];
const compare = data.compare ?? null;
const live = (f: Finding) => f.change !== "fixed";
const tools = [...new Set(findings.flatMap(toolsOf))].sort();

const changes = data.changes ?? [];
const marks = componentMarks(changes);
const sections = changeSections(changes, new Set(arch.components.filter((c) => c.asset).map((c) => c.id)));
const manyRoots = (data.plan?.roots.length ?? 0) > 1;
/** The open high and critical findings on a component: a change there lands on a known weakness. */
const weakSpots = (id: string | null | undefined) =>
  id == null ? [] : findings.filter((f) => f.component === id && f.change !== "fixed" && !f.accepted && SEV_RANK[f.severity] <= SEV_RANK.high);

const state = {
  sev: new Set<Severity>(SEVERITIES),
  tools: new Set(tools),
  evidence: new Set<Evidence>(EVIDENCE),
  exposedOnly: false,
  showAll: false,
  showAccepted: false,
  query: "",
  selected: null as string | null,
  // A plan is what the reader came for: start with its marks on the whole map, not one finding's trace.
  selectedChange: null as number | null,
  explicitNone: marks.size > 0,
  change: new Set<Change>(compare ? ["new", "fixed"] : CHANGES),
  grouped: false,
};

// ---------- helpers ----------
function el(tag: string, attrs: Attrs = {}, text?: string): HTMLElement {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (typeof v === "function") node.addEventListener(k.slice(2), v);
    else if (k === "style") node.style.cssText = String(v);
    else node.setAttribute(k, String(v));
  }
  if (text !== undefined) node.textContent = text;
  return node;
}
function svg(tag: string, attrs: Record<string, string | number> = {}, text?: string): SVGElement {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
  if (text !== undefined) node.textContent = text;
  return node;
}
const sevVar = (s: Severity) => `var(--sev-${s})`;
const name = (id: string | null | undefined) => (id == null ? "" : (byId.get(id)?.label ?? id));
const locText = (f: Finding) => (f.location ? plainText(`${f.location.file}${f.location.line ? `:${f.location.line}` : ""}`) : "");
const onMap = (f: Finding): f is Finding & { component: string } => f.component != null && byId.has(f.component);

function isVisible(f: ViewFinding): boolean {
  if (!state.sev.has(f.severity) || !toolsOf(f).some((t) => state.tools.has(t))) return false;
  if (f.accepted && !state.showAccepted) return false;
  if (compare && f.change && !state.change.has(f.change)) return false;
  if (state.exposedOnly && !f.exposed) return false;
  if (state.query) {
    const hay = `${f.id} ${f.title} ${f.rule ?? ""} ${f.tool} ${locText(f)} ${name(f.component)}`.toLowerCase();
    if (!hay.includes(state.query)) return false;
  }
  return true;
}
const visibleFindings = () => findings.filter(isVisible);

function hopsOf(f: Finding): Hop[] {
  const hops: Hop[] = [];
  for (const p of f.paths) {
    if (!state.evidence.has(p.evidence)) continue;
    for (let i = 0; i < p.nodes.length - 1; i++) hops.push({ from: p.nodes[i] as string, to: p.nodes[i + 1] as string, evidence: p.evidence });
  }
  return hops;
}

// ---------- geometry ----------
const box = (c: Component): Box => ({
  x: c.pos[0],
  y: c.pos[1],
  w: c.size[0],
  h: c.size[1],
  cx: c.pos[0] + c.size[0] / 2,
  cy: c.pos[1] + c.size[1] / 2,
});
const boxOf = (id: string) => box(byId.get(id) as Component);
const rects: ReadonlyMap<string, Rect> = new Map(arch.components.map((c) => [c.id, box(c)]));
// Every connection routed together, so lines that share a side spread out and a→b runs beside b→a.
const routes = routeLinks(rects, arch.connections);

/** A hop with no authored connection (a bucket made public) arcs over the top of the map instead of borrowing a connection's line. */
function arc(fromId: string, toId: string): string {
  const a = boxOf(fromId);
  const b = boxOf(toId);
  const top = Math.min(a.y, b.y) - 70;
  return `M${a.cx},${a.y} C${a.cx},${top} ${b.cx},${top} ${b.cx},${b.y}`;
}
/** A hop follows its connection's line, backwards when it runs against the connection. */
function hopPath(h: Hop): string {
  const i = arch.connections.findIndex((e) => e.from === h.from && e.to === h.to);
  if (i >= 0) return pathData(routes[i] as Pt[]);
  const j = arch.connections.findIndex((e) => e.from === h.to && e.to === h.from);
  if (j >= 0) return pathData((routes[j] as Pt[]).toReversed());
  return arc(h.from, h.to);
}

// A frame holding other frames stands further off its cards, one step per level held, so
// nested frames never share a line.
const frameLevels = nestLevels(arch.boundaries.map((b) => b.wraps));
function boundaryRect(b: BlastDocument["architecture"]["boundaries"][number], level: number) {
  const r = bounds(b.wraps.filter((id) => byId.has(id)).map(boxOf));
  if (!r) return null;
  const pad = (b.kind === "security-group" ? 14 : 26) + level * 20;
  return { x: r.x - pad, y: r.y - pad - 16, w: r.w + 2 * pad, h: r.h + 2 * pad + 16 };
}

// ---------- text that fits ----------
/** The rendered width of an SVG text, or an estimate when the page has not laid it out (a hidden or detached map). */
const widthOf = (node: SVGElement, perChar: number) => (node as SVGTextElement).getComputedTextLength?.() || estimateWidth(node.textContent ?? "", perChar);
/** Cuts the text in `node` to `max` wide, with an ellipsis; the full text stays in the card's <title>. */
function fit(node: SVGElement, text: string, max: number, perChar: number): void {
  node.textContent = truncate(text, max, (s) => {
    node.textContent = s;
    return widthOf(node, perChar);
  });
}

// ---------- static map ----------
const map = $<SVGSVGElement>("#map");
const LAYER_NAMES = ["boundaries", "edges", "faint", "hops", "rings", "nodes", "badges", "marks"] as const;
const layers = Object.fromEntries(LAYER_NAMES.map((n) => [n, svg("g", { class: n })])) as Record<(typeof LAYER_NAMES)[number], SVGElement>;
/** The whole map, as the viewBox shows it at 100%; zoom and pan move a view inside it. */
let extent: Rect = { x: 0, y: 0, w: 600, h: 160 };

function buildMap(): void {
  const all = bounds(arch.components.map(box));
  const defs = svg("defs");
  const markers: [string, string][] = [["edge", "var(--lane-stroke)"], ["fixed", "var(--muted)"], ...SEVERITIES.map((s): [string, string] => [s, sevVar(s)])];
  for (const [id, color] of markers) {
    const m = svg("marker", {
      id: `arrowhead-${id}`,
      viewBox: "0 0 10 7",
      refX: 9,
      refY: 3.5,
      markerWidth: 9,
      markerHeight: 7,
      orient: "auto-start-reverse",
      markerUnits: "userSpaceOnUse",
    });
    m.append(svg("polygon", { points: "0,7 10,3.5 0,0", style: `fill:${color}` }));
    defs.append(m);
  }
  map.append(defs, ...LAYER_NAMES.map((n) => layers[n]));

  if (!all) {
    map.setAttribute("viewBox", `${extent.x} ${extent.y} ${extent.w} ${extent.h}`);
    layers.nodes.append(svg("text", { class: "empty-map", x: extent.w / 2, y: extent.h / 2, "text-anchor": "middle" }, "This architecture has no components to draw."));
    return;
  }
  extent = { x: all.x - 60, y: all.y - 110, w: all.w + 120, h: all.h + 160 };
  map.setAttribute("viewBox", `${extent.x} ${extent.y} ${extent.w} ${extent.h}`);

  arch.boundaries.forEach((b, i) => {
    const r = boundaryRect(b, frameLevels[i] ?? 0);
    if (!r) return;
    const g = svg("g", { class: "boundary" });
    g.append(svg("rect", { class: `frame ${b.kind === "security-group" ? "security-group" : "region"}`, x: r.x, y: r.y, width: r.w, height: r.h, rx: b.kind === "security-group" ? 8 : 14 }));
    const chipRect = svg("rect", { class: "chip", x: r.x + 14, y: r.y - 9, height: 18, rx: 5 });
    const text = svg("text", { x: r.x + 22, y: r.y + 3.5 });
    g.append(chipRect, text, svg("title", {}, b.label));
    layers.boundaries.append(g);
    fit(text, b.label.toUpperCase(), Math.max(40, r.w - 44), 6.4);
    chipRect.setAttribute("width", String(widthOf(text, 6.4) + 16));
  });

  arch.connections.forEach((e, i) => {
    const points = routes[i] as Pt[];
    const g = svg("g", { class: "edge", "data-from": e.from, "data-to": e.to });
    g.append(svg("path", { d: pathData(points), "marker-end": "url(#arrowhead-edge)" }));
    layers.edges.append(g);
    if (e.label) {
      const [mx, my] = midpoint(points);
      const label = svg("rect", { y: my - 8, height: 16, rx: 7 });
      const text = svg("text", { x: mx, y: my + 3.3, "text-anchor": "middle" });
      g.append(label, text, svg("title", {}, e.label));
      fit(text, e.label, 160, 5.9);
      const w = widthOf(text, 5.9) + 12;
      label.setAttribute("x", String(mx - w / 2));
      label.setAttribute("width", String(w));
    }
  });

  for (const c of arch.components) {
    const b = box(c);
    const tone = toneOf(c.type);
    const g = svg("g", { class: "node", "data-node-id": c.id, tabindex: 0, role: "button" });
    const action = marks.get(c.id)?.action;
    // A changing card is tinted by what happens to it; its tone stays in the small square and word.
    const fill = action ? `color-mix(in srgb, var(--act-${action}) 18%, var(--mask))` : `color-mix(in srgb, var(--${tone}-stroke) 13%, var(--mask))`;
    const stroke = action ? `var(--act-${action})` : `color-mix(in srgb, var(--${tone}-stroke) 72%, var(--mask))`;
    g.append(svg("rect", { class: "card", x: b.x, y: b.y, width: b.w, height: b.h, rx: 8, style: `fill:${fill};stroke:${stroke}` }));
    g.append(svg("rect", { x: b.x + 10, y: b.y + 11, width: 6, height: 6, rx: 1.5, style: `fill:var(--${tone}-stroke)` }));
    const kind = svg("text", { class: "kind", x: b.x + 21, y: b.y + 17 });
    const title = svg("text", { class: "title", x: b.x + 10, y: b.y + 35 });
    const sublabel = c.sublabel ? svg("text", { class: "sublabel", x: b.x + 10, y: b.y + 50 }) : null;
    g.append(kind, title, ...(sublabel ? [sublabel] : []), svg("title", {}, [c.label, c.sublabel].filter(Boolean).join(" · ")));
    layers.nodes.append(g);
    // Kind is uppercase with tracking; titles are 12px semibold, sublabels 10px.
    fit(kind, (c.kind ?? toneLabel(tone)).toUpperCase(), b.w - 31, 6.2);
    fit(title, c.label, b.w - 20, 7.4);
    if (sublabel && c.sublabel) fit(sublabel, c.sublabel, b.w - 20, 6.1);
    g.addEventListener("click", () => selectOnCard(c.id));
    g.addEventListener("keydown", (ev) => {
      if (ev instanceof KeyboardEvent && (ev.key === "Enter" || ev.key === " ")) {
        ev.preventDefault();
        selectOnCard(c.id);
      }
    });
  }
  drawMarks();
}

/** A pill of words on a card's edge; `warn` adds a drawn warning triangle. */
function pill(x: number, y: number, text: string, cls: string, warn = false): SVGElement {
  const g = svg("g", { class: cls });
  const w = text.length * 5.9 + 12 + (warn ? 13 : 0);
  g.append(svg("rect", { x, y, width: w, height: 16, rx: 4 }), svg("text", { x: x + 6, y: y + 11.5 }, text));
  if (warn) g.append(svg("path", { class: "warn", d: `M${x + w - 11},${y + 3.5} l5,9 h-10 z m0,3.5 v2.5 m0,1.5 v0.5` }));
  return g;
}

/** The plan's marks: a tag on every changing card, an outline and a tag on every affected one. */
function drawMarks(): void {
  for (const [id, mark] of marks) {
    if (!byId.has(id)) continue;
    const b = boxOf(id);
    const g = svg("g", { class: "mark", "data-node-id": id });
    if (mark.affected) {
      g.append(svg("rect", { class: "affected-ring", x: b.x - 9, y: b.y - 9, width: b.w + 18, height: b.h + 18, rx: 15 }));
      g.append(pill(b.x - 2, b.y - 17, "AFFECTED", "affected-tag"));
    }
    if (mark.action) {
      const weak = weakSpots(id).length > 0;
      const tag = pill(b.x + 8, b.y + b.h - 8, tagText(mark.action, mark.count), `act-tag ${mark.action}`, weak);
      tag.setAttribute("tabindex", "0");
      tag.setAttribute("role", "button");
      tag.setAttribute("aria-label", `${name(id)}: planned ${mark.action}${mark.count > 1 ? `, ${mark.count} changes` : ""}${weak ? ", has an open high or critical finding" : ""}. Enter shows the change`);
      const open = () => selectChange(sections.planned.find((i) => changes[i]?.component === id && changes[i]?.action === mark.action) ?? null);
      tag.addEventListener("click", open);
      tag.addEventListener("keydown", (ev) => {
        if (ev instanceof KeyboardEvent && (ev.key === "Enter" || ev.key === " ")) {
          ev.preventDefault();
          open();
        }
      });
      g.append(tag);
    }
    layers.marks.append(g);
  }
}

/** The live findings shown on a card, in list order: what its badge counts. */
const findingsOn = (id: string, visible: ViewFinding[]) => visible.filter((f) => f.component === id && live(f));

/** Selects the first finding on a card, or says there is none to select. */
function selectOnCard(id: string): void {
  const first = findingsOn(id, visibleFindings())[0];
  if (first) select(first.id);
  else {
    const change = sections.planned.find((i) => changes[i]?.component === id);
    if (change !== undefined) selectChange(change);
  }
}

// ---------- dynamic render ----------
function currentSelection(visible: ViewFinding[]): ViewFinding | null {
  if (state.selected && visible.some((f) => f.id === state.selected)) return findings.find((f) => f.id === state.selected) ?? null;
  if (state.explicitNone) return null;
  return visible[0] ?? null;
}

function drawHops(f: Finding, layer: SVGElement, faint: boolean): void {
  for (const h of hopsOf(f)) {
    if (!byId.has(h.from) || !byId.has(h.to)) continue;
    layer.append(
      svg("path", {
        class: `hop ${h.evidence}${faint ? " faint" : ""}${live(f) ? "" : " fixed"}`,
        d: hopPath(h),
        style: `stroke:${sevVar(f.severity)}`,
        // A fixed finding's hops keep a grey arrowhead, so its direction survives the grey.
        "marker-end": faint ? "" : live(f) ? `url(#arrowhead-${f.severity})` : "url(#arrowhead-fixed)",
      }),
    );
  }
}

function renderMap(visible: ViewFinding[], sel: ViewFinding | null): void {
  for (const k of ["faint", "hops", "rings", "badges"] as const) layers[k].replaceChildren();

  if (state.showAll) for (const f of visible) if (f !== sel) drawHops(f, layers.faint, true);

  const involved = new Set<string>();
  if (sel) {
    drawHops(sel, layers.hops, false);
    if (sel.component) involved.add(sel.component);
    for (const h of hopsOf(sel)) {
      involved.add(h.from);
      involved.add(h.to);
    }
    for (const id of sel.impact) involved.add(id);

    const color = sevVar(sel.severity);
    if (onMap(sel)) {
      const b = boxOf(sel.component);
      layers.rings.append(svg("rect", { class: "origin-ring", x: b.x - 4, y: b.y - 4, width: b.w + 8, height: b.h + 8, rx: 11, style: `stroke:${color};--c:${color}` }));
    }
    for (const id of sel.impact) {
      if (!byId.has(id)) continue;
      const b = boxOf(id);
      if (id !== sel.component) {
        layers.rings.append(svg("rect", { class: "risk-ring", x: b.x - 5, y: b.y - 5, width: b.w + 10, height: b.h + 10, rx: 12, style: `stroke:${color}` }));
      }
      const tag = svg("g", { class: "risk-tag" });
      tag.append(svg("rect", { x: b.x, y: b.y + b.h + 8, width: 52, height: 14, rx: 3, style: `fill:var(--mask);stroke:${color}` }));
      tag.append(svg("text", { x: b.x + 26, y: b.y + b.h + 17.5, "text-anchor": "middle", style: `fill:${color}` }, "AT RISK"));
      layers.rings.append(tag);
    }
  }

  const change = state.selectedChange === null ? undefined : changes[state.selectedChange];
  if (change?.component != null) for (const id of [change.component, ...(change.affected ?? []), ...(change.reaches ? [change.reaches.entry, ...change.reaches.assets] : [])]) involved.add(id);
  const focused = Boolean(sel) || involved.size > 0;

  map.classList.toggle("has-sel", focused);
  for (const n of [...layers.nodes.children, ...layers.marks.children]) n.classList.toggle("dim", focused && !involved.has(n.getAttribute("data-node-id") ?? ""));
  for (const e of layers.edges.children) {
    const joined = involved.has(e.getAttribute("data-from") ?? "") && involved.has(e.getAttribute("data-to") ?? "");
    e.classList.toggle("dim", focused && !joined);
  }

  // One badge per component: worst visible severity and the count.
  const perNode = new Map<string, ViewFinding[]>();
  for (const f of visible) {
    if (!onMap(f) || !live(f)) continue;
    const list = perNode.get(f.component);
    if (list) list.push(f);
    else perNode.set(f.component, [f]);
  }
  for (const n of layers.nodes.children) {
    const id = n.getAttribute("data-node-id");
    if (id === null) continue;
    const count = perNode.get(id)?.length ?? 0;
    const mark = marks.get(id);
    const planned = [mark?.action ? `planned ${mark.action}` : "", mark?.affected ? "affected by the plan" : ""].filter(Boolean).join(", ");
    n.setAttribute("aria-label", `${name(id)}: ${planned ? `${planned}; ` : ""}${count ? `${count} finding${count > 1 ? "s" : ""}, Enter selects the first` : "no findings shown"}`);
  }
  for (const [id, list] of perNode) {
    const b = boxOf(id);
    const worst = (list[0] as ViewFinding).severity;
    const text = `${SEV_LETTER[worst]}${list.length > 1 ? ` ${list.length}` : ""}`;
    const w = text.length * 6.2 + 12;
    const g = svg("g", {
      class: "badge",
      tabindex: 0,
      role: "button",
      "aria-label": `${list.length} finding${list.length > 1 ? "s" : ""} on ${name(id)}, worst ${worst}`,
    });
    g.append(svg("rect", { x: b.x + b.w - w + 6, y: b.y - 9, width: w, height: 18, rx: 9, style: `fill:${sevVar(worst)}` }));
    g.append(svg("text", { x: b.x + b.w - w / 2 + 6, y: b.y + 3.5, "text-anchor": "middle" }, text));
    const cycle = () => {
      const i = list.findIndex((f) => f.id === state.selected);
      select((list[(i + 1) % list.length] as ViewFinding).id);
    };
    g.addEventListener("click", cycle);
    g.addEventListener("keydown", (ev) => {
      if (ev instanceof KeyboardEvent && (ev.key === "Enter" || ev.key === " ")) {
        ev.preventDefault();
        cycle();
      }
    });
    layers.badges.append(g);
  }

  const receipt = $("#receipt");
  receipt.replaceChildren();
  if (sel) {
    const hops = hopsOf(sel);
    const nodes = new Set(hops.flatMap((h) => [h.from, h.to]));
    receipt.append("Tracing ", el("b", {}, sel.id), ` · ${nodes.size || 1} components · ${hops.length} hops · `, el("b", {}, `${sel.impact.length}`), " at risk");
  } else if (change) {
    receipt.append("Showing ", el("b", {}, change.address), change.component == null ? " · not on the map" : ` · ${involved.size} component${involved.size === 1 ? "" : "s"}`);
  } else {
    receipt.append(state.showAll ? "Every visible path, overlaid" : changes.length ? "Pick a change or a finding" : "Pick a finding to trace it");
  }
}

function chip(label: string, pressed: boolean, color: string | null, count: number | undefined, onClick: () => void, extra?: HTMLElement): HTMLElement {
  const b = el("button", { class: "chip", type: "button", "aria-pressed": String(pressed), style: color ? `--c:${color}` : "", onclick: onClick });
  if (extra) b.append(extra);
  else if (color) b.append(el("span", { class: "dot" }));
  b.append(label);
  if (count !== undefined) b.append(el("span", { class: "n" }, String(count)));
  return b;
}

const capital = (s: string) => (s.charAt(0).toUpperCase() + s.slice(1));

function toggle<T>(set: Set<T>, value: T): void {
  if (set.has(value)) set.delete(value);
  else set.add(value);
  update();
}

function renderFilters(): void {
  const counts = (pred: (f: ViewFinding) => boolean) => findings.filter(pred).length;
  $("#f-sev").replaceChildren(
    chip("All", state.sev.size === SEVERITIES.length, null, undefined, () => {
      state.sev = state.sev.size === SEVERITIES.length ? new Set() : new Set(SEVERITIES);
      update();
    }),
    ...SEVERITIES.map((s) => chip(capital(s), state.sev.has(s), sevVar(s), counts((f) => f.severity === s), () => toggle(state.sev, s))),
  );
  $("#f-tool").replaceChildren(...tools.map((t) => chip(t, state.tools.has(t), null, counts((f) => toolsOf(f).includes(t)), () => toggle(state.tools, t))));
  if (compare) {
    $("#g-change").hidden = false;
    const color: Record<Change, string> = { new: "var(--accent)", fixed: "var(--backend-stroke)", unchanged: "var(--muted)" };
    $("#f-change").replaceChildren(
      ...CHANGES.map((c) => chip(capital(c), state.change.has(c), color[c], counts((f) => f.change === c), () => toggle(state.change, c))),
    );
  }
  $("#f-ev").replaceChildren(
    ...EVIDENCE.map((e) => chip(capital(e), state.evidence.has(e), null, undefined, () => toggle(state.evidence, e), el("span", { class: `ev-swatch ${e}` }))),
  );
}

function renderList(visible: ViewFinding[], sel: ViewFinding | null): void {
  const list = $("#list");
  list.replaceChildren();
  const mapped = visible.filter(onMap);
  const unmapped = visible.filter((f) => !onMap(f));
  const row = (f: ViewFinding) => {
    const r = el("button", {
      class: `row${live(f) ? "" : " fixed"}`,
      type: "button",
      style: `--c:${sevVar(f.severity)}`,
      "aria-current": String(sel?.id === f.id),
      onclick: () => select(sel?.id === f.id ? null : f.id),
    });
    r.append(el("span", { class: "sev", "aria-label": f.severity }, SEV_LETTER[f.severity]));
    const body = el("span");
    const t = el("div", { class: "t" });
    if (compare && f.change && f.change !== "unchanged") t.append(el("span", { class: `chg ${f.change}` }, f.change), " ");
    t.append(f.title);
    body.append(t, el("div", { class: "m" }, `${f.accepted ? "accepted · " : ""}${toolsOf(f).join(" + ")} · ${name(f.component)} · ${locText(f)}`));
    r.append(body);
    return r;
  };
  if (!visible.length) list.append(el("div", { class: "empty" }, "No findings match these filters."));
  if (state.grouped) {
    // One header per resource (or file, when there is no resource), worst first.
    const groups = new Map<string, ViewFinding[]>();
    for (const f of mapped) {
      const key = `${f.component}|${f.resource ?? f.location?.file ?? ""}`;
      const group = groups.get(key);
      if (group) group.push(f);
      else groups.set(key, [f]);
    }
    const worst = (g: ViewFinding[]) => g.reduce((best, f) => Math.min(best, SEV_RANK[f.severity]), SEV_RANK.low);
    for (const g of [...groups.values()].sort((a, b) => worst(a) - worst(b) || b.length - a.length)) {
      const first = g[0] as ViewFinding;
      const head = el("div", { class: "group-head" });
      head.append(el("span", {}, `${name(first.component)} · ${first.resource ?? first.location?.file ?? "no location"}`), el("span", { class: "n" }, String(g.length)));
      list.append(head, ...g.map(row));
    }
  } else list.append(...mapped.map(row));
  if (unmapped.length) list.append(el("div", { class: "label subhead" }, "Not on the map"), ...unmapped.map(row));
  $("#list-count").textContent = `${visible.length} of ${findings.length}`;
}

/** The sign and word of a change, in a box of its action's colour. */
function actionTag(c: PlanChange): HTMLElement {
  const sign = c.drift || c.deposed ? undefined : ACTION_SIGN[c.action as LiveAction];
  return el("span", { class: `act ${sign ? c.action : "none"}` }, `${sign ? `${sign} ` : ""}${actionWord(c)}`);
}

function renderChanges(): void {
  if (!data.plan) return;
  $("#g-plan").hidden = false;
  $("#plan-warnings").replaceChildren(...planWarnings(data).map((w) => el("p", { class: "warning" }, w)));
  const list = $("#changes");
  list.replaceChildren();
  const row = (i: number) => {
    const c = changes[i] as PlanChange;
    const r = el("button", {
      class: "change",
      type: "button",
      "data-change": i,
      "aria-current": String(state.selectedChange === i),
      onclick: () => selectChange(state.selectedChange === i ? null : i),
    });
    const flags = [
      c.component == null ? "" : name(c.component),
      c.reaches ? "opens access" : "",
      !c.drift && weakSpots(c.component).length ? "open high or critical finding here" : "",
    ].filter(Boolean);
    r.append(actionTag(c), el("span", { class: "t" }, c.address));
    if (flags.length) r.append(el("span", { class: "m" }, flags.join(" · ")));
    return r;
  };
  const add = (title: string, indexes: readonly number[]) => {
    if (!indexes.length) return;
    if (title) list.append(el("div", { class: "label subhead" }, title));
    if (!manyRoots) return list.append(...indexes.map(row));
    for (const root of data.plan?.roots ?? []) {
      const own = indexes.filter((i) => changes[i]?.root === root.label);
      if (!own.length) continue;
      const head = el("div", { class: "group-head" });
      head.append(el("span", {}, root.label), el("span", { class: "n" }, String(own.length)));
      list.append(head, ...own.map(row));
    }
  };
  add("", sections.planned);
  add("Not on the map", sections.unmapped);
  add("Changed outside Terraform", sections.drift);
  add("Changes nothing live", sections.quiet);
  if (!changes.length) list.append(el("div", { class: "empty" }, "The plan changes nothing."));
  $("#change-count").textContent = String(sections.planned.length + sections.unmapped.length);
}

function renderChangeDetail(p: HTMLElement, c: PlanChange): void {
  const head = el("div");
  const tagline = el("div", { class: "tagline" });
  tagline.append(actionTag(c), el("span", { class: "label" }, "Planned change"));
  if (c.drift) tagline.lastElementChild?.replaceChildren("Already happened");
  head.append(tagline, el("h2", {}, c.address));
  p.append(head);

  const kv = el("dl", { class: "kv" });
  const add = (k: string, v: string | undefined) => {
    if (v) kv.append(el("dt", {}, k), el("dd", {}, v));
  };
  add("Component", c.component == null ? "Not on the map" : name(c.component));
  add("Root", c.root);
  add("Reason", c.reason?.replaceAll("_", " "));
  add("Order", c.replace_order === "delete-first" ? "The old one is deleted first: expect downtime." : c.replace_order === "create-first" ? "The new one is created first." : undefined);
  add("Moved from", c.previous_address);
  add("Changes", c.changed?.join(", "));
  add("Forced by", c.forces_replacement?.join(", "));
  p.append(kv);
  if (c.truncated) p.append(el("p", { class: "note" }, "The plan digest kept only part of this change's values."));

  const block = (title: string, ...body: HTMLElement[]) => {
    const group = el("div", { class: "group" });
    group.append(el("div", { class: "label" }, title), ...body);
    p.append(group);
  };
  const names = (ids: readonly string[]) => {
    const rl = el("div", { class: "risk-list" });
    for (const id of ids) rl.append(el("span", { style: "--c:var(--muted)" }, name(id)));
    return rl;
  };
  if (c.values?.length) {
    // Attribute paths are too long for the narrow key column: each sits on its own line.
    const dl = el("dl", { class: "values" });
    for (const v of c.values) dl.append(el("dt", {}, v.path), el("dd", {}, valueText(v)));
    block("Exposure settings", dl);
  }
  if (c.affected?.length) block("Connected, so affected", names(c.affected));
  if (c.reaches) {
    const onward = c.reaches.assets.filter((id) => id !== c.component);
    block("Opens access", el("p", { class: "note" }, `${name(c.reaches.entry)} reaches it.${onward.length ? " It leads to:" : ""}`), ...(onward.length ? [names(onward)] : []));
  }
  const weak = c.drift ? [] : weakSpots(c.component);
  if (weak.length) {
    const chips = el("div", { class: "chips" });
    for (const f of weak.slice(0, 12)) chips.append(chip(`${f.id} ${SEV_LETTER[f.severity]}`, false, sevVar(f.severity), undefined, () => select(f.id)));
    block("Open high or critical findings here", chips);
  }
}

function fixTask(f: Finding): string {
  const hops = hopsOf(f);
  return fixTaskText({
    id: f.id,
    title: f.title,
    severity: f.severity,
    tool: f.tool,
    rule: f.rule,
    location: locText(f),
    component: name(f.component),
    spreads: hops.length ? [(hops[0] as Hop).from, ...hops.map((h) => h.to)].map(name) : [],
    atRisk: f.impact.map(name),
    note: f.note,
    fix: f.fix,
  });
}

function renderPassport(sel: ViewFinding | null): void {
  const p = $("#passport");
  p.replaceChildren();
  const change = state.selectedChange === null ? undefined : changes[state.selectedChange];
  if (change) {
    renderChangeDetail(p, change);
    return;
  }
  if (!sel) {
    p.append(
      el("div", { class: "label" }, changes.length ? "Detail" : "Finding"),
      el(
        "p",
        { class: "note" },
        changes.length
          ? "Select a planned change or a finding from the list, or a tag or badge on the map, to see what it touches."
          : "Select a finding from the list or a badge on the map to see where it starts, how it spreads and what it puts at risk.",
      ),
    );
    return;
  }
  p.style.setProperty("--c", sevVar(sel.severity));

  const head = el("div");
  const tagline = el("div", { class: "tagline" });
  tagline.append(el("span", { class: "sevtag" }, sel.severity), el("span", { class: "label" }, sel.id));
  if (sel.also?.length) tagline.append(el("span", { class: "label", style: "color:var(--backend-stroke)" }, `${toolsOf(sel).length} scanners agree`));
  if (compare && sel.change && sel.change !== "unchanged") tagline.append(el("span", { class: `chg ${sel.change}` }, sel.change));
  if (sel.accepted) tagline.append(el("span", { class: "label" }, "accepted"));
  if (sel.exposed) tagline.append(el("span", { class: "label", style: "color:var(--security-stroke)" }, live(sel) ? "internet-exposed" : "was internet-exposed"));
  head.append(tagline, el("h2", {}, sel.title));
  p.append(head);

  const kv = el("dl", { class: "kv" });
  const add = (k: string, v: string | undefined, cls?: string) => {
    if (v) kv.append(el("dt", {}, k), el("dd", cls ? { class: cls } : {}, v));
  };
  add("Scanner", toolsOf(sel).join(" + "));
  add("Rule", [sel.rule ?? "", ...(sel.also ?? []).map((a) => a.rule)].filter(Boolean).join(" · "));
  add("Location", locText(sel), "loc");
  add("Component", name(sel.component));
  add("Resource", sel.resource);
  add("CWE", sel.cwe);
  p.append(kv);
  if (sel.note) p.append(el("p", { class: "note" }, sel.note));

  const chainBox = el("div", { class: "group" });
  chainBox.append(el("div", { class: "label" }, "How it spreads"));
  const hops = hopsOf(sel);
  if (hops.length) {
    const ol = el("ol", { class: "chain" });
    for (const h of hops) {
      const li = el("li");
      li.append(el("span", {}, `${name(h.from)} → ${name(h.to)}`), el("span", { class: `ev ${h.evidence}` }, h.evidence));
      ol.append(li);
    }
    chainBox.append(ol);
  } else {
    chainBox.append(el("p", { class: "note" }, sel.paths.length ? "Its paths are hidden by the evidence filter." : "Contained: no path leaves this component."));
  }
  p.append(chainBox);

  if (sel.accepted) {
    const acc = el("div", { class: "group" });
    acc.append(el("div", { class: "label" }, "Accepted"), el("p", { class: "note" }, sel.accepted));
    p.append(acc);
  }

  // Other findings whose paths run through this one's component: fixing this one can cut
  // their route too.
  const through = visibleFindings().filter(
    (f) => f !== sel && f.component !== sel.component && hopsOf(f).some((h) => h.to === sel.component || h.from === sel.component),
  );
  if (through.length && sel.component) {
    const group = el("div", { class: "group" });
    group.append(el("div", { class: "label" }, `Also on the path of ${through.length}`));
    const chips = el("div", { class: "chips" });
    for (const f of through.slice(0, 12)) chips.append(chip(`${f.id} ${SEV_LETTER[f.severity]}`, false, sevVar(f.severity), undefined, () => select(f.id)));
    if (through.length > 12) chips.append(el("span", { class: "label" }, `+${through.length - 12} more`));
    group.append(chips);
    p.append(group);
  }

  const risk = el("div", { class: "group" });
  // Reachability is not proof: the heading carries the weakest evidence behind what it lists.
  const riskHead = el("div", { class: "label risk-head" }, "Blast radius");
  const weakest = weakestEvidence(sel.paths, sel.impact, sel.component);
  if (weakest) riskHead.append(el("span", { class: `ev ${weakest}`, title: `The weakest path to an asset listed here is ${weakest}` }, `weakest path: ${weakest}`));
  risk.append(riskHead);
  if (sel.impact.length) {
    const rl = el("div", { class: "risk-list" });
    for (const id of sel.impact) rl.append(el("span", {}, name(id)));
    risk.append(rl);
  } else risk.append(el("p", { class: "note" }, "No data store or secret in reach."));
  p.append(risk);

  if (sel.fix) {
    const fix = el("div", { class: "group" });
    fix.append(el("div", { class: "label" }, "Fix"), el("p", { class: "note", style: "color:var(--ink)" }, sel.fix));
    p.append(fix);
  }

  const actions = el("div", { class: "actions" });
  const status = el("p", { class: "copy-status", role: "status" });
  const copy = (text: string, btn: HTMLElement) => {
    status.replaceChildren();
    const done = () => {
      const old = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(() => {
        btn.textContent = old;
      }, 1400);
    };
    // No clipboard (an insecure context, a denied permission): say so, and leave the text
    // selected where Ctrl+C or ⌘C copies it.
    const failed = () => {
      const area = el("textarea", { class: "copy-fallback", readonly: "", rows: Math.min(12, text.split("\n").length + 1), "aria-label": "Text to copy" });
      (area as HTMLTextAreaElement).value = text;
      status.append(el("span", {}, "Could not copy to the clipboard. The text is selected below: press Ctrl+C (⌘C on a Mac)."), area);
      (area as HTMLTextAreaElement).focus();
      (area as HTMLTextAreaElement).select();
    };
    if (!navigator.clipboard?.writeText) failed();
    else navigator.clipboard.writeText(text).then(done, failed);
  };
  const taskBtn = el("button", { class: "btn primary", type: "button" }, "Copy fix task");
  taskBtn.addEventListener("click", () => copy(fixTask(sel), taskBtn));
  const locBtn = el("button", { class: "btn", type: "button" }, "Copy location");
  locBtn.addEventListener("click", () => copy(locText(sel), locBtn));
  actions.append(taskBtn, locBtn);
  p.append(actions, status);
}

function renderSummary(visible: ViewFinding[]): void {
  const stat = (n: number, label: string, color?: string) => {
    const d = el("div", { class: "stat", style: color ? `--c:${color}` : "" });
    d.append(el("b", color ? { style: `color:${color}` } : {}, String(n)), el("span", { class: "label" }, label));
    return d;
  };
  const accepted = findings.filter((f) => f.accepted).length;
  $("#summary").replaceChildren(
    stat(visible.length, "shown"),
    ...(compare
      ? [
          stat(visible.filter((f) => f.change === "new").length, "new", "var(--accent)"),
          stat(visible.filter((f) => f.change === "fixed").length, "fixed", "var(--backend-stroke)"),
        ]
      : []),
    ...(data.plan ? [stat(sections.planned.length + sections.unmapped.length, "planned changes")] : []),
    ...(!state.showAccepted && accepted ? [stat(accepted, "accepted, hidden")] : []),
    stat(visible.filter((f) => live(f) && f.severity === "critical").length, "critical", sevVar("critical")),
    stat(visible.filter((f) => live(f) && f.exposed).length, "internet-exposed", "var(--security-stroke)"),
    stat(new Set(visible.filter(live).flatMap((f) => f.impact)).size, "assets at risk"),
  );
}

function select(id: string | null): void {
  state.selected = id;
  state.selectedChange = null;
  state.explicitNone = id === null;
  update();
  reveal(findings.find((f) => f.id === id)?.component);
}

function selectChange(i: number | null): void {
  // Rebuilding the list drops the focused row; give it back.
  const fromRow = document.activeElement?.hasAttribute("data-change");
  state.selected = null;
  state.selectedChange = i;
  state.explicitNone = true;
  update();
  if (fromRow && i !== null) document.querySelector<HTMLElement>(`[data-change="${i}"]`)?.focus();
  reveal(i === null ? null : changes[i]?.component);
}

/** On a narrow screen the map scrolls sideways: brings the picked component's card into view, the page staying where it is. */
function reveal(id: string | null | undefined): void {
  const card = id == null ? null : layers.nodes.querySelector(`[data-node-id="${CSS.escape(id)}"] rect.card`);
  if (!card) return;
  const wrap = $(".canvas-wrap");
  const [c, w] = [card.getBoundingClientRect(), wrap.getBoundingClientRect()];
  if (c.left >= w.left && c.right <= w.right) return;
  const behavior = matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth";
  wrap.scrollBy({ left: c.left + c.width / 2 - (w.left + w.width / 2), behavior });
}

function update(): void {
  const visible = visibleFindings();
  const sel = currentSelection(visible);
  renderFilters();
  renderChanges();
  renderSummary(visible);
  renderList(visible, sel);
  renderMap(visible, sel);
  renderPassport(sel);
}

// ---------- zoom and pan ----------
// The viewBox is the camera: zooming narrows it round a point, panning slides it, and it never
// leaves the map's extent. No transition, so there is no motion to reduce.
const MAX_ZOOM = 8;
let view: Rect = { x: 0, y: 0, w: 1, h: 1 };

function setView(next: Rect): void {
  view = {
    ...next,
    x: Math.min(extent.x + extent.w - next.w, Math.max(extent.x, next.x)),
    y: Math.min(extent.y + extent.h - next.h, Math.max(extent.y, next.y)),
  };
  map.setAttribute("viewBox", `${view.x} ${view.y} ${view.w} ${view.h}`);
  const zoom = extent.w / view.w;
  map.classList.toggle("zoomed", zoom > 1.001);
  $("#zoom-level").textContent = `${Math.round(zoom * 100)}%`;
}
/** Zooms by `factor` keeping the map point (cx, cy) where it is on screen; the centre by default. */
function zoomBy(factor: number, cx = view.x + view.w / 2, cy = view.y + view.h / 2): void {
  const w = Math.min(extent.w, Math.max(extent.w / MAX_ZOOM, view.w / factor));
  const k = w / view.w;
  setView({ x: cx - (cx - view.x) * k, y: cy - (cy - view.y) * k, w, h: view.h * k });
}
const resetView = () => setView({ ...extent });
/** The map point under a pointer. */
function mapPoint(ev: MouseEvent): [number, number] {
  const r = map.getBoundingClientRect();
  return [view.x + ((ev.clientX - r.left) / r.width) * view.w, view.y + ((ev.clientY - r.top) / r.height) * view.h];
}

function bindZoom(): void {
  resetView();
  $("#zoom-in").addEventListener("click", () => zoomBy(1.25));
  $("#zoom-out").addEventListener("click", () => zoomBy(0.8));
  $("#zoom-reset").addEventListener("click", resetView);
  // Ctrl or ⌘ with the wheel (a trackpad pinch arrives that way too) zooms; the plain wheel
  // still scrolls the page.
  map.addEventListener(
    "wheel",
    (ev) => {
      if (!ev.ctrlKey && !ev.metaKey) return;
      ev.preventDefault();
      const [cx, cy] = mapPoint(ev);
      zoomBy(Math.exp(-ev.deltaY * 0.002), cx, cy);
    },
    { passive: false },
  );
  let drag: { id: number; x: number; y: number; view: Rect; moved: boolean } | null = null;
  let swallowClick = false;
  map.addEventListener("pointerdown", (ev) => {
    swallowClick = false;
    if (ev.button === 0 && map.classList.contains("zoomed")) drag = { id: ev.pointerId, x: ev.clientX, y: ev.clientY, view, moved: false };
  });
  map.addEventListener("pointermove", (ev) => {
    if (!drag || ev.pointerId !== drag.id) return;
    const dx = ev.clientX - drag.x;
    const dy = ev.clientY - drag.y;
    if (!drag.moved) {
      if (Math.hypot(dx, dy) < 4) return;
      drag.moved = true;
      map.setPointerCapture(ev.pointerId);
      map.classList.add("panning");
    }
    const r = map.getBoundingClientRect();
    setView({ ...drag.view, x: drag.view.x - (dx / r.width) * drag.view.w, y: drag.view.y - (dy / r.height) * drag.view.h });
  });
  const end = () => {
    // A drag that moved is a pan, not a click on the card or badge it started on.
    if (drag?.moved) swallowClick = true;
    drag = null;
    map.classList.remove("panning");
  };
  map.addEventListener("pointerup", end);
  map.addEventListener("pointercancel", end);
  map.addEventListener(
    "click",
    (ev) => {
      if (!swallowClick) return;
      swallowClick = false;
      ev.stopPropagation();
    },
    true,
  );
}

// ---------- theme ----------
// Dark unless the reader chose light before. The choice is kept where the browser lets a page keep one: a sandboxed
// frame and some file:// pages refuse storage, and the button still works there.
const THEME_KEY = "blastmap.theme";
function setTheme(light: boolean): void {
  if (light) document.documentElement.dataset.theme = "light";
  else delete document.documentElement.dataset.theme;
  $("#theme").textContent = light ? "Dark theme" : "Light theme";
}
function bindTheme(): void {
  let saved: string | null = null;
  try {
    saved = localStorage.getItem(THEME_KEY);
  } catch {
    /* storage is refused */
  }
  setTheme(saved === "light");
  $("#theme").addEventListener("click", () => {
    const light = document.documentElement.dataset.theme !== "light";
    setTheme(light);
    try {
      localStorage.setItem(THEME_KEY, light ? "light" : "dark");
    } catch {
      /* storage is refused */
    }
  });
}

// ---------- boot ----------
const checkbox = (selector: string, set: (on: boolean) => void) =>
  $<HTMLInputElement>(selector).addEventListener("change", (ev) => {
    set((ev.target as HTMLInputElement).checked);
    update();
  });

document.title = data.title ? `${data.title} · blastmap` : "blastmap";
$("#title").textContent = data.title ?? "Blast radius map";
$("#subtitle").textContent = [compare && `Comparing ${compare.head} with ${compare.base}`, data.subtitle].filter(Boolean).join(" · ");
$<HTMLInputElement>("#q").addEventListener("input", (ev) => {
  state.query = (ev.target as HTMLInputElement).value.trim().toLowerCase();
  update();
});
checkbox("#exposed", (on) => {
  state.exposedOnly = on;
});
checkbox("#group", (on) => {
  state.grouped = on;
});
checkbox("#accepted", (on) => {
  state.showAccepted = on;
});
checkbox("#showall", (on) => {
  state.showAll = on;
});
document.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape" && (ev.target as Element | null)?.id !== "q") select(null);
  // +, - and 0 zoom, unless typing in a field or using the browser's own Ctrl+/Ctrl- zoom.
  if (ev.ctrlKey || ev.metaKey || ev.altKey || (ev.target instanceof Element && ev.target.closest("input, textarea, select"))) return;
  if (ev.key === "+" || ev.key === "=") zoomBy(1.25);
  else if (ev.key === "-" || ev.key === "_") zoomBy(0.8);
  else if (ev.key === "0") resetView();
});
bindTheme();
buildMap();
bindZoom();
for (const key of document.querySelectorAll<HTMLElement>(".plan-key")) key.hidden = !data.plan;
update();
