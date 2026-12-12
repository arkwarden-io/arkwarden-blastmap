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

import type { BlastDocument, Change, Component, Evidence, Finding, Severity } from "@arkwarden/blastmap-engine/format";

const SVG_NS = "http://www.w3.org/2000/svg";
const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low"];
const EVIDENCE: readonly Evidence[] = ["proven", "reachable", "inferred"];
const CHANGES: readonly Change[] = ["new", "fixed", "unchanged"];
const SEV_LETTER: Record<Severity, string> = { critical: "C", high: "H", medium: "M", low: "L" };
const SEV_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
// In a comparison, what changed comes first.
const CHANGE_RANK: Record<Change, number> = { new: 0, fixed: 1, unchanged: 2 };
const TONE_LABEL: Record<string, string> = {
  frontend: "frontend",
  backend: "service",
  database: "data store",
  cloud: "cloud",
  security: "identity",
  messagebus: "queue",
  external: "external",
};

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

const state = {
  sev: new Set<Severity>(SEVERITIES),
  tools: new Set(tools),
  evidence: new Set<Evidence>(EVIDENCE),
  exposedOnly: false,
  showAll: false,
  showAccepted: false,
  query: "",
  selected: null as string | null,
  explicitNone: false,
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
const locText = (f: Finding) => (f.location ? `${f.location.file}${f.location.line ? `:${f.location.line}` : ""}` : "");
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
const connected = new Set(arch.connections.flatMap((e) => [`${e.from}>${e.to}`, `${e.to}>${e.from}`]));

/** Orthogonal route between two cards, Archify-style: leave and enter on the facing sides, bend once through the gap between them. */
function route(fromId: string, toId: string): { d: string; mid: [number, number] } {
  const a = boxOf(fromId);
  const b = boxOf(toId);
  const gap = 6;
  if (b.x >= a.x + a.w + gap || b.x + b.w <= a.x - gap) {
    const right = b.x >= a.x + a.w;
    const sx = right ? a.x + a.w : a.x;
    const ex = right ? b.x : b.x + b.w;
    if (Math.abs(a.cy - b.cy) < 1) return { d: `M${sx},${a.cy} H${ex}`, mid: [(sx + ex) / 2, a.cy] };
    const mx = (sx + ex) / 2;
    return { d: `M${sx},${a.cy} H${mx} V${b.cy} H${ex}`, mid: [mx, (a.cy + b.cy) / 2] };
  }
  const down = b.y >= a.y + a.h;
  const sy = down ? a.y + a.h : a.y;
  const ey = down ? b.y : b.y + b.h;
  if (Math.abs(a.cx - b.cx) < 1) return { d: `M${a.cx},${sy} V${ey}`, mid: [a.cx, (sy + ey) / 2] };
  const my = (sy + ey) / 2;
  return { d: `M${a.cx},${sy} V${my} H${b.cx} V${ey}`, mid: [(a.cx + b.cx) / 2, my] };
}

/** A hop with no authored connection (a bucket made public) arcs over the top of the map instead of borrowing a connection's line. */
function arc(fromId: string, toId: string): { d: string } {
  const a = boxOf(fromId);
  const b = boxOf(toId);
  const top = Math.min(a.y, b.y) - 70;
  return { d: `M${a.cx},${a.y} C${a.cx},${top} ${b.cx},${top} ${b.cx},${b.y}` };
}
const hopPath = (h: Hop) => (connected.has(`${h.from}>${h.to}`) ? route(h.from, h.to) : arc(h.from, h.to));

function boundaryRect(b: BlastDocument["architecture"]["boundaries"][number]) {
  const boxes = b.wraps.map(boxOf);
  const pad = b.kind === "security-group" ? 14 : 26;
  const x = Math.min(...boxes.map((r) => r.x)) - pad;
  const y = Math.min(...boxes.map((r) => r.y)) - pad - 16;
  const x2 = Math.max(...boxes.map((r) => r.x + r.w)) + pad;
  const y2 = Math.max(...boxes.map((r) => r.y + r.h)) + pad;
  return { x, y, w: x2 - x, h: y2 - y };
}

// ---------- static map ----------
const map = $<SVGSVGElement>("#map");
const LAYER_NAMES = ["boundaries", "edges", "faint", "hops", "rings", "nodes", "badges"] as const;
const layers = Object.fromEntries(LAYER_NAMES.map((n) => [n, svg("g", { class: n })])) as Record<(typeof LAYER_NAMES)[number], SVGElement>;

function buildMap(): void {
  const all = arch.components.map(box);
  const minX = Math.min(...all.map((r) => r.x)) - 60;
  const minY = Math.min(...all.map((r) => r.y)) - 110;
  const maxX = Math.max(...all.map((r) => r.x + r.w)) + 60;
  const maxY = Math.max(...all.map((r) => r.y + r.h)) + 50;
  map.setAttribute("viewBox", `${minX} ${minY} ${maxX - minX} ${maxY - minY}`);

  const defs = svg("defs");
  const markers: [string, string][] = [["edge", "var(--lane-stroke)"], ...SEVERITIES.map((s): [string, string] => [s, sevVar(s)])];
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

  for (const b of arch.boundaries) {
    const r = boundaryRect(b);
    const g = svg("g", { class: "boundary" });
    g.append(svg("rect", { class: `frame ${b.kind ?? "region"}`, x: r.x, y: r.y, width: r.w, height: r.h, rx: b.kind === "security-group" ? 8 : 14 }));
    const label = b.label.toUpperCase();
    const w = label.length * 6.4 + 16;
    g.append(svg("rect", { class: "chip", x: r.x + 14, y: r.y - 9, width: w, height: 18, rx: 5 }));
    g.append(svg("text", { x: r.x + 22, y: r.y + 3.5 }, label));
    layers.boundaries.append(g);
  }

  for (const e of arch.connections) {
    const r = route(e.from, e.to);
    const g = svg("g", { class: "edge", "data-from": e.from, "data-to": e.to });
    g.append(svg("path", { d: r.d, "marker-end": "url(#arrowhead-edge)" }));
    if (e.label) {
      const w = e.label.length * 5.9 + 12;
      g.append(svg("rect", { x: r.mid[0] - w / 2, y: r.mid[1] - 8, width: w, height: 16, rx: 7 }));
      g.append(svg("text", { x: r.mid[0], y: r.mid[1] + 3.3, "text-anchor": "middle" }, e.label));
    }
    layers.edges.append(g);
  }

  for (const c of arch.components) {
    const b = box(c);
    const tone = c.type ?? "backend";
    const g = svg("g", { class: "node", "data-node-id": c.id });
    const fill = `color-mix(in srgb, var(--${tone}-stroke) 13%, var(--mask))`;
    const stroke = `color-mix(in srgb, var(--${tone}-stroke) 72%, var(--mask))`;
    g.append(svg("rect", { class: "card", x: b.x, y: b.y, width: b.w, height: b.h, rx: 8, style: `fill:${fill};stroke:${stroke}` }));
    g.append(svg("rect", { x: b.x + 10, y: b.y + 11, width: 6, height: 6, rx: 1.5, style: `fill:var(--${tone}-stroke)` }));
    g.append(svg("text", { class: "kind", x: b.x + 21, y: b.y + 17 }, c.kind ?? TONE_LABEL[tone] ?? tone));
    g.append(svg("text", { class: "title", x: b.x + 10, y: b.y + 35 }, c.label));
    if (c.sublabel) g.append(svg("text", { class: "sublabel", x: b.x + 10, y: b.y + 50 }, c.sublabel));
    g.append(svg("title", {}, [c.label, c.sublabel].filter(Boolean).join(" · ")));
    layers.nodes.append(g);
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
        d: hopPath(h).d,
        style: `stroke:${sevVar(f.severity)}`,
        "marker-end": faint || !live(f) ? "" : `url(#arrowhead-${f.severity})`,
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

  map.classList.toggle("has-sel", Boolean(sel));
  for (const n of layers.nodes.children) n.classList.toggle("dim", Boolean(sel) && !involved.has(n.getAttribute("data-node-id") ?? ""));
  for (const e of layers.edges.children) {
    const joined = involved.has(e.getAttribute("data-from") ?? "") && involved.has(e.getAttribute("data-to") ?? "");
    e.classList.toggle("dim", Boolean(sel) && !joined);
  }

  // One badge per component: worst visible severity and the count.
  const perNode = new Map<string, ViewFinding[]>();
  for (const f of visible) {
    if (!onMap(f) || !live(f)) continue;
    const list = perNode.get(f.component);
    if (list) list.push(f);
    else perNode.set(f.component, [f]);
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
  } else {
    receipt.append(state.showAll ? "Every visible path, overlaid" : "Pick a finding to trace it");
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
    const color: Record<Change, string> = { new: "var(--frontend-stroke)", fixed: "var(--backend-stroke)", unchanged: "var(--muted)" };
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
    const worst = (g: ViewFinding[]) => Math.min(...g.map((f) => SEV_RANK[f.severity]));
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

function fixTask(f: Finding): string {
  const lines = [
    `Fix ${f.id}: ${f.title}`,
    "",
    `- Severity: ${f.severity}`,
    `- Found by: ${f.tool}${f.rule ? ` (${f.rule})` : ""}`,
    `- Location: ${locText(f)}`,
    `- Component: ${name(f.component)}`,
  ];
  const hops = hopsOf(f);
  if (hops.length) lines.push(`- Spreads: ${[(hops[0] as Hop).from, ...hops.map((h) => h.to)].map(name).join(" → ")}`);
  if (f.impact.length) lines.push(`- At risk: ${f.impact.map(name).join(", ")}`);
  if (f.note) lines.push("", f.note);
  if (f.fix) lines.push("", `Suggested fix: ${f.fix}`);
  return lines.join("\n");
}

function renderPassport(sel: ViewFinding | null): void {
  const p = $("#passport");
  p.replaceChildren();
  if (!sel) {
    p.append(
      el("div", { class: "label" }, "Finding"),
      el("p", { class: "note" }, "Select a finding from the list or a badge on the map to see where it starts, how it spreads and what it puts at risk."),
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
  risk.append(el("div", { class: "label" }, "Blast radius"));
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
  const copy = (text: string, btn: HTMLElement) => {
    void navigator.clipboard?.writeText(text).then(() => {
      const old = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(() => {
        btn.textContent = old;
      }, 1400);
    });
  };
  const taskBtn = el("button", { class: "btn primary", type: "button" }, "Copy fix task");
  taskBtn.addEventListener("click", () => copy(fixTask(sel), taskBtn));
  const locBtn = el("button", { class: "btn", type: "button" }, "Copy location");
  locBtn.addEventListener("click", () => copy(locText(sel), locBtn));
  actions.append(taskBtn, locBtn);
  p.append(actions);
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
          stat(visible.filter((f) => f.change === "new").length, "new", "var(--frontend-stroke)"),
          stat(visible.filter((f) => f.change === "fixed").length, "fixed", "var(--backend-stroke)"),
        ]
      : []),
    ...(!state.showAccepted && accepted ? [stat(accepted, "accepted, hidden")] : []),
    stat(visible.filter((f) => live(f) && f.severity === "critical").length, "critical", sevVar("critical")),
    stat(visible.filter((f) => live(f) && f.exposed).length, "internet-exposed", "var(--security-stroke)"),
    stat(new Set(visible.filter(live).flatMap((f) => f.impact)).size, "assets at risk"),
  );
}

function select(id: string | null): void {
  state.selected = id;
  state.explicitNone = id === null;
  update();
}

function update(): void {
  const visible = visibleFindings();
  const sel = currentSelection(visible);
  renderFilters();
  renderSummary(visible);
  renderList(visible, sel);
  renderMap(visible, sel);
  renderPassport(sel);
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
});
buildMap();
update();
