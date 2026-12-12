// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The map's geometry: where a line leaves and enters a card, the orthogonal route between,
 * and how far a boundary frame stands off what it wraps. Pure (no DOM), so the tests run it
 * under node.
 */

export type Rect = { x: number; y: number; w: number; h: number };
export type Pt = [number, number];
export type Side = "left" | "right" | "top" | "bottom";
type Link = { from: string; to: string };

/** Ports closer than this across the line's axis are pulled level, so the line runs straight instead of a dogleg. */
export const SNAP = 12;
/** How far a detour steps out of a card before turning. */
const STUB = 12;
/** The shortest straight run into a card that still points the arrowhead the right way. */
const MIN_RUN = 8;
/** Cards closer than this on an axis are treated as overlapping on it. */
const GAP = 6;
/** Room between lines that share a side, and the margin kept from the side's corners. */
const PORT_SPACING = 18;
const PORT_INSET = 8;
/** How far apart the bends of a bundle's lanes sit. */
const LANE_STAGGER = 12;

/** The box around every rect, or null when there are none. A loop, not Math.min(...spread): a spread throws past ~120k arguments. */
export function bounds(rects: Iterable<Rect>): Rect | null {
  let minX = Number.POSITIVE_INFINITY;
  let minY = Number.POSITIVE_INFINITY;
  let maxX = Number.NEGATIVE_INFINITY;
  let maxY = Number.NEGATIVE_INFINITY;
  for (const r of rects) {
    if (r.x < minX) minX = r.x;
    if (r.y < minY) minY = r.y;
    if (r.x + r.w > maxX) maxX = r.x + r.w;
    if (r.y + r.h > maxY) maxY = r.y + r.h;
  }
  return minX === Number.POSITIVE_INFINITY ? null : { x: minX, y: minY, w: maxX - minX, h: maxY - minY };
}

const horizontal = (s: Side) => s === "left" || s === "right";

/** The sides of `a` and `b` that face each other. Overlapping or touching cards go by their centres, on the axis they are further apart on. */
export function facingSides(a: Rect, b: Rect): [Side, Side] {
  if (b.x >= a.x + a.w + GAP) return ["right", "left"];
  if (b.x + b.w <= a.x - GAP) return ["left", "right"];
  if (b.y >= a.y + a.h + GAP) return ["bottom", "top"];
  if (b.y + b.h <= a.y - GAP) return ["top", "bottom"];
  const dx = b.x + b.w / 2 - (a.x + a.w / 2);
  const dy = b.y + b.h / 2 - (a.y + a.h / 2);
  if (Math.abs(dx) >= Math.abs(dy)) return dx >= 0 ? ["right", "left"] : ["left", "right"];
  return dy >= 0 ? ["bottom", "top"] : ["top", "bottom"];
}

type Slot = { link: number; end: 0 | 1; key: number };

/**
 * Where each end of each link attaches. Links that share a side of a card spread out along
 * it, ordered by where their other end lies so they do not cross; links between the same two
 * cards (a→b twice, or a→b and b→a) tie on that order and break it by their index on both
 * cards, so they run side by side instead of on top of each other.
 */
export function spreadPorts(rects: ReadonlyMap<string, Rect>, links: readonly Link[]): { ports: [Pt, Pt][]; sides: [Side, Side][] } {
  const rect = (id: string) => rects.get(id) as Rect;
  const sides = links.map((l) => facingSides(rect(l.from), rect(l.to)));
  const bySide = new Map<string, Slot[]>();
  links.forEach((l, i) => {
    if (l.from === l.to) return;
    for (const end of [0, 1] as const) {
      const side = (sides[i] as [Side, Side])[end];
      const other = rect(end === 0 ? l.to : l.from);
      const key = horizontal(side) ? other.y + other.h / 2 : other.x + other.w / 2;
      const id = `${end === 0 ? l.from : l.to}\u0000${side}`;
      const list = bySide.get(id);
      if (list) list.push({ link: i, end, key });
      else bySide.set(id, [{ link: i, end, key }]);
    }
  });
  const ports = links.map((): [Pt, Pt] => [
    [0, 0],
    [0, 0],
  ]);
  for (const [id, list] of bySide) {
    const [cardId, side] = id.split("\u0000") as [string, Side];
    const r = rect(cardId);
    list.sort((p, q) => p.key - q.key || p.link - q.link || p.end - q.end);
    const length = horizontal(side) ? r.h : r.w;
    const step = list.length > 1 ? Math.min(PORT_SPACING, Math.max(0, length - 2 * PORT_INSET) / (list.length - 1)) : 0;
    const centre = horizontal(side) ? r.y + r.h / 2 : r.x + r.w / 2;
    const edge = side === "left" ? r.x : side === "right" ? r.x + r.w : side === "top" ? r.y : r.y + r.h;
    list.forEach((slot, k) => {
      const along = centre + (k - (list.length - 1) / 2) * step;
      (ports[slot.link] as [Pt, Pt])[slot.end] = horizontal(side) ? [edge, along] : [along, edge];
    });
  }
  return { ports, sides };
}

/**
 * An orthogonal route from `s` to `e`, leaving along the x axis (`h`) or the y axis, towards
 * +`dir`. Facing cards get a straight line or one bend through the gap, `shift` along the
 * axis from its middle (a bundle's lanes bend at different places); cards that overlap
 * or nearly touch get a detour round the outside, at `clear` across the axis, so the last
 * segment always has length and points into the target.
 */
function orthogonal(s: Pt, e: Pt, h: boolean, dir: 1 | -1, clear: number, shift: number): Pt[] {
  const u = (p: Pt) => (h ? p[0] : p[1]) * dir;
  const v = (p: Pt) => (h ? p[1] : p[0]);
  const pt = (uu: number, vv: number): Pt => (h ? [uu * dir, vv] : [vv, uu * dir]);
  const su = u(s);
  const eu = u(e);
  const sv = v(s);
  const ev = v(e);
  if (eu - su >= MIN_RUN) {
    if (Math.abs(sv - ev) < 0.5) return [s, pt(eu, sv)];
    const m = Math.min(eu - MIN_RUN / 2, Math.max(su + MIN_RUN / 2, (su + eu) / 2 + shift * dir));
    return [s, pt(m, sv), pt(m, ev), e];
  }
  return [s, pt(su + STUB, sv), pt(su + STUB, clear), pt(eu - STUB, clear), pt(eu - STUB, ev), e];
}

/** A link from a card to itself: a small loop off its right side. */
function selfLoop(r: Rect): Pt[] {
  const x = r.x + r.w;
  const cy = r.y + r.h / 2;
  return [
    [x, cy - 8],
    [x + 18, cy - 8],
    [x + 18, cy + 8],
    [x, cy + 8],
  ];
}

/** The route of every link, in order: ports spread along shared sides, near-level ports snapped level, overlaps detoured. */
export function routeLinks(rects: ReadonlyMap<string, Rect>, links: readonly Link[]): Pt[][] {
  const { ports, sides } = spreadPorts(rects, links);
  const ends = links.map((l, i) => snap(rects.get(l.from) as Rect, rects.get(l.to) as Rect, ports[i] as [Pt, Pt], (sides[i] as [Side, Side])[0]));
  const shifts = bundleShifts(links, ends, sides);
  return links.map((l, i) => {
    const a = rects.get(l.from) as Rect;
    const b = rects.get(l.to) as Rect;
    if (l.from === l.to) return selfLoop(a);
    const side = (sides[i] as [Side, Side])[0];
    const h = horizontal(side);
    const [s, e] = ends[i] as [Pt, Pt];
    const dir = side === "right" || side === "bottom" ? 1 : -1;
    const clear = h ? Math.max(a.y + a.h, b.y + b.h) + STUB : Math.max(a.x + a.w, b.x + b.w) + STUB;
    return orthogonal(s, e, h, dir, clear, shifts[i] ?? 0);
  });
}

/** Ports closer than SNAP across the axis, pulled to one level both sides can take. */
function snap(a: Rect, b: Rect, [s, e]: [Pt, Pt], side: Side): [Pt, Pt] {
  const h = horizontal(side);
  const c = h ? 1 : 0;
  if (s[c] !== e[c] && Math.abs(s[c] - e[c]) <= SNAP) {
    // The level both ports can take: inside both sides, clear of their corners.
    const lo = Math.max(h ? a.y : a.x, h ? b.y : b.x) + PORT_INSET;
    const hi = Math.min(h ? a.y + a.h : a.x + a.w, h ? b.y + b.h : b.x + b.w) - PORT_INSET;
    if (lo <= hi) {
      const level = Math.min(hi, Math.max(lo, (s[c] + e[c]) / 2));
      return h
        ? [
            [s[0], level],
            [e[0], level],
          ]
        : [
            [level, s[1]],
            [level, e[1]],
          ];
    }
  }
  return [s, e];
}

/**
 * Where along the axis each link of a bundle (the links between one pair of cards, either
 * way) bends, as a shift from the middle of the gap. Lanes side by side would otherwise all
 * turn on one line; staggered in the order of their ports, in the direction the bundle
 * climbs, they turn without crossing each other.
 */
function bundleShifts(links: readonly Link[], ends: readonly [Pt, Pt][], sides: readonly [Side, Side][]): number[] {
  const bundles = new Map<string, number[]>();
  links.forEach((l, i) => {
    if (l.from === l.to) return;
    const key = l.from < l.to ? `${l.from}\u0000${l.to}` : `${l.to}\u0000${l.from}`;
    const list = bundles.get(key);
    if (list) list.push(i);
    else bundles.set(key, [i]);
  });
  const shifts = links.map(() => 0);
  for (const list of bundles.values()) {
    if (list.length < 2) continue;
    // Each lane as seen from the bundle's first end along the axis (left, or top): its port's
    // level there and at the far end.
    const lanes = list.map((i) => {
      const side = (sides[i] as [Side, Side])[0];
      const c = horizontal(side) ? 1 : 0;
      const [s, e] = ends[i] as [Pt, Pt];
      const forward = side === "right" || side === "bottom";
      const near = forward ? s : e;
      const far = forward ? e : s;
      return { i, near: near[c], far: far[c] };
    });
    lanes.sort((p, q) => p.near - q.near || p.i - q.i);
    const climbs = lanes.reduce((sum, lane) => sum + (lane.far - lane.near), 0) < 0 ? 1 : -1;
    lanes.forEach((lane, k) => {
      shifts[lane.i] = (k - (lanes.length - 1) / 2) * LANE_STAGGER * climbs;
    });
  }
  return shifts;
}

const num = (n: number) => String(Math.round(n * 10) / 10);

/** An SVG path through the points. */
export const pathData = (points: readonly Pt[]) => points.map(([x, y], i) => `${i ? "L" : "M"}${num(x)},${num(y)}`).join(" ");

/** The point halfway along the route, where its label sits. */
export function midpoint(points: readonly Pt[]): Pt {
  const lengths: number[] = [];
  let total = 0;
  for (let i = 1; i < points.length; i++) {
    const [x0, y0] = points[i - 1] as Pt;
    const [x1, y1] = points[i] as Pt;
    const d = Math.hypot(x1 - x0, y1 - y0);
    lengths.push(d);
    total += d;
  }
  let left = total / 2;
  for (let i = 1; i < points.length; i++) {
    const d = lengths[i - 1] as number;
    if (left <= d && d > 0) {
      const [x0, y0] = points[i - 1] as Pt;
      const [x1, y1] = points[i] as Pt;
      return [x0 + ((x1 - x0) * left) / d, y0 + ((y1 - y0) * left) / d];
    }
    left -= d;
  }
  return (points[0] ?? [0, 0]) as Pt;
}

/**
 * For each frame, how many levels of frames it holds: 0 when none sits inside it. A frame
 * sits inside another when it wraps a subset of its components (an identical set counts as
 * inside the one listed first). An outer frame pads by its level, so frames nested inside
 * each other, of the same kind or not, never draw on the same line.
 */
export function nestLevels(wraps: readonly (readonly string[])[]): number[] {
  const sets = wraps.map((w) => new Set(w));
  const inside = (i: number, j: number) => {
    const si = sets[i] as Set<string>;
    const sj = sets[j] as Set<string>;
    if (i === j || si.size > sj.size || (si.size === sj.size && i < j)) return false;
    for (const id of si) if (!sj.has(id)) return false;
    return true;
  };
  const levels: (number | undefined)[] = [];
  const level = (j: number): number => {
    const known = levels[j];
    if (known !== undefined) return known;
    let deepest = 0;
    for (let i = 0; i < sets.length; i++) if (inside(i, j)) deepest = Math.max(deepest, level(i) + 1);
    levels[j] = deepest;
    return deepest;
  };
  return sets.map((_, j) => level(j));
}
