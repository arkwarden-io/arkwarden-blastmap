// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { test } from "node:test";

import { bounds, facingSides, midpoint, nestLevels, pathData, type Pt, type Rect, routeLinks, SNAP, spreadPorts } from "../packages/viewer/src/layout.ts";

const cards = (entries: Record<string, Rect>) => new Map(Object.entries(entries));
const last = (pts: Pt[]) => pts[pts.length - 1];
/** The direction of the last segment, as a unit step on one axis. */
function arrival(pts: Pt[]): Pt {
  const [x0, y0] = pts[pts.length - 2];
  const [x1, y1] = pts[pts.length - 1];
  return [Math.sign(x1 - x0), Math.sign(y1 - y0)];
}
const orthogonal = (pts: Pt[]) => pts.slice(1).every(([x, y], i) => x === pts[i][0] || y === pts[i][1]);

test("bounds loops over any number of rects and is null for none", () => {
  assert.equal(bounds([]), null);
  assert.deepEqual(
    bounds([
      { x: 10, y: 20, w: 5, h: 5 },
      { x: -4, y: 30, w: 10, h: 10 },
    ]),
    { x: -4, y: 20, w: 19, h: 20 },
  );
  // Past the ~120k arguments a Math.min(...spread) throws on.
  const many = Array.from({ length: 200_000 }, (_, i) => ({ x: i, y: -i, w: 1, h: 1 }));
  assert.deepEqual(bounds(many), { x: 0, y: -199_999, w: 200_000, h: 200_000 });
});

test("a→b and b→a run side by side, not on one line", () => {
  const rects = cards({ a: { x: 0, y: 0, w: 100, h: 60 }, b: { x: 300, y: 0, w: 100, h: 60 } });
  const [ab, ba] = routeLinks(rects, [
    { from: "a", to: "b" },
    { from: "b", to: "a" },
  ]);
  assert.equal(ab.length, 2, "level cards get one straight line");
  assert.equal(ba.length, 2);
  assert.notEqual(ab[0][1], ba[0][1], "the two lines sit at different heights");
  assert.ok(Math.abs(ab[0][1] - ba[0][1]) >= 10);
  assert.deepEqual(arrival(ab), [1, 0]);
  assert.deepEqual(arrival(ba), [-1, 0]);
});

test("duplicate connections are offset from each other", () => {
  const rects = cards({ a: { x: 0, y: 0, w: 100, h: 60 }, b: { x: 300, y: 0, w: 100, h: 60 } });
  const routes = routeLinks(rects, [
    { from: "a", to: "b" },
    { from: "a", to: "b" },
    { from: "a", to: "b" },
  ]);
  const heights = routes.map((r) => r[0][1]);
  assert.equal(new Set(heights).size, 3);
  assert.deepEqual(heights, [...heights].sort((x, y) => x - y), "in order, so they do not cross");
});

test("edges sharing a side spread along it, ordered by where they go", () => {
  const rects = cards({
    hub: { x: 0, y: 100, w: 120, h: 60 },
    up: { x: 300, y: 0, w: 100, h: 40 },
    mid: { x: 300, y: 110, w: 100, h: 40 },
    down: { x: 300, y: 220, w: 100, h: 40 },
  });
  const { ports, sides } = spreadPorts(rects, [
    { from: "hub", to: "down" },
    { from: "hub", to: "up" },
    { from: "hub", to: "mid" },
  ]);
  assert.deepEqual(
    sides.map((s) => s[0]),
    ["right", "right", "right"],
  );
  const ys = ports.map((p) => p[0][1]);
  assert.ok(ys[1] < ys[2] && ys[2] < ys[0], `up above mid above down: ${ys}`);
  for (const y of ys) assert.ok(y > 100 && y < 160, "every port stays on the side");
  assert.ok(ports.every((p) => p[0][0] === 120));
});

test("a lone port sits mid-side, and many ports stay inside a short side", () => {
  const rects = cards({ a: { x: 0, y: 0, w: 100, h: 20 }, b: { x: 300, y: 0, w: 100, h: 20 } });
  const one = spreadPorts(rects, [{ from: "a", to: "b" }]).ports[0];
  assert.deepEqual(one, [
    [100, 10],
    [300, 10],
  ]);
  const many = spreadPorts(
    rects,
    Array.from({ length: 6 }, () => ({ from: "a", to: "b" })),
  ).ports.map((p) => p[0][1]);
  for (const y of many) assert.ok(y >= 0 && y <= 20);
});

test("near-level ports snap to one straight line instead of a dogleg", () => {
  const rects = cards({ a: { x: 0, y: 0, w: 100, h: 60 }, b: { x: 300, y: SNAP - 2, w: 100, h: 60 } });
  const [r] = routeLinks(rects, [{ from: "a", to: "b" }]);
  assert.equal(r.length, 2);
  assert.equal(r[0][1], r[1][1]);
  // Further apart than the tolerance, it bends.
  const far = cards({ a: { x: 0, y: 0, w: 100, h: 60 }, b: { x: 300, y: 40, w: 100, h: 60 } });
  const [bent] = routeLinks(far, [{ from: "a", to: "b" }]);
  assert.equal(bent.length, 4);
  assert.ok(orthogonal(bent));
});

test("overlapping and touching cards never get a zero-length or backwards last segment", () => {
  const cases: Record<string, Rect>[] = [
    { a: { x: 0, y: 0, w: 100, h: 60 }, b: { x: 50, y: 30, w: 100, h: 60 } },
    { a: { x: 0, y: 0, w: 100, h: 60 }, b: { x: 0, y: 62, w: 100, h: 60 } },
    { a: { x: 0, y: 0, w: 100, h: 60 }, b: { x: 103, y: 0, w: 100, h: 60 } },
    { a: { x: 0, y: 0, w: 100, h: 60 }, b: { x: 0, y: 0, w: 100, h: 60 } },
  ];
  for (const entries of cases) {
    const rects = cards(entries);
    const [r] = routeLinks(rects, [{ from: "a", to: "b" }]);
    const [x0, y0] = r[r.length - 2];
    const [x1, y1] = last(r);
    assert.ok(Math.hypot(x1 - x0, y1 - y0) > 0, `last segment has length: ${JSON.stringify(entries)}`);
    assert.ok(orthogonal(r));
    // The arrow arrives through the side of b it ends on, heading into b.
    const b = entries.b;
    const [dx, dy] = arrival(r);
    if (dx === 1) assert.equal(x1, b.x);
    if (dx === -1) assert.equal(x1, b.x + b.w);
    if (dy === 1) assert.equal(y1, b.y);
    if (dy === -1) assert.equal(y1, b.y + b.h);
  }
});

test("facing sides follow the gap between cards", () => {
  const a = { x: 0, y: 0, w: 100, h: 60 };
  assert.deepEqual(facingSides(a, { x: 200, y: 0, w: 50, h: 50 }), ["right", "left"]);
  assert.deepEqual(facingSides(a, { x: -200, y: 0, w: 50, h: 50 }), ["left", "right"]);
  assert.deepEqual(facingSides(a, { x: 0, y: 200, w: 50, h: 50 }), ["bottom", "top"]);
  assert.deepEqual(facingSides(a, { x: 0, y: -200, w: 50, h: 50 }), ["top", "bottom"]);
});

test("a self-link loops off the card's side", () => {
  const [r] = routeLinks(cards({ a: { x: 0, y: 0, w: 100, h: 60 } }), [{ from: "a", to: "a" }]);
  assert.equal(r.length, 4);
  assert.ok(r.every(([x]) => x >= 100));
});

test("pathData and midpoint", () => {
  const pts: Pt[] = [
    [0, 0],
    [10, 0],
    [10, 10.25],
  ];
  assert.equal(pathData(pts), "M0,0 L10,0 L10,10.3");
  assert.deepEqual(midpoint(pts), [10, 0.125]);
  assert.deepEqual(midpoint([[3, 4]]), [3, 4]);
});

test("nested frames pad by how many levels they hold", () => {
  assert.deepEqual(nestLevels([["a", "b", "c"], ["a"], ["a", "b"], ["d"]]), [2, 0, 1, 0]);
  // The same components twice: the second sits inside the first, so the two never coincide.
  assert.deepEqual(nestLevels([["a", "b"], ["b", "a"]]), [1, 0]);
  assert.deepEqual(nestLevels([]), []);
});

/** Whether two axis-aligned segments share a point. */
function touches([a0, a1]: [Pt, Pt], [b0, b1]: [Pt, Pt]): boolean {
  const [ax0, ax1] = [Math.min(a0[0], a1[0]), Math.max(a0[0], a1[0])];
  const [ay0, ay1] = [Math.min(a0[1], a1[1]), Math.max(a0[1], a1[1])];
  const [bx0, bx1] = [Math.min(b0[0], b1[0]), Math.max(b0[0], b1[0])];
  const [by0, by1] = [Math.min(b0[1], b1[1]), Math.max(b0[1], b1[1])];
  return ax0 <= bx1 && bx0 <= ax1 && ay0 <= by1 && by0 <= ay1;
}
const segments = (pts: Pt[]) => pts.slice(1).map((p, i): [Pt, Pt] => [pts[i], p]);

test("the lanes of a bundle that bends neither cross nor share a segment", () => {
  for (const b of [
    { x: 300, y: -120, w: 100, h: 60 },
    { x: 300, y: 120, w: 100, h: 60 },
    { x: 120, y: 200, w: 100, h: 60 },
  ]) {
    const rects = cards({ a: { x: 0, y: 0, w: 100, h: 60 }, b });
    const routes = routeLinks(rects, [
      { from: "a", to: "b" },
      { from: "b", to: "a" },
      { from: "a", to: "b" },
    ]);
    for (const r of routes) assert.equal(r.length, 4, "one bend each");
    for (let i = 0; i < routes.length; i++) {
      for (let j = i + 1; j < routes.length; j++) {
        for (const s of segments(routes[i])) for (const t of segments(routes[j])) assert.ok(!touches(s, t), `${JSON.stringify(b)}: lanes ${i} and ${j} meet`);
      }
    }
  }
});
