// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

/**
 * Contrast of the viewer's text against what it is drawn on, from the tokens in styles.css,
 * for the dark theme, the light one and print. WCAG AA: 4.5:1 for text.
 */

const css = readFileSync(join(import.meta.dirname, "..", "packages", "viewer", "src", "styles.css"), "utf8");

function tokens(block: string): Map<string, string> {
  return new Map([...block.matchAll(/--([a-z0-9-]+):\s*(#[0-9a-f]{6})\s*;/gi)].map((m) => [m[1], m[2].toLowerCase()]));
}
const screen = tokens(css.match(/^:root\s*\{([^}]*)\}/m)![1]);
const light = new Map([...screen, ...tokens(css.match(/^:root\[data-theme="light"\]\s*\{([^}]*)\}/m)![1])]);
const print = new Map([...screen, ...tokens(css.match(/@media print\s*\{\s*:root\s*\{([^}]*)\}/)![1])]);

type Rgb = [number, number, number];
const rgb = (hex: string): Rgb => [1, 3, 5].map((i) => Number.parseInt(hex.slice(i, i + 2), 16)) as Rgb;
/** color-mix(in srgb, a p%, b): a straight blend of the encoded channels. */
const mix = (a: Rgb, p: number, b: Rgb): Rgb => a.map((v, i) => v * p + b[i] * (1 - p)) as Rgb;
function luminance(c: Rgb): number {
  const [r, g, b] = c.map((v) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contrast(a: Rgb, b: Rgb): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

const TONES = ["frontend", "backend", "database", "cloud", "security", "messagebus", "external"];
const SEVERITIES = ["critical", "high", "medium", "low"];
/** Every text token the stylesheet colours text with, and what each is drawn on. */
function pairs(t: Map<string, string>): [string, string, Rgb, Rgb][] {
  const v = (name: string) => {
    const hex = t.get(name);
    assert.ok(hex, `styles.css defines --${name}`);
    return rgb(hex);
  };
  const out: [string, string, Rgb, Rgb][] = [];
  const add = (text: string, on: string, fg: Rgb, bg: Rgb) => out.push([text, on, fg, bg]);
  for (const surface of ["canvas", "mask"]) {
    for (const text of ["ink", "muted", "subtle", "accent", "backend-stroke", "security-stroke", ...SEVERITIES.map((s) => `sev-${s}`)]) {
      add(text, surface, v(text), v(surface));
    }
  }
  // A selected row (severity at 9%) and a hovered one (ink at 4%), with their secondary line.
  for (const s of SEVERITIES) for (const text of ["ink", "subtle"]) add(text, `row on sev-${s}`, v(text), mix(v(`sev-${s}`), 0.09, v("mask")));
  for (const text of ["ink", "subtle"]) add(text, "hovered row", v(text), mix(v("ink"), 0.04, v("mask")));
  // Card title, kind and sublabel on each tone's card fill.
  for (const tone of TONES) for (const text of ["ink", "muted"]) add(text, `${tone} card`, v(text), mix(v(`${tone}-stroke`), 0.13, v("mask")));
  // Dark text on filled severity and change tags (badges, the row letter, the passport tag).
  for (const fill of [...SEVERITIES.map((s) => `sev-${s}`), "accent", "backend-stroke"]) add("canvas", fill, v("canvas"), v(fill));
  // A changing card, tinted by its action (`--act-*` points at a tone), and a change's tag in the list and passport.
  for (const tone of ["backend", "cloud", "messagebus", "security"]) for (const text of ["ink", "muted"]) add(text, `changing ${tone} card`, v(text), mix(v(`${tone}-stroke`), 0.18, v("mask")));
  // A boundary's label on its chip.
  add("boundary label", "boundary chip", v("muted"), v("mask"));
  return out;
}

for (const [theme, t] of [
  ["dark", screen],
  ["light", light],
  ["print", print],
] as const) {
  test(`every ${theme} text colour meets WCAG AA (4.5:1) on the surfaces it is drawn on`, () => {
    const failures = pairs(t)
      .map(([text, on, fg, bg]) => ({ text, on, ratio: contrast(fg, bg) }))
      .filter((p) => p.ratio < 4.5)
      .map((p) => `${p.text} on ${p.on}: ${p.ratio.toFixed(2)}:1`);
    assert.deepEqual(failures, []);
  });
}

test("text is never coloured with a token the contrast test does not check", () => {
  const checked = new Set(["ink", "muted", "subtle", "canvas", "accent", "backend-stroke", "security-stroke", ...SEVERITIES.map((s) => `sev-${s}`)]);
  const used = [...css.matchAll(/(?:^|[;{\s])color:\s*var\(--([a-z0-9-]+)/g)].map((m) => m[1]);
  assert.ok(used.length > 10);
  assert.deepEqual(
    used.filter((name) => !checked.has(name)),
    [],
  );
});

test("--dim stays decoration: no text is drawn in it", () => {
  assert.doesNotMatch(css, /(?:^|[;{\s])color:\s*var\(--dim\)/);
  assert.doesNotMatch(css, /text[^{]*\{[^}]*fill:\s*var\(--dim\)/);
});

test("print uses the light theme's values", () => {
  assert.deepEqual(print, light);
});

test("the page and its controls are neutral: only a tone, a severity or a planned change has a hue", () => {
  for (const [theme, t] of [["dark", screen], ["light", light]] as const) {
    for (const name of ["canvas", "mask", "ink", "muted", "subtle", "dim", "border", "lane-stroke", "accent"]) {
      const c = rgb(t.get(name)!);
      assert.ok(Math.max(...c) - Math.min(...c) <= 12, `${theme} --${name} is a grey`);
    }
  }
});

test("the page declares its colour scheme", () => {
  assert.match(css, /:root\s*\{[^}]*color-scheme:\s*dark/);
});
