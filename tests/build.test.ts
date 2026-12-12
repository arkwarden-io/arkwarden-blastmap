// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { test } from "node:test";

import type { BlastDocument } from "@arkwarden/blastmap-engine/format";
import { renderHtml } from "@arkwarden/blastmap-engine/html";

import { readExample } from "./helpers.ts";

const sample = () => readExample("checkout-platform.blast.json") as BlastDocument;

test("finding text cannot break out of the embedded data block", () => {
  const doc = sample();
  doc.title = "</title><script>alert(1)</script>";
  doc.findings[0].title = "</script><script>alert(2)</script>";
  const html = renderHtml(doc);
  assert.equal(html.match(/<script/g)?.length, 2, "only the data block and the app script");
  assert.ok(html.includes("&#60;/title&#62;"));
  const data = html.match(/<script type="application\/json" id="blastmap-data">([\s\S]*?)<\/script>/)![1];
  assert.equal(JSON.parse(data).findings[0].title, "</script><script>alert(2)</script>");
});

test("a marker inside the document's text stays text", () => {
  const doc = sample();
  doc.title = "__DATA__ /*__APP__*/";
  const html = renderHtml(doc);
  assert.match(html, /<title>__DATA__ \/\*__APP__\*\/ · blastmap<\/title>/);
  assert.equal(html.match(/<script/g)?.length, 2);
});

test("the page loads nothing from elsewhere", () => {
  const html = renderHtml(sample());
  assert.match(html, /Content-Security-Policy" content="default-src 'none'/);
  assert.doesNotMatch(html, /\bsrc=|\bhref=/);
});

test("refuses an invalid document", () => {
  const doc = sample();
  doc.findings[0].component = "missing";
  assert.throws(() => renderHtml(doc), /unknown component "missing"/);
});

test("the map is a labelled group, not an image, so screen readers reach its focusable cards", () => {
  const svg = renderHtml(sample()).match(/<svg class="map" id="map"[^>]*>/)?.[0] ?? "";
  assert.match(svg, /role="group"/);
  assert.match(svg, /aria-label="Architecture map with findings"/);
  assert.doesNotMatch(svg, /role="img"/);
});
