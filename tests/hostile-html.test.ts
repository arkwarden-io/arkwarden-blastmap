// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { test } from "node:test";

import { renderHtml } from "@arkwarden/blastmap-engine/html";
import { importSarif } from "@arkwarden/blastmap-engine/import";
import { parseDocument } from "@arkwarden/blastmap-engine/validate";

/** BLM-21: hostile names, messages and paths, from the importer to the standalone HTML. */

const PAYLOADS = [
  "<script>window.__pwned=1</script>",
  '"onload=window.__pwned=2 x="',
  "</script><script>window.__pwned=3</script>",
  "<img src=x onerror=window.__pwned=4>",
  "<svg onload=window.__pwned=5>",
  "</style><script>window.__pwned=6</script>",
  "javascript:window.__pwned=7",
  "<!--",
  "]]></script>",
  "\u2028\u2029",
];

const architecture = {
  schema: "blast.architecture/v2",
  title: PAYLOADS[0] + PAYLOADS[2],
  subtitle: PAYLOADS[1],
  architecture: {
    components: [
      { id: "net", label: "Internet", type: "external", entry: true, pos: [0, 100], size: [100, 50] },
      ...PAYLOADS.map((x, i) => ({ id: `c${i}`, label: x, sublabel: x, kind: x.slice(0, 20), type: "backend", pos: [i * 150, 0], size: [140, 50], match: { paths: [`p${i}/**`] } })),
    ],
    boundaries: [{ label: PAYLOADS[3], wraps: ["c0", "c1"] }],
    connections: PAYLOADS.map((x, i) => ({ from: "net", to: `c${i}`, label: x })),
  },
};
const result = (i: number, x: string, text = x) => ({
  ruleId: x,
  level: "error",
  message: { text },
  locations: [{ physicalLocation: { artifactLocation: { uri: `p${i}/${x.replaceAll("/", "_")}.tf` }, region: { startLine: 1 } } }],
});
const sarif = (extra: object[] = []) => ({
  version: "2.1.0",
  runs: [{ tool: { driver: { name: `${PAYLOADS[0]} tool`, rules: [] } }, results: [...PAYLOADS.map((x, i) => result(i, x)), ...extra] }],
});

test("BLM-21: hostile architecture and SARIF text stays text in the standalone HTML", () => {
  const doc = importSarif(architecture, [sarif()]);
  const html = renderHtml(doc);
  assert.equal(html.match(/<script/g)?.length, 2, "only the data block and the app script");
  const data = html.match(/<script type="application\/json" id="blastmap-data">([\s\S]*?)<\/script>/)?.[1] ?? "";
  assert.ok(!/<(?!\/script)/i.test(data), "the data block holds no raw angle bracket");
  // the payloads survive as text in the data, byte for byte
  const parsed = JSON.parse(data);
  for (const x of PAYLOADS) assert.ok(parsed.architecture.components.some((c: { label: string }) => c.label === x), x);
  // outside the two script elements the payloads can only be text: no tag of theirs, no handler in a tag
  const outside = html.replace(/<script[\s\S]*?<\/script>/g, "").replace(/<style[\s\S]*?<\/style>/g, "");
  assert.ok(!/<(img|svg|iframe|object|embed)\b[^>]*(onerror|onload)/i.test(outside), "no element made from a payload");
  assert.ok(!/<[^>]*\bon[a-z]+\s*=/i.test(outside), "no inline event handler in the static markup");
  assert.ok(!/<[^>]*\bhref\s*=\s*["']?javascript:/i.test(outside), "no javascript: link");
});

test("BLM-21: the page asks for nothing from elsewhere, and its policy forbids it", () => {
  const html = renderHtml(importSarif(architecture, [sarif()]));
  assert.match(html, /Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:"/);
  assert.ok(!/(?:src|href|action|poster|data)\s*=\s*["']?(?:https?:)?\/\//i.test(html.replace(/<script[\s\S]*?<\/script>/g, "")), "no external reference in the markup");
  assert.ok(!/\bfetch\(|XMLHttpRequest|WebSocket|sendBeacon|importScripts|new Image\(/.test(html.match(/<script>([\s\S]*?)<\/script>/)?.[1] ?? ""), "the app script makes no request");
});

test("BLM-21: a 1 MB message is cut to the limit, a 1 MB label is refused by the reader, not by a crash", () => {
  const big = "A".repeat(1_000_000);
  const doc = importSarif(architecture, [sarif([result(0, "BIG", big)])]);
  const html = renderHtml(doc);
  assert.ok(html.length < 400_000, `the page stays small (${html.length} bytes)`);
  for (const f of doc.findings) assert.ok((f.note ?? "").length <= 16_384 && f.title.length <= 16_384);
  const oversized = JSON.parse(JSON.stringify(doc));
  oversized.architecture.components[1].label = big;
  assert.throws(() => parseDocument(oversized), /4096|too big|Too big/i);
  assert.throws(() => renderHtml(oversized), /4096|too big|Too big/i);
});
