// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Renders a blast document into one standalone HTML file: the viewer's page, styles and
 * script (`viewer-assets.ts`, generated from packages/viewer) with the document embedded
 * as JSON. The page's Content-Security-Policy is `default-src 'none'`: it loads nothing.
 */

import { parseDocument } from "./validate.ts";
import { VIEWER_SCRIPT, VIEWER_STYLES, VIEWER_TEMPLATE } from "./viewer-assets.ts";

const escapeHtml = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

/**
 * JSON inside <script type="application/json"> must not be able to close the tag or open a
 * comment, whatever the findings' text contains.
 */
const embedJson = (value: unknown) =>
  JSON.stringify(value)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");

/** Throws a DocumentError when `document` is not a valid blast document. */
export function renderHtml(document: unknown): string {
  const doc = parseDocument(document);
  const parts: Record<string, string> = {
    __TITLE__: escapeHtml(doc.title ? `${doc.title} · blastmap` : "blastmap"),
    "/*__STYLES__*/": VIEWER_STYLES,
    "/*__APP__*/": VIEWER_SCRIPT,
    __DATA__: embedJson(doc),
  };
  // One pass, so a marker inside a value (a title that reads "__DATA__") is left as text.
  return VIEWER_TEMPLATE.replace(/__TITLE__|\/\*__STYLES__\*\/|\/\*__APP__\*\/|__DATA__/g, (marker) => parts[marker] ?? marker);
}
