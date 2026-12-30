// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Orders two strings by UTF-16 code unit. Every sort in the engine uses this, never
 * `localeCompare`, so a document's order (and so its finding ids) never depends on the
 * machine's locale.
 */
export function compareText(a: string, b: string): number {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

/** Escapes the characters a regular expression gives meaning to. */
export function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

const ENTITY = new Set(["&", "<", ">", '"', "'", "|", "@"]);
const PUNCTUATION = new Set(["\\", "`", "*", "_", "{", "}", "[", "]", "(", ")", "#", "+", "-", ".", "!", "~", ":", "=", "$"]);

/** Bidirectional controls and zero-width characters: they reorder or hide text, so untrusted text cannot carry them. */
const INVISIBLE = /[\u200B-\u200D\uFEFF\u202A-\u202E\u2066-\u2069]/g;

/**
 * Untrusted text as inert markdown for one table cell or line: whitespace runs (newlines
 * included) become one space, the text is cut to `max` characters, characters that open
 * HTML, a mention or a table cell become entities, and markdown punctuation is
 * backslash-escaped. One pass, so an escape is never escaped again. A zero-width space
 * follows each "@", as the entity alone may be read back before mentions are found.
 */
export function md(text: string, max = 160): string {
  const flat = text.replace(INVISIBLE, "").replace(/\s+/g, " ").trim();
  const chars = [...flat];
  const cut = chars.length > max ? [...chars.slice(0, max - 1), "…"] : chars;
  const escaped = cut.map((ch) => (ENTITY.has(ch) ? `&#${ch.codePointAt(0)};` : PUNCTUATION.has(ch) ? `\\${ch}` : ch)).join("");
  return escaped.replaceAll("&#64;", "&#64;&#8203;");
}
