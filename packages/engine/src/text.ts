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
