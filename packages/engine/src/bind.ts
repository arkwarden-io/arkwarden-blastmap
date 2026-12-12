// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Decides which component a finding sits on. A Terraform resource address or a Kubernetes
 * "Kind/name" beats a path glob, and a longer glob beats a shorter one.
 *
 * Reading the scanned files is a port (`SourceReader`): the host binds it to its own
 * checkout, and without one only path globs bind.
 */

import type { Location, Match } from "./format.ts";
import { escapeRegExp } from "./text.ts";

/** A repository-relative file's text, or undefined when it cannot be read. */
export type SourceReader = (file: string) => string | undefined;

/** A block of a source file that a scanner result can fall inside. */
export type Block = { address: string; start: number; end: number };

export function globToRegExp(glob: string): RegExp {
  let re = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob.charAt(i);
    if (c === "*" && glob[i + 1] === "*") {
      i++;
      if (glob[i + 1] === "/") {
        i++;
        re += "(?:.*/)?";
      } else re += ".*";
    } else if (c === "*") re += "[^/]*";
    else if (c === "?") re += "[^/]";
    else re += escapeRegExp(c);
  }
  return new RegExp(`^${re}$`);
}

/**
 * Finds `resource "type" "name" {`, `data` and `module "name" {` blocks with their line
 * ranges by counting braces. Enough for locating a finding; not a parser.
 */
export function terraformBlocks(source: string): Block[] {
  const lines = source.split(/\r?\n/);
  const blocks: Block[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const m = /^\s*(?:resource|data)\s+"([^"]+)"\s+"([^"]+)"|^\s*module\s+"([^"]+)"/.exec(line);
    if (!m) continue;
    const address = m[3] ? `module.${m[3]}` : `${/^\s*data/.test(line) ? "data." : ""}${m[1]}.${m[2]}`;
    let depth = 0;
    let end = i;
    let opened = false;
    for (let j = i; j < lines.length; j++) {
      for (const ch of (lines[j] ?? "").replace(/"(?:[^"\\]|\\.)*"/g, "")) {
        if (ch === "{") {
          depth++;
          opened = true;
        } else if (ch === "}") depth--;
      }
      if (opened && depth <= 0) {
        end = j;
        break;
      }
    }
    blocks.push({ address, start: i + 1, end: end + 1 });
    i = end;
  }
  return blocks;
}

/**
 * Splits a multi-document Kubernetes manifest into objects addressed "Kind/name" with their
 * line ranges. Reads only top-level `kind:` and the `name:` directly under `metadata:`.
 */
export function manifestBlocks(source: string): Block[] {
  const lines = source.split(/\r?\n/);
  const blocks: Block[] = [];
  const value = (line: string) => line.replace(/^\s*\w+:\s*/, "").replace(/["']/g, "").trim();
  const close = (start: number, end: number) => {
    let kind: string | undefined;
    let name: string | undefined;
    let inMetadata = false;
    let childIndent: number | undefined;
    for (let i = start; i < end; i++) {
      const line = lines[i] ?? "";
      if (/^kind:/.test(line)) kind = value(line);
      else if (/^metadata:\s*$/.test(line)) {
        inMetadata = true;
        childIndent = undefined;
      } else if (/^\S/.test(line)) inMetadata = false;
      else if (inMetadata && /\S/.test(line)) {
        const indent = line.length - line.trimStart().length;
        childIndent ??= indent;
        if (indent === childIndent && /^\s+name:/.test(line)) name ??= value(line);
      }
    }
    if (kind && name) blocks.push({ address: `${kind}/${name}`, start: start + 1, end });
  };
  let start = 0;
  for (let i = 0; i < lines.length; i++) {
    if (/^---\s*$/.test(lines[i] ?? "")) {
      close(start, i);
      start = i + 1;
    }
  }
  close(start, lines.length);
  return blocks;
}

/** Where a finding lands: either may be absent. */
export type Binding = { component?: string; resource?: string };

/** Returns a function that binds a scanner location to a component of `components`. */
export function createBinder(
  components: readonly { id: string; match?: Match | undefined }[],
  readSource?: SourceReader,
): (location: Location | null | undefined) => Binding {
  const globs = components.flatMap((c) => (c.match?.paths ?? []).map((g) => ({ id: c.id, re: globToRegExp(g), weight: g.length })));
  const resources = new Map(components.flatMap((c) => (c.match?.resources ?? []).map((r) => [r, c.id] as const)));
  const cache = new Map<string, Block[]>();

  const resourceAt = (file: string, line: number | undefined): string | undefined => {
    const parse = /\.tf$/i.test(file) ? terraformBlocks : /\.ya?ml$/i.test(file) ? manifestBlocks : null;
    if (!readSource || !line || !parse) return undefined;
    let blocks = cache.get(file);
    if (!blocks) {
      const source = readSource(file);
      blocks = source === undefined ? [] : parse(source);
      cache.set(file, blocks);
    }
    return blocks.find((b) => line >= b.start && line <= b.end)?.address;
  };

  return (location) => {
    if (!location?.file) return {};
    const resource = resourceAt(location.file, location.line);
    const byResource = resource === undefined ? undefined : resources.get(resource);
    if (resource !== undefined && byResource !== undefined) return { component: byResource, resource };
    let best: (typeof globs)[number] | undefined;
    for (const g of globs) if (g.re.test(location.file) && (!best || g.weight > best.weight)) best = g;
    return { ...(best ? { component: best.id } : {}), ...(resource === undefined ? {} : { resource }) };
  };
}
