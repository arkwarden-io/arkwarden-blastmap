// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Decides which component a finding sits on. A Terraform resource address or a Kubernetes
 * "Kind/name" beats a path glob, and a longer glob beats a shorter one.
 *
 * Reading the scanned files is a port (`SourceReader`): the host binds it to its own
 * checkout, and without one only path globs bind.
 *
 * Everything here reads text a pull request controls (globs in the architecture file, paths
 * and source files from a scan), so every scan is linear in its input: no regular expression
 * that can backtrack, and no rescanning a file once per block.
 */

import type { Location, Match } from "./format.ts";
import { compareText } from "./text.ts";

/** A repository-relative file's text, or undefined when it cannot be read. */
export type SourceReader = (file: string) => string | undefined;

/** A block of a source file that a scanner result can fall inside. */
export type Block = { address: string; start: number; end: number };

/**
 * One step of a compiled glob: a character, `?` (one character but `/`), a loop that may
 * repeat (`*`: anything but `/`; `**`: anything), or the optional group of `**` + `/`,
 * which either skips the two steps after it (a loop over anything, then `/`) or enters them.
 */
type Step = { kind: "char"; char: string } | { kind: "one" } | { kind: "loop"; slash: boolean } | { kind: "optional" };

/** A compiled glob. */
export type Glob = {
  /** Whether the whole of `path` matches. */
  matches(path: string): boolean;
  /** Whether some path that starts with `prefix` could match: a directory walk skips one where none can. */
  couldMatchBelow(prefix: string): boolean;
};

/**
 * Compiles a glob: `**` followed by `/` is any number of whole folders (none included), `**`
 * anything, `*` anything within one folder, `?` one character but `/`, and every other
 * character itself. The whole path must match.
 *
 * The pattern runs as a set of positions advanced one character of the path at a time, so a
 * match takes at most (path length × pattern length) steps whatever the input: a pattern
 * such as `*a*a*a*a*b` cannot make it backtrack.
 */
export function compileGlob(glob: string): Glob {
  const steps: Step[] = [];
  for (let i = 0; i < glob.length; i++) {
    const c = glob.charAt(i);
    if (c === "*" && glob[i + 1] === "*") {
      i++;
      if (glob[i + 1] === "/") {
        i++;
        steps.push({ kind: "optional" }, { kind: "loop", slash: true }, { kind: "char", char: "/" });
      } else steps.push({ kind: "loop", slash: true });
    } else if (c === "*") steps.push({ kind: "loop", slash: false });
    else if (c === "?") steps.push({ kind: "one" });
    else steps.push({ kind: "char", char: c });
  }
  const end = steps.length;
  const seen = new Float64Array(end + 1);
  let generation = 0;

  /** Adds `state`, and every state reachable from it without reading a character, to `into`. */
  const close = (into: number[], state: number) => {
    const stack = [state];
    while (stack.length > 0) {
      const s = stack.pop() as number;
      if (seen[s] === generation) continue;
      seen[s] = generation;
      into.push(s);
      const step = steps[s];
      if (step?.kind === "loop") stack.push(s + 1);
      else if (step?.kind === "optional") stack.push(s + 1, s + 3);
    }
  };

  /** The states alive after reading all of `text`. */
  const run = (text: string): number[] => {
    generation++;
    let current: number[] = [];
    close(current, 0);
    for (let k = 0; k < text.length && current.length > 0; k++) {
      const ch = text.charAt(k);
      generation++;
      const next: number[] = [];
      for (const s of current) {
        const step = steps[s];
        if (step === undefined || step.kind === "optional") continue;
        if (step.kind === "char") {
          if (step.char === ch) close(next, s + 1);
        } else if (step.kind === "one") {
          if (ch !== "/") close(next, s + 1);
        } else if (step.slash || ch !== "/") close(next, s);
      }
      current = next;
    }
    return current;
  };

  return {
    matches: (path) => run(path).includes(end),
    // Every live state can still reach the end: each remaining step accepts some character or none.
    couldMatchBelow: (prefix) => run(prefix).length > 0,
  };
}

/** A block header at the start of a line: `resource "type" "name"`, `data "type" "name"` or `module "name"`. */
const TERRAFORM_HEADER = /^\s*(?:(resource|data)\s+"([^"]+)"\s+"([^"]+)"|module\s+"([^"]+)")/;
/** `<<EOF` or `<<-EOF` at the end of a line opens a heredoc, which runs to a line holding only `EOF`. */
const HEREDOC = /<<-?([A-Za-z_][\w-]*)[ \t]*$/y;

/**
 * Finds `resource "type" "name" {`, `data` and `module "name" {` blocks with their line
 * ranges by counting braces. Enough for locating a finding; not a parser.
 *
 * One pass over the file. A brace inside a quoted string (its `${…}` interpolations
 * included), a `#`, `//` or `/* … *\/` comment, or a heredoc is not counted. A block that
 * never closes ends on the line before the next header, or at the end of the file; a header
 * with no `{` after it is a block of its own line.
 */
export function terraformBlocks(source: string): Block[] {
  const lines = source.split(/\r?\n/);
  const blocks: Block[] = [];
  let open: { address: string; start: number; depth: number; opened: boolean } | undefined;
  let heredoc: string | undefined;
  let comment = false;
  const finish = (end: number) => {
    if (!open) return;
    blocks.push({ address: open.address, start: open.start, end: open.opened ? end : open.start });
    open = undefined;
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    if (heredoc !== undefined) {
      if (line.trim() === heredoc) heredoc = undefined;
      continue;
    }
    if (!comment) {
      const m = TERRAFORM_HEADER.exec(line);
      if (m) {
        finish(i); // a block still open ends on the line before this header
        open = { address: m[4] ? `module.${m[4]}` : `${m[1] === "data" ? "data." : ""}${m[2]}.${m[3]}`, start: i + 1, depth: 0, opened: false };
      }
    }
    // A quoted string cannot span lines, so each line starts outside one. Each entry is a
    // string (-1) or a `${…}` inside one, holding the depth of its own braces (0 or more).
    const nesting: number[] = [];
    for (let j = 0; j < line.length; j++) {
      const ch = line.charAt(j);
      if (comment) {
        if (ch === "*" && line[j + 1] === "/") {
          comment = false;
          j++;
        }
        continue;
      }
      const top = nesting.at(-1);
      if (top === -1) {
        if (ch === "\\") j++;
        else if (ch === '"') nesting.pop();
        else if ((ch === "$" || ch === "%") && line[j + 1] === ch) j++; // `$${` is a literal `${`
        else if ((ch === "$" || ch === "%") && line[j + 1] === "{") {
          nesting.push(0);
          j++;
        }
        continue;
      }
      if (ch === '"') nesting.push(-1);
      else if (ch === "#" || (ch === "/" && line[j + 1] === "/")) break;
      else if (ch === "/" && line[j + 1] === "*") {
        comment = true;
        j++;
      } else if (ch === "<" && line[j + 1] === "<" && top === undefined) {
        HEREDOC.lastIndex = j;
        const h = HEREDOC.exec(line);
        if (h) {
          heredoc = h[1];
          break;
        }
      } else if (ch === "{") {
        if (top !== undefined) nesting[nesting.length - 1] = top + 1;
        else if (open) {
          open.depth++;
          open.opened = true;
        }
      } else if (ch === "}") {
        if (top === 0) nesting.pop();
        else if (top !== undefined) nesting[nesting.length - 1] = top - 1;
        else if (open) {
          open.depth--;
          if (open.opened && open.depth <= 0) finish(i + 1);
        }
      }
    }
  }
  finish(lines.length);
  return blocks;
}

/** A YAML document separator: `---` alone on its line, or followed by a comment. */
function isSeparator(line: string): boolean {
  if (!line.startsWith("---")) return false;
  const rest = line.slice(3);
  return rest.trim() === "" || (/^\s/.test(rest) && rest.trimStart().startsWith("#"));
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
    if (isSeparator(lines[i] ?? "")) {
      close(start, i);
      start = i + 1;
    }
  }
  close(start, lines.length);
  return blocks;
}

/**
 * The parts of a Terraform address with indexes dropped (a quoted key may hold `.` or `]`):
 * `module.app["a.b"].aws_s3_bucket.logs[0]` is `module`, `app`, `aws_s3_bucket`, `logs`. One
 * pass, no regular expression.
 */
function addressParts(address: string): string[] {
  const parts: string[] = [];
  let part = "";
  let depth = 0;
  let quoted = false;
  for (let i = 0; i < address.length; i++) {
    const ch = address.charAt(i);
    if (quoted) {
      if (ch === "\\") i++;
      else if (ch === '"') quoted = false;
    } else if (depth > 0) {
      if (ch === '"') quoted = true;
      else if (ch === "[") depth++;
      else if (ch === "]") depth--;
    } else if (ch === "[") depth++;
    else if (ch === ".") {
      parts.push(part);
      part = "";
    } else part += ch;
  }
  parts.push(part);
  return parts;
}

/** How many leading parts are `module.<name>` calls, while a resource is left. */
function moduleDepth(parts: readonly string[]): number {
  let start = 0;
  while (parts.length - start > 2 && parts[start] === "module") start += 2;
  return start;
}

/**
 * A Terraform address as the block it names reads in its file: `module.app.aws_s3_bucket.logs[0]`
 * is `aws_s3_bucket.logs`, which is what a scanned checkout's blocks are called and what
 * `match.resources` lists. Indexes are dropped, then each leading `module.<name>` while a
 * resource is left. Anything else, a Kubernetes `Kind/name` included, comes back as it was.
 */
export function blockAddress(address: string): string {
  const parts = addressParts(address);
  return parts.slice(moduleDepth(parts)).join(".");
}

/**
 * The module calls an address sits in, outermost first and without indexes: `module.a["k"].module.b.aws_x.y`
 * is `module.a` and `module.a.module.b`, which are the names of `module` blocks in a checkout.
 */
export function moduleCalls(address: string): string[] {
  const parts = addressParts(address);
  const calls: string[] = [];
  for (let i = 2; i <= moduleDepth(parts); i += 2) calls.push(parts.slice(0, i).join("."));
  return calls;
}

/** Where a finding lands: either may be absent. */
export type Binding = { component?: string; resource?: string };

/**
 * Returns a function that binds a scanner location to a component of `components`. A
 * resource address the scanner gave (`resource`) is used before the block the location's
 * line falls in, and is listed as the block it names (`blockAddress`); `match.resources` may
 * hold either form.
 *
 * When more than one component lists an address, the one whose `match.paths` also match the
 * finding's file wins (the longest glob, if several do); with no such component, the first by id
 * wins, whatever the order of the components. `onWarning` hears of each such address once.
 */
export function createBinder(
  components: readonly { id: string; match?: Match | undefined }[],
  readSource?: SourceReader,
  onWarning?: (warning: string) => void,
): (location: Location | null | undefined, resource?: string) => Binding {
  const globs = components.flatMap((c) => (c.match?.paths ?? []).map((g) => ({ id: c.id, glob: compileGlob(g), weight: g.length })));
  const resources = new Map<string, string[]>();
  for (const c of components) {
    for (const r of c.match?.resources ?? []) {
      const owners = resources.get(r) ?? [];
      if (!owners.includes(c.id)) resources.set(r, [...owners, c.id]);
    }
  }
  for (const [address, owners] of resources) {
    if (owners.length > 1) {
      onWarning?.(`more than one component lists ${address} (${[...owners].sort(compareText).join(", ")}): the one whose paths also match the finding's file wins, otherwise the first by id`);
    }
  }
  /** The component a listed address binds to for a finding in `file`: see {@link createBinder}. */
  const ownerOf = (address: string, file: string | undefined): string | undefined => {
    const owners = resources.get(address);
    if (owners === undefined || owners.length < 2) return owners?.[0];
    const reach = (id: string) => (file === undefined ? -1 : Math.max(-1, ...globs.filter((g) => g.id === id && g.glob.matches(file)).map((g) => g.weight)));
    return [...owners].sort((a, b) => reach(b) - reach(a) || compareText(a, b))[0];
  };
  const cache = new Map<string, Block[]>();
  // The glob a file matches does not depend on the result, and a scan reports many results
  // per file, so each file is matched against every component once.
  const byPath = new Map<string, string | undefined>();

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

  return (location, given) => {
    const named = given === undefined ? undefined : blockAddress(given);
    if (!location?.file && named === undefined) return {};
    const resource = named ?? (location?.file ? resourceAt(location.file, location.line) : undefined);
    const byResource = (given === undefined ? undefined : ownerOf(given, location?.file)) ?? (resource === undefined ? undefined : ownerOf(resource, location?.file));
    if (resource !== undefined && byResource !== undefined) return { component: byResource, resource };
    const file = location?.file;
    let component: string | undefined;
    if (file) {
      if (!byPath.has(file)) {
        let best: (typeof globs)[number] | undefined;
        for (const g of globs) if ((!best || g.weight > best.weight) && g.glob.matches(file)) best = g;
        byPath.set(file, best?.id);
      }
      component = byPath.get(file);
    }
    return { ...(component ? { component } : {}), ...(resource === undefined ? {} : { resource }) };
  };
}
