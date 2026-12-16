// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { type Dirent, existsSync, lstatSync, readdirSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

import { containedPath, FileTooLargeError, isInside, readTextCapped } from "@arkwarden/blastmap/contain";
import { compileGlob, type SourceReader } from "@arkwarden/blastmap-engine/bind";
import { compareText } from "@arkwarden/blastmap-engine/text";

import { ActionError } from "./workflow.ts";

/**
 * File access for paths that come from a pull request.
 *
 * A pull request can commit a symlink in place of an architecture file, a SARIF log, a
 * source file or a directory. Followed, it would put files from the runner (credentials,
 * other checkouts) into a document, the job summary or an artifact. So every component
 * between the workspace root and the target must be a real directory or file, never a
 * symlink, and the walk that expands the SARIF globs never descends into one. Whether a
 * path is inside at all is the CLI's check (`contain.ts`), shared so the two cannot drift.
 */

/** Refuse `target` if it leaves `root` or if any existing component under `root` is a symlink. */
function assertNoSymlinks(root: string, target: string, label: string): void {
  const base = resolve(root);
  const full = resolve(target);
  if (!isInside(base, full)) throw new ActionError(`${label} is outside the workspace`);
  const parts = relative(base, full)
    .split(sep)
    .filter((p) => p !== "");
  let current = base;
  for (const part of parts) {
    current = resolve(current, part);
    let stat: ReturnType<typeof lstatSync>;
    try {
      stat = lstatSync(current);
    } catch {
      return; // the rest does not exist
    }
    if (stat.isSymbolicLink()) throw new ActionError(`${label}: refusing to follow the symlink ${relative(base, current)}`);
  }
}

/** Read a regular file under `root`, refusing symlinks, anything else that is not a file, and a file over 64 MiB. */
/**
 * The root of the repository `file` is in: the nearest folder from the file up to the workspace that holds a `.git`
 * (a folder, or the file a worktree or submodule has), else the workspace itself. `actions/checkout` with `path:` puts
 * the repository below the workspace, and the contents API names a file by its path in the repository.
 */
export function repositoryRoot(workspace: string, file: string): string {
  let dir = dirname(file);
  while (isInside(workspace, dir)) {
    if (existsSync(join(dir, ".git"))) return dir;
    const up = dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  return workspace;
}

export function readRegularFile(root: string, target: string, label: string): string {
  assertNoSymlinks(root, target, label);
  const shown = relative(resolve(root), target);
  if (!existsSync(target)) throw new ActionError(`${label}: ${shown} does not exist`);
  if (!lstatSync(target).isFile()) throw new ActionError(`${label}: ${shown} is not a regular file`);
  try {
    return readTextCapped(target, { noFollow: true });
  } catch (error) {
    if (error instanceof FileTooLargeError) throw new ActionError(`${label}: ${shown} is ${error.message}`);
    throw new ActionError(`${label}: ${shown} cannot be read (${(error as NodeJS.ErrnoException).code ?? "error"})`);
  }
}

/**
 * The engine's source port, bound to `sourceRoot` inside the workspace. A path a scanner
 * reports is read only when it stays inside the source root and crosses no symlink, so a
 * log that names `../../somewhere`, or a committed link to one, reads nothing.
 */
export function safeSourceReader(root: string, sourceRoot: string): SourceReader {
  return (file) => {
    const path = containedPath(sourceRoot, file);
    if (path === undefined || path === resolve(sourceRoot)) return undefined;
    try {
      return readRegularFile(root, path, "source file");
    } catch {
      return undefined;
    }
  };
}

/** No walk looks at more entries than this: a pattern like `**` over a large checkout must not stall the job. */
const MAX_ENTRIES = 200_000;

const GLOB_CHARS = /[*?]/;

/**
 * The regular files under `root` that match any of `patterns` (workspace-relative, `/`
 * separated, `*`, `?` and `**` as in the architecture file's path globs, or an absolute
 * path inside `root`), sorted. A
 * pattern with no glob characters names one file. `.git` is never walked, nor a directory
 * no match can be under, so only entries a pattern could reach count toward `maxEntries`.
 * Past that the run fails: a search that stopped early could miss a SARIF file, import
 * fewer findings and let the `fail-on` gate pass when it should not.
 */
export function findFiles(root: string, patterns: readonly string[], maxEntries: number = MAX_ENTRIES, what = "sarif"): string[] {
  const found = new Set<string>();
  let seen = 0;
  for (const raw of patterns) {
    // An absolute path inside the workspace (a scanner step's output path often is one)
    // becomes the relative path it names; any other absolute path is refused below.
    const inside = isAbsolute(raw) && isInside(resolve(root), resolve(raw)) ? relative(resolve(root), resolve(raw)) : raw;
    const pattern = inside.replaceAll("\\", "/").replace(/^\.\//, "");
    if (pattern.startsWith("/") || /^[A-Za-z]:/.test(pattern) || pattern.split("/").includes("..")) {
      throw new ActionError(`${what} pattern "${raw}" must be relative to the workspace and stay inside it`);
    }
    const segments = pattern.split("/");
    const firstGlob = segments.findIndex((s) => GLOB_CHARS.test(s));
    if (firstGlob === -1) {
      const target = resolve(root, pattern);
      assertNoSymlinks(root, target, `${what} "${raw}"`);
      if (existsSync(target) && lstatSync(target).isFile()) found.add(pattern);
      continue;
    }
    const prefix = segments.slice(0, firstGlob).join("/");
    const start = resolve(root, prefix);
    assertNoSymlinks(root, start, `${what} "${raw}"`);
    const glob = compileGlob(pattern);
    // Iterative, so a deep tree cannot overflow the stack.
    const pending: [string, string][] = [[start, prefix]];
    while (pending.length > 0) {
      const [dir, rel] = pending.pop() as [string, string];
      let entries: Dirent[];
      try {
        entries = readdirSync(dir, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const entry of entries) {
        if (++seen > maxEntries) {
          throw new ActionError(
            `the ${what} patterns reach more than ${maxEntries} files and folders, so the search stopped before finding every file. List the paths more narrowly, or write the files to a dedicated folder and point the patterns at it`,
          );
        }
        const path = rel ? `${rel}/${entry.name}` : entry.name;
        if (entry.isSymbolicLink()) continue;
        if (entry.isDirectory()) {
          if (entry.name !== ".git" && glob.couldMatchBelow(`${path}/`)) pending.push([resolve(dir, entry.name), path]);
        } else if (entry.isFile() && glob.matches(path)) found.add(path);
      }
    }
  }
  return [...found].sort(compareText);
}
