// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { type Dirent, existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { relative, resolve, sep } from "node:path";

import { globToRegExp, type SourceReader } from "@arkwarden/blastmap-engine/bind";
import { compareText } from "@arkwarden/blastmap-engine/text";

import { ActionError } from "./workflow.ts";

/**
 * File access for paths that come from a pull request.
 *
 * A pull request can commit a symlink in place of an architecture file, a SARIF log, a
 * source file or a directory. Followed, it would put files from the runner (credentials,
 * other checkouts) into a document, the job summary or an artifact. So every component
 * between the workspace root and the target must be a real directory or file, never a
 * symlink, and the walk that expands the SARIF globs never descends into one.
 */

function inside(root: string, target: string): boolean {
  const rel = relative(root, target);
  return rel === "" || (!rel.startsWith("..") && !rel.startsWith(sep) && rel !== "..");
}

/** Refuse `target` if it leaves `root` or if any existing component under `root` is a symlink. */
function assertNoSymlinks(root: string, target: string, label: string): void {
  const base = resolve(root);
  const full = resolve(target);
  if (!inside(base, full)) throw new ActionError(`${label} is outside the workspace`);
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

/** Read a regular file under `root`, refusing symlinks and anything else that is not a file. */
export function readRegularFile(root: string, target: string, label: string): string {
  assertNoSymlinks(root, target, label);
  if (!existsSync(target)) throw new ActionError(`${label}: ${relative(resolve(root), target)} does not exist`);
  if (!lstatSync(target).isFile()) throw new ActionError(`${label}: ${relative(resolve(root), target)} is not a regular file`);
  return readFileSync(target, "utf8");
}

/**
 * The engine's source port, bound to `sourceRoot` inside the workspace. A path a scanner
 * reports is read only when it stays inside the source root and crosses no symlink, so a
 * log that names `../../somewhere`, or a committed link to one, reads nothing.
 */
export function safeSourceReader(root: string, sourceRoot: string): SourceReader {
  return (file) => {
    const path = resolve(sourceRoot, file);
    if (!inside(resolve(sourceRoot), path) || path === resolve(sourceRoot)) return undefined;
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
 * separated, `*`, `?` and `**` as in the architecture file's path globs), sorted. A
 * pattern with no glob characters names one file. `.git` is never walked.
 */
export function findFiles(root: string, patterns: readonly string[]): string[] {
  const found = new Set<string>();
  let seen = 0;
  for (const raw of patterns) {
    const pattern = raw.replaceAll("\\", "/").replace(/^\.\//, "");
    if (pattern.startsWith("/") || /^[A-Za-z]:/.test(pattern) || pattern.split("/").includes("..")) {
      throw new ActionError(`sarif pattern "${raw}" must be relative to the workspace and stay inside it`);
    }
    const segments = pattern.split("/");
    const firstGlob = segments.findIndex((s) => GLOB_CHARS.test(s));
    if (firstGlob === -1) {
      const target = resolve(root, pattern);
      assertNoSymlinks(root, target, `sarif "${raw}"`);
      if (existsSync(target) && lstatSync(target).isFile()) found.add(pattern);
      continue;
    }
    const prefix = segments.slice(0, firstGlob).join("/");
    const start = resolve(root, prefix);
    assertNoSymlinks(root, start, `sarif "${raw}"`);
    const re = globToRegExp(pattern);
    const walk = (dir: string, rel: string) => {
      let entries: Dirent[];
      try {
        entries = readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        if (++seen > MAX_ENTRIES) throw new ActionError(`the sarif patterns cover more than ${MAX_ENTRIES} files; narrow them`);
        const path = rel ? `${rel}/${entry.name}` : entry.name;
        if (entry.isSymbolicLink()) continue;
        if (entry.isDirectory()) {
          if (entry.name !== ".git") walk(resolve(dir, entry.name), path);
        } else if (entry.isFile() && re.test(path)) found.add(path);
      }
    };
    walk(start, prefix);
  }
  return [...found].sort(compareText);
}
