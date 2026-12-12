// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { closeSync, constants, openSync, readSync, realpathSync } from "node:fs";
import path from "node:path";

/** The part of `node:path` the lexical check uses: `path.win32` in a test, to check Windows paths anywhere. */
type PathApi = Pick<typeof path, "isAbsolute" | "relative" | "resolve" | "sep">;

/**
 * Keeping a read inside a root directory, shared by the CLI's source reader and the Action's
 * workspace access, and a size cap on every file either reads.
 *
 * Paths come from untrusted input (a SARIF log, an architecture file, a pull request), so
 * "inside" is checked twice: lexically, and again after resolving symlinks, so a link
 * under the root that points out of it does not count.
 */

/** No input file the CLI or the Action reads may be larger than this. */
export const MAX_FILE_BYTES = 64 * 1024 * 1024;

/** A file over `MAX_FILE_BYTES`. */
export class FileTooLargeError extends Error {
  override name = "FileTooLargeError";
  readonly code = "EFBIG";
}

/**
 * Whether `target` is `root` or lies under it, by path alone. `..foo` is a name like any
 * other; `..` and `../x` leave. A path on another drive (`relative` then answers an
 * absolute path, as `C:\x` from `D:\` does on Windows) is outside.
 */
export function isInside(root: string, target: string, paths: PathApi = path): boolean {
  const rel = paths.relative(paths.resolve(root), paths.resolve(target));
  return rel === "" || (!paths.isAbsolute(rel) && rel !== ".." && !rel.startsWith(`..${paths.sep}`));
}

/**
 * `file` resolved against `root` when it stays inside `root` both lexically and once
 * symlinks are resolved: the real path of the target (or of its nearest existing parent,
 * when it does not exist yet) must lie under the real path of the root. Undefined otherwise.
 */
export function containedPath(root: string, file: string): string | undefined {
  const base = path.resolve(root);
  const target = path.resolve(base, file);
  if (!isInside(base, target)) return undefined;
  let realRoot: string;
  try {
    realRoot = realpathSync(base);
  } catch {
    return undefined;
  }
  let existing = target;
  for (;;) {
    try {
      const real = realpathSync(existing);
      return isInside(realRoot, real) ? target : undefined;
    } catch {
      const parent = path.dirname(existing);
      if (parent === existing || !isInside(base, parent)) return undefined;
      existing = parent;
    }
  }
}

/**
 * A file's text, refusing more than `maxBytes`: read in chunks up to the cap, so a pipe or a
 * file that grows while it is read is capped too. With `noFollow`, a symlink as the last
 * component fails to open where the platform supports it (POSIX).
 */
export function readTextCapped(file: string, options: { maxBytes?: number; noFollow?: boolean } = {}): string {
  const maxBytes = options.maxBytes ?? MAX_FILE_BYTES;
  const flags = constants.O_RDONLY | (options.noFollow ? (constants.O_NOFOLLOW ?? 0) : 0);
  const fd = openSync(file, flags);
  try {
    const chunks: Buffer[] = [];
    let total = 0;
    for (;;) {
      const chunk = Buffer.allocUnsafe(Math.min(1024 * 1024, maxBytes + 1 - total));
      const read = readSync(fd, chunk, 0, chunk.length, null);
      if (read === 0) break;
      chunks.push(chunk.subarray(0, read));
      total += read;
      if (total > maxBytes) throw new FileTooLargeError(`larger than ${formatBytes(maxBytes)}`);
    }
    return Buffer.concat(chunks, total).toString("utf8");
  } finally {
    closeSync(fd);
  }
}

function formatBytes(bytes: number): string {
  return bytes % (1024 * 1024) === 0 ? `${bytes / (1024 * 1024)} MiB` : `${bytes} bytes`;
}
