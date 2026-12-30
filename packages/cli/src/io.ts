// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { closeSync, constants, lstatSync, openSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

import type { SourceReader } from "@arkwarden/blastmap-engine/bind";

import { containedPath, FileTooLargeError, readTextCapped } from "./contain.ts";

/** Where a command's output goes. Injected so tests run commands in-process. */
export type Io = {
  out(text: string): void;
  err(text: string): void;
  cwd: string;
};

export function processIo(): Io {
  return {
    out: (text) => void process.stdout.write(text),
    err: (text) => void process.stderr.write(text),
    cwd: process.cwd(),
  };
}

/** Bad arguments: the message is shown with a pointer to `--help`, and the exit code is 2. */
export class UsageError extends Error {
  override name = "UsageError";
}

/** The command could not do what was asked (unreadable input, an invalid document): exit 1. */
export class CommandError extends Error {
  override name = "CommandError";
}

function readText(io: Io, path: string): string {
  try {
    return readTextCapped(resolve(io.cwd, path));
  } catch (cause) {
    if (cause instanceof FileTooLargeError) throw new CommandError(`cannot read ${path}: ${cause.message}`);
    throw new CommandError(`cannot read ${path}: ${(cause as NodeJS.ErrnoException).code ?? "error"}`);
  }
}

/** With `quiet`, a parse error says only that the file is not JSON: the engine's message quotes the text it stopped at, which a secret may be in. */
export function readJson(io: Io, path: string, options: { quiet?: boolean } = {}): unknown {
  const text = readText(io, path);
  try {
    return JSON.parse(text);
  } catch (cause) {
    throw new CommandError(`${path} is not JSON${options.quiet ? "" : `: ${(cause as Error).message}`}`);
  }
}

/**
 * Writes a command's output file. A symlink at that name is refused: a checkout can hold
 * one that points anywhere, and writing would overwrite its target. The process's own
 * output streams and open descriptors (`/dev/fd/<n>`, as process substitution passes) are
 * the exception: they are links on Linux, and no checkout holds them.
 */
export function writeText(io: Io, path: string, text: string): void {
  const file = resolve(io.cwd, path);
  const stream = /^\/dev\/(stdout|stderr|fd\/\d+)$/.test(file);
  try {
    if (!stream && lstatSync(file, { throwIfNoEntry: false })?.isSymbolicLink()) throw new CommandError(`cannot write ${path}: it is a symbolic link`);
    const fd = openSync(file, constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | (stream ? 0 : (constants.O_NOFOLLOW ?? 0)));
    try {
      writeFileSync(fd, text);
    } finally {
      closeSync(fd);
    }
  } catch (cause) {
    if (cause instanceof CommandError) throw cause;
    throw new CommandError(`cannot write ${path}: ${(cause as NodeJS.ErrnoException).code ?? "error"}`);
  }
}

/**
 * The engine's source port, bound to a checkout on disk. A path a scanner reports is read
 * only when it stays inside `root`, also once symlinks are resolved, so a log that names
 * `../../somewhere`, or a link in the checkout that points there, reads nothing.
 */
export function sourceReader(root: string): SourceReader {
  return (file) => {
    const path = containedPath(root, file);
    if (path === undefined || path === resolve(root)) return undefined;
    try {
      return readTextCapped(path);
    } catch {
      return undefined;
    }
  };
}
