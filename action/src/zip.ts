// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { inflateRawSync } from "node:zlib";

/**
 * A small zip archive read in memory: enough for the one-file artifact the Action itself
 * uploaded. Stored and deflated entries only, no ZIP64, nothing written to disk.
 *
 * The archive comes from the network, so it is listed before anything is inflated: at most
 * `maxEntries` entries, each one's bytes in its own range of the archive (no two entries
 * sharing or overlapping a local header, the trick behind zip bombs that reuse one
 * compressed stream), and the sizes the directory states summed under a cap. Only the
 * entries the caller then asks for are inflated, each capped at the size it states.
 */

const EOCD = 0x06054b50;
const CENTRAL = 0x02014b50;
const LOCAL = 0x04034b50;

export class ZipError extends Error {
  override name = "ZipError";
}

/** One file of an archive, as its central directory describes it. */
export type ZipEntry = { name: string; method: number; compressed: number; size: number; start: number };

export type ZipLimits = {
  /** Entries (folders included) the archive may hold. */
  maxEntries: number;
  /** The inflated size of any one file. */
  maxEntryBytes: number;
  /** The inflated size of all the files together. */
  maxTotalBytes: number;
};

/** The files of `data` (folders left out), checked against `limits` without inflating any. */
export function listZip(data: Buffer, limits: ZipLimits): ZipEntry[] {
  let end = -1;
  // The end record is 22 bytes plus a comment of at most 65,535.
  for (let i = data.length - 22; i >= Math.max(0, data.length - 22 - 0xffff); i--) {
    if (data.readUInt32LE(i) === EOCD) {
      end = i;
      break;
    }
  }
  if (end < 0) throw new ZipError("not a zip archive");
  const count = data.readUInt16LE(end + 10);
  if (count > limits.maxEntries) throw new ZipError(`the archive holds ${count} entries, more than ${limits.maxEntries}`);
  let offset = data.readUInt32LE(end + 16);
  const entries: ZipEntry[] = [];
  const ranges: [number, number, string][] = [];
  const names = new Set<string>();
  let total = 0;
  for (let n = 0; n < count; n++) {
    if (offset + 46 > data.length || data.readUInt32LE(offset) !== CENTRAL) throw new ZipError("damaged central directory");
    const method = data.readUInt16LE(offset + 10);
    const compressed = data.readUInt32LE(offset + 20);
    const size = data.readUInt32LE(offset + 24);
    const nameLength = data.readUInt16LE(offset + 28);
    const extraLength = data.readUInt16LE(offset + 30);
    const commentLength = data.readUInt16LE(offset + 32);
    const local = data.readUInt32LE(offset + 42);
    const name = data.toString("utf8", offset + 46, offset + 46 + nameLength);
    offset += 46 + nameLength + extraLength + commentLength;
    if (names.has(name)) throw new ZipError(`the archive holds ${name} twice`);
    names.add(name);
    if (local + 30 > data.length || data.readUInt32LE(local) !== LOCAL) throw new ZipError(`damaged entry ${name}`);
    const start = local + 30 + data.readUInt16LE(local + 26) + data.readUInt16LE(local + 28);
    if (start + compressed > data.length) throw new ZipError(`truncated entry ${name}`);
    ranges.push([local, start + compressed, name]);
    if (name.endsWith("/")) continue;
    if (size > limits.maxEntryBytes) throw new ZipError(`${name} is larger than ${limits.maxEntryBytes} bytes`);
    total += size;
    if (total > limits.maxTotalBytes) throw new ZipError(`the archive's files come to more than ${limits.maxTotalBytes} bytes`);
    entries.push({ name, method, compressed, size, start });
  }
  ranges.sort((a, b) => a[0] - b[0]);
  for (let i = 1; i < ranges.length; i++) {
    const [previousStart, previousEnd, previous] = ranges[i - 1] as [number, number, string];
    const [start, , name] = ranges[i] as [number, number, string];
    if (start === previousStart || start < previousEnd) throw new ZipError(`entries ${previous} and ${name} overlap`);
  }
  return entries;
}

/** The content of one listed entry, inflated no further than the size it states. */
export function inflateEntry(data: Buffer, entry: ZipEntry): Buffer {
  const raw = data.subarray(entry.start, entry.start + entry.compressed);
  let content: Buffer;
  if (entry.method === 0) content = Buffer.from(raw);
  else if (entry.method === 8) {
    try {
      content = inflateRawSync(raw, { maxOutputLength: Math.max(1, entry.size) });
    } catch {
      throw new ZipError(`cannot inflate ${entry.name}`);
    }
  } else throw new ZipError(`${entry.name} uses compression method ${entry.method}`);
  if (content.length !== entry.size) throw new ZipError(`${entry.name} does not have the size the archive states`);
  return content;
}
