// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { inflateRawSync } from "node:zlib";

/**
 * The files of a small zip archive, read in memory: enough for the one-file artifact the
 * Action itself uploaded. Stored and deflated entries only, no ZIP64, nothing written to
 * disk, and every size is capped so a hostile archive cannot exhaust memory.
 */

const EOCD = 0x06054b50;
const CENTRAL = 0x02014b50;
const LOCAL = 0x04034b50;

export class ZipError extends Error {
  override name = "ZipError";
}

export function readZip(data: Buffer, maxEntryBytes: number): Map<string, Buffer> {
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
  let offset = data.readUInt32LE(end + 16);
  const files = new Map<string, Buffer>();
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
    if (name.endsWith("/")) continue;
    if (size > maxEntryBytes) throw new ZipError(`${name} is larger than ${maxEntryBytes} bytes`);
    if (local + 30 > data.length || data.readUInt32LE(local) !== LOCAL) throw new ZipError(`damaged entry ${name}`);
    const start = local + 30 + data.readUInt16LE(local + 26) + data.readUInt16LE(local + 28);
    if (start + compressed > data.length) throw new ZipError(`truncated entry ${name}`);
    const raw = data.subarray(start, start + compressed);
    let content: Buffer;
    if (method === 0) content = Buffer.from(raw);
    else if (method === 8) {
      try {
        content = inflateRawSync(raw, { maxOutputLength: maxEntryBytes });
      } catch {
        throw new ZipError(`cannot inflate ${name}`);
      }
    } else throw new ZipError(`${name} uses compression method ${method}`);
    if (content.length !== size) throw new ZipError(`${name} does not have the size the archive states`);
    files.set(name, content);
  }
  return files;
}
