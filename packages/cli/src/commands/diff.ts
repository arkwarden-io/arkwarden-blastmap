// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { parseArgs } from "node:util";

import { diffDocuments } from "@arkwarden/blastmap-engine/diff";

import { type Io, readJson, UsageError, writeText } from "../io.ts";

const HELP = `Usage: arkwarden-blastmap diff <base.json> <head.json> [options]

Compares two blast documents, such as the default branch and a pull request. Writes the
head with every finding marked new or unchanged, plus the base's findings that are gone,
marked fixed. A finding matches by its fingerprint: its check, component and resource or
file, not its line.

Options:
  -o, --output <file>   where to write it (default: <head>.diff.json)
  --base-label <text>   what to call the base (default: base)
  --head-label <text>   what to call the head (default: head)
  -h, --help            print this help
`;

export function diff(argv: string[], io: Io): number {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      output: { type: "string", short: "o" },
      "base-label": { type: "string" },
      "head-label": { type: "string" },
      help: { type: "boolean", short: "h" },
    },
  });
  if (values.help) {
    io.out(HELP);
    return 0;
  }
  const [basePath, headPath, ...extra] = positionals;
  if (!basePath || !headPath || extra.length) throw new UsageError("give exactly two blast documents: the base and the head");
  const doc = diffDocuments(readJson(io, basePath), readJson(io, headPath), {
    baseLabel: values["base-label"] ?? "base",
    headLabel: values["head-label"] ?? "head",
  });
  const output = values.output ?? `${headPath.replace(/(\.blast)?\.json$/i, "")}.diff.json`;
  writeText(io, output, `${JSON.stringify(doc, null, 2)}\n`);
  const { compare } = doc;
  io.out(`wrote ${output}: ${compare?.new ?? 0} new, ${compare?.fixed ?? 0} fixed, ${compare?.unchanged ?? 0} unchanged\n`);
  return 0;
}
