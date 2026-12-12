// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { parseArgs } from "node:util";

import { renderHtml } from "@arkwarden/blastmap-engine/html";

import { type Io, readJson, UsageError, writeText } from "../io.ts";

const HELP = `Usage: arkwarden-blastmap build <document.json> [options]

Draws a blast document as one standalone HTML file: no server, no network, nothing loaded
from elsewhere.

Options:
  -o, --output <file>  where to write it (default: <document>.html)
  -h, --help           print this help
`;

export function build(argv: string[], io: Io): number {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: { output: { type: "string", short: "o" }, help: { type: "boolean", short: "h" } },
  });
  if (values.help) {
    io.out(HELP);
    return 0;
  }
  const [input, ...extra] = positionals;
  if (!input || extra.length) throw new UsageError("give one blast document");
  const output = values.output ?? `${input.replace(/(\.blast)?\.json$/i, "")}.html`;
  writeText(io, output, renderHtml(readJson(io, input)));
  io.out(`wrote ${output}\n`);
  return 0;
}
