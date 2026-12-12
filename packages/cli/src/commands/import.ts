// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

import { importSarif } from "@arkwarden/blastmap-engine/import";

import { CommandError, type Io, readJson, sourceReader, UsageError, writeText } from "../io.ts";

const HELP = `Usage: arkwarden-blastmap import <architecture.json> <scan.sarif>... [options]

Binds every SARIF result to a component of the architecture (an architecture file, or an
Archify architecture diagram whose components are all placed), works out how it spreads,
merges what several scanners report for one check, applies the file's severity overrides
and accepted risks, and writes a blast document.

Options:
  -o, --output <file>  where to write it (default: <architecture>.blast.json)
  --source <dir>       the scanned checkout, to find the Terraform or Kubernetes block a
                       result falls in (default: the architecture file's "source")
  -h, --help           print this help
`;

export function importCommand(argv: string[], io: Io): number {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: { output: { type: "string", short: "o" }, source: { type: "string" }, help: { type: "boolean", short: "h" } },
  });
  if (values.help) {
    io.out(HELP);
    return 0;
  }
  const [archPath, ...sarifPaths] = positionals;
  if (!archPath || !sarifPaths.length) throw new UsageError("give an architecture file and at least one SARIF log");

  const arch = readJson(io, archPath);
  const declared = typeof arch === "object" && arch !== null && "source" in arch && typeof arch.source === "string" ? arch.source : undefined;
  const source = values.source ?? (declared === undefined ? undefined : resolve(io.cwd, dirname(archPath), declared));
  let doc: ReturnType<typeof importSarif>;
  try {
    doc = importSarif(arch, sarifPaths.map((p) => readJson(io, p)), {
      ...(source === undefined ? {} : { readSource: sourceReader(resolve(io.cwd, source)) }),
      onWarning: (warning) => io.err(`warning: ${warning}\n`),
    });
  } catch (error) {
    if (error instanceof Error && error.message.startsWith("not a SARIF log")) throw new CommandError(error.message);
    throw error;
  }
  const output = values.output ?? `${archPath.replace(/(\.arch)?\.json$/i, "")}.blast.json`;
  writeText(io, output, `${JSON.stringify(doc, null, 2)}\n`);
  const unmapped = doc.findings.filter((f) => !f.component).length;
  io.out(`wrote ${output}: ${doc.findings.length} findings${unmapped ? `, ${unmapped} not on the map` : ""}\n`);
  return 0;
}
