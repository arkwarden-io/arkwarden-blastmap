// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { parseArgs } from "node:util";

import { architectureFrom } from "@arkwarden/blastmap-engine/arch-from";
import { terraformBlocks } from "@arkwarden/blastmap-engine/bind";

import { CommandError, type Io, readJson, UsageError, writeText } from "../io.ts";

const HELP = `Usage: arkwarden-blastmap arch-from <model.json> [options]

Generates an architecture file from an ArkWarden Diagram model (\`arkwarden-diagram parse\`)
or an ArkWarden Graph export (arkwarden-import/graph/v1): one component per node, toned by
its kind, a connection per edge, and a layered layout. match.paths, severity and accept are
left for you to write; what could not be generated is listed on stderr.

Options:
  -o, --output <file>  where to write it (default: <model>.arch.json)
  --source <dir>       the scanned checkout: written as the file's "source", and its *.tf
                       files give a Diagram model's components their match.resources
  -h, --help           print this help
`;

/** Every Terraform address under `root`, as the importer reads them; dot-folders and node_modules are skipped. */
function terraformAddresses(root: string, shown: string): string[] {
  let entries: string[];
  try {
    entries = readdirSync(root, { recursive: true, encoding: "utf8" });
  } catch (cause) {
    throw new CommandError(`cannot read ${shown}: ${(cause as NodeJS.ErrnoException).code ?? "error"}`);
  }
  return entries
    .filter((file) => /\.tf$/i.test(file) && !file.split(/[\\/]/).some((part) => part.startsWith(".") || part === "node_modules"))
    .flatMap((file) => terraformBlocks(readFileSync(join(root, file), "utf8")).map((b) => b.address));
}

export function archFrom(argv: string[], io: Io): number {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: { output: { type: "string", short: "o" }, source: { type: "string" }, help: { type: "boolean", short: "h" } },
  });
  if (values.help) {
    io.out(HELP);
    return 0;
  }
  const [modelPath, ...extra] = positionals;
  if (!modelPath || extra.length) throw new UsageError("give exactly one Diagram model or Graph export");

  const output = values.output ?? `${modelPath.replace(/(\.model)?\.json$/i, "")}.arch.json`;
  const sourceDir = values.source === undefined ? undefined : resolve(io.cwd, values.source);
  const { file, notes } = architectureFrom(
    readJson(io, modelPath),
    sourceDir === undefined
      ? {}
      : { source: relative(dirname(resolve(io.cwd, output)), sourceDir).split(sep).join("/") || ".", addresses: terraformAddresses(sourceDir, values.source as string) },
  );
  writeText(io, output, `${JSON.stringify(file, null, 2)}\n`);
  const { components, connections } = file.architecture;
  io.out(`wrote ${output}: ${components.length} components, ${connections.length} connections\n`);
  for (const note of notes) io.err(`note: ${note}\n`);
  return 0;
}
