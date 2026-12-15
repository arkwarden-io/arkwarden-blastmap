// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

import { importSarif } from "@arkwarden/blastmap-engine/import";

import { CommandError, type Io, readJson, sourceReader, UsageError, writeText } from "../io.ts";

const HELP = `Usage: arkwarden-blastmap import <architecture.json> [<scan.sarif>...] [options]

Binds every SARIF result to a component of the architecture (an architecture file, or an
Archify architecture diagram whose components are all placed), works out how it spreads,
merges what several scanners report for one check, applies the file's severity overrides
and accepted risks, and writes a blast document.

With --plan, also puts the changes of Terraform plans on the map: each change is bound to the
component whose \`match.resources\` lists its address (module paths and count or for_each keys
fold to the configured address), a deleted or replaced component's neighbours are marked
affected, and a change that opens access is marked with what the entry then reaches. Write the
digests with \`arkwarden-blastmap plan-digest\`.

Options:
  -o, --output <file>  where to write it (default: <architecture>.blast.json)
  --source <dir>       the scanned checkout, to find the Terraform or Kubernetes block a
                       result falls in (default: the architecture file's "source")
  --plan <digest>      a plan digest from \`plan-digest\`; repeat it once per Terraform root. A
                       root is labelled with the digest's own root, else its directory.
  -h, --help           print this help
`;

export function importCommand(argv: string[], io: Io): number {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: { output: { type: "string", short: "o" }, source: { type: "string" }, plan: { type: "string", multiple: true }, help: { type: "boolean", short: "h" } },
  });
  if (values.help) {
    io.out(HELP);
    return 0;
  }
  const [archPath, ...sarifPaths] = positionals;
  const planPaths = values.plan ?? [];
  if (!archPath || !(sarifPaths.length || planPaths.length)) throw new UsageError("give an architecture file and at least one SARIF log or --plan digest");
  const plans = planPaths.map((path) => {
    const digest = readJson(io, path, { quiet: true });
    const root = typeof digest === "object" && digest !== null && "root" in digest && typeof digest.root === "string" && digest.root !== "" ? digest.root : undefined;
    const dir = dirname(path);
    return { digest, label: root ?? (dir === "." ? "plan" : dir) };
  });

  const arch = readJson(io, archPath);
  const declared = typeof arch === "object" && arch !== null && "source" in arch && typeof arch.source === "string" ? arch.source : undefined;
  const source = values.source ?? (declared === undefined ? undefined : resolve(io.cwd, dirname(archPath), declared));
  let doc: ReturnType<typeof importSarif>;
  try {
    doc = importSarif(arch, sarifPaths.map((p) => readJson(io, p)), {
      ...(source === undefined ? {} : { readSource: sourceReader(resolve(io.cwd, source)) }),
      onWarning: (warning) => io.err(`warning: ${warning}\n`),
      ...(plans.length ? { plans } : {}),
    });
  } catch (error) {
    if (error instanceof Error && error.message.startsWith("not a SARIF log")) throw new CommandError(error.message);
    throw error;
  }
  const output = values.output ?? `${archPath.replace(/(\.arch)?\.json$/i, "")}.blast.json`;
  writeText(io, output, `${JSON.stringify(doc, null, 2)}\n`);
  const unmapped = doc.findings.filter((f) => !f.component).length;
  const changes = doc.changes?.filter((c) => !c.drift).length;
  io.out(`wrote ${output}: ${doc.findings.length} findings${unmapped ? `, ${unmapped} not on the map` : ""}${changes === undefined ? "" : `, ${changes} planned changes`}\n`);
  return 0;
}
