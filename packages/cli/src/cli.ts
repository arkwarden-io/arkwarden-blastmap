// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { DocumentError, LimitError } from "@arkwarden/blastmap-engine/format";

import pkg from "../package.json" with { type: "json" };
import { archFrom } from "./commands/arch-from.ts";
import { build } from "./commands/build.ts";
import { diff } from "./commands/diff.ts";
import { importCommand } from "./commands/import.ts";
import { planDigest } from "./commands/plan-digest.ts";
import { CommandError, type Io, processIo, UsageError } from "./io.ts";

const VERSION: string = pkg.version;

const HELP = `arkwarden-blastmap ${VERSION}: security findings on an architecture map, and how they spread.

Usage: arkwarden-blastmap <command> [options]

Commands:
  import       an architecture file, SARIF logs and Terraform plan digests to a blast document
  plan-digest  a Terraform plan (terraform show -json) to a digest of what it changes, with no secrets
  diff         two blast documents (a base and a head) to one with every finding marked new, fixed or unchanged
  build        a blast document to one standalone HTML map
  arch-from    a Diagram model or Graph export to a first architecture file

Run \`arkwarden-blastmap <command> --help\` for a command's options.
Everything here is deterministic and runs offline.

Options:
  --version  print the version
  --help     print this help

Exit status: 0 success, 1 the command failed, 2 bad arguments.
`;

const COMMANDS: Record<string, (argv: string[], io: Io) => number> = {
  import: importCommand,
  "plan-digest": planDigest,
  diff,
  build,
  "arch-from": archFrom,
};

/** Run the CLI over `argv` (without the node and script paths) and return the exit status. */
export async function run(argv: string[], io: Io = processIo()): Promise<number> {
  const [command, ...rest] = argv;
  try {
    if (command === undefined || command === "--help" || command === "-h" || command === "help") {
      (command === undefined ? io.err : io.out)(HELP);
      return command === undefined ? 2 : 0;
    }
    if (command === "--version" || command === "-v") {
      io.out(`${VERSION}\n`);
      return 0;
    }
    const handler = Object.hasOwn(COMMANDS, command) ? COMMANDS[command] : undefined;
    if (!handler) throw new UsageError(`unknown command "${command}"`);
    return handler(rest, io);
  } catch (error) {
    if (error instanceof CommandError || error instanceof DocumentError || error instanceof LimitError) {
      io.err(`arkwarden-blastmap: ${error.message}\n`);
      return 1;
    }
    // parseArgs reports an unknown flag or a missing value with a coded TypeError.
    const code = (error as { code?: unknown }).code;
    if (error instanceof UsageError || (typeof code === "string" && code.startsWith("ERR_PARSE_ARGS"))) {
      io.err(`arkwarden-blastmap: ${(error as Error).message}\nRun \`arkwarden-blastmap ${command ?? ""} --help\` for usage.\n`);
      return 2;
    }
    io.err(`arkwarden-blastmap: unexpected error: ${(error as Error).message ?? String(error)}\n`);
    return 1;
  }
}
