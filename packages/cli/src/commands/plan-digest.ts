// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { resolve } from "node:path";
import { parseArgs } from "node:util";

import { redactPlan } from "@arkwarden/core/planRedact";
import { digestPlan } from "@arkwarden/blastmap-engine/plan-digest";

import { CommandError, type Io, readJson, UsageError, writeText } from "../io.ts";

const HELP = `Usage: arkwarden-blastmap plan-digest <plan.json> [options]

Reads \`terraform show -json <planfile>\` output and writes a digest of what the plan changes,
for \`arkwarden-blastmap import --plan\`. The plan is redacted first (every value Terraform
marks sensitive, variable values, hard-coded constants and provider configuration), then
reduced to: each change's address, action (a replace records whether the old resource is
deleted first), Terraform's reason, the names of the attributes that change, and the values
of a short allow-list of exposure attributes (CIDR blocks, ports, protocols, public-access
and encryption flags). A value Terraform marks sensitive is dropped even when its attribute
is on the list, and a value known only after apply is flagged, not guessed. A plan Terraform
reports as incomplete, or that defers changes, is flagged too.

It fails closed: when it cannot read the plan with certainty it writes nothing and exits 1.
It needs only Node, so the job that holds the cloud credentials can run it and upload the
digest alone; the raw plan never has to leave that job.

Options:
  -o, --output <file>  where to write the digest (default: <plan>.digest.json)
  --root <dir>         the Terraform root this plan is of, its directory: how \`import --plan\`
                       labels the plan when several are imported
  -h, --help           print this help
`;

export function planDigest(argv: string[], io: Io): number {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: { output: { type: "string", short: "o" }, root: { type: "string" }, help: { type: "boolean", short: "h" } },
  });
  if (values.help) {
    io.out(HELP);
    return 0;
  }
  const [planPath, ...extra] = positionals;
  if (!planPath || extra.length) throw new UsageError("give exactly one plan: the output of `terraform show -json`");
  const output = values.output ?? `${planPath.replace(/\.json$/i, "")}.digest.json`;
  if (resolve(io.cwd, output) === resolve(io.cwd, planPath)) throw new UsageError("the output would overwrite the plan");

  // Everything is worked out before anything is written, and an error says where, never what.
  let digest: ReturnType<typeof digestPlan>;
  try {
    digest = digestPlan(redactPlan(readJson(io, planPath, { quiet: true })), values.root === undefined ? {} : { root: values.root });
  } catch (error) {
    if (error instanceof CommandError) throw error;
    const problems = (error as { problems?: unknown }).problems;
    const detail = Array.isArray(problems) ? `:\n  ${problems.slice(0, 20).join("\n  ")}` : "";
    throw new CommandError(`cannot digest ${planPath}; nothing was written${detail}`);
  }
  writeText(io, output, `${JSON.stringify(digest, null, 2)}\n`);
  io.out(`wrote ${output}: ${digest.changes.length} changes, ${digest.drift.length} drifted${digest.incomplete ? ", incomplete plan" : ""}\n`);
  return 0;
}
