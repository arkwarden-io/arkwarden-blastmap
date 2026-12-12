// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { run } from "./run.ts";
import { processHost } from "./workflow.ts";

// A composite action runs on the runner's own `node`, whatever version that is.
if (Number(process.versions.node.split(".")[0]) < 22) {
  process.stdout.write(`::error::ArkWarden Blastmap needs Node 22 or later on the runner's PATH (found ${process.version}); add actions/setup-node before it\n`);
  process.exitCode = 1;
} else {
  process.exitCode = await run(processHost());
}
