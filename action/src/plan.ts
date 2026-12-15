// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { dirname, relative } from "node:path";

import { DocumentError } from "@arkwarden/blastmap-engine/format";
import { parsePlanDigest } from "@arkwarden/blastmap-engine/plan-digest";

import { resolveInside } from "./inputs.ts";
import { findFiles, readRegularFile } from "./safe-fs.ts";
import { ActionError } from "./workflow.ts";

/**
 * The Terraform plan digests the `plan` input names, read the way `import --plan` reads them: one
 * per Terraform root, labelled with the digest's own `root`, else its directory.
 *
 * A digest comes from the pull request's own workflow, so anything wrong with one fails the step
 * (a plan job that did not upload must not read as "no changes"), and the error names the path and
 * where in the digest the problem is, never what the file holds.
 */

/** The most digests, and bytes across them, one run reads. */
const MAX_PLAN_FILES = 50;
const MAX_PLAN_BYTES = 64 * 1024 * 1024;
/** How many places in a digest an error names. */
const MAX_PLACES = 5;

/** A path inside a digest (`changes.3.action`), or nothing when it holds anything else: a key a file chose is not echoed. */
const PLACE = /^[A-Za-z0-9_]+(?:[.[\]][A-Za-z0-9_]*)*$/;

const HINT = "Write it with `arkwarden-blastmap plan-digest` in the job that ran terraform plan, and pass that file here, never the plan itself.";

export type PlanFile = { digest: unknown; label: string };

export function loadPlans(root: string, patterns: readonly string[]): PlanFile[] {
  if (patterns.length === 0) return [];
  const files = findFiles(root, patterns, undefined, "plan");
  const shown = patterns.map((p) => JSON.stringify(p)).join(", ");
  if (files.length === 0) throw new ActionError(`no plan digest matches ${shown}. Did the plan job upload it, and the download step put it there?`);
  if (files.length > MAX_PLAN_FILES) throw new ActionError(`${files.length} plan digests match ${shown}, and at most ${MAX_PLAN_FILES} are read: narrow the glob`);

  let bytes = 0;
  const labels = new Map<string, string>();
  return files.map((file) => {
    const text = readRegularFile(root, resolveInside(root, file, "plan"), file);
    bytes += Buffer.byteLength(text);
    if (bytes > MAX_PLAN_BYTES) throw new ActionError(`the plan digests are over ${MAX_PLAN_BYTES / (1024 * 1024)} MiB together (at ${file})`);
    let digest: unknown;
    try {
      digest = JSON.parse(text);
    } catch {
      // The parser's own message quotes the text around the error: say nothing of it.
      throw new ActionError(`plan ${file} is not JSON. ${HINT}`);
    }
    let parsed: ReturnType<typeof parsePlanDigest>;
    try {
      parsed = parsePlanDigest(digest);
    } catch (error) {
      if (!(error instanceof DocumentError)) throw error;
      const places = [...new Set(error.problems.map((p) => p.slice(0, Math.max(p.indexOf(":"), 0))))].filter((p) => PLACE.test(p));
      const at = places.length ? ` (problems at ${places.slice(0, MAX_PLACES).join(", ")}${places.length > MAX_PLACES ? ", and more" : ""})` : "";
      throw new ActionError(`plan ${file} is not a valid plan digest${at}. ${HINT}`);
    }
    const dir = relative(root, dirname(resolveInside(root, file, "plan"))).split("\\").join("/");
    const label = parsed.root || (dir === "" ? "plan" : dir);
    const earlier = labels.get(label);
    if (earlier !== undefined) {
      throw new ActionError(`plan ${file} and plan ${earlier} carry the same root label: write each digest with a distinct --root so the comment can tell the roots apart`);
    }
    labels.set(label, file);
    return { digest, label };
  });
}
