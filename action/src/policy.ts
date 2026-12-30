// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { DocumentError } from "@arkwarden/blastmap-engine/format";
import { parseArchitectureFile } from "@arkwarden/blastmap-engine/validate";

import { call, type GitHub, GitHubApiError } from "./github.ts";

/**
 * The architecture file's policy: its `accept` and `severity` entries, which decide what a
 * run counts as an open finding and how severe it is, and so what `fail-on` fails on.
 *
 * A pull request controls the checkout the Action reads, so a head-side
 * `accept: [{ "rule": "*" }]` or `severity: [{ "rule": "*", "severity": "low" }]` would hide
 * its own findings from the gate. On a pull request the policy therefore comes from the
 * base ref's copy of the file; the layout (components, boundaries, connections) still comes
 * from the head, since a pull request that adds a service has to draw it.
 *
 * An `accept` entry scoped to a component is only as strong as the component's `match`
 * rules, which a pull request can widen to pull a new risky resource into an accepted
 * component. The base file is therefore kept whole (`layout`) so the importer can bind each
 * finding under the base's rules for those entries.
 *
 * The file's `source` decides which tree resource names are read from, and those names
 * decide which findings count as one, so on a pull request it is the base's too. The
 * Action's `source` input, which the workflow sets, wins over both.
 */

type Entry = unknown;
type Policy = { accept: Entry[]; severity: Entry[] };

/** The base ref's policy, or why it could not be read (`missing`: the file is not there). */
export type BasePolicy = ({ found: true; layout: unknown } & Policy) | { found: false; missing: boolean; reason: string };

/** The contents API answers in JSON up to this size; a larger file is not read. */
const MAX_BYTES = 1024 * 1024;

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const entriesOf = (value: unknown): Entry[] => (Array.isArray(value) ? value : []);

/** The base ref's copy of the architecture file, read through the contents API, with its `accept` and `severity`. */
export async function fetchBasePolicy(github: GitHub, path: string, ref: string): Promise<BasePolicy> {
  const url = `/repos/${github.repository}/contents/${path.split("/").map(encodeURIComponent).join("/")}?ref=${encodeURIComponent(ref)}`;
  let answer: unknown;
  try {
    answer = await call(github, "GET", url);
  } catch (error) {
    if (error instanceof GitHubApiError && error.status === 404) return { found: false, missing: true, reason: "the architecture file does not exist at the base" };
    const status = error instanceof GitHubApiError ? ` (the API answered ${error.status})` : "";
    return { found: false, missing: false, reason: `the base's architecture file could not be read${status}` };
  }
  if (!isObject(answer) || answer.type !== "file" || answer.encoding !== "base64" || typeof answer.content !== "string") {
    return { found: false, missing: false, reason: "the base's architecture file is not a file the contents API returns inline (larger than 1 MiB?)" };
  }
  const bytes = Buffer.from(answer.content, "base64");
  if (bytes.length > MAX_BYTES) return { found: false, missing: false, reason: "the base's architecture file is too large" };
  let parsed: unknown;
  try {
    parsed = JSON.parse(bytes.toString("utf8"));
  } catch {
    return { found: false, missing: false, reason: "the base's architecture file is not JSON" };
  }
  if (!isObject(parsed)) return { found: false, missing: false, reason: "the base's architecture file is not an architecture file" };
  try {
    parseArchitectureFile(parsed);
  } catch (error) {
    if (error instanceof DocumentError) return { found: false, missing: false, reason: "the base's architecture file is not a valid architecture file" };
    throw error;
  }
  return { found: true, layout: parsed, accept: entriesOf(parsed.accept), severity: entriesOf(parsed.severity) };
}

/** An entry as text with its keys in order, so two spellings of one entry compare equal. */
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (isObject(value)) {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

/** How many entries the pull request adds, changes or removes: those of one side the other lacks. */
function differing(head: readonly Entry[], base: readonly Entry[]): number {
  const left = head.map(canonical);
  const right = base.map(canonical);
  return left.filter((e) => !right.includes(e)).length + right.filter((e) => !left.includes(e)).length;
}

export type PolicyJudgement = {
  /** The architecture file to import: the head's layout with the base's policy. */
  arch: unknown;
  /** What to tell the reader when the head's own policy was not applied; empty when nothing was left out. */
  notes: string[];
};

/**
 * The architecture file a pull request is judged with: the head's layout and the base's
 * `accept` and `severity`. With no base policy to take, no head-side entry is applied.
 * An `accept` entry for a component the head no longer draws is dropped, as it could match nothing.
 * The head's `source` is replaced by the base's; `sourceInput` says the Action's input
 * chooses the tree anyway, so there is nothing to tell the reader.
 */
export function judgeWithBasePolicy(head: unknown, base: BasePolicy, sourceInput = false): PolicyJudgement {
  if (!isObject(head)) return { arch: head, notes: [] };
  const headAccept = entriesOf(head.accept);
  const headSeverity = entriesOf(head.severity);
  const policy: Policy = base.found ? base : { accept: [], severity: [] };
  const components = isObject(head.architecture) && Array.isArray(head.architecture.components) ? head.architecture.components : [];
  const ids = new Set(components.map((c) => (isObject(c) ? c.id : undefined)));
  const accept = policy.accept.filter((a) => !isObject(a) || typeof a.component !== "string" || ids.has(a.component));
  const arch: Record<string, unknown> = { ...head, accept, severity: policy.severity };
  const baseSource = base.found && isObject(base.layout) ? base.layout.source : undefined;
  if (typeof baseSource === "string") arch.source = baseSource;
  else delete arch.source;

  const notes: string[] = [];
  if (!sourceInput && typeof head.source === "string" && head.source !== baseSource) {
    const why = base.found ? "this pull request's architecture file declares a different source from the base branch's" : `${base.reason}, so the source in this pull request's architecture file was not used`;
    notes.push(`Source not applied: ${why}. Resource names are read as the base branch says; set the Action's source input to choose the tree.`);
  }
  if (!base.found) {
    if (headAccept.length + headSeverity.length > 0) {
      notes.push(
        `Policy not applied: ${base.reason}, so the ${headAccept.length} accept and ${headSeverity.length} severity entries in this pull request's architecture file were left out of this run. ` +
          "Accept and severity entries count only once they are on the base branch.",
      );
    }
  } else {
    const accepts = differing(headAccept, base.accept);
    const severities = differing(headSeverity, base.severity);
    if (accepts + severities > 0) {
      notes.push(
        `Policy not applied: this pull request adds, changes or removes ${accepts} accept and ${severities} severity entries in the architecture file. ` +
          "This run uses the base branch's policy, so those changes count only once they are merged.",
      );
    }
  }
  return { arch, notes };
}
