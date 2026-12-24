// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { resolve } from "node:path";

import { isInside } from "@arkwarden/blastmap/contain";

import { type CloudMode, DEFAULT_CLOUD_URL } from "./cloud.ts";
import type { CommentInput, DocumentArtifactInput, PlanDetailInput, PublishMapInput } from "./privacy.ts";
import { ActionError } from "./workflow.ts";

export type FailOn = "none" | "new-critical" | "new-high";

/**
 * What `fail-on` does on a pull request when there is no base document to compare with (a first
 * run, an expired artifact, a missing `actions: read`, a renamed workflow): `fail` fails the step
 * with the reason, `treat-all-as-new` judges every open finding as new, `warn` only warns.
 */
export type OnMissingBase = "warn" | "fail" | "treat-all-as-new";

/**
 * What `fail-on` does on a pull request when `gate` is `inconclusive` (the scan did not cover everything,
 * so what the gate saw is not the whole change): `fail` fails the step, `warn` warns and passes.
 */
export type OnInconclusive = "fail" | "warn";

/**
 * ArkWarden Scan's `findings-gate` verdict, shown in the comment and the job summary. It never
 * changes what `fail-on` counts; only `inconclusive` also fails the step, under `on-inconclusive`.
 */
export type Gate = "pass" | "fail" | "inconclusive";

/**
 * Where the base document comes from: the latest successful run of this workflow on the
 * pull request's base branch (`artifact`), nowhere (`none`), or a blast document an earlier
 * step wrote into the workspace (a path).
 */
type BaseInput = { from: "artifact" } | { from: "none" } | { from: "file"; path: string };

export type Inputs = {
  architecture: string;
  /** Globs over workspace-relative paths (or absolute paths inside the workspace), one per line. */
  sarif: string[];
  source: string | undefined;
  base: BaseInput;
  comment: CommentInput;
  publishMap: PublishMapInput;
  documentArtifact: DocumentArtifactInput;
  /** Globs over workspace-relative paths (or absolute paths inside the workspace) of plan digests, one per line; empty is off. */
  plan: string[];
  /** Whether the plan's changes go in the pull-request comment; the job summary always has them. */
  planSummary: "comment" | "off";
  planDetail: PlanDetailInput;
  githubToken: string | undefined;
  failOn: FailOn;
  onMissingBase: OnMissingBase;
  onInconclusive: OnInconclusive;
  /** Whether to send the blast document to ArkWarden Cloud, and where. */
  cloudUpload: CloudMode;
  cloudUrl: string;
  /** Undefined when the input is empty: nothing is shown. */
  gate: Gate | undefined;
};

/**
 * action.yml hands each input to the bundle as `INPUT_<NAME>`, upper-cased with hyphens
 * turned into underscores (a composite action's steps get no `INPUT_*` of their own).
 */
function input(env: Readonly<Record<string, string | undefined>>, name: string): string | undefined {
  const value = env[`INPUT_${name.replaceAll(/[ -]/g, "_").toUpperCase()}`]?.trim();
  return value ? value : undefined;
}

function oneOf<T extends string>(name: string, value: string, allowed: readonly T[]): T {
  if (!(allowed as readonly string[]).includes(value)) {
    throw new ActionError(`input ${name} must be ${allowed.map((a) => `"${a}"`).join(", ")} (got "${value}")`);
  }
  return value as T;
}

/** A multi-line input as its non-empty, trimmed lines. */
const lines = (text: string | undefined): string[] =>
  (text ?? "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== "");

export function readInputs(env: Readonly<Record<string, string | undefined>>): Inputs {
  const architecture = input(env, "architecture");
  if (!architecture) throw new ActionError("input architecture is required: the path to the architecture file");
  const sarif = lines(input(env, "sarif"));
  if (sarif.length === 0) throw new ActionError("input sarif is required: one or more globs of SARIF files, one per line");
  const baseText = input(env, "base") ?? "artifact";
  const base: BaseInput = baseText === "artifact" || baseText === "none" ? { from: baseText } : { from: "file", path: baseText };
  const gate = input(env, "gate");
  return {
    architecture,
    sarif,
    source: input(env, "source"),
    base,
    comment: oneOf("comment", input(env, "comment") ?? "auto", ["auto", "full", "summary", "off"] as const),
    publishMap: oneOf("publish-map", input(env, "publish-map") ?? "auto", ["auto", "true", "false"] as const),
    documentArtifact: oneOf("document-artifact", input(env, "document-artifact") ?? "auto", ["auto", "full", "redacted"] as const),
    plan: lines(input(env, "plan")),
    planSummary: oneOf("plan-summary", input(env, "plan-summary") ?? "comment", ["comment", "off"] as const),
    planDetail: oneOf("plan-detail", input(env, "plan-detail") ?? "auto", ["auto", "full", "counts"] as const),
    githubToken: input(env, "github-token"),
    cloudUpload: oneOf("cloud-upload", input(env, "cloud-upload") ?? "false", ["auto", "true", "false"] as const),
    cloudUrl: input(env, "cloud-url") ?? DEFAULT_CLOUD_URL,
    failOn: oneOf("fail-on", input(env, "fail-on") ?? "none", ["none", "new-critical", "new-high"] as const),
    onMissingBase: oneOf("on-missing-base", input(env, "on-missing-base") ?? "fail", ["warn", "fail", "treat-all-as-new"] as const),
    onInconclusive: oneOf("on-inconclusive", input(env, "on-inconclusive") ?? "fail", ["fail", "warn"] as const),
    gate: gate === undefined ? undefined : oneOf("gate", gate, ["pass", "fail", "inconclusive"] as const),
  };
}

/**
 * Resolve a path the workflow gave us against the workspace, refusing one that leaves it:
 * the Action reads only inside the checked-out repository.
 */
export function resolveInside(root: string, path: string, what: string): string {
  const target = resolve(root, path);
  if (!isInside(root, target)) {
    throw new ActionError(`${what} "${path}" is outside the workspace`);
  }
  return target;
}
