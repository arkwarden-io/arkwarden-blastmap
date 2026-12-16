// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { readFileSync } from "node:fs";

import type { Visibility } from "./privacy.ts";

/**
 * What the Action reads from the event payload the runner wrote (`GITHUB_EVENT_PATH`).
 * A payload that cannot be read says nothing, and every answer then falls to the safe side:
 * the repository is public, the run is no pull request and the push is not to the default
 * branch.
 */

type Payload = {
  ref?: unknown;
  repository?: { full_name?: unknown; visibility?: unknown; private?: unknown; default_branch?: unknown } | null;
  pull_request?: {
    number?: unknown;
    base?: { ref?: unknown; sha?: unknown; repo?: { full_name?: unknown } | null } | null;
    head?: { repo?: { full_name?: unknown } | null } | null;
  } | null;
};

export function readPayload(path: string | undefined): Payload | null {
  if (!path) return null;
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
    return typeof parsed === "object" && parsed !== null ? (parsed as Payload) : null;
  } catch {
    return null;
  }
}

export function visibilityOf(payload: Payload | null): Visibility {
  const repository = payload?.repository;
  const visibility = repository?.visibility;
  if (visibility === "public" || visibility === "private" || visibility === "internal") return visibility;
  if (repository?.private === true) return "private";
  return "public";
}

/** The pull request a `pull_request` run belongs to, with its base branch and, when the event states it, base commit. */
export type PullRequest = { number: number; baseRef: string; baseSha?: string };

export function pullRequestOf(eventName: string, payload: Payload | null): PullRequest | null {
  if (eventName !== "pull_request") return null;
  const pr = payload?.pull_request;
  const baseRef = pr?.base?.ref;
  if (typeof pr?.number !== "number" || typeof baseRef !== "string" || baseRef === "") return null;
  const baseSha = pr.base?.sha;
  return { number: pr.number, baseRef, ...(typeof baseSha === "string" && /^[0-9a-f]{40,64}$/.test(baseSha) ? { baseSha } : {}) };
}

/**
 * Whether a run is a pull request from a fork (or from a repository since deleted): GitHub
 * gives its job no OIDC token, and its files are not the repository's own.
 */
export function isForkPullRequest(eventName: string, payload: Payload | null): boolean {
  if (eventName !== "pull_request") return false;
  const pr = payload?.pull_request;
  const head = pr?.head?.repo?.full_name;
  const base = pr?.base?.repo?.full_name ?? payload?.repository?.full_name;
  return typeof head !== "string" || typeof base !== "string" || head.toLowerCase() !== base.toLowerCase();
}

/** The repository's default branch, when the event names it. */
export function defaultBranchOf(payload: Payload | null): string | undefined {
  const name = payload?.repository?.default_branch;
  return typeof name === "string" && name !== "" ? name : undefined;
}

/**
 * Whether a run is a push to the repository's default branch, the one place a base
 * document is saved from. The branch name and the pushed ref both come from the payload,
 * so a ref named like the default branch under another prefix (`refs/tags/main`) is not
 * mistaken for it.
 */
export function isDefaultBranchPush(eventName: string, payload: Payload | null): boolean {
  if (eventName !== "push") return false;
  const ref = payload?.ref;
  const defaultBranch = payload?.repository?.default_branch;
  return typeof ref === "string" && typeof defaultBranch === "string" && defaultBranch !== "" && ref === `refs/heads/${defaultBranch}`;
}
