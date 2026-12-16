// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { compareText } from "@arkwarden/blastmap-engine/text";

import { call, failure, type GitHub, GitHubApiError, headers, REQUEST_TIMEOUT_MS } from "./github.ts";
import { inflateEntry, listZip, ZipError } from "./zip.ts";

/**
 * The base of a pull request's comparison: the blast document a push to the base branch
 * saved as an artifact.
 *
 * The run it comes from is a successful `push` run of the same workflow file on the pull
 * request's base branch, in this repository: the run of the pull request's base commit when
 * there is one, else the most recent. The few candidates are tried in turn, since a run can
 * succeed without the artifact (the Action skipped, `base: none`) or outlive it (the
 * artifact expired). Reading runs and artifacts needs `actions: read`.
 */

/** The name of the artifact a push to the default branch saves and a pull request reads. */
export const DOCUMENT_ARTIFACT = "blastmap-document";

/** How many of the latest successful runs are asked for the artifact before giving up. */
const MAX_RUNS = 5;
/** The zipped artifact, and the document inside it, may be no larger than this. */
const MAX_ZIP_BYTES = 32 * 1024 * 1024;
const MAX_DOCUMENT_BYTES = 64 * 1024 * 1024;
/** The Action uploads one file; an archive of more entries than this is not one it wrote. */
const MAX_ZIP_ENTRIES = 8;

export type WorkflowRun = {
  id: number;
  run_number?: number;
  event?: string;
  conclusion?: string | null;
  head_branch?: string | null;
  head_sha?: string | null;
  created_at?: string;
  head_repository?: { full_name?: string } | null;
};

export type Artifact = {
  id: number;
  name?: string;
  expired?: boolean;
  size_in_bytes?: number;
  created_at?: string | null;
};

export type BaseLookup =
  | {
      found: true;
      document: unknown;
      runId: number;
      runNumber: number | undefined;
      /** Whether the run is of the pull request's base commit, rather than the latest one with a document. */
      exact: boolean;
    }
  | { found: false; reason: string };

/**
 * The workflow file a run belongs to, from `GITHUB_WORKFLOW_REF`
 * (`owner/repo/.github/workflows/ci.yml@refs/pull/7/merge`). Null for a ref of another
 * repository (a reusable workflow's caller is named, so this does not happen in practice)
 * or one that does not parse.
 */
export function workflowFileOf(workflowRef: string | undefined, repository: string): string | null {
  if (!workflowRef) return null;
  const match = /^([^/]+\/[^/]+)\/\.github\/workflows\/([^/@]+\.ya?ml)@/.exec(workflowRef);
  if (!match || match[1]?.toLowerCase() !== repository.toLowerCase()) return null;
  return match[2] ?? null;
}

/**
 * The runs worth asking for the artifact: successful pushes to `branch` from this
 * repository, those of `baseSha` (the pull request's base commit) first, then newest first.
 */
export function pickRuns(runs: readonly WorkflowRun[], branch: string, repository: string, baseSha?: string): WorkflowRun[] {
  const exact = (run: WorkflowRun) => (baseSha !== undefined && run.head_sha === baseSha ? 0 : 1);
  // A run can come back from both of findBaseDocument's queries.
  const unique = [...new Map(runs.map((run) => [run.id, run])).values()];
  return unique
    .filter(
      (run) =>
        run.event === "push" &&
        run.conclusion === "success" &&
        run.head_branch === branch &&
        run.head_repository?.full_name?.toLowerCase() === repository.toLowerCase(),
    )
    .sort((a, b) => exact(a) - exact(b) || (b.run_number ?? 0) - (a.run_number ?? 0) || b.id - a.id)
    .slice(0, MAX_RUNS);
}

/** The newest unexpired artifact of `name` small enough to download, or null. */
export function pickArtifact(artifacts: readonly Artifact[], name: string = DOCUMENT_ARTIFACT): Artifact | null {
  const usable = artifacts.filter((a) => a.name === name && a.expired !== true && (a.size_in_bytes ?? 0) <= MAX_ZIP_BYTES);
  usable.sort((a, b) => compareText(b.created_at ?? "", a.created_at ?? "") || b.id - a.id);
  return usable[0] ?? null;
}

/** The blast document inside a downloaded artifact: its one JSON file, the only entry inflated. */
export function documentFromArchive(data: Buffer, maxDocumentBytes: number = MAX_DOCUMENT_BYTES): unknown {
  const entries = listZip(data, { maxEntries: MAX_ZIP_ENTRIES, maxEntryBytes: maxDocumentBytes, maxTotalBytes: maxDocumentBytes });
  const json = entries.filter((entry) => entry.name.endsWith(".json"));
  if (json.length !== 1) throw new ZipError(`the artifact holds ${json.length} JSON files, not one`);
  const content = inflateEntry(data, json[0] as (typeof json)[number]);
  try {
    return JSON.parse(content.toString("utf8"));
  } catch {
    throw new ZipError("the artifact's document is not JSON");
  }
}

async function download(github: GitHub, artifactId: number): Promise<Buffer> {
  const path = `/repos/${github.repository}/actions/artifacts/${artifactId}/zip`;
  const first = await github.fetch(`${github.apiUrl.replace(/\/+$/, "")}${path}`, {
    headers: headers(github.token),
    redirect: "manual",
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  let response = first;
  if (first.status >= 300 && first.status < 400) {
    // The archive lives on blob storage behind a short-lived signed URL. Follow it by hand,
    // without the token: the storage host has no business seeing it.
    const location = first.headers.get("location");
    if (!location?.startsWith("https://")) throw new GitHubApiError(`GET ${path} redirected somewhere other than https`, first.status);
    response = await github.fetch(location, { redirect: "error", signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
  }
  if (!response.ok) throw await failure(response, "GET", path);
  return readCapped(response, MAX_ZIP_BYTES);
}

/** A response body, refused as soon as it passes `max` bytes, whether or not it states a length. */
export async function readCapped(response: Response, max: number): Promise<Buffer> {
  const tooLarge = () => new ZipError(`the artifact is larger than ${max} bytes`);
  if (Number(response.headers.get("content-length") ?? "0") > max) {
    await response.body?.cancel();
    throw tooLarge();
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  const reader = response.body?.getReader();
  if (!reader) return Buffer.alloc(0);
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel();
      throw tooLarge();
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks, total);
}

/**
 * `defaultBranch` is the repository's, when the event says: a base document is saved only from a push to it,
 * so a pull request into another branch is told that rather than that a push to its own base branch would help.
 */
export async function findBaseDocument(github: GitHub, workflowFile: string, baseRef: string, baseSha?: string, defaultBranch?: string): Promise<BaseLookup> {
  const list = async (extra: Record<string, string>) => {
    const query = new URLSearchParams({ branch: baseRef, event: "push", status: "success", exclude_pull_requests: "true", per_page: "20", ...extra });
    const answer = (await call(github, "GET", `/repos/${github.repository}/actions/workflows/${encodeURIComponent(workflowFile)}/runs?${query}`)) as {
      workflow_runs?: WorkflowRun[];
    };
    return answer.workflow_runs ?? [];
  };
  let runs: WorkflowRun[];
  try {
    // The base commit's own run may be older than the latest twenty, so it is asked for by name.
    const atBase = baseSha === undefined ? [] : await list({ head_sha: baseSha });
    runs = pickRuns([...atBase, ...(await list({}))], baseRef, github.repository, baseSha);
  } catch (error) {
    return { found: false, reason: `the runs of ${workflowFile} could not be listed: ${hint(error)}` };
  }
  if (runs.length === 0) {
    const saves =
      defaultBranch !== undefined && defaultBranch !== baseRef
        ? `a base document is saved only from a push to the default branch (${defaultBranch}), not from ${baseRef}`
        : `a push to ${baseRef} saves the base document`;
    return { found: false, reason: `${workflowFile} has no successful push run on ${baseRef}: ${saves}` };
  }
  for (const run of runs) {
    let artifact: Artifact | null;
    try {
      const answer = (await call(github, "GET", `/repos/${github.repository}/actions/runs/${run.id}/artifacts?name=${DOCUMENT_ARTIFACT}&per_page=100`)) as {
        artifacts?: Artifact[];
      };
      artifact = pickArtifact(answer.artifacts ?? []);
    } catch (error) {
      return { found: false, reason: `the artifacts of run ${run.id} could not be listed: ${hint(error)}` };
    }
    if (!artifact) continue;
    try {
      const document = documentFromArchive(await download(github, artifact.id));
      return { found: true, document, runId: run.id, runNumber: run.run_number, exact: baseSha !== undefined && run.head_sha === baseSha };
    } catch (error) {
      return { found: false, reason: `the ${DOCUMENT_ARTIFACT} artifact of run ${run.id} could not be read: ${hint(error)}` };
    }
  }
  return {
    found: false,
    reason: `none of the latest ${runs.length} successful push run(s) of ${workflowFile} on ${baseRef} has an unexpired ${DOCUMENT_ARTIFACT} artifact`,
  };
}

function hint(error: unknown): string {
  const message = (error as Error).message ?? String(error);
  if (error instanceof GitHubApiError && (error.status === 403 || error.status === 404)) {
    return `${message} (the job needs permissions: actions: read)`;
  }
  return message;
}
