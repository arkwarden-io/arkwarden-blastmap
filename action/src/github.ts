// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/** The GitHub REST calls the Action makes, with the job's token. */

/** Every GitHub call gives up after this long: a stalled connection must not hold the job until its timeout. */
export const REQUEST_TIMEOUT_MS = 30_000;

export class GitHubApiError extends Error {
  override name = "GitHubApiError";
  readonly status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export type GitHub = {
  fetch: typeof fetch;
  /** `GITHUB_API_URL`, e.g. https://api.github.com */
  apiUrl: string;
  token: string;
  /** `owner/name` */
  repository: string;
};

export const REPOSITORY = /^[\w.-]+\/[\w.-]+$/;

export function headers(token: string): Record<string, string> {
  return {
    accept: "application/vnd.github+json",
    authorization: `Bearer ${token}`,
    "user-agent": "arkwarden-blastmap-action",
    "x-github-api-version": "2022-11-28",
  };
}

export async function failure(response: Response, method: string, path: string): Promise<GitHubApiError> {
  let detail = "";
  try {
    detail = ((await response.json()) as { message?: string }).message ?? "";
  } catch {
    // A non-JSON error body adds nothing the status does not say.
  }
  return new GitHubApiError(`${method} ${path} answered ${response.status}${detail ? `: ${detail}` : ""}`, response.status);
}

export async function call(github: GitHub, method: string, path: string, body?: unknown): Promise<unknown> {
  const response = await github.fetch(`${github.apiUrl.replace(/\/+$/, "")}${path}`, {
    method,
    headers: { ...headers(github.token), ...(body === undefined ? {} : { "content-type": "application/json" }) },
    redirect: "error",
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  if (!response.ok) throw await failure(response, method, path);
  return response.status === 204 ? null : response.json();
}
