// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { setTimeout } from "node:timers/promises";
import { gzipSync } from "node:zlib";

import { REQUEST_TIMEOUT_MS } from "./github.ts";
import type { Workflow } from "./workflow.ts";

/**
 * Sending the blast document to ArkWarden Cloud.
 *
 * `POST <cloud-url>/api/v1/ingest/blastmap` takes the `blast.document/v2` JSON, gzip-compressed,
 * with the job's GitHub OIDC token as the bearer credential. Cloud reads the repository, the
 * commit and the ref from that token, so the request names none of them.
 *
 * The token is a bearer credential: it is masked the moment it is read, is never logged and never
 * leaves in anything but the Authorization header of the upload requests, which do not follow a
 * redirect and go only to a host Cloud's domain or the workflow pinned.
 *
 * A busy Cloud (503) or a rate limit (429) is retried a few times, after the wait it asks for. The 429 of a full
 * organisation (`blastmap_quota`) is not: waiting does not change it.
 */

/** The audience the token is requested for; Cloud accepts the same value it is started with (`GITHUB_OIDC_AUDIENCE`). */
const DEFAULT_AUDIENCE = "arkwarden-api";
export const DEFAULT_CLOUD_URL = "https://arkwarden.io";
const INGEST_PATH = "/api/v1/ingest/blastmap";
const CLOUD_DOMAIN = "arkwarden.io";

/** Cloud's caps (its `domain/blastmap/upload.ts`): the request as sent, and the document once decompressed. A document over either is refused 413, so it is not sent. */
const MAX_REQUEST_BYTES = 2_000_000;
const MAX_DOCUMENT_BYTES = 8_000_000;

/** How much of a server's error text is shown. */
const MAX_MESSAGE_CHARS = 500;

/** Retries of a 503 or 429, the wait when Cloud names none, and the longest wait taken. */
const MAX_RETRIES = 2;
const DEFAULT_RETRY_MS = 5_000;
const MAX_RETRY_MS = 30_000;

export type CloudMode = "auto" | "true" | "false";

/**
 * What came of the upload.
 *
 * - `created`, `replayed`, `replaced`: Cloud kept the document (201, or 200 for the same bytes again, or a different document for a commit and ref that had one).
 * - `skipped`: nothing was sent, and that is not a failure (see `reason`).
 * - `refused`: Cloud answered with a refusal (`status`, and its `error` text).
 * - `failed`: the upload could not be made (no token, a bad URL, no answer).
 */
export type CloudResult =
  | { outcome: "created" | "replayed" | "replaced"; status: number; documentId: string }
  | { outcome: "skipped"; reason: string }
  | { outcome: "refused"; status: number; message: string }
  | { outcome: "failed"; message: string };

export type CloudHost = {
  env: Readonly<Record<string, string | undefined>>;
  fetch: typeof fetch;
  /** How the wait before a retry is spent; a timer unless a test says otherwise. */
  sleep?: (ms: number) => Promise<unknown>;
};

export type CloudRequest = {
  mode: CloudMode;
  url: string;
  /** The document exactly as written to disk. */
  document: string;
};

const trim = (text: string) => (text.length > MAX_MESSAGE_CHARS ? `${text.slice(0, MAX_MESSAGE_CHARS)}...` : text);

const isLocal = (url: URL) => url.hostname === "localhost" || url.hostname === "127.0.0.1";

/** The bearer token goes to arkwarden.io, a subdomain, localhost, or a host the job pinned in `API_ALLOWED_HOSTS` (the name the Refactor Action uses). */
function isAllowedHost(url: URL, env: CloudHost["env"]): boolean {
  if (isLocal(url)) return true;
  const host = url.hostname.toLowerCase();
  if (host === CLOUD_DOMAIN || host.endsWith(`.${CLOUD_DOMAIN}`)) return true;
  return (env.API_ALLOWED_HOSTS ?? "")
    .split(",")
    .map((entry) => entry.trim().toLowerCase())
    .filter(Boolean)
    .includes(host);
}

/** The ingest URL for a configured Cloud URL, or the reason it will not do. */
export function ingestUrl(cloudUrl: string, env: CloudHost["env"]): { ok: true; url: string } | { ok: false; reason: string } {
  let parsed: URL;
  try {
    parsed = new URL(cloudUrl);
  } catch {
    return { ok: false, reason: `cloud-url "${cloudUrl}" is not a URL` };
  }
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLocal(parsed))) {
    return { ok: false, reason: `cloud-url must be https (http is accepted for localhost only), got ${parsed.protocol}//` };
  }
  if (parsed.username || parsed.password) return { ok: false, reason: "cloud-url must not carry credentials" };
  if (!isAllowedHost(parsed, env)) {
    return {
      ok: false,
      reason: `cloud-url host ${parsed.hostname} is not allowed: the job's identity token is only sent to ${CLOUD_DOMAIN} (or a subdomain), localhost, or a host named in API_ALLOWED_HOSTS`,
    };
  }
  return { ok: true, url: `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}${INGEST_PATH}` };
}

/** The job's OIDC token for the audience, masked as soon as it is read. */
async function requestToken(host: CloudHost, workflow: Workflow): Promise<{ ok: true; token: string } | { ok: false; reason: string }> {
  const requestUrl = host.env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const requestToken = host.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!requestUrl || !requestToken) {
    return { ok: false, reason: "the job has no OIDC token (add `permissions: id-token: write` to the job; a pull request from a fork never gets one)" };
  }
  // The request token is itself a credential for this job's identity.
  workflow.mask(requestToken);
  const audience = host.env.GITHUB_OIDC_AUDIENCE?.trim() || DEFAULT_AUDIENCE;
  let url: URL;
  try {
    url = new URL(requestUrl);
    url.searchParams.set("audience", audience);
  } catch {
    return { ok: false, reason: "ACTIONS_ID_TOKEN_REQUEST_URL is not a URL" };
  }
  try {
    const response = await host.fetch(url, {
      headers: { authorization: `Bearer ${requestToken}`, accept: "application/json", "user-agent": "arkwarden-blastmap-action" },
      redirect: "error",
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    if (!response.ok) return { ok: false, reason: `GitHub answered ${response.status} to the OIDC token request` };
    const value = ((await response.json()) as { value?: unknown }).value;
    if (typeof value !== "string" || value === "") return { ok: false, reason: "GitHub's OIDC token answer holds no token" };
    workflow.mask(value);
    return { ok: true, token: value };
  } catch (error) {
    return { ok: false, reason: `the OIDC token request failed: ${(error as Error).message}` };
  }
}

/** The error text of a refusal: Cloud's `{ error }`, else the status line. */
async function refusalMessage(response: Response): Promise<string> {
  try {
    const body = (await response.json()) as { error?: unknown };
    if (typeof body.error === "string" && body.error !== "") return trim(body.error);
  } catch {
    // A body that is not JSON adds nothing the status does not say.
  }
  return `HTTP ${response.status}`;
}

/** The wait before a 503 or 429 is retried (`retryAfterMs` in the body, else `Retry-After` in seconds), or null when a retry cannot help. */
async function retryDelayMs(response: Response): Promise<number | null> {
  let asked: unknown;
  try {
    const body = (await response.clone().json()) as { code?: unknown; retryAfterMs?: unknown };
    // The organisation holds the most documents it may: no rate limit, so no wait helps.
    if (response.status === 429 && body.code === "blastmap_quota") return null;
    asked = body.retryAfterMs;
  } catch {
    // Not JSON: the header may still say.
  }
  if (typeof asked !== "number" || !(asked >= 0)) {
    const seconds = response.headers.get("retry-after")?.trim();
    asked = seconds && /^\d+$/.test(seconds) ? Number(seconds) * 1000 : DEFAULT_RETRY_MS;
  }
  return Math.min(asked as number, MAX_RETRY_MS);
}

/**
 * Send one blast document to Cloud. Never throws: every way it can go wrong is a result, so
 * the caller decides whether that fails the step (`cloud-upload: true`) or only warns (`auto`).
 */
export async function uploadDocument(host: CloudHost, workflow: Workflow, request: CloudRequest): Promise<CloudResult> {
  const target = ingestUrl(request.url, host.env);
  if (!target.ok) return { outcome: "failed", message: target.reason };

  const raw = Buffer.from(request.document, "utf8");
  if (raw.length > MAX_DOCUMENT_BYTES) {
    return { outcome: "failed", message: `the blast document is ${raw.length} bytes, over Cloud's ${MAX_DOCUMENT_BYTES}-byte limit once decompressed` };
  }
  const body = gzipSync(raw);
  if (body.length > MAX_REQUEST_BYTES) {
    return { outcome: "failed", message: `the compressed blast document is ${body.length} bytes, over Cloud's ${MAX_REQUEST_BYTES}-byte limit` };
  }

  const token = await requestToken(host, workflow);
  if (!token.ok) {
    // On `auto` a job without `id-token: write` (a fork's pull request, a Dependabot run) is no error.
    return request.mode === "auto" ? { outcome: "skipped", reason: token.reason } : { outcome: "failed", message: token.reason };
  }

  const sleep = host.sleep ?? setTimeout;
  let response: Response;
  for (let retries = 0; ; retries++) {
    try {
      response = await host.fetch(target.url, {
        method: "POST",
        headers: {
          authorization: `Bearer ${token.token}`,
          "content-type": "application/json",
          "content-encoding": "gzip",
          accept: "application/json",
          "user-agent": "arkwarden-blastmap-action",
        },
        body,
        redirect: "error",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS * 2),
      });
    } catch (error) {
      return { outcome: "failed", message: `the upload to ${new URL(target.url).origin} failed: ${(error as Error).message.replaceAll(token.token, "***")}` };
    }
    if ((response.status !== 503 && response.status !== 429) || retries === MAX_RETRIES) break;
    const wait = await retryDelayMs(response);
    if (wait === null) break;
    await sleep(wait);
  }

  if (response.status !== 200 && response.status !== 201) {
    return { outcome: "refused", status: response.status, message: await refusalMessage(response) };
  }
  let answer: { replayed?: unknown; replaced?: unknown; document_id?: unknown } = {};
  try {
    answer = (await response.json()) as typeof answer;
  } catch {
    // A kept document with an unreadable answer is still kept.
  }
  const outcome = response.status === 201 ? "created" : answer.replaced === true ? "replaced" : "replayed";
  return { outcome, status: response.status, documentId: typeof answer.document_id === "string" ? answer.document_id : "" };
}
