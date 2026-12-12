// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { createHash } from "node:crypto";

import { call, type GitHub } from "./github.ts";

/**
 * The sticky pull-request comment of one architecture file, found by an HTML marker and
 * updated in place.
 *
 * Only a comment written by a bot account, or by the account the token itself belongs to
 * (a personal access token), is ever updated: anyone who can comment on a public pull
 * request could otherwise paste the marker and have the Action edit their text instead of
 * its own. A repository token's comments are authored by a bot (`github-actions[bot]`).
 */

/** The marker of one architecture file's comment: two maps in a pull request must not share, and so overwrite, one. */
export function stickyMarker(architecturePath: string): string {
  return `<!-- blastmap-action:sticky:${createHash("sha256").update(architecturePath).digest("hex").slice(0, 12)} -->`;
}

/** GitHub rejects a comment body over 65,536 characters. */
const MAX_BODY = 65_000;
const PAGE = 100;
const MAX_PAGES = 20;

type Comment = { id: number; body?: string | null; user?: { type?: string; login?: string } | null };

async function findOurs(github: GitHub, issueNumber: number, marker: string): Promise<Comment | null> {
  const marked: Comment[] = [];
  for (let page = 1; page <= MAX_PAGES; page++) {
    const path = `/repos/${github.repository}/issues/${issueNumber}/comments?per_page=${PAGE}&page=${page}`;
    const comments = (await call(github, "GET", path)) as Comment[];
    const ours = comments.find((c) => c.user?.type === "Bot" && c.body?.includes(marker));
    if (ours) return ours;
    marked.push(...comments.filter((c) => c.body?.includes(marker)));
    if (comments.length < PAGE) break;
  }
  if (marked.length === 0) return null;
  // A personal access token's comments are authored by its user, not a bot: match that login.
  // (A repository token cannot read /user; then there is no such comment to find.)
  try {
    const login = ((await call(github, "GET", "/user")) as { login?: unknown } | null)?.login;
    if (typeof login === "string" && login !== "") return marked.find((c) => c.user?.login === login) ?? null;
  } catch {
    // Not a user token.
  }
  return null;
}

/** Create the comment, or update the one this Action posted before for this `marker`. `body` must carry it. */
export async function upsertStickyComment(
  github: GitHub,
  issueNumber: number,
  body: string,
  marker: string,
): Promise<{ action: "created" | "updated"; id: number }> {
  if (!body.includes(marker)) throw new Error("the comment body does not carry the marker");
  const text = body.length > MAX_BODY ? `${body.slice(0, MAX_BODY)}\n\n(truncated)\n` : body;
  const existing = await findOurs(github, issueNumber, marker);
  if (existing) {
    await call(github, "PATCH", `/repos/${github.repository}/issues/comments/${existing.id}`, { body: text });
    return { action: "updated", id: existing.id };
  }
  const created = (await call(github, "POST", `/repos/${github.repository}/issues/${issueNumber}/comments`, { body: text })) as { id: number };
  return { action: "created", id: created.id };
}
