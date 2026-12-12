// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { createHash } from "node:crypto";

import { call, type GitHub } from "./github.ts";

/**
 * The sticky pull-request comment of one architecture file, found by an HTML marker and
 * updated in place.
 *
 * Only a comment written by the job token's account is ever updated: `github-actions[bot]`
 * (through the GitHub Actions app) for the repository token, or the user a personal access
 * token belongs to. Anyone who can comment on a public pull request could otherwise paste
 * the marker and have the Action edit their text instead of its own, and so could any
 * other app's bot. A token of another GitHub App cannot tell the Action its own login, so
 * with one the Action posts a new comment each run rather than guess.
 */

/** The marker of one architecture file's comment: two maps in a pull request must not share, and so overwrite, one. */
export function stickyMarker(architecturePath: string): string {
  return `<!-- blastmap-action:sticky:${createHash("sha256").update(architecturePath).digest("hex").slice(0, 12)} -->`;
}

/** GitHub rejects a comment body over 65,536 characters. */
const MAX_BODY = 65_000;
const PAGE = 100;
const MAX_PAGES = 20;

type Comment = {
  id: number;
  body?: string | null;
  user?: { type?: string; login?: string } | null;
  performed_via_github_app?: { slug?: string } | null;
};

/** The account the repository token (`GITHUB_TOKEN`) comments as. */
const ACTIONS_BOT = "github-actions[bot]";

/** A comment the repository token wrote: by the GitHub Actions bot, and if it names the app it came through, that one. */
function byActionsBot(comment: Comment): boolean {
  const app = comment.performed_via_github_app;
  return comment.user?.type === "Bot" && comment.user.login === ACTIONS_BOT && (app == null || app.slug === "github-actions");
}

async function findOurs(github: GitHub, issueNumber: number, marker: string): Promise<Comment | null> {
  const marked: Comment[] = [];
  for (let page = 1; page <= MAX_PAGES; page++) {
    const path = `/repos/${github.repository}/issues/${issueNumber}/comments?per_page=${PAGE}&page=${page}`;
    const comments = (await call(github, "GET", path)) as Comment[];
    const ours = comments.find((c) => byActionsBot(c) && c.body?.includes(marker));
    if (ours) return ours;
    marked.push(...comments.filter((c) => c.body?.includes(marker) && c.user?.type === "User"));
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
