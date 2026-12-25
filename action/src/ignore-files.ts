// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { call, type GitHub } from "./github.ts";

/**
 * The scanner ignore and configuration files a pull request changes. A scanner drops what they
 * name before it writes SARIF, so a finding shown as fixed may only have been ignored.
 */

const IGNORE_FILE = /(^|\/)(\.trivyignore(\.ya?ml)?|trivy\.yaml|\.checkov\.(ya?ml|baseline)|\.semgrepignore)$/;

const PAGE = 100;
/** GitHub lists at most 3,000 files of a pull request. */
const MAX_PAGES = 30;
const MAX_NAMED = 10;

type PullFile = { filename?: unknown; previous_filename?: unknown };

export async function changedIgnoreFiles(github: GitHub, pullNumber: number): Promise<string[]> {
  const found = new Set<string>();
  for (let page = 1; page <= MAX_PAGES; page++) {
    const files = (await call(github, "GET", `/repos/${github.repository}/pulls/${pullNumber}/files?per_page=${PAGE}&page=${page}`)) as PullFile[];
    for (const file of files) {
      // A file renamed away from an ignore file's name changes what is ignored too.
      for (const name of [file.filename, file.previous_filename]) {
        if (typeof name === "string" && IGNORE_FILE.test(name)) found.add(name);
      }
    }
    if (files.length < PAGE) break;
  }
  return [...found].sort();
}

export function ignoreFilesNote(files: readonly string[]): string {
  const more = files.length > MAX_NAMED ? ` and ${files.length - MAX_NAMED} more` : "";
  return `This pull request changes scanner ignore files: ${files.slice(0, MAX_NAMED).join(", ")}${more}. A finding shown as fixed may only be ignored now.`;
}
