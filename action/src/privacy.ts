// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * What the Action shows, and to whom, given the repository's visibility.
 *
 * On a public repository anyone can read a pull-request comment, open a run's job summary
 * and (signed in) download its artifacts. A finding's title, rule, file and component are
 * a map of where the repository is weak, so on a public repository none of them is
 * published unless the workflow asks for it with `comment: full`, `publish-map: true` or
 * `document-artifact: full`.
 * A visibility the event does not state is treated as public.
 */

export type Visibility = "public" | "private" | "internal";
export type CommentInput = "auto" | "full" | "summary" | "off";
export type PublishMapInput = "auto" | "true" | "false";
export type DocumentArtifactInput = "auto" | "full" | "redacted";
export type PlanDetailInput = "auto" | "full" | "counts";

/** The full base document artifact lives this long on a public repository, where any signed-in user can download it. */
export const PUBLIC_DOCUMENT_RETENTION_DAYS = 7;

export type Privacy = {
  /** What the pull-request comment carries. */
  comment: "full" | "summary" | "off";
  /** Whether the job summary and the comment may name findings (titles, rules, files, components), or carry counts only. */
  details: boolean;
  /** Whether the HTML map is uploaded as an artifact. */
  publishMap: boolean;
  /**
   * What the base document artifact holds: the `full` document, or a `redacted` baseline of fingerprints and
   * severities (baseline.ts). A public repository gets the redacted one unless the workflow opts in.
   */
  document: "full" | "redacted";
  /**
   * How much of the Terraform plan's changes the job summary and the comment show: every change (`full`) or
   * only how many (`counts`). A plan shows live-state facts the `.tf` diff does not, so a public repository
   * gets `counts` unless `plan-detail: full` is explicit.
   */
  planDetail: "full" | "counts";
  /** Retention of the base document artifact in days; null for the repository's default. */
  documentRetentionDays: number | null;
};

export function resolvePrivacy(visibility: Visibility, comment: CommentInput, publishMap: PublishMapInput, documentArtifact: DocumentArtifactInput = "auto", planDetail: PlanDetailInput = "auto"): Privacy {
  const exposed = visibility === "public";
  const document = documentArtifact === "auto" ? (exposed ? "redacted" : "full") : documentArtifact;
  return {
    comment: comment === "auto" ? (exposed ? "summary" : "full") : comment,
    details: !exposed || comment === "full",
    publishMap: publishMap === "auto" ? !exposed : publishMap === "true",
    document,
    planDetail: planDetail === "auto" ? (exposed ? "counts" : "full") : planDetail,
    // Only the full document is kept short: the redacted one names nothing, so it may live as long as the repository's default.
    documentRetentionDays: exposed && document === "full" ? PUBLIC_DOCUMENT_RETENTION_DAYS : null,
  };
}
