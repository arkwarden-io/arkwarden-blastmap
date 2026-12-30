// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, sep } from "node:path";

import { diffDocuments } from "@arkwarden/blastmap-engine/diff";
import { type BlastDocument, DocumentError, LimitError } from "@arkwarden/blastmap-engine/format";
import { renderHtml } from "@arkwarden/blastmap-engine/html";
import { importSarif } from "@arkwarden/blastmap-engine/import";
import { renderPlanSummary } from "@arkwarden/blastmap-engine/plan-summary";

import { type BaseLookup, DOCUMENT_ARTIFACT, findBaseDocument, workflowFileOf } from "./base-artifact.ts";
import { compareWithBaseline, isBaseline, redactDocument, suppressionVouchedBy } from "./baseline.ts";
import { type CloudResult, uploadDocument } from "./cloud.ts";
import { stickyMarker, upsertStickyComment } from "./comment.ts";
import { defaultBranchOf, isDefaultBranchPush, isForkPullRequest, pullRequestOf, readPayload, visibilityOf } from "./event.ts";
import { type GitHub, GitHubApiError, REPOSITORY } from "./github.ts";
import { changedIgnoreFiles, ignoreFilesNote } from "./ignore-files.ts";
import { type Inputs, readInputs, resolveInside } from "./inputs.ts";
import { loadPlans } from "./plan.ts";
import { fetchBasePolicy, judgeWithBasePolicy } from "./policy.ts";
import { resolvePrivacy } from "./privacy.ts";
import { type BaseState, countFindings, evaluateFailOn, failOnLine, renderComment, renderSummary } from "./report.ts";
import { findFiles, readRegularFile, repositoryRoot, safeSourceReader } from "./safe-fs.ts";
import { ActionError, createWorkflow, type Host, type Workflow } from "./workflow.ts";

/** The files the Action writes, under `RUNNER_TEMP`: outside the workspace, so a later step that commits the checkout does not pick them up. */
const OUTPUT_DIR = "arkwarden-blastmap";
const HEAD_FILE = "blastmap.blast.json";
const DIFF_FILE = "blastmap.diff.json";
const MAP_FILE = "blastmap.html";
const BASELINE_FILE = "blastmap.baseline.json";
/** The most SARIF files, and bytes across them, one run reads. */
const MAX_SARIF_FILES = 500;
const MAX_SARIF_BYTES = 128 * 1024 * 1024;

/**
 * Run the Action and return the process exit status: 0, or 1 when the step failed (`fail-on`
 * tripped, or anything the Action could not do). Outputs are written before it fails, so the
 * artifact steps after it still run.
 */
export async function run(host: Host): Promise<number> {
  const workflow = createWorkflow(host);
  try {
    return await execute(host, workflow);
  } catch (error) {
    const known = error instanceof ActionError || error instanceof LimitError;
    workflow.error(known ? error.message : `unexpected error: ${(error as Error).message ?? String(error)}`);
    return 1;
  }
}

function parseJson(text: string, label: string): unknown {
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new ActionError(`${label} is not JSON: ${(error as Error).message}`);
  }
}

const toPosix = (path: string) => path.split(sep).join("/");

async function execute(host: Host, workflow: Workflow): Promise<number> {
  const inputs = readInputs(host.env);
  const eventName = host.env.GITHUB_EVENT_NAME ?? "";
  if (eventName === "pull_request_target") {
    throw new ActionError(
      "this Action must not run under pull_request_target: that trigger gives a pull request's files a token with write access. Use pull_request.",
    );
  }

  const root = host.env.GITHUB_WORKSPACE || host.cwd;
  const archPath = resolveInside(root, inputs.architecture, "architecture");
  const headArch = parseJson(readRegularFile(root, archPath, inputs.architecture), inputs.architecture);

  const payload = readPayload(host.env.GITHUB_EVENT_PATH);
  const pr = pullRequestOf(eventName, payload);
  const repository = host.env.GITHUB_REPOSITORY ?? "";
  const github: GitHub | null =
    inputs.githubToken && REPOSITORY.test(repository)
      ? { fetch: host.fetch, apiUrl: host.env.GITHUB_API_URL || "https://api.github.com", token: inputs.githubToken, repository }
      : null;

  // A pull request controls the file it is judged with, so its own `accept` and `severity`
  // (policy.ts) must not decide what `fail-on` counts: the base ref's copy supplies them.
  let arch = headArch;
  let acceptLayout: unknown;
  const policyNotes: string[] = [];
  if (pr) {
    const basePolicy = github
      ? await fetchBasePolicy(github, toPosix(relative(repositoryRoot(root, archPath), archPath)), pr.baseSha ?? pr.baseRef)
      : { found: false as const, missing: false, reason: "there is no github-token, or GITHUB_REPOSITORY is not set, to read the base's architecture file" };
    const judged = judgeWithBasePolicy(headArch, basePolicy, inputs.source !== undefined);
    arch = judged.arch;
    if (basePolicy.found) acceptLayout = basePolicy.layout;
    for (const note of judged.notes) {
      policyNotes.push(note);
      workflow.warning(note);
    }
  }

  const sarifFiles = findFiles(root, inputs.sarif);
  if (sarifFiles.length === 0) throw new ActionError(`no SARIF file matches ${inputs.sarif.map((p) => JSON.stringify(p)).join(", ")}`);
  // A pull request controls which files match and how big they are, and all are held in memory
  // at once, so the count and the total size are bounded, not only each file.
  if (sarifFiles.length > MAX_SARIF_FILES) {
    throw new ActionError(`${sarifFiles.length} SARIF files match ${inputs.sarif.map((p) => JSON.stringify(p)).join(", ")}, and at most ${MAX_SARIF_FILES} are read: narrow the glob`);
  }
  let sarifBytes = 0;
  const logs = sarifFiles.map((file) => {
    const text = readRegularFile(root, resolveInside(root, file, "sarif"), file);
    sarifBytes += Buffer.byteLength(text);
    if (sarifBytes > MAX_SARIF_BYTES) throw new ActionError(`the SARIF files are over ${MAX_SARIF_BYTES / (1024 * 1024)} MiB together (at ${file}): scan less at once`);
    return parseJson(text, file);
  });

  // Read before anything is imported, so a missing or invalid digest fails the run with its own error.
  const plans = loadPlans(root, inputs.plan);

  // The checkout the scanners read, to find the resource block a result falls in: the
  // input, else the architecture file's own `source` (on a pull request the base's), relative to that file.
  const declared = typeof arch === "object" && arch !== null && "source" in arch && typeof arch.source === "string" ? arch.source : undefined;
  const sourceText = inputs.source ?? (declared === undefined ? undefined : join(relative(root, dirname(archPath)), declared));
  const readSource = sourceText === undefined ? undefined : safeSourceReader(root, resolveInside(root, sourceText, "source"));

  // The base to compare against.
  let base: BaseState = { compared: false, detail: "Not a pull request: the findings of this commit, with nothing to compare against." };
  let baseDocument: unknown;
  let baseLabel = "base";
  if (inputs.base.from === "file") {
    baseDocument = parseJson(readRegularFile(root, resolveInside(root, inputs.base.path, "base"), inputs.base.path), inputs.base.path);
    base = { compared: true, detail: `Compared with the base document ${inputs.base.path}.` };
  } else if (pr && inputs.base.from === "artifact") {
    baseLabel = pr.baseRef;
    const workflowFile = workflowFileOf(host.env.GITHUB_WORKFLOW_REF, repository);
    const defaultBranch = defaultBranchOf(payload);
    let lookup: BaseLookup = !github
      ? { found: false as const, reason: "no github-token, or GITHUB_REPOSITORY is not set" }
      : !workflowFile
        ? { found: false as const, reason: "GITHUB_WORKFLOW_REF does not name a workflow file of this repository" }
        : await findBaseDocument(github, workflowFile, pr.baseRef, pr.baseSha, defaultBranch);
    // Only pushes to the default branch save a base, so a pull request into any other branch has none of its own:
    // it is compared with the default branch's, which says what it adds on top of that.
    let fallback: string | undefined;
    if (!lookup.found && github && workflowFile && defaultBranch !== undefined && defaultBranch !== pr.baseRef) {
      const fromDefault = await findBaseDocument(github, workflowFile, defaultBranch, undefined, defaultBranch);
      if (fromDefault.found) {
        lookup = fromDefault;
        fallback = defaultBranch;
        baseLabel = defaultBranch;
      }
    }
    if (lookup.found) {
      baseDocument = lookup.document;
      const runLabel = `run ${lookup.runNumber ?? lookup.runId}`;
      base = fallback
        ? {
            compared: true,
            detail:
              `Compared with ${fallback} as of its latest successful run with a base document (${runLabel}), not ${pr.baseRef}: only pushes to the default branch save one, ` +
              `so a finding ${pr.baseRef} gained or lost relative to ${fallback} may show as new or fixed here.`,
          }
        : lookup.exact
        ? { compared: true, detail: `Compared with ${pr.baseRef} at the pull request's base commit (${runLabel}).` }
        : {
            compared: true,
            detail:
              `Compared with ${pr.baseRef} as of its latest successful run with a base document (${runLabel}), not the pull request's base commit, ` +
              `which has none: a finding ${pr.baseRef} gained or lost since may show as new or fixed here.`,
          };
      if (fallback) workflow.log(`${pr.baseRef} saves no base document; compared with ${runLabel} of ${fallback} instead`);
      else if (!lookup.exact) workflow.log(`no base document for the pull request's base commit; compared with ${runLabel} instead`);
    } else {
      workflow.warning(`no base document to compare with: ${lookup.reason}`);
      base = { compared: false, detail: `No base document to compare with (${lookup.reason}), so this is the pull request's findings alone.` };
    }
  } else if (pr) {
    base = { compared: false, detail: "Base comparison is off (base: none): the pull request's findings alone." };
  }

  let head: BlastDocument;
  try {
    // Warnings name architecture-file fields and count SARIF values cut short, never a
    // finding's text; they go to the log, which switches workflow commands off around them.
    head = importSarif(arch, logs, {
      ...(readSource ? { readSource } : {}),
      // The scanner's own suppressions are the pull request's to write, so on a pull request only those the base
      // already had stand; with no base to say, none do. A push is the merged state and keeps them all.
      ...(pr
        ? {
            vouchSuppression: baseDocument === undefined ? () => false : suppressionVouchedBy(baseDocument),
            onSuppressionWithheld: (count: number) => {
              if (count === 0) return;
              const note = `Suppression not applied: ${count} finding(s) the scanner suppressed in its SARIF count as open, because ${
                baseDocument === undefined ? "there is no base document to show they were already suppressed" : "the base document does not have them suppressed: the pull request adds the suppression, which applies once it is merged"
              }.`;
              policyNotes.push(note);
              workflow.warning(note);
            },
          }
        : {}),
      onWarning: (warning) => workflow.log(`warning: ${warning}`),
      ...(plans.length ? { plans } : {}),
      // A component-scoped `accept` binds findings by the base's `match` rules, not a pull request's widened ones.
      ...(acceptLayout === undefined
        ? {}
        : {
            acceptLayout,
            onAcceptWithheld: (count: number) => {
              if (count === 0) return;
              const note = `Policy not applied: this pull request changes the match rules of a component the base branch accepts findings for, so ${count} finding(s) the base policy would accept there are not accepted in this run.`;
              policyNotes.push(note);
              workflow.warning(note);
            },
          }),
    });
  } catch (error) {
    if (error instanceof DocumentError) throw new ActionError(`${inputs.architecture}: ${error.message}`);
    if (error instanceof Error && error.message.startsWith("not a SARIF log")) throw new ActionError(error.message);
    throw error;
  }
  workflow.log(`imported ${sarifFiles.length} SARIF file(s): ${head.findings.length} finding(s)`);

  const visibility = visibilityOf(payload);
  const privacy = resolvePrivacy(visibility, inputs.comment, inputs.publishMap, inputs.documentArtifact, inputs.planDetail);

  let doc = head;
  if (baseDocument !== undefined) {
    try {
      const labels = { baseLabel, headLabel: pr ? `#${pr.number}` : "head" };
      doc = isBaseline(baseDocument) ? compareWithBaseline(baseDocument, head, labels) : diffDocuments(baseDocument, head, labels);
    } catch (error) {
      if (!(error instanceof DocumentError)) throw error;
      if (inputs.base.from === "file") throw new ActionError(`${inputs.base.path}: ${error.message}`);
      workflow.warning("the base document is not a valid blast document; comparing nothing");
      base = { compared: false, detail: "The base document is not a valid blast document, so this is the pull request's findings alone." };
    }
  }

  if (pr && github) {
    try {
      const ignoreFiles = await changedIgnoreFiles(github, pr.number);
      if (ignoreFiles.length > 0) {
        policyNotes.push(ignoreFilesNote(ignoreFiles));
        workflow.log(ignoreFilesNote(ignoreFiles));
      }
    } catch (error) {
      workflow.warning(`could not list the pull request's files, so a change to a scanner ignore file is not reported: ${(error as Error).message}`);
    }
  }

  if (policyNotes.length > 0) base = { ...base, notes: policyNotes };

  const counts = countFindings(doc);
  // What `fail-on` does with no base is the input's to say on a pull request; a push has nothing to introduce, so it only warns.
  const onMissingBase = pr ? inputs.onMissingBase : "warn";
  const verdict = evaluateFailOn(counts, inputs.failOn, onMissingBase);
  // An inconclusive findings gate means the scan did not cover everything, so a pass here would not be one. A push
  // only warns: it saves the base later pull requests compare with, and a failed run saves none.
  const inconclusive: "none" | "warn" | "fail" = inputs.failOn !== "none" && inputs.gate === "inconclusive" ? (pr ? inputs.onInconclusive : "warn") : "none";
  const gateStatus = pr ? failOnLine(inputs.failOn, onMissingBase, verdict, inconclusive) : "";
  // The plan's changes, as much as the repository's visibility allows: always in the job summary, in the comment unless `plan-summary: off`.
  const planText = renderPlanSummary(doc, { detail: privacy.planDetail });
  workflow.summary(renderSummary(doc, counts, base, privacy.details, inputs.gate, gateStatus, planText));

  const outDir = join(host.env.RUNNER_TEMP || tmpdir(), OUTPUT_DIR);
  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(outDir, { recursive: true });
  const headFile = join(outDir, HEAD_FILE);
  const headText = `${JSON.stringify(head, null, 2)}\n`;
  writeFileSync(headFile, headText);
  const documentFile = doc === head ? headFile : join(outDir, DIFF_FILE);
  if (doc !== head) writeFileSync(documentFile, `${JSON.stringify(doc, null, 2)}\n`);
  // What a push to the default branch saves as the base: the full head document, or on a public repository
  // (unless the workflow opts in) a baseline of fingerprints and severities that names no finding.
  let savedFile = headFile;
  if (privacy.document === "redacted") {
    savedFile = join(outDir, BASELINE_FILE);
    writeFileSync(savedFile, `${JSON.stringify(redactDocument(head))}\n`);
  }
  const mapFile = join(outDir, MAP_FILE);
  writeFileSync(mapFile, renderHtml(doc));

  // The base document is saved only from a push to the default branch: the one place a
  // document is the merged state of the code. A Cloud upload is not gated that way: Cloud files
  // each document under the commit and the ref its token proves, so a pull request's never
  // replaces the default branch's.
  const saveDocument = inputs.base.from === "artifact" && isDefaultBranchPush(eventName, payload);

  workflow.setOutput("findings", String(counts.findings));
  workflow.setOutput("new", String(counts.new));
  workflow.setOutput("fixed", String(counts.fixed));
  workflow.setOutput("unchanged", String(counts.unchanged));
  workflow.setOutput("compared", String(counts.compared));
  workflow.setOutput("comment", pr ? privacy.comment : "off");
  workflow.setOutput("details", String(privacy.details));
  workflow.setOutput("document-path", documentFile);
  workflow.setOutput("map-path", mapFile);
  workflow.setOutput("publish-map", String(privacy.publishMap));
  workflow.setOutput("save-document", String(saveDocument));
  workflow.setOutput("head-document-path", savedFile);
  workflow.setOutput("document-artifact", privacy.document);
  workflow.setOutput("document-retention-days", privacy.documentRetentionDays === null ? "" : String(privacy.documentRetentionDays));
  workflow.log(
    counts.compared
      ? `${counts.findings} finding(s): ${counts.new} new, ${counts.fixed} fixed, ${counts.unchanged} unchanged`
      : `${counts.findings} finding(s), not compared with a base`,
  );
  if (saveDocument && privacy.document === "redacted") {
    workflow.notice(`the ${DOCUMENT_ARTIFACT} artifact holds fingerprints and severities only: no finding's title, rule, file or component.`);
  } else if (saveDocument && privacy.documentRetentionDays !== null) {
    workflow.notice(
      `the ${DOCUMENT_ARTIFACT} artifact holds every finding in full and is kept ${privacy.documentRetentionDays} days: on a public repository any signed-in GitHub user can download it. Set document-artifact to redacted (the default on a public repository), or base: none to stop saving it.`,
    );
  }

  if (pr && privacy.comment !== "off") {
    const marker = stickyMarker(toPosix(relative(root, archPath)));
    await postComment(workflow, github, pr.number, renderComment(doc, counts, base, privacy.comment, privacy.details, marker, inputs.gate, gateStatus, inputs.planSummary === "comment" ? planText : ""), marker);
  }

  // After the comment and before fail-on, so a change that trips the gate is still on the map in Cloud.
  const cloud = await sendToCloud(host, workflow, inputs.cloudUpload, inputs.cloudUrl, isForkPullRequest(eventName, payload), headText);

  const inconclusiveText = `fail-on ${inputs.failOn}: the findings gate is inconclusive, so the scan did not cover everything and a pass here would not be one.`;
  if (inconclusive === "fail") workflow.error(`${inconclusiveText} Fix the scan, or set on-inconclusive to warn.`);
  else if (inconclusive === "warn") workflow.warning(inconclusiveText);
  // A push has nothing to introduce and no base to look up for it, so only a pull request can be missing one.
  if (pr && verdict.missingBase) {
    if (verdict.failed && !verdict.evaluated) {
      workflow.error(
        `fail-on ${inputs.failOn}: ${base.detail} The gate cannot tell what this change introduces. Run the workflow on the default branch to save a base, or set on-missing-base to warn or treat-all-as-new.`,
      );
      return 1;
    }
    workflow.warning(
      verdict.evaluated
        ? `fail-on ${inputs.failOn}: ${base.detail} Every open finding was counted as new.`
        : `fail-on ${inputs.failOn} was not evaluated: there was no base document to compare with`,
    );
  }
  if (verdict.failed) {
    workflow.error(
      verdict.missingBase
        ? `fail-on ${inputs.failOn}: with no base to compare with, every open finding counts as new, and ${verdict.count} are at or above that severity`
        : `fail-on ${inputs.failOn}: this change introduces ${verdict.count} finding(s) at or above that severity`,
    );
    return 1;
  }
  return cloud.failed || inconclusive === "fail" ? 1 : 0;
}

/**
 * Send the head document to ArkWarden Cloud when `cloud-upload` asks for it, and say what came of it.
 * `auto` never fails the step: a job without an identity token, or an answer that is a refusal, is a
 * notice or a warning. `true` fails it on anything but a kept document, with Cloud's own error text.
 * A pull request from a fork is skipped either way: it gets no identity token, so it can never succeed.
 */
async function sendToCloud(
  host: Host,
  workflow: Workflow,
  mode: Inputs["cloudUpload"],
  url: string,
  fork: boolean,
  document: string,
): Promise<{ failed: boolean }> {
  const settle = (status: string, documentId = "") => {
    workflow.setOutput("cloud-status", status);
    workflow.setOutput("cloud-document-id", documentId);
  };
  if (mode === "false") {
    settle("skipped");
    return { failed: false };
  }
  if (fork) {
    workflow.notice("the upload to ArkWarden Cloud was skipped: a pull request from a fork has no OIDC token");
    settle("skipped");
    return { failed: false };
  }
  const result: CloudResult = await uploadDocument({ env: host.env, fetch: host.fetch }, workflow, { mode, url, document });
  switch (result.outcome) {
    case "created":
    case "replayed":
    case "replaced":
      workflow.log(`ArkWarden Cloud kept the blast document (${result.outcome}, HTTP ${result.status}${result.documentId ? `, document ${result.documentId}` : ""})`);
      settle(result.outcome, result.documentId);
      return { failed: false };
    case "skipped":
      workflow.notice(`the upload to ArkWarden Cloud was skipped: ${result.reason}`);
      settle("skipped");
      return { failed: false };
    case "refused":
    case "failed": {
      const text =
        result.outcome === "refused" ? `ArkWarden Cloud refused the blast document (HTTP ${result.status}): ${result.message}` : `the upload to ArkWarden Cloud failed: ${result.message}`;
      settle(result.outcome);
      if (mode === "true") {
        workflow.error(text);
        return { failed: true };
      }
      workflow.warning(`${text}. cloud-upload is auto, so the step does not fail.`);
      return { failed: false };
    }
  }
}

async function postComment(workflow: Workflow, github: GitHub | null, issueNumber: number, body: string, marker: string): Promise<void> {
  if (!github) {
    workflow.warning("the pull-request comment was skipped: no github-token, or GITHUB_REPOSITORY is not set");
    return;
  }
  try {
    const result = await upsertStickyComment(github, issueNumber, body, marker);
    workflow.log(`${result.action} the pull-request comment`);
  } catch (error) {
    // A comment is a courtesy: a fork's read-only token or a missing scope must not hide the result.
    const hint =
      error instanceof GitHubApiError && (error.status === 403 || error.status === 404)
        ? " (the job needs pull-requests: write, and a fork's pull request has a read-only token)"
        : "";
    workflow.warning(`the pull-request comment could not be posted: ${(error as Error).message}${hint}`);
  }
}
