// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { isDefaultBranchPush, pullRequestOf, visibilityOf } from "../action/src/event.ts";
import { readInputs } from "../action/src/inputs.ts";
import { PUBLIC_DOCUMENT_RETENTION_DAYS, resolvePrivacy } from "../action/src/privacy.ts";

describe("the Action's privacy defaults", () => {
  it("publishes counts only on a public repository", () => {
    assert.deepEqual(resolvePrivacy("public", "auto", "auto"), {
      comment: "summary",
      details: false,
      publishMap: false,
      document: "redacted",
      planDetail: "counts",
      documentRetentionDays: null,
    });
  });

  it("keeps the full base document on a public repository only when document-artifact: full is explicit, and then for 7 days", () => {
    assert.deepEqual(resolvePrivacy("public", "auto", "auto", "full"), {
      comment: "summary",
      details: false,
      publishMap: false,
      document: "full",
      planDetail: "counts",
      documentRetentionDays: PUBLIC_DOCUMENT_RETENTION_DAYS,
    });
    assert.equal(resolvePrivacy("public", "auto", "auto", "auto").document, "redacted");
    // A repository whose visibility the event does not state is treated as public.
    assert.equal(resolvePrivacy(visibilityOf(null), "auto", "auto").document, "redacted");
  });

  it("saves the redacted baseline on a private repository only when asked", () => {
    assert.equal(resolvePrivacy("private", "auto", "auto", "redacted").document, "redacted");
    assert.equal(resolvePrivacy("internal", "auto", "auto").document, "full");
  });

  it("publishes everything on a private or internal repository", () => {
    for (const visibility of ["private", "internal"] as const) {
      assert.deepEqual(resolvePrivacy(visibility, "auto", "auto"), { comment: "full", details: true, publishMap: true, document: "full", planDetail: "full", documentRetentionDays: null });
    }
  });

  it("names findings on a public repository only when comment: full is explicit", () => {
    assert.equal(resolvePrivacy("public", "full", "auto").details, true);
    assert.equal(resolvePrivacy("public", "full", "auto").comment, "full");
    assert.equal(resolvePrivacy("public", "summary", "auto").details, false);
    assert.equal(resolvePrivacy("public", "off", "auto").details, false);
    // A private repository keeps its detailed job summary whatever the comment says.
    assert.equal(resolvePrivacy("private", "off", "auto").details, true);
  });

  it("shows a plan's counts only on a public repository, as comment: auto does, unless plan-detail is explicit", () => {
    assert.equal(resolvePrivacy("public", "auto", "auto").planDetail, "counts");
    assert.equal(resolvePrivacy(visibilityOf(null), "auto", "auto").planDetail, "counts");
    assert.equal(resolvePrivacy("private", "auto", "auto").planDetail, "full");
    assert.equal(resolvePrivacy("internal", "auto", "auto").planDetail, "full");
    // Independent of the comment input: `comment: full` names findings, not planned changes.
    assert.equal(resolvePrivacy("public", "full", "auto", "auto", "auto").planDetail, "counts");
    assert.equal(resolvePrivacy("public", "auto", "auto", "auto", "full").planDetail, "full");
    assert.equal(resolvePrivacy("private", "auto", "auto", "auto", "counts").planDetail, "counts");
  });

  it("follows an explicit publish-map either way", () => {
    assert.equal(resolvePrivacy("public", "auto", "true").publishMap, true);
    assert.equal(resolvePrivacy("private", "auto", "false").publishMap, false);
  });

  it("reads visibility from the payload and treats an unknown one as public", () => {
    assert.equal(visibilityOf({ repository: { visibility: "internal" } }), "internal");
    assert.equal(visibilityOf({ repository: { private: true } }), "private");
    assert.equal(visibilityOf({ repository: { private: false } }), "public");
    assert.equal(visibilityOf({ repository: { visibility: "secret" } }), "public");
    assert.equal(visibilityOf({}), "public");
    assert.equal(visibilityOf(null), "public");
  });
});

describe("the Action's event", () => {
  it("saves the base document only from a push to the default branch", () => {
    const payload = (ref: string) => ({ ref, repository: { default_branch: "main" } });
    assert.equal(isDefaultBranchPush("push", payload("refs/heads/main")), true);
    assert.equal(isDefaultBranchPush("push", payload("refs/tags/main")), false);
    assert.equal(isDefaultBranchPush("push", payload("refs/heads/feature")), false);
    assert.equal(isDefaultBranchPush("pull_request", payload("refs/heads/main")), false);
    assert.equal(isDefaultBranchPush("push", { ref: "refs/heads/main" }), false);
  });

  it("reads the pull request's number and base branch", () => {
    const payload = { pull_request: { number: 7, base: { ref: "main" } } };
    assert.deepEqual(pullRequestOf("pull_request", payload), { number: 7, baseRef: "main" });
    assert.equal(pullRequestOf("push", payload), null);
    assert.equal(pullRequestOf("pull_request", { pull_request: { number: "7", base: { ref: "main" } } }), null);
  });
});

describe("the Action's inputs", () => {
  const env = (extra: Record<string, string>) => ({ INPUT_ARCHITECTURE: "arch.json", INPUT_SARIF: "a.sarif\n\n  out/*.sarif \n", ...extra });

  it("splits the sarif globs by line and defaults the rest", () => {
    const inputs = readInputs(env({}));
    assert.deepEqual(inputs.sarif, ["a.sarif", "out/*.sarif"]);
    assert.deepEqual(inputs.base, { from: "artifact" });
    assert.equal(inputs.comment, "auto");
    assert.equal(inputs.publishMap, "auto");
    assert.equal(inputs.failOn, "none");
    assert.equal(inputs.onMissingBase, "fail");
    assert.equal(inputs.documentArtifact, "auto");
    assert.equal(inputs.gate, undefined);
  });

  it("reads the plan digests by line, and defaults plan-summary to comment and plan-detail to auto", () => {
    const off = readInputs(env({}));
    assert.deepEqual([off.plan, off.planSummary, off.planDetail], [[], "comment", "auto"]);
    const on = readInputs(env({ INPUT_PLAN: "plans/*.json\n\n  envs/prod/plan.digest.json \n", INPUT_PLAN_SUMMARY: "off", INPUT_PLAN_DETAIL: "counts" }));
    assert.deepEqual([on.plan, on.planSummary, on.planDetail], [["plans/*.json", "envs/prod/plan.digest.json"], "off", "counts"]);
    assert.deepEqual(readInputs(env({ INPUT_PLAN: "  \n " })).plan, []);
    for (const mode of ["auto", "full", "counts"] as const) assert.equal(readInputs(env({ INPUT_PLAN_DETAIL: mode })).planDetail, mode);
    assert.throws(() => readInputs(env({ INPUT_PLAN_SUMMARY: "body" })), /input plan-summary must be "comment", "off"/);
    assert.throws(() => readInputs(env({ INPUT_PLAN_DETAIL: "summary" })), /input plan-detail must be "auto", "full", "counts"/);
  });

  it("takes on-missing-base as warn, fail or treat-all-as-new, and refuses anything else", () => {
    for (const mode of ["warn", "fail", "treat-all-as-new"] as const) assert.equal(readInputs(env({ INPUT_ON_MISSING_BASE: mode })).onMissingBase, mode);
    assert.throws(() => readInputs(env({ INPUT_ON_MISSING_BASE: "ignore" })), /input on-missing-base must be "warn", "fail", "treat-all-as-new"/);
  });

  it("takes on-inconclusive as fail (the default) or warn, and refuses anything else", () => {
    assert.equal(readInputs(env({})).onInconclusive, "fail");
    for (const mode of ["fail", "warn"] as const) assert.equal(readInputs(env({ INPUT_ON_INCONCLUSIVE: mode })).onInconclusive, mode);
    assert.throws(() => readInputs(env({ INPUT_ON_INCONCLUSIVE: "pass" })), /input on-inconclusive must be "fail", "warn"/);
  });

  it("takes document-artifact as auto, full or redacted, and refuses anything else", () => {
    for (const mode of ["auto", "full", "redacted"] as const) assert.equal(readInputs(env({ INPUT_DOCUMENT_ARTIFACT: mode })).documentArtifact, mode);
    assert.throws(() => readInputs(env({ INPUT_DOCUMENT_ARTIFACT: "none" })), /input document-artifact must be "auto", "full", "redacted"/);
  });

  it("takes the findings gate as exactly pass, fail or inconclusive, and empty as none", () => {
    for (const gate of ["pass", "fail", "inconclusive"] as const) assert.equal(readInputs(env({ INPUT_GATE: gate })).gate, gate);
    assert.equal(readInputs(env({ INPUT_GATE: "" })).gate, undefined);
    assert.equal(readInputs(env({ INPUT_GATE: "  " })).gate, undefined);
    for (const bad of ["PASS", "passed", "true", "skipped", "fail\npass"]) {
      assert.throws(() => readInputs(env({ INPUT_GATE: bad })), /input gate must be "pass", "fail", "inconclusive"/);
    }
  });

  it("takes a base path, and refuses values it does not know", () => {
    assert.deepEqual(readInputs(env({ INPUT_BASE: "base.blast.json" })).base, { from: "file", path: "base.blast.json" });
    assert.deepEqual(readInputs(env({ INPUT_BASE: "none" })).base, { from: "none" });
    assert.throws(() => readInputs(env({ INPUT_COMMENT: "yes" })), /input comment must be/);
    assert.throws(() => readInputs(env({ INPUT_FAIL_ON: "new-medium" })), /input fail-on must be/);
    assert.throws(() => readInputs(env({ INPUT_PUBLISH_MAP: "maybe" })), /input publish-map must be/);
    assert.throws(() => readInputs({ INPUT_ARCHITECTURE: "arch.json" }), /input sarif is required/);
  });
});
