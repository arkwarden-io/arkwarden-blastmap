// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { redactPlan } from "@arkwarden/core/planRedact";
import type { BlastDocument } from "@arkwarden/blastmap-engine/format";
import { importSarif } from "@arkwarden/blastmap-engine/import";
import { digestPlan } from "@arkwarden/blastmap-engine/plan-digest";
import { renderPlanSummary } from "@arkwarden/blastmap-engine/plan-summary";
import { parseDocument } from "@arkwarden/blastmap-engine/validate";

import { planFixture } from "./helpers.ts";

const full = (d: BlastDocument) => renderPlanSummary(d, { detail: "full" });
const orders = () => importSarif(planFixture("orders.arch.json"), [], { plans: [{ digest: digestPlan(redactPlan(planFixture("orders.plan.json"))), label: "envs/prod" }] });

/** A document of the fixture's architecture holding exactly `changes`. */
function withChanges(changes: Record<string, unknown>[], roots: Record<string, unknown>[] = [{ label: "r" }], labels: Record<string, string> = {}): BlastDocument {
  const components = planFixture("orders.arch.json").architecture.components.map(({ match: _m, ...c }: { id: string; label: string; match?: unknown }) => ({ ...c, label: labels[c.id] ?? c.label }));
  return parseDocument({
    schema: "blast.document/v2",
    architecture: { components, connections: planFixture("orders.arch.json").architecture.connections },
    findings: [],
    plan: { roots },
    changes: changes.map((c) => ({ root: "r", component: null, ...c })),
  });
}

describe("renderPlanSummary", () => {
  it("writes the full section: counts, assets, exposures, other changes, the map's gaps, drift, moves and the warning", () => {
    assert.equal(
      full(orders()),
      [
        "**What this plan changes**: 2 replaced, 3 updated, 3 created, 1 deleted.",
        "",
        "- **Replaces** Orders database (`aws_db_instance.orders`): `engine_version` cannot be updated in place. The old one is deleted before the new one is created, so expect downtime. Connected: API, Worker.",
        "- **Makes public** Log bucket (`aws_s3_bucket_public_access_block.logs`): `block_public_acls` is now `false`. Internet reaches it.",
        "- **Opens** Web tier (`aws_security_group.web`) to `0.0.0.0/0` on port 22. Internet reaches it. It leads to Log bucket, Orders database.",
        "- Replaces Worker (`aws_instance.worker`): it is tainted. The new one is created before the old one is deleted. Connected: Orders database.",
        "- Updates Log bucket (`aws_s3_bucket_public_access_block.logs`): `block_public_acls`.",
        "- Updates Web tier (`aws_security_group.web`): `ingress`.",
        "- Creates Web tier (`aws_security_group_rule.ssh`).",
        "- Updates API (`module.app.aws_lambda_function.export[0]`): 4 attributes.",
        '- Creates API (`module.app["eu"].aws_lambda_function.report["daily"]`).',
        "- **Not on the map:** `aws_iam_policy.ci` (create), `aws_sns_topic.old` (delete).",
        "- **Changed outside Terraform:** `aws_s3_bucket.assets` (changed: `acl`, `tags`).",
        "- **Moves, imports and reads:** 1 resource moved, 1 resource imported. They change no live infrastructure.",
        "",
        "> **Incomplete plan.** Terraform deferred 1 change to a later run and reported the plan as incomplete, so the changes here may not be all of them.",
        "",
      ].join("\n"),
    );
  });

  it("counts mode prints the headline, and the warning that makes it unsafe to read as complete, and nothing else", () => {
    assert.equal(
      renderPlanSummary(orders(), { detail: "counts" }),
      [
        "**What this plan changes**: 2 replaced, 3 updated, 3 created, 1 deleted.",
        "",
        "> **Incomplete plan.** Terraform deferred 1 change to a later run and reported the plan as incomplete, so the changes here may not be all of them.",
        "",
      ].join("\n"),
    );
    const complete = withChanges([{ address: "aws_x.y", action: "create" }]);
    assert.equal(renderPlanSummary(complete, { detail: "counts" }), "**What this plan changes**: 0 replaced, 0 updated, 1 created, 0 deleted.\n");
  });

  it("counts mode names no address, component or attribute", () => {
    const text = renderPlanSummary(orders(), { detail: "counts" });
    for (const word of ["aws_", "Orders", "engine_version", "0.0.0.0"]) assert.equal(text.includes(word), false, word);
  });

  it("is the same text for the same document, wherever it was built", () => {
    assert.equal(full(orders()), full(orders()));
    assert.equal(full(parseDocument(JSON.parse(JSON.stringify(orders())))), full(orders()));
  });

  it("says nothing for a document without a plan", () => {
    const { changes: _c, plan: _p, ...bare } = orders();
    assert.equal(full(bare), "");
    assert.equal(renderPlanSummary(bare, { detail: "counts" }), "");
  });

  it("says a plan with no changes changes nothing, with no list", () => {
    assert.equal(full(withChanges([])), "**What this plan changes**: 0 replaced, 0 updated, 0 created, 0 deleted.\n");
  });

  it("collapses other replacements past the limit, and updates and creations to one line per component", () => {
    const updates = Array.from({ length: 8 }, (_, i) => ({ address: `aws_x.u${i}`, action: "update", component: i % 2 ? "api" : "web", changed: ["a"] }));
    const creates = Array.from({ length: 3 }, (_, i) => ({ address: `aws_x.c${i}`, action: "create", component: "api" }));
    const text = full(withChanges([...updates, ...creates]));
    assert.equal(text.includes("aws_x.u0"), false, "individual lines are collapsed");
    assert.match(text, /^- Updates 4 and creates 3 on API\.$/m);
    assert.match(text, /^- Updates 4 on Web tier\.$/m);
    assert.match(text, /\*\*What this plan changes\*\*: 0 replaced, 8 updated, 3 created, 0 deleted\./);
    const few = full(withChanges(updates.slice(0, 3)));
    assert.match(few, /^- Updates Web tier \(`aws_x\.u0`\): `a`\.$/m);

    const replaced = Array.from({ length: 12 }, (_, i) => ({ address: `aws_x.r${String(i).padStart(2, "0")}`, action: "replace", component: "api" }));
    const lines = full(withChanges(replaced)).split("\n").filter((l) => l.startsWith("- "));
    assert.equal(lines.length, 11);
    assert.equal(lines.at(-1), "- And 2 more.");
  });

  it("names a long list of unmapped addresses up to a limit", () => {
    const off = Array.from({ length: 10 }, (_, i) => ({ address: `aws_x.n${i}`, action: "create" }));
    const text = full(withChanges(off));
    assert.match(text, /`aws_x\.n7` \(create\), and 2 more\.$/m);
    assert.equal(text.includes("aws_x.n8"), false);
  });

  it("marks a change that opens access when it is not on the map", () => {
    const open = { address: "aws_x.o", action: "update", values: [{ path: "publicly_accessible", before: false, after: true }] };
    assert.match(full(withChanges([open])), /`aws_x\.o` \(update, opens access\)/);
  });

  it("separates roots when there are several", () => {
    const text = full(
      withChanges(
        [
          { root: "envs/prod", address: "aws_db_instance.orders", action: "delete", component: "orders-db", affected: ["api"] },
          { root: "envs/dev", address: "aws_x.a", action: "create", component: "api" },
        ],
        [{ label: "envs/prod" }, { label: "envs/dev" }],
      ),
    );
    assert.match(text, /^- `envs\/prod`: \*\*Deletes\*\* Orders database \(`aws_db_instance\.orders`\)\. Connected: API\.$/m);
    assert.match(text, /^- `envs\/dev`: Creates API \(`aws_x\.a`\)\.$/m);
  });

  it("says when the digest cut a change's values, in both detail levels, and never claims nothing is exposed", () => {
    const d = withChanges([{ address: "aws_security_group.web", type: "aws_security_group", action: "create", component: "web", truncated: true }]);
    const text = full(d);
    assert.match(text, /> \*\*Plan detail cut\.\*\* .*aws_security_group\.web/);
    assert.match(text, /not a check that nothing new is exposed/);
    // Counts mode keeps the warning but names no address (a for_each key can be live data): only how many changes were cut.
    const counts = renderPlanSummary(d, { detail: "counts" });
    assert.match(counts, /> \*\*Plan detail cut\.\*\* The digest kept only part of the exposure values of 1 change\. A rule that is not listed here may open access/);
    assert.equal(counts.includes("aws_"), false);
    const many = withChanges(Array.from({ length: 12 }, (_, i) => ({ address: `aws_security_group.web["eu-secret-${i}"]`, type: "aws_security_group", action: "create", component: "web", truncated: true })));
    const manyCounts = renderPlanSummary(many, { detail: "counts" });
    assert.match(manyCounts, /values of 12 changes\./);
    assert.equal(/eu-secret|aws_security_group/.test(manyCounts), false);
    assert.match(full(many), /eu-secret-0.*, and 4 more/);
    assert.doesNotMatch(full(withChanges([{ address: "aws_security_group.web", type: "aws_security_group", action: "create", component: "web" }])), /Plan detail cut/);
  });

  it("warns for each way a plan can be incomplete", () => {
    const warn = (incomplete: string[], deferred?: unknown[]) => full(withChanges([], [{ label: "r", incomplete, ...(deferred ? { deferred } : {}) }])).split("\n").find((l) => l.startsWith(">"));
    assert.equal(warn(["errored"]), "> **Incomplete plan.** Terraform stopped with an error, so the changes here may not be all of them.");
    assert.equal(warn(["deferred"], [{ address: "a" }, { address: "b" }]), "> **Incomplete plan.** Terraform deferred 2 changes to a later run, so the changes here may not be all of them.");
    assert.equal(warn(["deferred"]), "> **Incomplete plan.** Terraform deferred some changes to a later run, so the changes here may not be all of them.");
  });

  it("explains a deletion by Terraform's reason, and leaves out one it does not know", () => {
    const del = (reason?: string) => full(withChanges([{ address: "aws_db_instance.orders", action: "delete", component: "orders-db", ...(reason ? { reason } : {}) }]));
    assert.match(del("delete_because_no_resource_config"), /\*\*Deletes\*\* Orders database \(`aws_db_instance\.orders`\): it is no longer in the configuration\./);
    assert.match(del("delete_because_something_new"), /\*\*Deletes\*\* Orders database \(`aws_db_instance\.orders`\)\./);
    assert.match(del(), /\*\*Deletes\*\* Orders database \(`aws_db_instance\.orders`\)\.$/m);
  });

  it("writes text from the document as inert markdown: no mention, link, html or code that escapes its span", () => {
    const text = full(
      withChanges([{ address: "aws_x.`evil`@team", action: "replace", component: "orders-db", affected: ["api"], reason: "replace_by_request" }], [{ label: "r" }], {
        "orders-db": "[click](http://evil.example) @everyone <img src=x> | cell",
        api: "line\nbreak **bold**",
      }),
    );
    assert.equal(text.includes("<img"), false);
    assert.equal(text.includes("@everyone"), false);
    assert.equal(text.includes("]("), false);
    assert.equal(text.includes("|"), false);
    assert.match(text, /\(`aws_x\.'evil'@team`\)/);
    assert.match(text, /Connected: line break \\\*\\\*bold\\\*\\\*\./);
  });
});

describe("renderPlanSummary: untrusted text", () => {
  it("strips bidirectional controls and zero-width characters from labels and addresses, and escapes a dollar sign", () => {
    const d = withChanges([{ address: "aws_x.a\u200B\u202Eb\u2066c\uFEFF", action: "create", component: "api" }], [{ label: "r" }], { api: "A\u202Epi\u200D $1 \u2069" });
    const text = full(d);
    assert.equal(/[\u200B-\u200D\uFEFF\u202A-\u202E\u2066-\u2069]/.test(text), false, text);
    assert.match(text, /Creates Api \\\$1 \(`aws_x\.abc`\)\./);
  });

  it("counts forgotten resources and data sources read beside moves and imports", () => {
    const text = full(withChanges([{ address: "aws_x.a", action: "forget" }, { address: "data.aws_y.b", action: "read" }, { address: "data.aws_y.c", action: "read" }]));
    assert.match(text, /\*\*Moves, imports and reads:\*\* 1 resource forgotten, 2 data sources read\./);
  });

  it("names a deposed object apart from the live changes", () => {
    const text = full(withChanges([{ address: "aws_x.a", action: "delete", deposed: true, component: "api" }]));
    assert.match(text, /0 replaced, 0 updated, 0 created, 0 deleted\./);
    assert.match(text, /1 deposed object\./);
  });
});
