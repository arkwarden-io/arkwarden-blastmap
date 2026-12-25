// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { test } from "node:test";

import { redactPlan } from "@arkwarden/core/planRedact";
import { renderHtml } from "@arkwarden/blastmap-engine/html";
import { importSarif } from "@arkwarden/blastmap-engine/import";
import { digestPlan } from "@arkwarden/blastmap-engine/plan-digest";

import { actionWord, changeSections, componentMarks, planWarnings, tagText, valueText } from "../packages/viewer/src/changes.ts";
import { planFixture } from "./helpers.ts";

const digest = () => digestPlan(redactPlan(planFixture("orders.plan.json")));
const doc = () => importSarif(planFixture("orders.arch.json"), [], { plans: [{ digest: digest(), label: "envs/prod" }] });
const assets = new Set(["orders-db", "logs"]);

test("a changing component carries its worst action and count; connected and reached ones are affected", () => {
  const marks = componentMarks(doc().changes ?? []);
  assert.deepEqual(marks.get("orders-db"), { count: 1, affected: true, action: "replace" });
  assert.deepEqual(marks.get("web"), { count: 2, affected: false, action: "update" });
  assert.equal(marks.get("internet"), undefined);
  assert.equal(tagText("replace", 1), "-/+ REPLACE");
  assert.equal(tagText("update", 3), "~ UPDATE +2");
});

test("drift and deposed objects mark nothing, and are named for what they are", () => {
  const base = { root: "r", address: "a.b", action: "delete" as const, component: "web", affected: ["api"] };
  assert.equal(componentMarks([{ ...base, drift: true }, { ...base, deposed: true }]).size, 0);
  assert.equal(actionWord({ ...base, drift: true }), "deleted outside Terraform");
  assert.equal(actionWord({ ...base, deposed: true }), "deposed object");
});

test("the list puts what destroys an asset first, then openings, and hides no change", () => {
  const changes = doc().changes ?? [];
  const s = changeSections(changes, assets);
  assert.equal(changes[s.planned[0] as number]?.address, "aws_db_instance.orders");
  assert.ok(changes[s.planned[1] as number]?.reaches);
  assert.ok(s.unmapped.some((i) => changes[i]?.address === "aws_iam_policy.ci"));
  assert.deepEqual(s.drift.map((i) => changes[i]?.address), ["aws_s3_bucket.assets"]);
  assert.equal(s.planned.length + s.unmapped.length + s.drift.length + s.quiet.length, changes.length);
});

test("an incomplete plan and cut values are said, never passed over", () => {
  assert.match(planWarnings(doc())[0] ?? "", /^Incomplete plan: .*may not be all/);
  const cut = { root: "r", address: "a.b", action: "update" as const, truncated: true as const };
  assert.match(planWarnings({ changes: [cut], plan: { roots: [{ label: "r" }] } })[0] ?? "", /may open access/);
  assert.deepEqual(planWarnings({}), []);
});

test("a value unknown until apply is not guessed", () => {
  assert.equal(valueText({ path: "acl", before: "private", unknown: true }), "private → known after apply");
  assert.equal(valueText({ path: "cidr_blocks", before_hidden: false, after: ["0.0.0.0/0"] }), "not set → 0.0.0.0/0");
  assert.equal(valueText({ path: "publicly_accessible", before: false, after: false }), "false (unchanged)");
});

test("a withheld value is said to be hidden, an absent one not set, and an older document neither", () => {
  const plan = planFixture("orders.plan.json");
  plan.resource_drift = [];
  const long = `canary-${"x".repeat(300)}`;
  const masked = { publicly_accessible: true };
  plan.resource_changes = [
    {
      address: "aws_db_instance.orders",
      type: "aws_db_instance",
      change: {
        actions: ["update"],
        before: { publicly_accessible: "canary-secret", acl: long, port: 1 },
        after: { publicly_accessible: "canary-secret", acl: "private", port: 2, storage_encrypted: true },
        after_unknown: {},
        before_sensitive: masked,
        after_sensitive: masked,
      },
    },
  ];
  const digest = digestPlan(redactPlan(plan));
  assert.equal(JSON.stringify(digest).includes("canary"), false);
  const text = Object.fromEntries((digest.changes[0]?.values ?? []).map((v) => [v.path, valueText(v)]));
  const hidden = "hidden (sensitive or too long)";
  assert.equal(text.publicly_accessible, `${hidden} → ${hidden}`);
  assert.equal(text.acl, `${hidden} → private`);
  assert.equal(text.storage_encrypted, "not set → true");
  assert.equal(valueText({ path: "acl", after: "private" }), "not set or not shown → private");
  const changes = digest.changes.map((c) => ({ root: "r", ...c }));
  assert.match(planWarnings({ changes, plan: { roots: [{ label: "r" }] } })[0] ?? "", /^Plan detail cut or hidden on 1 change:/);
});

test("the map's page has the change list and its legend", () => {
  const html = renderHtml(doc());
  for (const id of ['id="g-plan"', 'id="changes"', 'class="plan-key"']) assert.ok(html.includes(id), id);
});
