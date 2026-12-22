// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { test } from "node:test";

import { redactPlan } from "@arkwarden/core/planRedact";
import { importSarif } from "@arkwarden/blastmap-engine/import";
import { digestPlan } from "@arkwarden/blastmap-engine/plan-digest";

/**
 * BLM-17: a pull request that adds an open ingress, through the plan-summary path. The plans here
 * deliberately open a security group to 0.0.0.0/0: that is the case under test, not a pattern to copy.
 */

const CANARIES = ["CANARY-VAR-SECRET-9f3a", "CANARY-TAG-VALUE", "CANARY-SENS-BEFORE", "CANARY-SENS-AFTER", "CANARY-USERDATA-TOKEN", "CANARY-PROVIDER-KEY"];

const plan = (cidr: string, port: number) => ({
  format_version: "1.2",
  terraform_version: "1.17.3",
  variables: { db_password: { value: "CANARY-VAR-SECRET-9f3a" } },
  resource_changes: [
    {
      address: "aws_security_group.web",
      mode: "managed",
      type: "aws_security_group",
      name: "web",
      change: {
        actions: ["update"],
        before: { ingress: [{ cidr_blocks: ["10.0.0.0/8"], from_port: 443, to_port: 443, protocol: "tcp" }], tags: { owner: "CANARY-TAG-VALUE-1" } },
        after: { ingress: [{ cidr_blocks: [cidr], from_port: port, to_port: port, protocol: "tcp" }], tags: { owner: "CANARY-TAG-VALUE-2" } },
        after_unknown: {},
        before_sensitive: {},
        after_sensitive: {},
      },
    },
    {
      address: "aws_db_instance.orders",
      mode: "managed",
      type: "aws_db_instance",
      name: "orders",
      change: {
        actions: ["update"],
        before: { password: "CANARY-SENS-BEFORE", publicly_accessible: false, user_data: "TOKEN=CANARY-USERDATA-TOKEN" },
        after: { password: "CANARY-SENS-AFTER", publicly_accessible: false, user_data: "TOKEN=CANARY-USERDATA-TOKEN-2" },
        after_unknown: {},
        before_sensitive: { password: true },
        after_sensitive: { password: true },
      },
    },
  ],
  configuration: { provider_config: { aws: { name: "aws", expressions: { access_key: { constant_value: "CANARY-PROVIDER-KEY" } } } }, root_module: {} },
});

const arch = {
  schema: "blast.architecture/v2",
  title: "p",
  architecture: {
    components: [
      { id: "internet", label: "Internet", type: "external", entry: true, pos: [0, 0], size: [100, 50] },
      { id: "web", label: "Web", type: "frontend", pos: [200, 0], size: [100, 50], match: { resources: ["aws_security_group.web"] } },
      { id: "db", label: "DB", type: "database", asset: true, pos: [400, 0], size: [100, 50], match: { resources: ["aws_db_instance.orders"] } },
    ],
    boundaries: [],
    connections: [
      { from: "internet", to: "web" },
      { from: "web", to: "db" },
    ],
  },
};

const digest = (p: unknown) => digestPlan(redactPlan(p));
const reaches = (cidr: string, port: number) => {
  const doc = importSarif(arch, [], { plans: [{ digest: digest(plan(cidr, port)), label: "envs/prod" }] });
  return { doc, sg: doc.changes?.find((c) => c.address === "aws_security_group.web") };
};

test("BLM-17: a plan that opens tcp/22 to 0.0.0.0/0 is flagged with the entry and the assets it reaches", () => {
  const { sg } = reaches("0.0.0.0/0", 22);
  assert.deepEqual(sg?.reaches, { entry: "internet", assets: ["db"] });
  assert.ok(sg?.values?.some((v) => v.path === "ingress[0].cidr_blocks" && JSON.stringify(v.after) === '["0.0.0.0/0"]'));
});

test("BLM-17: the same change to a private range is not flagged", () => {
  assert.equal(reaches("10.1.0.0/16", 22).sg?.reaches ?? null, null);
});

test("BLM-17: the digest and the document are byte-identical across runs", () => {
  const a = JSON.stringify(digest(plan("0.0.0.0/0", 22)));
  const b = JSON.stringify(digest(plan("0.0.0.0/0", 22)));
  assert.equal(a, b);
  const one = JSON.stringify(reaches("0.0.0.0/0", 22).doc);
  assert.equal(one, JSON.stringify(reaches("0.0.0.0/0", 22).doc));
});

test("BLM-17: no variable, sensitive value, tag, free-text attribute or provider constant reaches the digest or the document", () => {
  const { doc } = reaches("0.0.0.0/0", 22);
  for (const text of [JSON.stringify(digest(plan("0.0.0.0/0", 22))), JSON.stringify(doc)]) {
    for (const canary of CANARIES) assert.ok(!text.includes(canary), canary);
  }
});
