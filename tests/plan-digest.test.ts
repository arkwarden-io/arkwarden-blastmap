// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { redactPlan } from "@arkwarden/core/planRedact";
import { DocumentError } from "@arkwarden/blastmap-engine/format";
import { digestPlan, PLAN_DIGEST_SCHEMA, parsePlanDigest } from "@arkwarden/blastmap-engine/plan-digest";

import { planFixture } from "./helpers.ts";

const plan = () => planFixture("orders.plan.json");
const digest = (p: unknown = plan()) => digestPlan(redactPlan(p));
const byAddress = (d: ReturnType<typeof digest>, address: string) => {
  const found = [...d.changes, ...d.drift].find((c) => c.address === address);
  assert.ok(found, address);
  return found;
};

/** A plan with one resource change, for the cases that need only that. */
const single = (change: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({
  format_version: "1.2",
  resource_changes: [{ address: "aws_x.y", type: "aws_x", change: { before_sensitive: {}, after_sensitive: {}, after_unknown: {}, ...change } }],
  ...extra,
});

describe("plan-digest: what survives", () => {
  it("keeps no secret the plan carries: sensitive values, variables, configuration constants, free-text attributes", () => {
    const text = JSON.stringify(digest());
    for (const canary of ["hunter2", "AKIA", "canary", "s3cr3t"]) assert.equal(text.includes(canary), false, canary);
  });

  it("keeps only the digest's own properties, and only allow-listed attributes as values", () => {
    const d = digest();
    assert.deepEqual(Object.keys(d).sort(), ["changes", "deferred", "drift", "incomplete", "schema", "terraform_version", "unchanged"]);
    const known = new Set(["address", "previous_address", "type", "action", "replace_order", "reason", "importing", "changed", "forces_replacement", "values"]);
    for (const c of [...d.changes, ...d.drift]) {
      for (const key of Object.keys(c)) assert.ok(known.has(key), key);
      for (const v of c.values ?? []) assert.match(v.path.replace(/\[\d+\]/g, ""), /(^|\.)(cidr_blocks|from_port|to_port|protocol|type|publicly_accessible|storage_encrypted|associate_public_ip_address|block_public_acls|acl)$/);
    }
    // `user_data` and `tags` change nowhere in `values`, though their names are in `changed`.
    assert.equal(JSON.stringify(d).includes("export KEY"), false);
  });

  it("drops a value Terraform marks sensitive even when its attribute is allow-listed", () => {
    const rule = byAddress(digest(), "aws_security_group_rule.ssh");
    assert.deepEqual(rule.values?.find((v) => v.path === "cidr_blocks"), { path: "cidr_blocks", before_hidden: false, after_hidden: true });
    assert.ok(rule.values?.some((v) => v.path === "from_port"));
  });

  it("drops a sensitive value by its mask even when the plan was redacted without a marker", () => {
    const p = single({
      actions: ["create"],
      before: null,
      after: { publicly_accessible: true, from_port: 22 },
      after_sensitive: { publicly_accessible: true },
    });
    const c = digestPlan({ ...p, arkwarden_redacted: true }).changes[0]!;
    assert.deepEqual(c.values, [
      { path: "from_port", before_hidden: false, after: 22 },
      { path: "publicly_accessible", before_hidden: false, after_hidden: true },
    ]);
  });

  it("drops any value that is still a redaction marker, and long or odd values", () => {
    const p = single({ actions: ["create"], before: null, after: { cidr_blocks: ["(sensitive value)"], acl: "x".repeat(300), ports: [{ a: 1 }], protocol: "tcp" } });
    const withheld = (path: string) => ({ path, before_hidden: false, after_hidden: true });
    assert.deepEqual(digestPlan({ ...p, arkwarden_redacted: true }).changes[0]!.values, [withheld("acl"), withheld("cidr_blocks"), withheld("ports"), { path: "protocol", before_hidden: false, after: "tcp" }]);
  });

  it("flags a value known only after apply and never guesses it", () => {
    const p = single({ actions: ["create"], before: null, after: { protocol: "tcp" }, after_unknown: { publicly_accessible: true, cidr_blocks: [true] } });
    const values = digest(p).changes[0]!.values!;
    assert.deepEqual(
      values.map((v) => [v.path, v.unknown, v.after]),
      [
        ["cidr_blocks", true, undefined],
        ["protocol", undefined, "tcp"],
        ["publicly_accessible", true, undefined],
      ],
    );
  });

  it("names the attributes that change, never their values, and lists unknown ones", () => {
    const c = byAddress(digest(), "module.app.aws_lambda_function.export[0]");
    assert.deepEqual(c.changed, ["environment", "last_modified", "memory_size", "timeout"]);
    assert.equal(c.values, undefined);
  });

  it("lists an update's exposure values only for what changes, with the rest of a changed network rule", () => {
    const web = byAddress(digest(), "aws_security_group.web");
    assert.deepEqual(
      web.values?.map((v) => v.path),
      ["ingress[0].cidr_blocks", "ingress[0].from_port", "ingress[0].protocol", "ingress[0].to_port"],
    );
    const db = byAddress(digest(), "aws_db_instance.orders");
    assert.equal(db.values?.length, 2); // a replace shows the whole setting
    const update = digest(single({ actions: ["update"], before: { publicly_accessible: false, storage_encrypted: true }, after: { publicly_accessible: true, storage_encrypted: true } }));
    assert.deepEqual(update.changes[0]!.values, [{ path: "publicly_accessible", before: false, after: true }]);
  });
});

describe("plan-digest: actions", () => {
  it("records a replace and which order it runs in", () => {
    const d = digest();
    assert.deepEqual([byAddress(d, "aws_db_instance.orders").action, byAddress(d, "aws_db_instance.orders").replace_order], ["replace", "delete-first"]);
    assert.deepEqual([byAddress(d, "aws_instance.worker").action, byAddress(d, "aws_instance.worker").replace_order], ["replace", "create-first"]);
    assert.equal(byAddress(d, "aws_security_group.web").replace_order, undefined);
  });

  it("keeps Terraform's reason, what forces a replacement, moves and imports; counts the rest as unchanged", () => {
    const d = digest();
    const db = byAddress(d, "aws_db_instance.orders");
    assert.equal(db.reason, "replace_because_cannot_update");
    assert.deepEqual(db.forces_replacement, ["engine_version"]);
    assert.equal(byAddress(d, "aws_sns_topic.old").reason, "delete_because_no_resource_config");
    assert.equal(byAddress(d, "aws_sqs_queue.jobs").previous_address, "aws_sqs_queue.old_jobs");
    assert.equal(byAddress(d, "aws_db_subnet_group.main").importing, true);
    assert.equal(d.unchanged, 1);
    assert.equal(
      d.changes.some((c) => c.address === "aws_s3_bucket.logs"),
      false,
    );
  });

  it("keeps read, forget and path-indexed replace paths, and drops an action_reason that is not Terraform's vocabulary", () => {
    const p = {
      format_version: "1.2",
      resource_changes: [
        { address: "data.aws_x.r", type: "aws_x", action_reason: "read_because_config_unknown", change: { actions: ["read"] } },
        { address: "aws_x.f", type: "aws_x", change: { actions: ["forget"] } },
        { address: "aws_x.g", type: "aws_x", action_reason: "Free text: secret=1", change: { actions: ["delete", "create"], replace_paths: [["settings", 0, "tier"]] } },
      ],
    };
    const d = digest(p);
    assert.deepEqual(d.changes.map((c) => c.action), ["forget", "replace", "read"]);
    assert.deepEqual(byAddress(d, "aws_x.g").forces_replacement, ["settings[0].tier"]);
    assert.equal(byAddress(d, "aws_x.g").reason, undefined);
    assert.equal(byAddress(d, "data.aws_x.r").reason, "read_because_config_unknown");
    assert.equal(byAddress(d, "aws_x.f").action, "forget");
  });

  it("keeps resource_drift as its own list", () => {
    const d = digest();
    assert.deepEqual(d.drift.map((c) => c.address), ["aws_s3_bucket.assets"]);
    assert.equal(d.changes.some((c) => c.address === "aws_s3_bucket.assets"), false);
    assert.deepEqual(byAddress(d, "aws_s3_bucket.assets").changed, ["acl", "tags"]);
  });

  it("flags an incomplete plan, with what was deferred", () => {
    const d = digest();
    assert.deepEqual(d.incomplete, ["not-complete", "deferred"]);
    assert.deepEqual(d.deferred, [{ address: "aws_instance.later", action: "create", reason: "resource_config_unknown" }]);
    assert.equal(digest({ ...single({ actions: ["no-op"] }) }).incomplete, undefined);
    assert.deepEqual(digest({ ...single({ actions: ["no-op"] }), errored: true, complete: false }).incomplete, ["not-complete", "errored"]);
  });

  it("is deterministic and sorted by address", () => {
    const shuffled = plan();
    shuffled.resource_changes.reverse();
    assert.deepEqual(digest(shuffled), digest());
    const addresses = digest().changes.map((c) => c.address);
    assert.deepEqual(addresses, [...addresses].sort());
  });

  it("writes what it reads back", () => {
    const d = digest({ ...plan() });
    assert.deepEqual(parsePlanDigest(JSON.parse(JSON.stringify(d))), d);
    assert.equal(d.schema, PLAN_DIGEST_SCHEMA);
    assert.throws(() => parsePlanDigest({ ...d, schema: "blast.plan-digest/v2" }), DocumentError);
  });
});

describe("plan-digest: fails closed", () => {
  const refuses = (input: unknown, what: RegExp) =>
    assert.throws(
      () => digestPlan(input),
      (error: unknown) => {
        assert.ok(error instanceof DocumentError);
        assert.match(error.message, what);
        assert.equal(error.message.includes("canary"), false);
        return true;
      },
    );

  it("refuses a plan that was not redacted", () => refuses(plan(), /not redacted/));
  it("refuses something that is not a plan", () => {
    refuses({ arkwarden_redacted: true }, /Not a Terraform plan/);
    refuses(null, /not redacted/);
    refuses([], /not redacted/);
  });
  it("refuses an action it does not know, naming where and not what", () => refuses(redactPlan(single({ actions: ["create", "forget", "canary"] })), /resource_changes\[0\]: an action this reader does not know/));
  it("refuses a malformed change, a malformed list and a malformed deferred change", () => {
    refuses(redactPlan({ format_version: "1", resource_changes: [{ address: "a" }] }), /resource_changes\[0\]/);
    refuses(redactPlan({ format_version: "1", resource_changes: {} }), /resource_changes: not a list/);
    refuses(redactPlan({ format_version: "1", resource_drift: "x" }), /resource_drift: not a list/);
    refuses(redactPlan({ format_version: "1", planned_values: {}, deferred_changes: [{ reason: "x" }] }), /deferred_changes\[0\]/);
    refuses(redactPlan({ format_version: "1", planned_values: {}, deferred_changes: {} }), /deferred_changes: not a list/);
  });
  it("refuses an address longer than a digest holds", () => {
    const p = redactPlan({ format_version: "1", resource_changes: [{ address: "a".repeat(2000), change: { actions: ["create"] } }] });
    assert.throws(() => digestPlan(p), DocumentError);
  });
  it("redactPlan itself refuses a document that is not an object", () => assert.throws(() => redactPlan("secret-canary")));
});

describe("plan-digest: values are matched by attribute path", () => {
  const typed = (type: string, change: Record<string, unknown>) => ({
    format_version: "1.2",
    arkwarden_redacted: true,
    resource_changes: [{ address: `${type}.y`, type, change: { before_sensitive: {}, after_sensitive: {}, after_unknown: {}, ...change } }],
  });
  const valuesOf = (p: ReturnType<typeof typed>) => digestPlan(p).changes[0]!.values ?? [];

  it("keeps no value from a user-keyed map whose key is an allow-listed name", () => {
    const traps = { port: "s3cr3t", cidr_blocks: "s3cr3t", access: "s3cr3t", acl: "s3cr3t", protocol: "s3cr3t", publicly_accessible: "s3cr3t" };
    const after = {
      tags: traps,
      tags_all: traps,
      labels: traps,
      annotations: traps,
      metadata: traps,
      data: traps,
      triggers: traps,
      parameters: traps,
      environment: [{ variables: traps }],
      app_settings: traps,
      site_settings: traps,
      settings: [{ app: traps }],
    };
    for (const type of ["aws_lambda_function", "azurerm_linux_function_app", "google_sql_database_instance", "aws_x"]) {
      const p = typed(type, { actions: ["create"], before: null, after });
      assert.equal(JSON.stringify(digestPlan(p)).includes("s3cr3t"), false, type);
      assert.deepEqual(valuesOf(p), [], type);
    }
  });

  it("keeps an allow-listed attribute at its listed path only, and still reads the real rules", () => {
    const sg = typed("aws_security_group", {
      actions: ["create"],
      before: null,
      after: { tags: { port: "s3cr3t" }, ingress: [{ cidr_blocks: ["0.0.0.0/0"], from_port: 22, to_port: 22, protocol: "tcp", description: "s3cr3t", self: true }] },
    });
    assert.deepEqual(
      valuesOf(sg).map((v) => v.path),
      ["ingress[0].cidr_blocks", "ingress[0].from_port", "ingress[0].protocol", "ingress[0].to_port"],
    );
    // a nested name no list names for the type is dropped, though the same name is kept at the top level
    const nested = typed("aws_db_instance", { actions: ["create"], before: null, after: { publicly_accessible: true, other: [{ publicly_accessible: "s3cr3t", port: "s3cr3t" }] } });
    assert.deepEqual(valuesOf(nested), [{ path: "publicly_accessible", before_hidden: false, after: true }]);
  });

  it("holds an update to the path it lists: a free-form key does not ride on a changed rule", () => {
    const p = typed("aws_security_group", {
      actions: ["update"],
      before: { tags: { cidr_blocks: "a" }, ingress: [{ cidr_blocks: ["10.0.0.0/8"], from_port: 80 }] },
      after: { tags: { cidr_blocks: "s3cr3t" }, ingress: [{ cidr_blocks: ["0.0.0.0/0"], from_port: 80 }] },
    });
    assert.equal(JSON.stringify(digestPlan(p)).includes("s3cr3t"), false);
    assert.deepEqual(
      valuesOf(p).map((v) => v.path),
      ["ingress[0].cidr_blocks", "ingress[0].from_port"],
    );
  });
});

describe("plan-digest: bounds", () => {
  const sg = (n: number, action: "create" | "update" = "create") => {
    const rule = (i: number, cidr: string) => ({ cidr_blocks: [cidr], from_port: i, to_port: i, protocol: "tcp" });
    const after = { ingress: Array.from({ length: n }, (_, i) => rule(i, "0.0.0.0/0")) };
    const before = action === "create" ? null : { ingress: Array.from({ length: n }, (_, i) => rule(i, "10.0.0.0/8")) };
    return { format_version: "1.2", arkwarden_redacted: true, resource_changes: [{ address: "aws_security_group.web", type: "aws_security_group", change: { actions: [action], before, after, after_unknown: {}, before_sensitive: {}, after_sensitive: {} } }] };
  };

  it("caps the values of a change at what the schema holds instead of failing the digest", () => {
    const d = digestPlan(sg(40));
    assert.equal(d.changes[0]!.values?.length, 100);
    assert.deepEqual(parsePlanDigest(JSON.parse(JSON.stringify(d))), d);
  });

  it("keeps what changed first when it cuts", () => {
    const p = sg(40, "update");
    const rules = p.resource_changes[0]!.change.after.ingress;
    for (const r of rules) r.cidr_blocks = ["172.16.0.0/12"];
    // 39 CIDRs change; their unchanged ports and protocols fill the rest, and are what a cut drops
    p.resource_changes[0]!.change.before!.ingress[39] = { ...rules[39]! };
    const change = digestPlan(p).changes[0]!;
    const values = change.values!;
    assert.equal(values.length, 100);
    assert.equal(change.truncated, true);
    assert.equal(values.filter((v) => JSON.stringify(v.before) !== JSON.stringify(v.after)).length, 39);
    assert.deepEqual(values.slice(0, 39).map((v) => v.path.endsWith(".cidr_blocks")), Array(39).fill(true));
  });

  it("keeps a rule that opens to anyone, whole, ahead of everything else, and says when it cut", () => {
    const rule = (i: number, cidr: string) => ({ cidr_blocks: [cidr], from_port: i, to_port: i, protocol: "tcp" });
    const ingress = [...Array.from({ length: 30 }, (_, i) => rule(i + 100, "10.0.0.0/8")), rule(22, "0.0.0.0/0")];
    const p = { format_version: "1.2", arkwarden_redacted: true, resource_changes: [{ address: "aws_security_group.web", type: "aws_security_group", change: { actions: ["create"], before: null, after: { ingress }, after_unknown: {}, before_sensitive: {}, after_sensitive: {} } }] };
    const change = digestPlan(p).changes[0]!;
    assert.equal(change.values?.length, 100);
    assert.equal(change.truncated, true);
    assert.deepEqual(change.values?.slice(0, 4).map((v) => v.path), ["ingress[30].cidr_blocks", "ingress[30].from_port", "ingress[30].protocol", "ingress[30].to_port"]);
    // a change that fits is not marked
    assert.equal(digestPlan(sg(10)).changes[0]!.truncated, undefined);
  });

  it("clips a long attribute name instead of failing the digest", () => {
    const long = "n".repeat(300);
    const p = { format_version: "1.2", arkwarden_redacted: true, resource_changes: [{ address: "a.b", type: "a", change: { actions: ["update"], before: { [long]: 1 }, after: { [long]: 2 }, after_unknown: {}, before_sensitive: {}, after_sensitive: {} } }] };
    assert.deepEqual(digestPlan(p).changes[0]!.changed, ["n".repeat(128)]);
  });
});

describe("plan-digest: reads only a plan", () => {
  it("refuses a state file, another major format version and a document with no plan in it", () => {
    const state = { format_version: "1.0", arkwarden_redacted: true, terraform_version: "1.9.0", values: { root_module: { resources: [] } } };
    assert.throws(() => digestPlan(state), (e: unknown) => e instanceof DocumentError && /no planned_values or resource_changes/.test(e.message));
    assert.throws(() => digestPlan({ ...state, format_version: "2.0", planned_values: {} }), (e: unknown) => e instanceof DocumentError && /major version 1/.test(e.message));
    assert.throws(() => digestPlan({ ...state, format_version: "0.2", planned_values: {} }), DocumentError);
  });

  it("reads a plan that changes nothing, which carries planned_values and no resource_changes", () => {
    const d = digestPlan({ format_version: "1.2", arkwarden_redacted: true, planned_values: { root_module: {} } });
    assert.deepEqual([d.changes, d.drift, d.unchanged], [[], [], 0]);
  });

  it("marks a deposed object, which shares the live address", () => {
    const change = { actions: ["delete"], before: { id: "x" }, after: null, after_unknown: {}, before_sensitive: {}, after_sensitive: {} };
    const d = digestPlan({ format_version: "1.2", arkwarden_redacted: true, resource_changes: [{ address: "aws_x.y", type: "aws_x", deposed: "0a1b2c3d", change }, { address: "aws_x.y", type: "aws_x", change: { ...change, actions: ["create"], before: null, after: {} } }] });
    assert.deepEqual(d.changes.map((c) => [c.action, c.deposed]), [["delete", true], ["create", undefined]]);
  });
});
