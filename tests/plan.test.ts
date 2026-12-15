// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { redactPlan } from "@arkwarden/core/planRedact";
import { diffDocuments } from "@arkwarden/blastmap-engine/diff";
import { DocumentError, type PlanChange } from "@arkwarden/blastmap-engine/format";
import { importSarif } from "@arkwarden/blastmap-engine/import";
import { digestPlan } from "@arkwarden/blastmap-engine/plan-digest";
import { parseDocument, validate } from "@arkwarden/blastmap-engine/validate";

import { planFixture } from "./helpers.ts";

const arch = () => planFixture("orders.arch.json");
const digest = () => digestPlan(redactPlan(planFixture("orders.plan.json")));
const doc = (plans = [{ digest: digest(), label: "envs/prod" }]) => importSarif(arch(), [], { plans });
const change = (d: ReturnType<typeof doc>, address: string): PlanChange => {
  const found = d.changes?.find((c) => c.address === address && !c.drift);
  assert.ok(found, address);
  return found;
};

describe("import --plan: binding", () => {
  it("binds an address the way a finding binds: through match.resources, module paths and keys folded", () => {
    const d = doc();
    assert.equal(change(d, "aws_db_instance.orders").component, "orders-db");
    // the module call and the count index fold away, and `module.app` is a listed resource
    assert.equal(change(d, "module.app.aws_lambda_function.export[0]").component, "api");
    assert.equal(change(d, 'module.app["eu"].aws_lambda_function.report["daily"]').component, "api");
  });

  it("binds a resource of a module to the module's component when no component lists the resource itself", () => {
    const a = arch();
    a.architecture.components.find((c: { id: string }) => c.id === "api").match.resources = ["module.app"];
    const d = importSarif(a, [], { plans: [{ digest: digest(), label: "x" }] });
    assert.equal(change(d, "module.app.aws_lambda_function.export[0]").component, "api");
    assert.equal(change(d, "aws_iam_policy.ci").component, null);
  });

  it("prefers the innermost module call, and an exact address beats both", () => {
    const a = arch();
    const components = a.architecture.components;
    components.find((c: { id: string }) => c.id === "api").match.resources = ["module.app"];
    components.find((c: { id: string }) => c.id === "worker").match.resources = ["module.app.module.jobs"];
    components.find((c: { id: string }) => c.id === "logs").match.resources = ["aws_lambda_function.export"];
    const plan = planFixture("orders.plan.json");
    plan.resource_drift = [];
    plan.resource_changes = [
      ["module.app.module.jobs[0].aws_sqs_queue.q"],
      ['module.app["a.b"].aws_sqs_queue.q'],
      ["module.app.aws_lambda_function.export"],
    ].map(([address]) => ({ address, type: "t", change: { actions: ["create"], before: null, after: {}, after_unknown: {}, before_sensitive: false, after_sensitive: {} } }));
    const d = importSarif(a, [], { plans: [{ digest: digestPlan(redactPlan(plan)), label: "x" }] });
    assert.deepEqual(
      d.changes?.map((c) => [c.address, c.component]),
      [
        ["module.app.aws_lambda_function.export", "logs"],
        ["module.app.module.jobs[0].aws_sqs_queue.q", "worker"],
        ['module.app["a.b"].aws_sqs_queue.q', "api"],
      ],
    );
  });

  it("lists a change no component matches with a null component, and keeps drift apart", () => {
    const d = doc();
    assert.equal(change(d, "aws_iam_policy.ci").component, null);
    const drift = d.changes?.filter((c) => c.drift);
    assert.deepEqual(drift?.map((c) => c.address), ["aws_s3_bucket.assets"]);
    assert.equal(drift?.[0]?.affected, undefined);
  });

  it("labels each root and keeps its plan metadata", () => {
    const d = doc();
    assert.deepEqual(d.plan, {
      roots: [
        {
          label: "envs/prod",
          terraform_version: "1.14.2",
          incomplete: ["not-complete", "deferred"],
          deferred: [{ address: "aws_instance.later", action: "create", reason: "resource_config_unknown" }],
          unchanged: 1,
        },
      ],
    });
    assert.ok(d.changes?.every((c) => c.root === "envs/prod"));
  });

  it("imports several roots, one label each, and refuses two plans with one label", () => {
    const d = doc([
      { digest: digest(), label: "envs/prod" },
      { digest: digest(), label: "envs/dev" },
    ]);
    assert.deepEqual(d.plan?.roots.map((r) => r.label), ["envs/prod", "envs/dev"]);
    assert.equal(d.changes?.filter((c) => c.root === "envs/dev" && !c.drift).length, d.changes?.filter((c) => c.root === "envs/prod" && !c.drift).length);
    assert.throws(() => doc([{ digest: digest(), label: "a" }, { digest: digest(), label: "a" }]), DocumentError);
  });

  it("refuses a digest that is not one", () => {
    assert.throws(() => doc([{ digest: { schema: "nope" } as never, label: "a" }]), /Invalid plan digest/);
  });

  it("adds nothing without a plan", () => {
    const d = importSarif(arch(), []);
    assert.equal("changes" in d, false);
    assert.equal("plan" in d, false);
  });
});

describe("import --plan: what a change affects", () => {
  it("a replaced or deleted component affects the components connected to it, one hop either way", () => {
    const d = doc();
    assert.deepEqual(change(d, "aws_db_instance.orders").affected, ["api", "worker"]);
    assert.deepEqual(change(d, "aws_instance.worker").affected, ["orders-db"]);
  });

  it("a delete affects its neighbours too, and an update or create affects none", () => {
    const plan = planFixture("orders.plan.json");
    plan.resource_changes = [{ address: "aws_lambda_function.export", type: "t", change: { actions: ["delete"], before: {}, after: null, after_unknown: {}, before_sensitive: {}, after_sensitive: false } }];
    const gone = importSarif(arch(), [], { plans: [{ digest: digestPlan(redactPlan(plan)), label: "x" }] });
    assert.deepEqual(gone.changes?.[0]?.affected, ["logs", "orders-db", "web"]);
    const d = doc();
    assert.equal(change(d, "aws_security_group.web").affected, undefined);
    assert.equal(change(d, "module.app.aws_lambda_function.export[0]").affected, undefined);
  });

  it("a change that opens access is an exposure: the entry reaches the component and the assets beyond it", () => {
    const d = doc();
    assert.deepEqual(change(d, "aws_security_group.web").reaches, { entry: "internet", assets: ["logs", "orders-db"] });
    // an asset made public is reached directly
    assert.deepEqual(change(d, "aws_s3_bucket_public_access_block.logs").reaches, { entry: "internet", assets: ["logs"] });
  });

  it("a rule that does not open access, or whose value is sensitive, is no exposure", () => {
    const d = doc();
    assert.equal(change(d, "aws_security_group_rule.ssh").reaches, undefined); // its cidr_blocks is sensitive: dropped
    assert.equal(change(d, "aws_db_instance.orders").reaches, undefined);
  });

  const open = (type: string, before: unknown, after: unknown) => {
    const plan = { format_version: "1", resource_changes: [{ address: "aws_security_group.web", type, change: { actions: before === null ? ["create"] : ["update"], before, after, after_unknown: {}, before_sensitive: {}, after_sensitive: {} } }] };
    return importSarif(arch(), [], { plans: [{ digest: digestPlan(redactPlan(plan)), label: "x" }] }).changes?.[0];
  };

  it("counts only new, inbound, allowing openings", () => {
    const rule = (cidr: string[], extra = {}) => ({ ingress: [{ cidr_blocks: cidr, from_port: 80, to_port: 80, protocol: "tcp", ...extra }] });
    assert.ok(open("aws_security_group", rule(["10.0.0.0/8"]), rule(["0.0.0.0/0"]))?.reaches);
    assert.equal(open("aws_security_group", rule(["0.0.0.0/0"]), rule(["0.0.0.0/0"]))?.reaches, undefined); // already open
    assert.equal(open("aws_security_group", { egress: [] }, { egress: [{ cidr_blocks: ["0.0.0.0/0"], from_port: 0, to_port: 0, protocol: "-1" }] })?.reaches, undefined);
    assert.equal(open("aws_vpc_security_group_egress_rule", null, { cidr_ipv4: "0.0.0.0/0", ip_protocol: "-1" })?.reaches, undefined);
    assert.ok(open("aws_vpc_security_group_ingress_rule", null, { cidr_ipv4: "0.0.0.0/0", ip_protocol: "tcp", from_port: 443, to_port: 443 })?.reaches);
    assert.equal(open("azurerm_network_security_rule", null, { source_address_prefix: "*", access: "Deny", direction: "Inbound" })?.reaches, undefined);
    assert.ok(open("azurerm_network_security_rule", null, { source_address_prefix: "*", access: "Allow", direction: "Inbound", destination_port_range: "22" })?.reaches);
    assert.equal(open("azurerm_network_security_rule", null, { source_address_prefix: "*", access: "Allow", direction: "Outbound" })?.reaches, undefined);
    assert.ok(open("aws_db_instance", { publicly_accessible: false }, { publicly_accessible: true })?.reaches);
    assert.equal(open("aws_db_instance", { publicly_accessible: true }, { publicly_accessible: true })?.reaches, undefined);
    assert.ok(open("aws_s3_bucket_acl", { acl: "private" }, { acl: "public-read" })?.reaches);
    assert.equal(open("aws_db_instance", { publicly_accessible: true }, { publicly_accessible: false })?.reaches, undefined); // closing
  });

  it("an entry is not an exposure, and a graph without an entry has none", () => {
    const a = arch();
    a.architecture.components.find((c: { id: string }) => c.id === "internet").entry = false;
    const d = importSarif(a, [], { plans: [{ digest: digest(), label: "x" }] });
    assert.equal(d.changes?.some((c) => c.reaches), false);
  });
});

describe("the document with a plan", () => {
  it("is blast.document/v2 and reads back, and a reader that does not know changes[] still accepts it", () => {
    const d = doc();
    assert.equal(d.schema, "blast.document/v2");
    assert.deepEqual(validate(JSON.parse(JSON.stringify(d))), []);
    const { changes: _c, plan: _p, ...older } = JSON.parse(JSON.stringify(d));
    assert.deepEqual(validate(older), []);
  });

  it("refuses a change that names an unknown component, root or id", () => {
    const d = JSON.parse(JSON.stringify(doc()));
    d.changes[0].component = "nowhere";
    d.changes[1].affected = ["ghost"];
    d.changes[2].root = "elsewhere";
    d.changes[3].reaches = { entry: "internet", assets: ["lost"] };
    const problems = validate(d);
    assert.equal(problems.length, 4, problems.join("\n"));
    assert.throws(() => parseDocument(d), DocumentError);
  });

  it("refuses two plan roots with one label", () => {
    const d = JSON.parse(JSON.stringify(doc()));
    d.plan.roots.push({ ...d.plan.roots[0] });
    assert.match(validate(d).join("\n"), /duplicate label/);
  });

  it("is carried through a comparison", () => {
    const head = doc();
    const cmp = diffDocuments(importSarif(arch(), []), head);
    assert.deepEqual(cmp.changes, head.changes);
    assert.deepEqual(cmp.plan, head.plan);
  });

  it("is deterministic", () => assert.equal(JSON.stringify(doc()), JSON.stringify(doc())));
});

describe("import --plan: openings", () => {
  const run = (type: string, before: unknown, after: unknown) => {
    const plan = { format_version: "1", resource_changes: [{ address: "aws_security_group.web", type, change: { actions: before === null ? ["create"] : ["update"], before, after, after_unknown: {}, before_sensitive: {}, after_sensitive: {} } }] };
    return importSarif(arch(), [], { plans: [{ digest: digestPlan(redactPlan(plan)), label: "x" }] }).changes?.[0];
  };
  const rule = (cidr: string, from: number) => ({ cidr_blocks: [cidr], from_port: from, to_port: from, protocol: "tcp" });

  it("compares a CIDR with every rule the set had before, not the rule at the same index", () => {
    // the open rule moved from index 0 to 1: nothing new is open
    assert.equal(run("aws_security_group", { ingress: [rule("0.0.0.0/0", 22), rule("10.0.0.0/8", 80)] }, { ingress: [rule("10.0.0.0/8", 80), rule("0.0.0.0/0", 22)] })?.reaches, undefined);
    // an index that held a private rule now holds an open one that no rule had before
    assert.ok(run("aws_security_group", { ingress: [rule("10.0.0.0/8", 80), rule("10.1.0.0/16", 81)] }, { ingress: [rule("10.0.0.0/8", 80), rule("0.0.0.0/0", 81)] })?.reaches);
  });

  it("judges a rule by its whole tuple: a CIDR open on one port is new on another, and on a wider range", () => {
    const sg = (cidr: string, from: number, to: number, protocol = "tcp") => ({ cidr_blocks: [cidr], from_port: from, to_port: to, protocol });
    const open443 = sg("0.0.0.0/0", 443, 443);
    // 0.0.0.0/0 was open on 443; opening it on 22 as well is a new opening
    const added = run("aws_security_group", { ingress: [open443] }, { ingress: [open443, sg("0.0.0.0/0", 22, 22)] });
    assert.ok(added?.reaches);
    // the same two rules in the other order open nothing new
    assert.equal(run("aws_security_group", { ingress: [open443, sg("0.0.0.0/0", 22, 22)] }, { ingress: [sg("0.0.0.0/0", 22, 22), open443] })?.reaches, undefined);
    // 443 widened to every port is a wider opening
    assert.ok(run("aws_security_group", { ingress: [open443] }, { ingress: [sg("0.0.0.0/0", 0, 65535)] })?.reaches);
    // narrowing, or moving inside what was open, is not
    assert.equal(run("aws_security_group", { ingress: [sg("0.0.0.0/0", 0, 65535)] }, { ingress: [open443] })?.reaches, undefined);
    // all protocols covers tcp; tcp does not cover all protocols
    assert.equal(run("aws_security_group", { ingress: [sg("0.0.0.0/0", 0, 0, "-1")] }, { ingress: [open443] })?.reaches, undefined);
    assert.ok(run("aws_security_group", { ingress: [open443] }, { ingress: [sg("0.0.0.0/0", 0, 0, "-1")] })?.reaches);
    // a rule that was outbound does not count as having been open inbound
    assert.ok(run("aws_security_group", { egress: [open443] }, { ingress: [open443] })?.reaches);
  });

  it("judges an NSG rule and a google firewall by their ports too", () => {
    const nsg = (port: string, access = "Allow") => ({ source_address_prefix: "*", access, direction: "Inbound", protocol: "Tcp", destination_port_range: port });
    assert.ok(run("azurerm_network_security_rule", nsg("443"), nsg("22"))?.reaches);
    assert.equal(run("azurerm_network_security_rule", nsg("*"), nsg("22"))?.reaches, undefined);
    assert.ok(run("azurerm_network_security_rule", nsg("22", "Deny"), nsg("22"))?.reaches);
    const fw = (port: string) => ({ source_ranges: ["0.0.0.0/0"], direction: "INGRESS", allow: [{ protocol: "tcp", ports: [port] }] });
    assert.ok(run("google_compute_firewall", fw("443"), fw("22"))?.reaches);
    assert.equal(run("google_compute_firewall", fw("0-65535"), fw("22"))?.reaches, undefined);
  });

  it("an SG with 30 private ingress blocks and one open to the world still reports the opening", () => {
    const blk = (i: number, cidr: string, port: number) => ({ cidr_blocks: [cidr], from_port: port, to_port: port, protocol: "tcp", description: String(i) });
    const after = { ingress: [...Array.from({ length: 30 }, (_, i) => blk(i, "10.0.0.0/8", 1000 + i)), blk(30, "0.0.0.0/0", 22)] };
    const plan = { format_version: "1", resource_changes: [{ address: "aws_security_group.web", type: "aws_security_group", change: { actions: ["create"], before: null, after, after_unknown: {}, before_sensitive: {}, after_sensitive: {} } }] };
    const d = importSarif(arch(), [], { plans: [{ digest: digestPlan(redactPlan(plan)), label: "x" }] });
    const c = d.changes?.[0];
    assert.equal(c?.truncated, true);
    assert.ok(c?.reaches);
  });

  it("does not count a google_compute_firewall that denies", () => {
    const fw = (block: string) => ({ source_ranges: ["0.0.0.0/0"], direction: "INGRESS", [block]: [{ protocol: "tcp", ports: ["22"] }] });
    assert.equal(run("google_compute_firewall", { source_ranges: ["10.0.0.0/8"], direction: "INGRESS", deny: [{ protocol: "tcp", ports: ["22"] }] }, fw("deny"))?.reaches, undefined);
    assert.equal(run("google_compute_firewall", null, fw("deny"))?.reaches, undefined);
    assert.ok(run("google_compute_firewall", null, fw("allow"))?.reaches);
    assert.equal(run("google_compute_firewall", null, { ...fw("allow"), direction: "EGRESS" })?.reaches, undefined);
  });

  it("counts public_network_access turned to Enabled", () => {
    assert.ok(run("azurerm_storage_account", { public_network_access: "Disabled" }, { public_network_access: "Enabled" })?.reaches);
    assert.equal(run("azurerm_storage_account", { public_network_access: "Enabled" }, { public_network_access: "Enabled" })?.reaches, undefined);
    assert.equal(run("azurerm_storage_account", { public_network_access: "Enabled" }, { public_network_access: "Disabled" })?.reaches, undefined);
  });

  it("leaves a deposed object out of the affected and exposure computation", () => {
    const entry = (extra: Record<string, unknown>) => ({ address: "aws_db_instance.orders", type: "aws_db_instance", ...extra, change: { actions: ["delete"], before: { engine_version: "15" }, after: null, after_unknown: {}, before_sensitive: {}, after_sensitive: {} } });
    const plan = (...entries: unknown[]) => ({ format_version: "1", resource_changes: entries });
    const go = (p: unknown) => importSarif(arch(), [], { plans: [{ digest: digestPlan(redactPlan(p)), label: "x" }] }).changes ?? [];
    const [stale] = go(plan(entry({ deposed: "0a1b2c3d" })));
    assert.equal(stale?.deposed, true);
    assert.equal(stale?.component, "orders-db");
    assert.equal(stale?.affected, undefined);
    // the live delete of the same address still marks its neighbours
    assert.deepEqual(go(plan(entry({})))[0]?.affected, ["api", "worker"]);
  });
});
