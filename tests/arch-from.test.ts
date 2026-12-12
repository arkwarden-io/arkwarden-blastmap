// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";

import { architectureFrom } from "@arkwarden/blastmap-engine/arch-from";
import { terraformBlocks } from "@arkwarden/blastmap-engine/bind";
import { DocumentError } from "@arkwarden/blastmap-engine/format";
import { importSarif } from "@arkwarden/blastmap-engine/import";

import { exampleRoot, readerFor, readExample } from "./helpers.ts";

const fixture = (name: string) => JSON.parse(readFileSync(new URL(`fixtures/${name}`, import.meta.url), "utf8"));
/** The addresses the example's Terraform declares, as the CLI reads them under --source. */
const exampleAddresses = terraformBlocks(readFileSync(join(exampleRoot, "terraform/main.tf"), "utf8")).map((b) => b.address);
const byId = (file: ReturnType<typeof architectureFrom>["file"]) => new Map(file.architecture.components.map((c) => [c.id, c]));

describe("arch-from over a Diagram model", () => {
  // `arkwarden-diagram parse examples/checkout-platform/terraform`, run against arkwarden-diagram main.
  const real = fixture("checkout-platform.diagram.json");

  it("tones, entries, assets and match.resources from the real parse of the example", () => {
    const { file, notes } = architectureFrom(real, { source: "checkout-platform", addresses: exampleAddresses });
    const c = byId(file);
    assert.equal(file.schema, "blast.architecture/v2");
    assert.equal(file.source, "checkout-platform");
    assert.deepEqual(
      [...c.values()].map((x) => [x.id, x.type, x.entry ?? false, x.asset ?? false]),
      [
        ["any-resource", "external", false, false],
        ["entra-id-worker", "security", false, false],
        ["external-alb", "external", false, false],
        ["internet", "external", true, false],
        ["load-balancer-public", "cloud", false, false],
        ["object-storage-invoices", "database", false, true],
        ["postgres-orders", "database", false, true],
        ["principal-aws-service", "external", false, false],
        ["queue-jobs", "messagebus", false, false],
      ],
    );
    assert.deepEqual(c.get("object-storage-invoices")?.match?.resources, [
      "aws_s3_bucket.invoices",
      "aws_s3_bucket_acl.invoices",
      "aws_s3_bucket_public_access_block.invoices",
    ]);
    assert.equal(c.get("object-storage-invoices")?.sublabel, "aws_s3_bucket.invoices");
    assert.deepEqual(c.get("entra-id-worker")?.match?.resources, ["aws_iam_role.worker", "aws_iam_role_policy.worker"]);
    assert.deepEqual(c.get("external-alb")?.match?.resources, ["aws_security_group.alb"]);
    assert.deepEqual(file.severity, []);
    assert.deepEqual(file.accept, []);
    assert.deepEqual(notes, ["no component took aws_lb_listener.http: add each to a component's match.resources by hand"]);
    assert.deepEqual(file.architecture.connections.find((e) => e.from === "principal-aws-service"), { from: "principal-aws-service", to: "entra-id-worker", label: "runs as" });
  });

  it("the generated file imports the example's SARIF, binding config findings by resource", () => {
    const { file } = architectureFrom(real, { source: "checkout-platform", addresses: exampleAddresses });
    const sarif = ["semgrep", "trivy", "checkov"].map((t) => readExample(`checkout-platform/sarif/${t}.sarif`));
    const doc = importSarif(file, sarif, { readSource: readerFor(exampleRoot) });
    const onBucket = doc.findings.filter((f) => f.component === "object-storage-invoices");
    assert.ok(onBucket.length > 0);
    assert.ok(onBucket.every((f) => f.resource?.startsWith("aws_s3_bucket")));
    assert.ok(doc.findings.some((f) => f.component === "postgres-orders"));
  });

  it("maps each kind, falls back to the category, and words access types", () => {
    const addresses = ["aws_lb.web", "aws_rds_cluster.reports", "module.vpc", "aws_db_instance.orders", "aws_kms_key.app"];
    const { file, notes } = architectureFrom(fixture("small.diagram.json"), { addresses });
    const c = byId(file);
    assert.equal(c.get("static-site-docs")?.type, "frontend");
    assert.equal(c.get("functions-worker")?.type, "backend");
    assert.equal(c.get("queue")?.type, "messagebus");
    assert.deepEqual([c.get("key-vault-app")?.type, c.get("key-vault-app")?.asset], ["security", true]);
    assert.deepEqual([c.get("search-catalog")?.type, c.get("search-catalog")?.asset], ["database", true]);
    assert.deepEqual(c.get("external-reports")?.match?.resources, ["aws_rds_cluster.reports"]);
    assert.deepEqual(c.get("external-vpc")?.match?.resources, ["module.vpc"]);
    assert.deepEqual(c.get("postgres-orders")?.match?.resources, ["aws_db_instance.orders"]);
    // aws_lb.web could be load-balancer-web or app-service-web; aws_kms_key.app the vault or the identity.
    assert.equal(c.get("load-balancer-web")?.match, undefined);
    assert.deepEqual(notes, ["more than one component could take aws_kms_key.app, aws_lb.web: add each to a component's match.resources by hand"]);
    const labels = Object.fromEntries(file.architecture.connections.map((e) => [`${e.from}>${e.to}`, e.label]));
    assert.equal(labels["entra-id-app>key-vault-app"], "read, conditional");
    assert.equal(labels["entra-id-app>postgres-orders"], "write");
    assert.equal(labels["app-service-web>app-service-web"], undefined, "a loop is dropped");
    assert.equal(file.architecture.connections.length, 9);
  });

  it("lays out left to right by the longest path, with unconnected nodes in a grid below", () => {
    const { file } = architectureFrom(fixture("small.diagram.json"));
    const c = byId(file);
    const x = (id: string) => c.get(id)?.pos[0] ?? -1;
    assert.equal(x("internet"), 40);
    assert.ok(x("internet") < x("load-balancer-web") && x("load-balancer-web") < x("app-service-web"));
    assert.ok(x("app-service-web") < x("queue") && x("queue") < x("functions-worker"), "the cycle back to the app is broken");
    const linkedBottom = Math.max(...[...c.values()].filter((v) => v.id !== "static-site-docs" && !v.id.startsWith("external-") && v.id !== "search-catalog").map((v) => v.pos[1]));
    assert.ok((c.get("static-site-docs")?.pos[1] ?? 0) > linkedBottom);
    const seen = new Set(file.architecture.components.map((v) => v.pos.join(",")));
    assert.equal(seen.size, file.architecture.components.length, "no two cards share a place");
  });

  it("keeps the model's positions when every node has one, and lays out all when only some do", () => {
    const model = fixture("small.diagram.json");
    model.nodes.forEach((n: { position?: object }, i: number) => {
      n.position = { x: i * 300.4, y: -i * 10 };
    });
    assert.deepEqual(byId(architectureFrom(model).file).get("load-balancer-web")?.pos, [300, -10]);
    delete model.nodes[0].position;
    const { notes } = architectureFrom(model);
    assert.deepEqual(notes, ["12 of 13 nodes had a position: all were laid out afresh"]);
  });

  it("is deterministic: the same model in any order gives the same bytes", () => {
    const model = fixture("small.diagram.json");
    const addresses = ["aws_lb.web", "aws_db_instance.orders", "module.vpc"];
    const once = JSON.stringify(architectureFrom(model, { addresses }));
    const shuffled = { ...model, nodes: [...model.nodes].toReversed(), edges: [...model.edges].toReversed() };
    assert.equal(JSON.stringify(architectureFrom(shuffled, { addresses: [...addresses].toReversed() })), once);
    assert.equal(JSON.stringify(architectureFrom(fixture("small.diagram.json"), { addresses })), once);
  });

  it("refuses a model that does not hold together, and an input it does not read", () => {
    const model = fixture("small.diagram.json");
    const cases: [unknown, RegExp][] = [
      [{ ...model, edges: [{ source: "internet", target: "nowhere" }] }, /edges\.0: unknown node "nowhere"/],
      [{ ...model, nodes: [...model.nodes, model.nodes[0]] }, /duplicate id "internet"/],
      [{ nodes: [{ id: "a" }], edges: [] }, /Invalid Diagram model/],
      [{ schema: "blast.document/v1" }, /Unsupported input/],
      [[], /Invalid Diagram model/],
    ];
    for (const [input, message] of cases) assert.throws(() => architectureFrom(input), (e: unknown) => e instanceof DocumentError && message.test(e.message));
  });
});

describe("arch-from over a Graph export", () => {
  it("one component per node, boundaries by account and region, addresses as the importer reads them", () => {
    const { file, notes } = architectureFrom(fixture("small.graph.json"));
    const c = byId(file);
    assert.deepEqual(c.get("module-network-aws-subnet-private-0")?.match?.resources, ["aws_subnet.private"]);
    assert.deepEqual(c.get("module-network")?.match?.resources, ["module.network"]);
    assert.deepEqual([c.get("aws-s3-bucket-logs")?.type, c.get("aws-s3-bucket-logs")?.asset], ["database", true]);
    assert.deepEqual([c.get("aws-secretsmanager-secret-db")?.type, c.get("aws-secretsmanager-secret-db")?.asset], ["security", true]);
    assert.equal(c.get("aws-sqs-queue-jobs")?.type, "messagebus");
    assert.deepEqual([c.get("public")?.type, c.get("public")?.entry], ["external", true]);
    assert.equal(c.get("role-app-role")?.type, "security");
    // aws_instance.app is in both accounts, so neither card takes it.
    assert.equal(c.get("aws-instance-app")?.match, undefined);
    assert.equal(c.get("aws-instance-app-2")?.match, undefined);
    assert.deepEqual(notes, ["more than one component has aws_instance.app: add each to a component's match.resources by hand"]);
    assert.deepEqual(
      file.architecture.boundaries.map((b) => [b.label, b.wraps.length]),
      [
        ["111111111111 eu-west-1", 6],
        ["222222222222 us-east-1", 2],
      ],
    );
    assert.deepEqual(file.architecture.connections.find((e) => e.from === "aws-instance-app" && e.to === "aws-s3-bucket-logs"), { from: "aws-instance-app", to: "aws-s3-bucket-logs", label: "can write" });
    // Each boundary's cards sit in a band of their own.
    const band = (label: string) => {
      const ys = file.architecture.boundaries.find((b) => b.label === label)?.wraps.map((id) => c.get(id)?.pos[1] ?? 0) ?? [];
      return [Math.min(...ys), Math.max(...ys)];
    };
    const [, firstBottom] = band("111111111111 eu-west-1");
    const [secondTop] = band("222222222222 us-east-1");
    assert.ok((firstBottom ?? 0) < (secondTop ?? 0));
  });

  it("leaves match.resources empty when the addresses are hashed, and refuses a dangling edge", () => {
    const graph = fixture("small.graph.json");
    const { file, notes } = architectureFrom({ ...graph, redaction: { ...graph.redaction, addresses: "hashed" } });
    assert.ok(file.architecture.components.every((x) => x.match === undefined));
    assert.deepEqual(notes, ["the export's addresses are hashed: match.resources is left empty"]);
    assert.throws(() => architectureFrom({ ...graph, edges: [{ from: 0, to: 99 }] }), /edges\.0: no node 99/);
  });

  it("is deterministic over the order of the export's nodes", () => {
    const graph = fixture("small.graph.json");
    const order = graph.nodes.map((_: unknown, i: number) => i).toReversed();
    const at = new Map(order.map((old: number, i: number) => [old, i]));
    const shuffled = { ...graph, nodes: order.map((i: number) => graph.nodes[i]), edges: [...graph.edges].toReversed().map((e: { from: number; to: number }) => ({ ...e, from: at.get(e.from), to: at.get(e.to) })) };
    assert.equal(JSON.stringify(architectureFrom(shuffled)), JSON.stringify(architectureFrom(graph)));
  });
});

describe("arch-from over hostile input", () => {
  it("a kind, category or access named like an Object.prototype member reads as unknown", () => {
    const { file } = architectureFrom({
      schema: "diagram.model/v1",
      nodes: [
        { id: "a", category: "toString", kind: "constructor", label: "A", flag: null },
        { id: "b", category: "__proto__", kind: "hasOwnProperty", label: "B", flag: null },
      ],
      edges: [{ id: "a->b", source: "a", target: "b", origin: "user", access: "constructor" }],
    });
    assert.deepEqual(
      file.architecture.components.map((c) => c.type),
      ["cloud", "cloud"],
    );
    assert.deepEqual(file.architecture.connections, [{ from: "a", to: "b", label: "constructor" }]);
  });

  it("lays out a long chain without overflowing the stack", () => {
    // Before, laying out a chain of 10,000 threw "Maximum call stack size exceeded". The layout now
    // completes, and the architecture file's own limits then refuse a result this large.
    const n = 30_000;
    const id = (i: number) => `n${String(i).padStart(5, "0")}`;
    const model = (count: number) => ({
      schema: "diagram.model/v1",
      nodes: Array.from({ length: count }, (_, i) => ({ id: id(i), category: "compute", kind: "functions", label: id(i), flag: null })),
      edges: Array.from({ length: count - 1 }, (_, i) => ({ id: `e${i}`, source: id(i), target: id(i + 1), origin: "user" })),
    });
    assert.throws(() => architectureFrom(model(n)), (e: unknown) => e instanceof DocumentError && /Too big/.test(e.message));
    const { file } = architectureFrom(model(5000));
    const x = new Map(file.architecture.components.map((c) => [c.id, c.pos[0]]));
    assert.ok((x.get(id(4999)) ?? 0) > (x.get(id(0)) ?? 0));
  });
});
