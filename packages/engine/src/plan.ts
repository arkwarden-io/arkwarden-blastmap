// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Puts the changes of Terraform plan digests on an architecture.
 *
 * - **Binding.** A change binds the way a finding does: the architecture's
 *   `components[].match.resources` (the binder in bind.ts folds module paths and `count` or
 *   `for_each` keys to the configured address). A resource no component lists falls back to the
 *   module call it sits in (`module.app`), the innermost first.
 * - **Affected.** A deleted or replaced component takes the components connected to it, one hop
 *   either way, with it (spread.ts `connected`).
 * - **Exposure.** A change that opens access (a CIDR of `0.0.0.0/0`, a public flag turned on, a
 *   public-access block turned off) puts the component within reach of the entry, and the assets
 *   the entry then leads to, exactly as a config finding on an exposing rule spreads
 *   (spread.ts `exposure`).
 */

import { moduleCalls } from "./bind.ts";
import type { Deferred, PlanChange, PlanRoot, PlanValue } from "./format.ts";
import { DocumentError, type Plan } from "./format.ts";
import { ANYONE, parsePlanDigest } from "./plan-digest.ts";
import { connected, exposure, type Graph } from "./spread.ts";

export type PlanInput = {
  /** A plan digest, as written by `digestPlan`. */
  digest: unknown;
  /** The Terraform root's label, in place of the digest's own `root`. */
  label: string;
};

/** What binds an address to a component. */
export type AddressBinder = (address: string) => string | undefined;

const CIDR_ATTRIBUTES = new Set(["cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6", "source_ranges", "source_address_prefix", "source_address_prefixes"]);
/** A flag that makes something public when it is true. */
const PUBLIC_WHEN_TRUE = new Set([
  "publicly_accessible", "associate_public_ip_address", "map_public_ip_on_launch", "ipv4_enabled",
  "public_network_access_enabled", "allow_nested_items_to_be_public", "allow_blob_public_access",
]);
/** A public-access block that does not block when it is false. */
const PUBLIC_WHEN_FALSE = new Set(["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]);
/** A `public_network_access` value that opens the service to the internet. */
const PUBLIC_NETWORK_ACCESS = new Set(["enabled"]);
const PUBLIC_ACLS = new Set(["public-read", "public-read-write", "authenticated-read"]);
const PUBLIC_ACCESS = new Set(["blob", "container"]);

/** One way a change opens access. */
export type Opening =
  | { kind: "network"; cidrs: string[]; ports?: string }
  | { kind: "flag"; attribute: string; value: string };

type Scalar = string | number | boolean | null;
const list = (v: PlanValue["after"]): Scalar[] => (v === undefined ? [] : Array.isArray(v) ? v : [v]);
/** The attribute's own name: `ingress[0].cidr_blocks` is `cidr_blocks`. */
const leaf = (path: string) => path.slice(path.lastIndexOf(".") + 1);
/** What a path sits in: `ingress[0].cidr_blocks` is in `ingress[0]`. */
const parent = (path: string) => (path.includes(".") ? path.slice(0, path.lastIndexOf(".")) : "");

/** The ports a rule names, read from the values beside the CIDR in the same block. */
function portsBeside(values: readonly PlanValue[], block: string, protocol: string | undefined): string | undefined {
  const sibling = (name: string) => values.find((v) => parent(v.path) === block && leaf(v.path) === name)?.after;
  const one = (v: PlanValue["after"]) => (v === undefined ? undefined : list(v).map(String).join(","));
  if (protocol === "-1" || protocol === "all" || protocol === "*") return "all ports";
  const from = one(sibling("from_port"));
  const to = one(sibling("to_port"));
  if (from !== undefined && to !== undefined) return from === to ? `port ${from}` : from === "0" && to === "65535" ? "all ports" : `ports ${from}-${to}`;
  const named = one(sibling("destination_port_range")) ?? one(sibling("destination_port_ranges")) ?? one(sibling("ports")) ?? one(sibling("port"));
  if (named === undefined) return undefined;
  return named === "*" ? "all ports" : `${named.includes(",") || named.includes("-") ? "ports" : "port"} ${named}`;
}

type Side = "before" | "after";
/** What a rule lets in: a protocol (`any` for all of them) and the port ranges (`all`, or `undefined` when the digest does not say). */
type Service = { protocol: string | undefined; ports: "all" | (readonly [number, number])[] | undefined };
/** One inbound rule as it stood on one side of the plan: the CIDRs of one attribute and what they may reach. */
type Rule = { attribute: string; cidrs: ReadonlySet<string>; services: Service[] };

const WILDCARD_PROTOCOLS = new Set(["-1", "all", "*"]);

/** Port ranges from `22`, `80-90`, `*`; `undefined` when any of them cannot be read. An empty list is every port, as for a Google firewall. */
function parseRanges(raw: readonly Scalar[]): Service["ports"] {
  if (raw.length === 0) return "all";
  const ranges: [number, number][] = [];
  for (const item of raw) {
    const text = String(item).trim();
    if (text === "*") return "all";
    const m = /^(-?\d+)(?:-(\d+))?$/.exec(text);
    if (!m) return undefined;
    ranges.push([Number(m[1]), Number(m[2] ?? m[1])]);
  }
  return ranges;
}

/** The protocol and ports named by the values of one block, on one side of the plan. */
function serviceIn(values: readonly PlanValue[], block: string, side: Side): Service {
  const at = (name: string) => values.find((v) => parent(v.path) === block && leaf(v.path) === name)?.[side];
  const raw = at("protocol") ?? at("ip_protocol");
  const text = raw === undefined ? undefined : String(list(raw)[0] ?? "").toLowerCase();
  const protocol = text === undefined ? undefined : WILDCARD_PROTOCOLS.has(text) ? "any" : text;
  if (protocol === "any") return { protocol, ports: "all" };
  const from = at("from_port");
  const to = at("to_port");
  if (from !== undefined && to !== undefined) {
    const [lo, hi] = [Number(list(from)[0]), Number(list(to)[0])];
    return { protocol, ports: Number.isNaN(lo) || Number.isNaN(hi) ? undefined : [[lo, hi] as const] };
  }
  for (const name of ["destination_port_range", "destination_port_ranges", "ports", "port"]) {
    const named = at(name);
    if (named !== undefined) return { protocol, ports: parseRanges(list(named)) };
  }
  return { protocol, ports: undefined };
}

/** Whether a rule that lets `before` in already lets `after` in: the same or a wider protocol, and ports inside its ranges. */
function covers(before: Service, after: Service): boolean {
  if (before.protocol !== "any" && before.protocol !== after.protocol) return false;
  if (before.ports === "all") return true;
  if (after.ports === "all" || before.ports === undefined || after.ports === undefined) return before.ports === after.ports;
  const held = before.ports;
  return after.ports.every(([lo, hi]) => held.some(([from, to]) => from <= lo && hi <= to));
}

/**
 * How a change opens access, from the exposure attributes it carries, newly. A rule is known by
 * its whole tuple, not its CIDR: `0.0.0.0/0` on port 22 is new when only port 443 was open to
 * it before, and a rule is not new when an earlier rule of the set had the same CIDR with the
 * same or a wider protocol and port range, wherever it sat in the set. Rules for outbound
 * traffic and rules that deny are not openings. Nothing for a delete or a read.
 */
export function openings(change: Pick<PlanChange, "action" | "type" | "values">): Opening[] {
  if (change.action !== "create" && change.action !== "update" && change.action !== "replace") return [];
  const values = change.values ?? [];
  const found: Opening[] = [];
  const firewall = change.type === "google_compute_firewall";
  // A firewall that denies opens nothing, whoever its source ranges name.
  const denies = values.some((o) => /^deny\b/.test(o.path) && o.after !== undefined) && !values.some((o) => /^allow\b/.test(o.path) && o.after !== undefined);

  const isOutbound = (v: PlanValue, block: string, side: Side) => {
    const beside = (n: string) => values.find((o) => parent(o.path) === block && leaf(o.path) === n)?.[side];
    return (
      v.path.startsWith("egress") ||
      (change.type ?? "").includes("egress") ||
      list(beside("type")).includes("egress") ||
      list(beside("direction")).some((d) => ["outbound", "egress"].includes(String(d).toLowerCase())) ||
      list(beside("access")).some((a) => String(a).toLowerCase() === "deny")
    );
  };
  /** What a CIDR attribute's rule lets in: a Google firewall's lives in its allow blocks, any other's beside the CIDR. */
  const servicesOf = (block: string, side: Side): Service[] => {
    if (!firewall) return [serviceIn(values, block, side)];
    const allows = new Set(values.filter((o) => /^allow\b/.test(o.path) && o[side] !== undefined).map((o) => parent(o.path)));
    return [...allows].map((b) => serviceIn(values, b, side));
  };

  // Every inbound rule the resource had before, by CIDR attribute; a rule is in a set, so its index is not its identity.
  const rules: Rule[] = [];
  for (const v of values) {
    const name = leaf(v.path);
    if (!CIDR_ATTRIBUTES.has(name) || v.before === undefined) continue;
    const block = parent(v.path);
    if (isOutbound(v, block, "before")) continue;
    rules.push({ attribute: name, cidrs: new Set(list(v.before).map(String)), services: servicesOf(block, "before") });
  }
  const known = (attribute: string, cidr: string, now: readonly Service[]) =>
    rules.some((r) => r.attribute === attribute && r.cidrs.has(cidr) && (now.length === 0 ? r.services.length === 0 : now.every((s) => r.services.some((b) => covers(b, s)))));

  for (const v of values) {
    if (v.unknown || v.after === undefined) continue;
    const name = leaf(v.path);
    const block = parent(v.path);
    if (CIDR_ATTRIBUTES.has(name)) {
      const outbound = denies || isOutbound(v, block, "after");
      const now = servicesOf(block, "after");
      const opened = list(v.after).filter((c): c is string => typeof c === "string" && ANYONE.has(c) && !known(name, c, now));
      if (opened.length && !outbound) {
        const protocol = String(list(values.find((o) => parent(o.path) === block && (leaf(o.path) === "protocol" || leaf(o.path) === "ip_protocol"))?.after)[0] ?? "");
        const ports = portsBeside(values, block, protocol || undefined);
        found.push({ kind: "network", cidrs: opened.sort(), ...(ports === undefined ? {} : { ports }) });
      }
    } else if (name === "public_network_access" && typeof v.after === "string" && PUBLIC_NETWORK_ACCESS.has(v.after.toLowerCase()) && String(v.before).toLowerCase() !== v.after.toLowerCase()) found.push({ kind: "flag", attribute: name, value: v.after });
    else if (PUBLIC_WHEN_TRUE.has(name) && v.after === true && v.before !== true) found.push({ kind: "flag", attribute: name, value: "true" });
    else if (PUBLIC_WHEN_FALSE.has(name) && v.after === false && v.before !== false) found.push({ kind: "flag", attribute: name, value: "false" });
    else if (name === "acl" && typeof v.after === "string" && PUBLIC_ACLS.has(v.after) && v.before !== v.after) found.push({ kind: "flag", attribute: name, value: v.after });
    else if (name === "container_access_type" && typeof v.after === "string" && PUBLIC_ACCESS.has(v.after) && v.before !== v.after) found.push({ kind: "flag", attribute: name, value: v.after });
  }
  return found;
}

/**
 * Reads each digest, binds its changes with `bind` and works out what they affect on `graph`.
 * Throws a {@link DocumentError} for a digest that is invalid or two that carry one label.
 */
export function bindPlans(inputs: readonly PlanInput[], bind: AddressBinder, graph: Graph): { changes: PlanChange[]; plan: Plan } {
  const labels = new Set<string>();
  const roots: PlanRoot[] = [];
  const changes: PlanChange[] = [];

  const componentOf = (address: string): string | undefined => {
    const direct = bind(address);
    if (direct !== undefined) return direct;
    for (const call of moduleCalls(address).toReversed()) {
      const id = bind(call);
      if (id !== undefined) return id;
    }
    return undefined;
  };

  for (const [i, input] of inputs.entries()) {
    const digest = parsePlanDigest(input.digest);
    const label = input.label;
    if (labels.has(label)) throw new DocumentError("Two plans share a root label", [`plan[${i}]: the label is already used; set a distinct --root when writing each digest`]);
    labels.add(label);
    const deferred: Deferred[] = digest.deferred ?? [];
    roots.push({
      label,
      ...(digest.terraform_version ? { terraform_version: digest.terraform_version } : {}),
      ...(digest.incomplete?.length ? { incomplete: digest.incomplete } : {}),
      ...(deferred.length ? { deferred } : {}),
      unchanged: digest.unchanged,
    });
    for (const [drift, planned] of [[false, digest.changes], [true, digest.drift]] as const) {
      for (const c of planned) {
        const component = componentOf(c.address);
        // A deposed object shares the live address; its fate says nothing about the live resource's neighbours.
        const live = !drift && !c.deposed && component !== undefined;
        const hit = live ? exposure(graph, component) : null;
        const reaches = hit && openings(c).length ? hit : null;
        const affected = live && (c.action === "delete" || c.action === "replace") ? connected(graph, component) : [];
        changes.push({
          root: label,
          ...c,
          ...(drift ? { drift: true as const } : {}),
          component: component ?? null,
          ...(affected.length ? { affected } : {}),
          ...(reaches ? { reaches } : {}),
        });
      }
    }
  }
  return { changes, plan: { roots } };
}
