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
import { parsePlanDigest } from "./plan-digest.ts";
import { connected, exposure, type Graph } from "./spread.ts";

export type PlanInput = {
  /** A plan digest, as written by `digestPlan`. */
  digest: unknown;
  /** The Terraform root's label, in place of the digest's own `root`. */
  label: string;
};

/** What binds an address to a component. */
export type AddressBinder = (address: string) => string | undefined;

/** A value that opens a network rule to anyone. */
const ANYONE = new Set(["0.0.0.0/0", "::/0", "0.0.0.0", "*", "Internet", "Any", "any"]);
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
/** The same attribute across a resource's blocks: `ingress[0].cidr_blocks` and `ingress[1].cidr_blocks` are both `ingress.cidr_blocks`. */
const stripped = (path: string) => path.replace(/\[\d+\]/g, "");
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

/**
 * How a change opens access, from the exposure attributes it carries, newly: an `after` that
 * was not already the `before`. Rules for outbound traffic and rules that deny are not openings.
 * Nothing for a delete or a read.
 */
export function openings(change: Pick<PlanChange, "action" | "type" | "values">): Opening[] {
  if (change.action !== "create" && change.action !== "update" && change.action !== "replace") return [];
  const values = change.values ?? [];
  const found: Opening[] = [];
  // A rule is in a set, so its index is not its identity: a CIDR is new only when no rule had it before.
  const everBefore = new Map<string, Scalar[]>();
  for (const v of values) everBefore.set(stripped(v.path), [...(everBefore.get(stripped(v.path)) ?? []), ...list(v.before)]);
  // A firewall that denies opens nothing, whoever its source ranges name.
  const denies = values.some((o) => /^deny\b/.test(o.path) && o.after !== undefined) && !values.some((o) => /^allow\b/.test(o.path) && o.after !== undefined);
  for (const v of values) {
    if (v.unknown || v.after === undefined) continue;
    const name = leaf(v.path);
    const was = everBefore.get(stripped(v.path)) ?? [];
    const block = parent(v.path);
    const beside = (n: string) => values.find((o) => parent(o.path) === block && leaf(o.path) === n)?.after;
    if (CIDR_ATTRIBUTES.has(name)) {
      const outbound =
        v.path.startsWith("egress") ||
        (change.type ?? "").includes("egress") ||
        list(beside("type")).includes("egress") ||
        list(beside("direction")).some((d) => ["outbound", "egress"].includes(String(d).toLowerCase())) ||
        denies ||
        list(beside("access")).some((a) => String(a).toLowerCase() === "deny");
      const opened = list(v.after).filter((c): c is string => typeof c === "string" && ANYONE.has(c) && !was.includes(c));
      if (opened.length && !outbound) {
        const protocol = String(list(beside("protocol") ?? beside("ip_protocol"))[0] ?? "");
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
