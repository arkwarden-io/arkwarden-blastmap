// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The plan digest (`blast.plan-digest/v1`): what Blastmap keeps of a Terraform plan.
 *
 * A plan carries secrets, so Blastmap never reads one. The job that ran `terraform plan` redacts
 * `terraform show -json` (`redactPlan` in `@arkwarden/core/planRedact`, run by the CLI) and then
 * calls {@link digestPlan}, which keeps less again: each change's address, action, Terraform's
 * reason, the NAMES of the attributes that change, and the values of a short allow-list of
 * exposure attributes (CIDR blocks, ports, protocols, public-access and encryption flags). A
 * value Terraform marks sensitive is dropped even when its attribute is on the list, a side
 * with no value says whether it was withheld or not set, and a value that is unknown until
 * apply is flagged, never guessed.
 *
 * Fail closed: {@link digestPlan} throws a {@link DocumentError} for anything it cannot read
 * with certainty (an unredacted plan, an unknown action, an oversized address) and returns
 * nothing, so the host writes nothing. The error lists where the fault is, never a value.
 *
 * Pure: no Node built-ins and no redaction of its own; it refuses a plan that is not marked
 * redacted. Deterministic: changes are sorted by address.
 */

import { z } from "zod";

import {
  DocumentError,
  deferredSchema,
  INCOMPLETE_REASONS,
  type IncompleteReason,
  MAX_CHANGES,
  MAX_PLAN_VALUES,
  PLAN_ACTIONS,
  type PlanAction,
  type PlanValue,
  planChangeShape,
  type ReplaceOrder,
} from "./format.ts";
import { compareText } from "./text.ts";

/** The id a plan digest carries in its `schema` field. */
export const PLAN_DIGEST_SCHEMA = "blast.plan-digest/v1" as const;

const planChangeSchema = z.object(planChangeShape);
type PlanDigestChange = z.infer<typeof planChangeSchema>;

export const planDigestSchema = z.object({
  schema: z.literal(PLAN_DIGEST_SCHEMA),
  root: z.string().max(256).optional().describe("The Terraform root this plan is of: its directory. Labels the plan when several are imported."),
  terraform_version: z
    .string()
    .regex(/^[0-9A-Za-z.+-]{1,64}$/)
    .optional(),
  incomplete: z.array(z.enum(INCOMPLETE_REASONS)).max(3).optional().describe("Set when the plan was not complete: a change that is missing is not \"no change\"."),
  deferred: z.array(deferredSchema).max(MAX_CHANGES).optional().describe("Changes Terraform deferred to a later run."),
  unchanged: z.number().int().min(0).describe("Resources the plan leaves as they are, which the digest does not list."),
  changes: z.array(planChangeSchema).max(MAX_CHANGES).describe("Planned changes. A no-op is listed only when it is a move or an import."),
  drift: z.array(planChangeSchema).max(MAX_CHANGES).describe("The plan's resource_drift: changed outside Terraform."),
});
export type PlanDigest = z.infer<typeof planDigestSchema>;

/**
 * The attributes whose values are kept: never secrets, and what an exposure turns on. These are
 * matched as a TOP-LEVEL attribute of the resource only. A nested attribute is kept only when its
 * whole path, indexes stripped (`ingress[0].cidr_blocks` is `ingress.cidr_blocks`), is listed
 * for the resource type in {@link NESTED}; a name that merely matches deeper down, such as a
 * `port` key a user chose in `tags`, is never kept.
 */
const ALLOWED = new Set([
  // network rules: who, which ports, which protocol
  "cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6", "source_ranges", "destination_ranges",
  "source_address_prefix", "source_address_prefixes", "destination_port_range", "destination_port_ranges",
  "from_port", "to_port", "port", "ports", "protocol", "ip_protocol", "access", "direction",
  // public access
  "publicly_accessible", "associate_public_ip_address", "map_public_ip_on_launch", "ipv4_enabled",
  "public_network_access", "public_network_access_enabled", "allow_nested_items_to_be_public", "allow_blob_public_access",
  "block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets",
  "acl", "container_access_type",
  // encryption in transit and at rest
  "storage_encrypted", "encrypted", "encryption_enabled", "https_traffic_only_enabled", "enable_https_traffic_only",
]);

/** The attributes that describe one network rule: when one changes, the others of its block are kept, so a rule reads whole (who, which ports, which protocol). */
const RULE = new Set([
  "cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6", "source_ranges", "destination_ranges",
  "source_address_prefix", "source_address_prefixes", "destination_port_range", "destination_port_ranges",
  "from_port", "to_port", "port", "ports", "protocol", "ip_protocol", "access", "direction", "type",
]);

/** The attributes that name who a rule is for. */
const CIDR_LEAVES = new Set(["cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6", "source_ranges", "source_address_prefix", "source_address_prefixes"]);

const SG_RULE = ["cidr_blocks", "ipv6_cidr_blocks", "from_port", "to_port", "protocol"];
const NSG_RULE = ["access", "direction", "protocol", "source_address_prefix", "source_address_prefixes", "destination_port_range", "destination_port_ranges"];
const FIREWALL = ["protocol", "ports"];
const ENCRYPTED = ["root_block_device.encrypted", "ebs_block_device.encrypted"];

/** The nested attributes (full path, indexes stripped) and the top-level extras kept for one resource type. `type` alone is too common a name to allow anywhere else. */
const FOR_TYPE: Readonly<Record<string, ReadonlySet<string>>> = {
  aws_security_group_rule: new Set(["type"]),
  aws_security_group: new Set([...SG_RULE.map((a) => `ingress.${a}`), ...SG_RULE.map((a) => `egress.${a}`)]),
  aws_default_security_group: new Set([...SG_RULE.map((a) => `ingress.${a}`), ...SG_RULE.map((a) => `egress.${a}`)]),
  azurerm_network_security_group: new Set(NSG_RULE.map((a) => `security_rule.${a}`)),
  google_compute_firewall: new Set([...FIREWALL.map((a) => `allow.${a}`), ...FIREWALL.map((a) => `deny.${a}`)]),
  google_sql_database_instance: new Set(["settings.ip_configuration.ipv4_enabled"]),
  aws_instance: new Set(ENCRYPTED),
  aws_launch_configuration: new Set(ENCRYPTED),
  aws_launch_template: new Set(["network_interfaces.associate_public_ip_address", "block_device_mappings.ebs.encrypted"]),
};

/** Attribute names that hold free-form, user-keyed maps: never entered, whatever their keys are called. */
const FREE_FORM = /^(tags|tags_all|labels|effective_labels|terraform_labels|environment|variables|metadata|data|triggers|parameters|annotations|[a-z_]*_settings)$/;

/** A value that opens a network rule to anyone. */
export const ANYONE = new Set(["0.0.0.0/0", "::/0", "0.0.0.0", "*", "Internet", "Any", "any"]);

const MARK = "(sensitive value";

type Obj = Record<string, unknown>;
type Seg = string | number;

const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

/** What a plan's `actions` list means, or undefined when this reader does not know it. */
function actionOf(actions: unknown): { action: PlanAction; order?: ReplaceOrder } | undefined {
  if (!Array.isArray(actions)) return undefined;
  const key = actions.join(",");
  if (key === "delete,create") return { action: "replace", order: "delete-first" };
  if (key === "create,delete") return { action: "replace", order: "create-first" };
  return actions.length === 1 && (PLAN_ACTIONS as readonly string[]).includes(key) && key !== "replace" ? { action: key as PlanAction } : undefined;
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/** Whether a value, or anything inside it, is flagged in an `after_unknown` or `*_sensitive` mask. */
function flagged(mask: unknown): boolean {
  if (mask === true) return true;
  if (Array.isArray(mask)) return mask.some(flagged);
  return isObj(mask) && Object.values(mask).some(flagged);
}

const child = (node: unknown, seg: Seg): unknown => (Array.isArray(node) ? (typeof seg === "number" ? node[seg] : undefined) : isObj(node) ? node[String(seg)] : undefined);
const at = (node: unknown, path: readonly Seg[]): unknown => path.reduce<unknown>((n, seg) => child(n, seg), node);

/** Whether the mask marks the value at `path`, or anything above it, as set. */
function maskedAt(mask: unknown, path: readonly Seg[]): boolean {
  let node = mask;
  for (const seg of path) {
    if (node === true) return true;
    node = child(node, seg);
  }
  return flagged(node);
}

const pathText = (path: readonly Seg[]) => path.reduce<string>((out, seg) => (typeof seg === "number" ? `${out}[${seg}]` : out ? `${out}.${seg}` : seg), "");

/** Whether the attribute at this path (index segments are dropped) is one whose value is kept for the type. */
function allowedPath(type: string, path: readonly Seg[]): boolean {
  const names = path.filter((s): s is string => typeof s === "string");
  if (names.some((n) => n.includes("."))) return false;
  const full = names.join(".");
  return (names.length === 1 && (ALLOWED.has(full) || (FOR_TYPE[type]?.has(full) ?? false))) || (names.length > 1 && (FOR_TYPE[type]?.has(full) ?? false));
}

/** The paths under `node` of every allowed attribute; an allowed attribute is not entered, and a free-form map never is. */
function collect(node: unknown, type: string, path: readonly Seg[], into: Map<string, Seg[]>): void {
  if (Array.isArray(node)) {
    for (const [i, v] of node.entries()) collect(v, type, [...path, i], into);
  } else if (isObj(node)) {
    for (const [key, value] of Object.entries(node)) {
      if (FREE_FORM.test(key)) continue;
      if (allowedPath(type, [...path, key])) into.set(pathText([...path, key]), [...path, key]);
      else collect(value, type, [...path, key], into);
    }
  }
}

type Scalar = string | number | boolean | null;
const scalar = (v: unknown): v is Scalar => v === null || typeof v === "boolean" || typeof v === "number" || typeof v === "string";

/** A value that may be kept: a scalar, or a short list of them, with no redaction marker and no long text. */
function keep(value: unknown): PlanValue["before"] {
  const one = (v: unknown): v is Scalar => scalar(v) && !(typeof v === "string" && (v.startsWith(MARK) || v.length > 256));
  if (one(value)) return value;
  return Array.isArray(value) && value.length <= 64 && value.every(one) ? (value as Scalar[]) : undefined;
}

function exposureValues(type: string, action: PlanAction, c: Obj): { values: PlanValue[]; truncated: boolean } {
  if (action !== "create" && action !== "update" && action !== "replace") return { values: [], truncated: false };
  const paths = new Map<string, Seg[]>();
  for (const tree of [c.before, c.after, c.after_unknown]) collect(tree, type, [], paths);
  const out: PlanValue[] = [];
  for (const [text, path] of paths) {
    const afterHidden = maskedAt(c.after_sensitive, path);
    const beforeHidden = maskedAt(c.before_sensitive, path);
    const unknown = !afterHidden && flagged(at(c.after_unknown, path));
    const rawBefore = action === "create" ? undefined : at(c.before, path);
    const rawAfter = unknown ? undefined : at(c.after, path);
    const before = beforeHidden ? undefined : keep(rawBefore);
    const after = afterHidden ? undefined : keep(rawAfter);
    // Withheld is not the same as absent: a side with no value says which it is, never the value.
    const withheldBefore = before === undefined && action !== "create" && (beforeHidden || rawBefore !== undefined);
    const withheldAfter = after === undefined && !unknown && (afterHidden || rawAfter !== undefined);
    if (before === undefined && after === undefined && !unknown && !withheldBefore && !withheldAfter) continue;
    out.push({
      path: text.slice(0, 256),
      ...(before === undefined ? { before_hidden: withheldBefore } : { before }),
      ...(after !== undefined ? { after } : unknown ? { unknown: true as const } : { after_hidden: withheldAfter }),
    });
  }
  // A withheld value may have changed: redaction leaves nothing to compare, so it is listed.
  const changed = (v: PlanValue) => v.unknown === true || v.before_hidden === true || v.after_hidden === true || !same(v.before, v.after);
  const list = (x: PlanValue["after"]) => (x === undefined ? [] : Array.isArray(x) ? x : [x]);
  const leaf = (path: string) => path.slice(path.lastIndexOf(".") + 1).replace(/\[\d+\]$/, "");
  const block = (path: string) => (path.includes(".") ? path.slice(0, path.lastIndexOf(".")) : "");
  // An update lists what it changes, and the rest of a network rule it changes; a create or a replace shows the whole setting.
  const ruleBlocks = new Set(out.filter((v) => changed(v) && RULE.has(leaf(v.path))).map((v) => block(v.path)));
  // A firewall's allow and deny blocks are kept whole, with its source ranges and direction: whether it opens anything depends on all of them, so a change to its ports alone still shows who it is open to.
  const verdict = (v: PlanValue) => type === "google_compute_firewall" && (/^(allow|deny)\b/.test(v.path) || v.path === "source_ranges" || v.path === "direction");
  const kept = action === "update" ? out.filter((v) => changed(v) || verdict(v) || (RULE.has(leaf(v.path)) && ruleBlocks.has(block(v.path)))) : out;
  // A rule that lets anyone in comes first, whole (its ports, protocol, access and direction too), then what else changes, then the rest: a long list is cut from what matters least.
  const worldBlocks = new Set(kept.filter((v) => CIDR_LEAVES.has(leaf(v.path)) && list(v.after).some((x) => typeof x === "string" && ANYONE.has(x))).map((v) => block(v.path)));
  const firewallOpen = type === "google_compute_firewall" && worldBlocks.size > 0;
  const rank = (v: PlanValue) => (worldBlocks.has(block(v.path)) && (CIDR_LEAVES.has(leaf(v.path)) || RULE.has(leaf(v.path))) ? 0 : firewallOpen && /^(allow|deny)\b/.test(v.path) ? 0 : changed(v) ? 1 : 2);
  const sorted = kept.sort((a, b) => rank(a) - rank(b) || compareText(a.path, b.path));
  return { values: sorted.slice(0, MAX_PLAN_VALUES), truncated: sorted.length > MAX_PLAN_VALUES };
}

/** The names of the top-level attributes that differ between before and after, or are unknown until apply. */
function changedNames(c: Obj): string[] {
  const { before, after, after_unknown: unknown } = c;
  if (!isObj(before) || !isObj(after)) return [];
  const keys = new Set([...Object.keys(before), ...Object.keys(after), ...(isObj(unknown) ? Object.keys(unknown) : [])]);
  return [...new Set([...keys].filter((k) => flagged(child(unknown, k)) || !same(before[k], after[k])).map((k) => k.slice(0, 128)))].sort(compareText).slice(0, 500);
}

/** `replace_paths` as attribute paths: `["settings", 0, "tier"]` is `settings[0].tier`. */
function forcesReplacement(c: Obj): string[] {
  if (!Array.isArray(c.replace_paths)) return [];
  const paths = c.replace_paths.filter((p): p is Seg[] => Array.isArray(p) && p.every((s) => typeof s === "string" || typeof s === "number")).map(pathText);
  return [...new Set(paths.filter((p) => p !== "" && p.length <= 256))].sort(compareText).slice(0, 100);
}

const REASON = /^[a-z][a-z0-9_]{0,63}$/;
const reasonOf = (v: unknown) => (typeof v === "string" && REASON.test(v) ? v : undefined);

type Kept = { change: PlanDigestChange } | { unchanged: true } | undefined;

function digestChange(rc: unknown, where: string, problems: string[]): Kept {
  const c = isObj(rc) ? rc.change : undefined;
  if (!isObj(rc) || !isObj(c) || typeof rc.address !== "string" || rc.address === "") {
    problems.push(`${where}: not a resource change with an address and a change`);
    return undefined;
  }
  const kind = actionOf(c.actions);
  if (!kind) {
    problems.push(`${where}: an action this reader does not know`);
    return undefined;
  }
  const previous = typeof rc.previous_address === "string" && rc.previous_address !== rc.address ? rc.previous_address : undefined;
  const importing = isObj(c.importing);
  const deposed = typeof rc.deposed === "string" && rc.deposed !== "";
  if (kind.action === "no-op" && previous === undefined && !importing && !deposed) return { unchanged: true };
  const type = typeof rc.type === "string" ? rc.type : "";
  const reason = reasonOf(rc.action_reason);
  const changed = kind.action === "update" || kind.action === "replace" ? changedNames(c) : [];
  const forces = kind.action === "replace" ? forcesReplacement(c) : [];
  const { values, truncated } = exposureValues(type, kind.action, c);
  return {
    change: {
      address: rc.address,
      ...(previous === undefined ? {} : { previous_address: previous }),
      ...(type === "" ? {} : { type }),
      action: kind.action,
      ...(kind.order ? { replace_order: kind.order } : {}),
      ...(reason ? { reason } : {}),
      ...(importing ? { importing: true as const } : {}),
      ...(deposed ? { deposed: true as const } : {}),
      ...(changed.length ? { changed } : {}),
      ...(forces.length ? { forces_replacement: forces } : {}),
      ...(values.length ? { values } : {}),
      ...(truncated ? { truncated: true as const } : {}),
    },
  };
}

function digestList(list: unknown, name: string, problems: string[]): { changes: PlanDigestChange[]; unchanged: number } {
  if (list === undefined) return { changes: [], unchanged: 0 };
  if (!Array.isArray(list)) {
    problems.push(`${name}: not a list`);
    return { changes: [], unchanged: 0 };
  }
  const changes: PlanDigestChange[] = [];
  let unchanged = 0;
  list.forEach((rc, i) => {
    const kept = digestChange(rc, `${name}[${i}]`, problems);
    if (kept && "change" in kept) changes.push(kept.change);
    else if (kept) unchanged++;
  });
  return { changes: changes.sort((a, b) => compareText(a.address, b.address)), unchanged };
}

/**
 * The digest of a REDACTED `terraform show -json` plan. Throws a {@link DocumentError} when
 * the plan is not marked redacted, is not a plan, or holds anything unreadable; there is no
 * partial digest. `root` labels the Terraform root (its directory).
 */
export function digestPlan(plan: unknown, options: { root?: string } = {}): PlanDigest {
  if (!isObj(plan) || plan.arkwarden_redacted !== true) throw new DocumentError("Refusing a plan that was not redacted", ["plan: run it through redactPlan first"]);
  if (typeof plan.format_version !== "string" || !/^1(\.\d+)*$/.test(plan.format_version))
    throw new DocumentError("Not a Terraform plan this reader knows", ["plan: format_version is missing or not major version 1; give `terraform show -json` output of a plan"]);
  if (!isObj(plan.planned_values) && !("resource_changes" in plan) && !("resource_drift" in plan))
    throw new DocumentError("Not a Terraform plan", ["plan: no planned_values or resource_changes; this is not a plan (a state file, for one); give `terraform show -json <planfile>` output"]);
  const problems: string[] = [];
  const main = digestList(plan.resource_changes, "resource_changes", problems);
  const drift = digestList(plan.resource_drift, "resource_drift", problems);

  const deferred: z.infer<typeof deferredSchema>[] = [];
  if (plan.deferred_changes !== undefined && !Array.isArray(plan.deferred_changes)) problems.push("deferred_changes: not a list");
  else {
    (plan.deferred_changes as unknown[] | undefined)?.forEach((d, i) => {
      const rc = isObj(d) ? d.resource_change : undefined;
      if (!isObj(rc) || typeof rc.address !== "string") {
        problems.push(`deferred_changes[${i}]: no resource_change with an address`);
        return;
      }
      const kind = isObj(rc.change) ? actionOf(rc.change.actions) : undefined;
      const reason = isObj(d) ? reasonOf(d.reason) : undefined;
      deferred.push({ address: rc.address, ...(kind ? { action: kind.action } : {}), ...(reason ? { reason } : {}) });
    });
  }
  if (problems.length) throw new DocumentError("Cannot digest the plan", problems);

  const incomplete: IncompleteReason[] = [];
  if (plan.complete === false) incomplete.push("not-complete");
  if (deferred.length) incomplete.push("deferred");
  if (plan.errored === true) incomplete.push("errored");

  const version = typeof plan.terraform_version === "string" ? plan.terraform_version : undefined;
  const parsed = planDigestSchema.safeParse({
    schema: PLAN_DIGEST_SCHEMA,
    ...(options.root === undefined ? {} : { root: options.root }),
    ...(version === undefined || !/^[0-9A-Za-z.+-]{1,64}$/.test(version) ? {} : { terraform_version: version }),
    ...(incomplete.length ? { incomplete } : {}),
    ...(deferred.length ? { deferred } : {}),
    unchanged: main.unchanged,
    changes: main.changes,
    drift: drift.changes,
  });
  if (!parsed.success) throw new DocumentError("Cannot digest the plan", parsed.error.issues.map((i) => `${i.path.join(".") || "digest"}: ${i.message}`));
  return parsed.data;
}

/** A plan digest as written by {@link digestPlan}, read back; throws a {@link DocumentError}. */
export function parsePlanDigest(value: unknown): PlanDigest {
  const parsed = planDigestSchema.safeParse(value);
  if (!parsed.success) throw new DocumentError("Invalid plan digest", parsed.error.issues.map((i) => `${i.path.join(".") || "digest"}: ${i.message}`));
  return parsed.data;
}
