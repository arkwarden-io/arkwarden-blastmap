// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The two documents blastmap reads and writes, as zod schemas, and their types.
 *
 * - The **blast document** (`blast.document/v2`): an architecture plus the findings on it,
 *   with how each one spreads, and optionally the changes of a Terraform plan on it. `arkwarden-blastmap import` writes it, `arkwarden-blastmap diff` marks two of them
 *   up, and `arkwarden-blastmap build` turns one into the standalone HTML map.
 * - The **architecture file** (`blast.architecture/v2`): what a person writes once per
 *   system. The same architecture, plus how scanner results bind to its components and
 *   which severities and accepted risks apply.
 *
 * `schemas/*.schema.json` are generated from these (`npm run schemas:gen`). Unknown
 * properties are accepted and dropped, so a newer producer does not break an older reader.
 * The shapes here are checked first; `validate.ts` then checks that every id a document
 * names exists.
 *
 * Every string and list has an upper bound, so a hostile document costs a reader a bounded
 * amount of work before it is refused.
 */

import { z } from "zod";

/** The id a blast document carries in its `schema` field. */
export const DOCUMENT_SCHEMA = "blast.document/v2" as const;
/** The id an architecture file may carry in its `schema` field. */
export const ARCHITECTURE_SCHEMA = "blast.architecture/v2" as const;

/** Worst first: the order of the severity filter, the badges and the default sort. */
export const SEVERITIES = ["critical", "high", "medium", "low"] as const;
export type Severity = (typeof SEVERITIES)[number];

/** Strongest first: what a path's hops rest on. */
const EVIDENCE = ["proven", "reachable", "inferred"] as const;
export type Evidence = (typeof EVIDENCE)[number];

const FINDING_KINDS = ["code", "dependency", "config"] as const;
export type FindingKind = (typeof FINDING_KINDS)[number];

const CHANGES = ["new", "fixed", "unchanged"] as const;
export type Change = (typeof CHANGES)[number];

/** The tones a card is drawn in. */
const TONES = ["frontend", "backend", "database", "cloud", "security", "messagebus", "external"] as const;

const BOUNDARY_KINDS = ["region", "security-group"] as const;

/**
 * Component and finding ids: a letter, then letters, digits and `_ . : -`. Never `>`, which
 * the engine and the viewer use to join two ids into a hop's key, and never whitespace.
 */
const ID_PATTERN = /^[A-Za-z][A-Za-z0-9_.:-]{0,127}$/;
const id = z.string().regex(ID_PATTERN, "must start with a letter and hold only letters, digits, _ . : - (at most 128)");

/** Bounds on text, so no field can carry an unbounded payload. */
export const LINE = 4096;
export const PROSE = 16384;
const line = () => z.string().max(LINE);
const prose = () => z.string().max(PROSE);

const point = z.tuple([z.number(), z.number()]);
const extent = z.tuple([z.number().positive(), z.number().positive()]);

const componentSchema = z.object({
  id,
  label: line(),
  sublabel: line().optional(),
  type: z.enum(TONES).optional().describe("The tone the card is drawn in."),
  kind: line().optional().describe("The small word above the label; the tone's own word when absent."),
  pos: point.describe("[x, y] of the card's top-left corner."),
  size: extent.describe("[width, height] of the card, both above zero."),
  entry: z.boolean().optional().describe("Where an attacker starts: the internet, a public endpoint."),
  asset: z.boolean().optional().describe("What an attacker is after: a data store, a secret."),
});
export type Component = z.infer<typeof componentSchema>;

const MAX_COMPONENTS = 5000;

const boundarySchema = z.object({
  label: line(),
  kind: z.enum(BOUNDARY_KINDS).optional().describe("region (the default) or security-group."),
  wraps: z.array(id).min(1).max(MAX_COMPONENTS).describe("The ids of the components drawn inside."),
});

const connectionSchema = z.object({
  from: id,
  to: id,
  label: line().optional(),
});

const architectureSchema = z.object({
  components: z.array(componentSchema).min(1).max(MAX_COMPONENTS),
  boundaries: z.array(boundarySchema).max(1000).default([]),
  connections: z.array(connectionSchema).max(20000).default([]),
});
export type Architecture = z.infer<typeof architectureSchema>;

const locationSchema = z.object({
  file: line(),
  line: z.number().int().min(1).optional(),
});
export type Location = z.infer<typeof locationSchema>;

const pathSchema = z.object({
  evidence: z.enum(EVIDENCE),
  nodes: z.array(id).min(2).max(256).describe("Component ids, in the order the finding spreads through them."),
});
export type Path = z.infer<typeof pathSchema>;

/** How many other reporters a finding lists under `also`. */
export const MAX_ALSO = 100;

const reporterSchema = z.object({
  tool: line(),
  rule: line(),
  location: locationSchema.optional(),
});

/** A finding's fingerprint: the same check on the same thing keeps it from one scan to the next. */
const FINGERPRINT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;

const findingSchema = z.object({
  id,
  fingerprint: z
    .string()
    .regex(FINGERPRINT_PATTERN, "must be letters, digits and _ . : - (at most 128)")
    .describe("Stable across scans, unlike id, and unique within the document. What a comparison matches findings by."),
  partialDigest: z
    .string()
    .regex(/^[0-9a-f]{16}$/, "must be 16 lowercase hex digits")
    .optional()
    .describe("FNV-1a 64 of what tells this finding from another with the same fingerprint key: the SARIF partialFingerprints of a code finding with no resource, or the package of a dependency finding. A comparison checks it when both sides carry it."),
  severity: z.enum(SEVERITIES),
  tool: line(),
  rule: line().optional(),
  kind: z.enum(FINDING_KINDS).optional(),
  title: prose(),
  cwe: line().optional(),
  component: id.nullable().optional().describe("The component it starts on; null or absent when it binds to none (listed, not drawn)."),
  resource: line().optional().describe("The Terraform address or Kubernetes Kind/name it sits in."),
  location: locationSchema.optional(),
  note: prose().optional(),
  fix: prose().optional(),
  paths: z.array(pathSchema).max(256).default([]),
  impact: z.array(id).max(MAX_COMPONENTS).default([]).describe("The ids of the assets it puts at risk."),
  also: z.array(reporterSchema).max(MAX_ALSO).optional().describe("Other scanners that reported the same check on the same component."),
  accepted: prose().optional().describe("Why the risk is accepted; accepted findings are hidden by default."),
  change: z.enum(CHANGES).optional().describe("Set in a comparison of two scans."),
});
export type Finding = z.infer<typeof findingSchema>;

/** What Terraform does to a resource, as the plan digest and the document name it. */
export const PLAN_ACTIONS = ["create", "update", "replace", "delete", "read", "no-op", "forget"] as const;
export type PlanAction = (typeof PLAN_ACTIONS)[number];

/** A replacement is a delete then a create, or (with create_before_destroy) a create then a delete; the order tells whether there is downtime. */
const REPLACE_ORDERS = ["delete-first", "create-first"] as const;
export type ReplaceOrder = (typeof REPLACE_ORDERS)[number];

/** Why Terraform did it: its own vocabulary (`replace_because_cannot_update`), never free text. */
const REASON_PATTERN = /^[a-z][a-z0-9_]{0,63}$/;
const reasonSchema = z.string().regex(REASON_PATTERN, "must be lowercase words joined by _ (at most 64)");

/** Why a plan was not complete. */
export const INCOMPLETE_REASONS = ["not-complete", "deferred", "errored"] as const;
export type IncompleteReason = (typeof INCOMPLETE_REASONS)[number];

/** How many changes a plan digest or a document holds. */
export const MAX_CHANGES = 10000;

/** How many allow-listed values one planned change keeps. */
export const MAX_PLAN_VALUES = 100;

const planScalar = z.union([z.string().max(256), z.number(), z.boolean(), z.null()]);

const hidden = () => z.boolean().optional();

/** One allow-listed attribute of a planned change: its path (`ingress[0].cidr_blocks`) and the value before and after. A value Terraform marks sensitive is never here. */
const planValueSchema = z.object({
  path: z.string().min(1).max(256),
  before: z.union([planScalar, z.array(planScalar).max(64)]).optional(),
  after: z.union([planScalar, z.array(planScalar).max(64)]).optional(),
  unknown: z.literal(true).optional().describe("The value is known only after apply; `after` is then absent."),
  before_hidden: hidden().describe("Set when `before` is absent: true if the value was withheld (sensitive, too long or not a plain value), false if the attribute was not set. Missing in an older document, which does not say."),
  after_hidden: hidden().describe("As `before_hidden`, for `after`; not set when `unknown` is."),
});
export type PlanValue = z.infer<typeof planValueSchema>;

/** What a plan digest and a document both say about one planned change. */
export const planChangeShape = {
  address: z.string().min(1).max(1024).describe("The Terraform address, module path and index included."),
  previous_address: z.string().min(1).max(1024).optional().describe("Set when the resource moved from another address."),
  type: z.string().max(128).optional().describe("The resource type, such as aws_db_instance."),
  action: z.enum(PLAN_ACTIONS),
  replace_order: z.enum(REPLACE_ORDERS).optional().describe("Set for a replace."),
  reason: reasonSchema.optional().describe("Terraform's action_reason."),
  importing: z.literal(true).optional().describe("The resource is being imported."),
  deposed: z.literal(true).optional().describe("A deposed object: an old copy of the resource that shares the live address, left from a failed replacement. It marks nothing else as affected."),
  changed: z.array(z.string().max(128)).max(500).optional().describe("Names of the attributes that change; never their values."),
  forces_replacement: z.array(z.string().max(256)).max(100).optional().describe("Attributes that force the replacement."),
  values: z.array(planValueSchema).max(MAX_PLAN_VALUES).optional().describe("An allow-list of exposure attributes (CIDR blocks, ports, protocols, public-access and encryption flags)."),
  truncated: z.literal(true).optional().describe("Set when the change had more exposure values than the digest keeps: a rule that is not listed is not \"no exposure\"."),
};

/** A deferred change: Terraform will plan it in a later run. */
export const deferredSchema = z.object({
  address: z.string().min(1).max(1024),
  action: z.enum(PLAN_ACTIONS).optional(),
  reason: reasonSchema.optional(),
});
export type Deferred = z.infer<typeof deferredSchema>;

const changeSchema = z.object({
  root: line().describe("The Terraform root (its directory) the change is from; one of plan.roots."),
  ...planChangeShape,
  drift: z.literal(true).optional().describe("Changed outside Terraform: the plan's resource_drift."),
  component: id.nullable().optional().describe("The component the address binds to; null or absent when it binds to none (listed, not drawn)."),
  affected: z.array(id).max(MAX_COMPONENTS).optional().describe("For a delete or replace, the components connected to the component, one hop."),
  reaches: z
    .object({ entry: id, assets: z.array(id).max(MAX_COMPONENTS) })
    .optional()
    .describe("For a change that opens access, the entry that reaches the component and the assets it leads to."),
});
export type PlanChange = z.infer<typeof changeSchema>;

const planRootSchema = z.object({
  label: line(),
  terraform_version: line().optional(),
  incomplete: z.array(z.enum(INCOMPLETE_REASONS)).max(3).optional().describe("Set when the plan was not complete: what is missing is not \"no change\"."),
  deferred: z.array(deferredSchema).max(MAX_CHANGES).optional(),
  unchanged: z.number().int().min(0).optional().describe("Resources the plan leaves as they are."),
});
export type PlanRoot = z.infer<typeof planRootSchema>;

const planSchema = z.object({
  roots: z.array(planRootSchema).min(1).max(100).describe("One entry per Terraform root planned."),
});
export type Plan = z.infer<typeof planSchema>;

const compareSchema = z.object({
  base: line(),
  head: line(),
  new: z.number().int().min(0),
  fixed: z.number().int().min(0),
  unchanged: z.number().int().min(0),
});

/** How many findings one document holds. */
export const MAX_FINDINGS = 10000;

export const blastDocumentSchema = z.object({
  schema: z.literal(DOCUMENT_SCHEMA),
  title: line().optional(),
  subtitle: line().optional(),
  architecture: architectureSchema,
  findings: z.array(findingSchema).max(MAX_FINDINGS),
  compare: compareSchema.optional().describe("Set by a comparison: each count equals the findings marked so."),
  changes: z.array(changeSchema).max(MAX_CHANGES).optional().describe("The changes of a Terraform plan, bound to components. Absent when no plan was imported."),
  plan: planSchema.optional().describe("Which Terraform roots the changes come from, and whether each plan was complete."),
});
export type BlastDocument = z.infer<typeof blastDocumentSchema>;

const matchSchema = z.object({
  paths: z.array(line()).max(1000).optional().describe("Globs over repository-relative paths; ** spans folders. The longest matching glob wins."),
  resources: z.array(line()).max(1000).optional().describe("Terraform addresses or Kubernetes Kind/name; a resource beats any glob. If two components list one address, the one whose paths match the finding's file wins, otherwise the first by id, and the import warns."),
});

const severityOverrideSchema = z.object({
  tool: line().optional(),
  rule: line().describe("A glob over the rule id."),
  severity: z.enum(SEVERITIES),
});

const acceptSchema = z.object({
  rule: line().describe("A glob over the rule id of the finding or any scanner that also reported it."),
  component: id.optional(),
  reason: prose().optional(),
});

export const architectureFileSchema = z.object({
  schema: z.literal(ARCHITECTURE_SCHEMA).optional(),
  title: line().optional(),
  subtitle: line().optional(),
  source: line().optional().describe("The scanned checkout, relative to this file: where resource blocks are read from."),
  architecture: architectureSchema.extend({
    components: z.array(componentSchema.extend({ match: matchSchema.optional() })).min(1).max(MAX_COMPONENTS),
  }),
  severity: z.array(severityOverrideSchema).max(1000).default([]),
  accept: z.array(acceptSchema).max(1000).default([]),
});
export type ArchitectureFile = z.infer<typeof architectureFileSchema>;
export type Accept = z.infer<typeof acceptSchema>;
export type Match = z.infer<typeof matchSchema>;

/**
 * A scan or a comparison with more findings than one document holds. Not a DocumentError:
 * the inputs are valid, there are just too many of them, and a host must not read it as a
 * bad base document and skip the comparison.
 */
export class LimitError extends Error {
  override name = "LimitError";
}

/** A document that does not hold together. `problems` lists each fault as `where: what`. */
export class DocumentError extends Error {
  override name = "DocumentError";
  readonly problems: string[];

  constructor(what: string, problems: string[]) {
    super(`${what}:\n  ${problems.join("\n  ")}`);
    this.problems = problems;
  }
}
