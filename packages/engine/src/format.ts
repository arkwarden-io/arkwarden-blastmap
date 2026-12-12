// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The two documents blastmap reads and writes, as zod schemas, and their types.
 *
 * - The **blast document** (`blast.document/v1`): an architecture plus the findings on it,
 *   with how each one spreads. `arkwarden-blastmap import` writes it, `arkwarden-blastmap diff` marks two of them
 *   up, and `arkwarden-blastmap build` turns one into the standalone HTML map.
 * - The **architecture file** (`blast.architecture/v1`): what a person writes once per
 *   system. The same architecture, plus how scanner results bind to its components and
 *   which severities and accepted risks apply.
 *
 * `schemas/*.schema.json` are generated from these (`npm run schemas:gen`). Unknown
 * properties are accepted and dropped, so a newer producer does not break an older reader.
 * The shapes here are checked first; `validate.ts` then checks that every id a document
 * names exists.
 */

import { z } from "zod";

/** The id a blast document carries in its `schema` field. */
export const DOCUMENT_SCHEMA = "blast.document/v1" as const;
/** The id an architecture file may carry in its `schema` field. */
export const ARCHITECTURE_SCHEMA = "blast.architecture/v1" as const;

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

const point = z.tuple([z.number(), z.number()]);

const componentSchema = z.object({
  id: z.string().min(1),
  label: z.string(),
  sublabel: z.string().optional(),
  type: z.string().optional().describe("The tone the card is drawn in: frontend, backend, database, cloud, security, messagebus or external."),
  kind: z.string().optional().describe("The small word above the label; the tone's own word when absent."),
  pos: point.describe("[x, y] of the card's top-left corner."),
  size: point.describe("[width, height] of the card."),
  entry: z.boolean().optional().describe("Where an attacker starts: the internet, a public endpoint."),
  asset: z.boolean().optional().describe("What an attacker is after: a data store, a secret."),
});
export type Component = z.infer<typeof componentSchema>;

const boundarySchema = z.object({
  label: z.string(),
  kind: z.string().optional().describe("region (the default) or security-group."),
  wraps: z.array(z.string()).min(1).describe("The ids of the components drawn inside."),
});

const connectionSchema = z.object({
  from: z.string(),
  to: z.string(),
  label: z.string().optional(),
});

const architectureSchema = z.object({
  components: z.array(componentSchema),
  boundaries: z.array(boundarySchema).default([]),
  connections: z.array(connectionSchema).default([]),
});
export type Architecture = z.infer<typeof architectureSchema>;

const locationSchema = z.object({
  file: z.string(),
  line: z.number().int().optional(),
});
export type Location = z.infer<typeof locationSchema>;

const pathSchema = z.object({
  evidence: z.enum(EVIDENCE),
  nodes: z.array(z.string()).min(2).describe("Component ids, in the order the finding spreads through them."),
});
export type Path = z.infer<typeof pathSchema>;

const reporterSchema = z.object({
  tool: z.string(),
  rule: z.string(),
  location: locationSchema.optional(),
});

const findingSchema = z.object({
  id: z.string().min(1),
  severity: z.enum(SEVERITIES),
  tool: z.string(),
  rule: z.string().optional(),
  kind: z.enum(FINDING_KINDS).optional(),
  title: z.string(),
  cwe: z.string().optional(),
  component: z.string().nullable().optional().describe("The component it starts on; null or absent when it binds to none (listed, not drawn)."),
  resource: z.string().optional().describe("The Terraform address or Kubernetes Kind/name it sits in."),
  location: locationSchema.optional(),
  note: z.string().optional(),
  fix: z.string().optional(),
  paths: z.array(pathSchema).default([]),
  impact: z.array(z.string()).default([]).describe("The ids of the assets it puts at risk."),
  also: z.array(reporterSchema).optional().describe("Other scanners that reported the same check on the same component."),
  accepted: z.string().optional().describe("Why the risk is accepted; accepted findings are hidden by default."),
  change: z.enum(CHANGES).optional().describe("Set in a comparison of two scans."),
});
export type Finding = z.infer<typeof findingSchema>;

const compareSchema = z.object({
  base: z.string(),
  head: z.string(),
  new: z.number().int().min(0),
  fixed: z.number().int().min(0),
  unchanged: z.number().int().min(0),
});

export const blastDocumentSchema = z.object({
  schema: z.literal(DOCUMENT_SCHEMA),
  title: z.string().optional(),
  subtitle: z.string().optional(),
  architecture: architectureSchema,
  findings: z.array(findingSchema),
  compare: compareSchema.optional(),
});
export type BlastDocument = z.infer<typeof blastDocumentSchema>;

const matchSchema = z.object({
  paths: z.array(z.string()).optional().describe("Globs over repository-relative paths; ** spans folders. The longest matching glob wins."),
  resources: z.array(z.string()).optional().describe("Terraform addresses or Kubernetes Kind/name; a resource beats any glob."),
});

const severityOverrideSchema = z.object({
  tool: z.string().optional(),
  rule: z.string().describe("A glob over the rule id."),
  severity: z.enum(SEVERITIES),
});

const acceptSchema = z.object({
  rule: z.string().describe("A glob over the rule id of the finding or any scanner that also reported it."),
  component: z.string().optional(),
  reason: z.string().optional(),
});

export const architectureFileSchema = z.object({
  schema: z.literal(ARCHITECTURE_SCHEMA).optional(),
  title: z.string().optional(),
  subtitle: z.string().optional(),
  source: z.string().optional().describe("The scanned checkout, relative to this file: where resource blocks are read from."),
  architecture: architectureSchema.extend({
    components: z.array(componentSchema.extend({ match: matchSchema.optional() })),
  }),
  severity: z.array(severityOverrideSchema).default([]),
  accept: z.array(acceptSchema).default([]),
});
export type ArchitectureFile = z.infer<typeof architectureFileSchema>;
export type Accept = z.infer<typeof acceptSchema>;
export type Match = z.infer<typeof matchSchema>;

/** A document that does not hold together. `problems` lists each fault as `where: what`. */
export class DocumentError extends Error {
  override name = "DocumentError";
  readonly problems: string[];

  constructor(what: string, problems: string[]) {
    super(`${what}:\n  ${problems.join("\n  ")}`);
    this.problems = problems;
  }
}
