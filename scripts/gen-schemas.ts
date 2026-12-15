// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Write the open JSON Schemas for the engine's documents, or check they are current.
 *
 *   npm run schemas:gen     write schemas/*.schema.json
 *   npm run schemas:check   fail when a committed schema differs from what the zod schemas
 *                           in packages/engine generate (CI runs this)
 *
 * The schemas are generated, never hand-edited: the engine's zod schemas are what the code
 * enforces, so a schema derived from them cannot drift from the code. `io: "input"`
 * describes what a reader may send: a field with a default (a finding's `paths`) is
 * optional there. Unknown properties are allowed, as they are by the engine, which drops
 * them.
 */

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { ARCHITECTURE_SCHEMA, architectureFileSchema, blastDocumentSchema, DOCUMENT_SCHEMA } from "@arkwarden/blastmap-engine/format";
import { PLAN_DIGEST_SCHEMA, planDigestSchema } from "@arkwarden/blastmap-engine/plan-digest";
import { z } from "zod";

/** Where the published schemas live, until they have a home of their own. */
const ID_BASE = "https://github.com/arkwarden-io/arkwarden-blastmap/schemas";

type SchemaSpec = { file: string; title: string; description: string; schema: z.ZodType };

const SCHEMAS: SchemaSpec[] = [
  {
    file: "document.v2.schema.json",
    title: `Blast document (${DOCUMENT_SCHEMA})`,
    description:
      "An architecture and the security findings on it: where each finding starts, how it spreads (paths graded proven, reachable or inferred) and which assets it puts at risk. What `arkwarden-blastmap import` and `arkwarden-blastmap diff` write and `arkwarden-blastmap build` draws. Every string is plain text, never markup.",
    schema: blastDocumentSchema,
  },
  {
    file: "architecture.v2.schema.json",
    title: `Architecture file (${ARCHITECTURE_SCHEMA})`,
    description:
      "A system's architecture as a person writes it once: components, boundaries and connections, plus how scanner results bind to the components, severity overrides and accepted risks. What `arkwarden-blastmap import` reads beside the SARIF logs.",
    schema: architectureFileSchema,
  },
  {
    file: "plan-digest.v1.schema.json",
    title: `Terraform plan digest (${PLAN_DIGEST_SCHEMA})`,
    description:
      "What `arkwarden-blastmap plan-digest` keeps of a redacted `terraform show -json` plan: each change's address, action, reason and changed attribute names, and the values of a short allow-list of exposure attributes. Never a sensitive value, a variable or provider configuration. What `arkwarden-blastmap import --plan` reads.",
    schema: planDigestSchema,
  },
];

const MAX_SAFE = Number.MAX_SAFE_INTEGER;

function renderSchema(spec: SchemaSpec): string {
  const body = z.toJSONSchema(spec.schema, {
    target: "draft-2020-12",
    io: "input",
    // zod bounds an integer to the safe range; that is noise in a published schema.
    override: ({ jsonSchema }) => {
      if (jsonSchema.maximum === MAX_SAFE) delete jsonSchema.maximum;
      if (jsonSchema.minimum === -MAX_SAFE) delete jsonSchema.minimum;
    },
  });
  const { $schema, ...rest } = body;
  return `${JSON.stringify({ $schema, $id: `${ID_BASE}/${spec.file}`, title: spec.title, description: spec.description, ...rest }, null, 2)}\n`;
}

const dir = join(import.meta.dirname, "..", "schemas");
const check = process.argv.includes("--check");
let stale = 0;

for (const spec of SCHEMAS) {
  const path = join(dir, spec.file);
  const next = renderSchema(spec);
  if (check) {
    let current = "";
    try {
      current = readFileSync(path, "utf8");
    } catch {
      /* missing counts as stale */
    }
    if (current !== next) {
      stale++;
      console.error(`schemas/${spec.file} is out of date`);
    }
  } else {
    mkdirSync(dir, { recursive: true });
    writeFileSync(path, next);
    console.log(`wrote schemas/${spec.file}`);
  }
}

if (stale > 0) {
  console.error("run `npm run schemas:gen` and commit the result");
  process.exit(1);
}
