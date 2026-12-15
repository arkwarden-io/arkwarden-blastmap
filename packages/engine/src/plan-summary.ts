// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The plain-language summary of a blast document's planned changes, as markdown for a pull
 * request comment or a job summary: what the plan does, in the architecture's own words.
 *
 * No model: a template per kind of change and a fallback ("updates `aws_lambda_function.export`:
 * 3 attributes"), so the same document always gives the same text. Ordered by risk:
 *
 * 1. deletions and replacements of assets, with the components connected to them;
 * 2. new exposures (a change that opens access);
 * 3. other replacements and deletions, then updates, then creations, collapsed past a limit;
 * 4. "not on the map": addresses no component matches, so nothing is hidden;
 * 5. "changed outside Terraform": the plan's own drift;
 * 6. moves and imports in one line, and a warning when the plan was incomplete or the digest cut
 *    a change's values (a rule it did not keep may open access, so nothing here says "no exposure").
 *
 * `detail: "counts"` is the headline and the incomplete warning only, for a repository whose plan
 * is not for public eyes. Everything from a document is untrusted text: labels and addresses go
 * through an escape that leaves no markup, mention or link.
 */

import type { BlastDocument, IncompleteReason, PlanChange } from "./format.ts";
import { type Opening, openings } from "./plan.ts";
import { compareText } from "./text.ts";

export type PlanSummaryOptions = {
  /** `full` lists the changes; `counts` only says how many. */
  detail: "full" | "counts";
};

/** How many lines a group keeps before it collapses to a count. */
const LIMIT = 5;
/** How many addresses a "not on the map" or "outside Terraform" line names. */
const NAMED = 8;
/** How many connected components a line names. */
const CONNECTED = 6;

const ENTITY = new Set(["&", "<", ">", '"', "'", "|", "@"]);
const PUNCTUATION = new Set(["\\", "`", "*", "_", "{", "}", "[", "]", "(", ")", "#", "+", "-", ".", "!", "~", ":", "=", "$"]);

/** Bidirectional controls and zero-width characters: they reorder or hide text, so an address or label cannot carry them. */
const INVISIBLE = /[\u200B-\u200D\uFEFF\u202A-\u202E\u2066-\u2069]/g;
const clean = (text: string) => text.replace(INVISIBLE, "");

/** Untrusted text as inert markdown on one line, cut to `max` characters. */
function md(text: string, max = 100): string {
  const chars = [...clean(text).replace(/\s+/g, " ").trim()];
  const cut = chars.length > max ? [...chars.slice(0, max - 1), "…"] : chars;
  return cut.map((ch) => (ENTITY.has(ch) ? `&#${ch.codePointAt(0)};` : PUNCTUATION.has(ch) ? `\\${ch}` : ch)).join("");
}

/** Untrusted text as a code span: no backtick can end it, and a mention inside it does not notify. */
function code(text: string, max = 160): string {
  const flat = [...clean(text).replace(/\s+/g, " ").trim().replaceAll("`", "'")];
  return `\`${(flat.length > max ? [...flat.slice(0, max - 1), "…"] : flat).join("")}\``;
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const nameList = (names: readonly string[]) => names.map((n) => code(n, 60)).join(", ");

/** Terraform's reason, as the clause a sentence needs; `forces` are the attributes that force a replacement. */
function why(change: PlanChange): string | undefined {
  const forces = change.forces_replacement ?? [];
  switch (change.reason) {
    case "replace_because_cannot_update":
      return forces.length ? `${nameList(forces)} cannot be updated in place` : "an attribute cannot be updated in place";
    case "replace_because_tainted":
      return "it is tainted";
    case "replace_by_request":
      return "it was asked to be replaced";
    case "replace_by_triggers":
      return "a replace trigger fired";
    case "delete_because_no_resource_config":
      return "it is no longer in the configuration";
    case "delete_because_no_module":
      return "its module is no longer in the configuration";
    case "delete_because_wrong_repetition":
      return "its count or for_each changed";
    case "delete_because_count_index":
    case "delete_because_each_key":
      return "its index is no longer in range";
    default:
      return forces.length ? `${nameList(forces)} forces it` : undefined;
  }
}

const ORDER_NOTE = {
  "delete-first": " The old one is deleted before the new one is created, so expect downtime.",
  "create-first": " The new one is created before the old one is deleted.",
} as const;

function openingText(found: readonly Opening[]): { verb: string; text: string } {
  const network = found.filter((o): o is Extract<Opening, { kind: "network" }> => o.kind === "network");
  const flags = found.filter((o): o is Extract<Opening, { kind: "flag" }> => o.kind === "flag");
  const parts = [
    ...network.map((o) => `to ${o.cidrs.map((c) => code(c, 60)).join(", ")}${o.ports ? ` on ${md(o.ports, 40)}` : ""}`),
    ...flags.map((o) => `${code(o.attribute, 60)} is now ${code(o.value, 40)}`),
  ];
  return { verb: network.length ? "Opens" : "Makes public", text: [...new Set(parts)].join("; ") };
}

const INCOMPLETE_TEXT: Record<IncompleteReason, string> = {
  "not-complete": "reported the plan as incomplete",
  deferred: "deferred some changes to a later run",
  errored: "stopped with an error",
};

/**
 * The markdown summary of `document`'s planned changes, or an empty string when it holds none.
 * Pure and deterministic.
 */
export function renderPlanSummary(document: BlastDocument, options: PlanSummaryOptions): string {
  if (!document.plan) return "";
  const labels = new Map(document.architecture.components.map((c) => [c.id, c.label]));
  const assets = new Set(document.architecture.components.filter((c) => c.asset).map((c) => c.id));
  const name = (id: string) => md(labels.get(id) ?? id, 60);
  const many = document.plan.roots.length > 1;
  const tag = (c: PlanChange) => (many ? `${code(c.root, 60)}: ` : "");
  const byAddress = (a: PlanChange, b: PlanChange) => compareText(a.root, b.root) || compareText(a.address, b.address);

  const planned = (document.changes ?? []).filter((c) => !c.drift && !c.deposed);
  const deposed = (document.changes ?? []).filter((c) => !c.drift && c.deposed).length;
  const drift = (document.changes ?? []).filter((c) => c.drift).sort(byAddress);
  const live = planned.filter((c) => c.action === "create" || c.action === "update" || c.action === "replace" || c.action === "delete").sort(byAddress);
  const count = (action: string) => live.filter((c) => c.action === action).length;

  const out: string[] = [`**What this plan changes**: ${count("replace")} replaced, ${count("update")} updated, ${count("create")} created, ${count("delete")} deleted.`];
  const incomplete = [...new Set(document.plan.roots.flatMap((r) => r.incomplete ?? []))].sort(compareText) as IncompleteReason[];
  const deferred = document.plan.roots.reduce((n, r) => n + (r.deferred?.length ?? 0), 0);
  const cut = (document.changes ?? []).filter((c) => c.truncated && !c.deposed).sort(byAddress);
  const warnings = [
    ...(incomplete.length
      ? [`> **Incomplete plan.** Terraform ${incomplete.map((r) => (r === "deferred" && deferred ? `deferred ${plural(deferred, "change")} to a later run` : INCOMPLETE_TEXT[r])).join(" and ")}, so the changes here may not be all of them.`]
      : []),
    ...(cut.length
      ? [`> **Plan detail cut.** The digest kept only part of the exposure values of ${plural(cut.length, "change")}: ${cut.slice(0, NAMED).map((c) => code(c.address)).join(", ")}${cut.length > NAMED ? `, and ${cut.length - NAMED} more` : ""}. A rule that is not listed here may open access, so this is not a check that nothing new is exposed.`]
      : []),
  ];
  const tail = warnings.flatMap((w) => ["", w]);
  if (options.detail === "counts") return `${[...out, ...tail].join("\n")}\n`;

  const bullets: string[] = [];
  const capped = (lines: string[]) => {
    bullets.push(...lines.slice(0, LIMIT * 2));
    if (lines.length > LIMIT * 2) bullets.push(`- And ${lines.length - LIMIT * 2} more.`);
  };

  const bound = (c: PlanChange) => c.component != null;
  const onMap = live.filter(bound);
  /** " Connected: A, B." for a delete or replace, naming the components connected to it. */
  const connectedNote = (c: PlanChange) => {
    const near = c.affected ?? [];
    return near.length ? ` Connected: ${near.slice(0, CONNECTED).map(name).join(", ")}${near.length > CONNECTED ? `, and ${near.length - CONNECTED} more` : ""}.` : "";
  };
  const where = (c: PlanChange) => `${md(labels.get(c.component as string) ?? c.component ?? "", 60)} (${code(c.address)})`;

  // 1. Assets deleted or replaced.
  capped(
    onMap
      .filter((c) => (c.action === "replace" || c.action === "delete") && assets.has(c.component as string))
      .map((c) => {
        const reason = why(c);
        const order = c.replace_order ? ORDER_NOTE[c.replace_order] : "";
        return `- ${tag(c)}**${c.action === "replace" ? "Replaces" : "Deletes"}** ${where(c)}${reason ? `: ${reason}` : ""}.${order}${connectedNote(c)}`;
      }),
  );

  // 2. New exposures.
  capped(
    onMap
      .map((c) => ({ c, found: openings(c) }))
      .filter(({ found }) => found.length)
      .map(({ c, found }) => {
        const { verb, text } = openingText(found);
        const entry = c.reaches ? ` ${name(c.reaches.entry)} reaches it.` : "";
        const onward = (c.reaches?.assets ?? []).filter((a) => a !== c.component);
        const leads = onward.length ? ` It leads to ${onward.slice(0, CONNECTED).map(name).join(", ")}.` : "";
        return `- ${tag(c)}**${verb}** ${where(c)}${verb === "Opens" ? " " : ": "}${text}.${entry}${leads}`;
      }),
  );

  // 3. Other replacements and deletions, then updates and creations.
  const others = onMap.filter((c) => (c.action === "replace" || c.action === "delete") && !assets.has(c.component as string));
  capped(
    others.map((c) => {
      const reason = why(c);
      return `- ${tag(c)}${c.action === "replace" ? "Replaces" : "Deletes"} ${where(c)}${reason ? `: ${reason}` : ""}.${c.replace_order ? ORDER_NOTE[c.replace_order] : ""}${connectedNote(c)}`;
    }),
  );
  const quiet = onMap.filter((c) => c.action === "update" || c.action === "create");
  if (quiet.length <= LIMIT) {
    for (const c of quiet) {
      const names = c.changed ?? [];
      const detail = c.action === "update" ? (names.length > 3 ? `${names.length} attributes` : names.length ? nameList(names) : "in place") : "";
      bullets.push(`- ${tag(c)}${c.action === "update" ? "Updates" : "Creates"} ${where(c)}${detail ? `: ${detail}` : ""}.`);
    }
  } else {
    const groups = new Map<string, { updates: number; creates: number }>();
    for (const c of quiet) {
      const key = `${many ? `${c.root}\u0000` : ""}${c.component}`;
      const g = groups.get(key) ?? { updates: 0, creates: 0 };
      if (c.action === "update") g.updates++;
      else g.creates++;
      groups.set(key, g);
    }
    const lines = [...groups.entries()]
      .map(([key, g]) => ({ key, g, label: name(key.slice(key.lastIndexOf("\u0000") + 1)), root: many ? key.slice(0, key.indexOf("\u0000")) : "" }))
      .sort((a, b) => compareText(a.root, b.root) || compareText(a.label, b.label))
      .map(({ g, label, root }) => {
        const parts = [g.updates ? `updates ${g.updates}` : "", g.creates ? `creates ${g.creates}` : ""].filter(Boolean).join(" and ");
        return `- ${root ? `${code(root, 60)}: ` : ""}${parts.charAt(0).toUpperCase()}${parts.slice(1)} on ${label}.`;
      });
    bullets.push(...lines.slice(0, LIMIT));
    if (lines.length > LIMIT) bullets.push(`- And ${plural(lines.length - LIMIT, "more component")} with updates or creations.`);
  }

  // 4. Not on the map.
  const off = live.filter((c) => !bound(c));
  if (off.length) {
    const named = off.slice(0, NAMED).map((c) => `${code(c.address)} (${c.action}${openings(c).length ? ", opens access" : ""})`);
    bullets.push(`- **Not on the map:** ${named.join(", ")}${off.length > NAMED ? `, and ${off.length - NAMED} more` : ""}.`);
  }

  // 5. Changed outside Terraform.
  if (drift.length) {
    const named = drift.slice(0, NAMED).map((c) => `${code(c.address)} (${c.action === "delete" ? "deleted" : "changed"}${c.changed?.length ? `: ${nameList(c.changed.slice(0, 3))}` : ""})`);
    bullets.push(`- **Changed outside Terraform:** ${named.join(", ")}${drift.length > NAMED ? `, and ${drift.length - NAMED} more` : ""}.`);
  }

  // 6. Moves and imports.
  const moved = planned.filter((c) => c.previous_address !== undefined).length;
  const imported = planned.filter((c) => c.importing).length;
  const forgotten = planned.filter((c) => c.action === "forget").length;
  const read = planned.filter((c) => c.action === "read").length;
  const parts = [
    moved ? `${plural(moved, "resource")} moved` : "",
    imported ? `${plural(imported, "resource")} imported` : "",
    forgotten ? `${plural(forgotten, "resource")} forgotten` : "",
    read ? `${plural(read, "data source")} read` : "",
    deposed ? `${plural(deposed, "deposed object")}` : "",
  ].filter(Boolean);
  if (parts.length) bullets.push(`- **Moves, imports and reads:** ${parts.join(", ")}. They change no live infrastructure.`);

  return `${[...out, ...(bullets.length ? ["", ...bullets] : []), ...tail].join("\n")}\n`;
}
