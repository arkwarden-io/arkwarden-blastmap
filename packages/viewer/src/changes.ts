// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The viewer's reading of a document's planned changes (`changes[]` and `plan`): which cards
 * are tinted and outlined, the order of the change list, and the words for each. No DOM, so
 * the tests run it under node.
 *
 * Every mark has words and a sign beside its colour. "Opens access" is what the document
 * says in `reaches`; the viewer does not judge a change's values itself.
 */

import type { BlastDocument, PlanChange } from "@arkwarden/blastmap-engine/format";

/** The actions that change something live, worst first. */
const LIVE_ACTIONS = ["delete", "replace", "update", "create"] as const;
export type LiveAction = (typeof LIVE_ACTIONS)[number];

/** The signs `terraform plan` itself prints. */
export const ACTION_SIGN: Record<LiveAction, string> = { delete: "-", replace: "-/+", update: "~", create: "+" };

const liveAction = (c: PlanChange): LiveAction | undefined =>
  c.drift || c.deposed ? undefined : (LIVE_ACTIONS as readonly string[]).includes(c.action) ? (c.action as LiveAction) : undefined;

/** The word for any change, the ones that alter nothing live included. */
export function actionWord(c: PlanChange): string {
  if (c.drift) return c.action === "delete" ? "deleted outside Terraform" : "changed outside Terraform";
  if (c.deposed) return "deposed object";
  if (c.action === "no-op") return c.importing ? "import" : "move";
  return c.action;
}

export type Mark = {
  /** The worst planned action on the component, when it is changing. */
  action?: LiveAction;
  /** How many planned changes it has. */
  count: number;
  /** Connected to a deletion or replacement, or an asset that a change opens the way to. */
  affected: boolean;
};

/** What to draw on each component. Components with nothing to draw are left out. */
export function componentMarks(changes: readonly PlanChange[]): Map<string, Mark> {
  const marks = new Map<string, Mark>();
  const at = (id: string): Mark => {
    let mark = marks.get(id);
    if (!mark) {
      mark = { count: 0, affected: false };
      marks.set(id, mark);
    }
    return mark;
  };
  for (const c of changes) {
    const action = liveAction(c);
    if (!action) continue;
    for (const id of [...(c.affected ?? []), ...(c.reaches?.assets ?? [])]) if (id !== c.component) at(id).affected = true;
    if (c.component == null) continue;
    const mark = at(c.component);
    mark.count++;
    if (!mark.action || LIVE_ACTIONS.indexOf(action) < LIVE_ACTIONS.indexOf(mark.action)) mark.action = action;
  }
  return marks;
}

/** The text of a changing card's tag: `-/+ REPLACE`, with how many more changes it has. */
export const tagText = (action: LiveAction, count: number) => `${ACTION_SIGN[action]} ${action.toUpperCase()}${count > 1 ? ` +${count - 1}` : ""}`;

/** The list's sections: what the plan changes, what changed outside it, and what alters nothing live. */
export function changeSections(changes: readonly PlanChange[], assets: ReadonlySet<string>): { planned: number[]; unmapped: number[]; drift: number[]; quiet: number[] } {
  const risk = (c: PlanChange) => {
    const action = liveAction(c) as LiveAction;
    const destroys = action === "delete" || action === "replace";
    if (destroys && c.component != null && assets.has(c.component)) return 0;
    if (c.reaches) return 1;
    return destroys ? 2 : action === "update" ? 3 : 4;
  };
  const text = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
  const at = (i: number) => changes[i] as PlanChange;
  const byAddress = (a: number, b: number) => text(at(a).root, at(b).root) || text(at(a).address, at(b).address);
  const all = changes.map((_, i) => i);
  const live = all.filter((i) => liveAction(at(i))).sort((a, b) => risk(at(a)) - risk(at(b)) || byAddress(a, b));
  return {
    planned: live.filter((i) => at(i).component != null),
    unmapped: live.filter((i) => at(i).component == null),
    drift: all.filter((i) => at(i).drift).sort(byAddress),
    quiet: all.filter((i) => !at(i).drift && !liveAction(at(i))).sort(byAddress),
  };
}

/** What the reader must know before trusting the list: an incomplete plan, or values the digest cut. */
export function planWarnings(document: Pick<BlastDocument, "plan" | "changes">): string[] {
  const roots = document.plan?.roots ?? [];
  const many = roots.length > 1;
  const why = { "not-complete": "Terraform reported it as incomplete", deferred: "some changes are deferred to a later run", errored: "it stopped with an error" };
  const out = roots
    .filter((r) => r.incomplete?.length)
    .map((r) => `Incomplete plan${many ? ` for ${r.label}` : ""}: ${(r.incomplete ?? []).map((i) => why[i]).join(", ")}. The changes here may not be all of them.`);
  const cut = (document.changes ?? []).filter((c) => !c.deposed && (c.truncated || c.values?.some((v) => v.before_hidden || v.after_hidden))).length;
  if (cut) out.push(`Plan detail cut or hidden on ${cut} change${cut > 1 ? "s" : ""}: a rule that is not shown may open access.`);
  return out;
}

/** A value before and after, as the detail panel shows it. */
export function valueText(v: NonNullable<PlanChange["values"]>[number]): string {
  const one = (x: unknown, hidden: boolean | undefined) => {
    if (x !== undefined) return Array.isArray(x) ? x.map(String).join(", ") || "none" : String(x);
    if (hidden === undefined) return "not set or not shown";
    return hidden ? "hidden (sensitive or too long)" : "not set";
  };
  const before = one(v.before, v.before_hidden);
  if (v.unknown) return `${before} → known after apply`;
  // Only two values that are there can be called the same: two hidden ones may differ.
  if (v.before !== undefined && JSON.stringify(v.before) === JSON.stringify(v.after)) return `${before} (unchanged)`;
  return `${before} → ${one(v.after, v.after_hidden)}`;
}
