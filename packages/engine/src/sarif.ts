// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Reads SARIF 2.1.0 logs into flat, tool-neutral findings. Nothing here knows about the
 * architecture; binding and spreading happen later.
 *
 * Only the part of SARIF blastmap uses is read, and every field of it is optional: a log
 * is refused only when it has no `runs` array, and a field of the wrong type is ignored.
 * Nor does one oversized value refuse it: free text is cut to the document's bounds, a path
 * too long to keep loses its location, and a rule id too long to keep skips its result.
 *
 * Two aggregated forms are read per result rather than per run:
 *
 * - **ArkWarden** (driver `arkwarden`): one run for every scanner, rule ids namespaced
 *   `<scanner>:<rule>`. A result's scanner and bare rule come from its
 *   `arkwarden/scanner` and `arkwarden/rule` properties, else from that prefix, so a
 *   Trivy check reads as Trivy's own SARIF would; a result whose `arkwarden/category` is
 *   not `security` is left out.
 * - **MegaLinter** (driver `MegaLinter`, its runs merged into one): rule ids prefixed
 *   `<linter key>/`, the linters listed in the run's `megalinterLinters` property. One run
 *   per linter (MegaLinter's released reporter, or `SARIF_REPORTER_MERGE_RUNS: false`)
 *   needs nothing special beyond the ` (MegaLinter <key>)` its driver names end in.
 */

import { z } from "zod";

import { type FindingKind, type Location, LINE as MAX_LINE, PROSE as MAX_PROSE, type Severity } from "./format.ts";
import { compareText, escapeRegExp } from "./text.ts";

const LEVEL_SEVERITY: ReadonlyMap<string, Severity> = new Map([
  ["error", "high"],
  ["warning", "medium"],
  ["note", "low"],
  ["none", "low"],
]);
const TOOL_NAMES: readonly (readonly [RegExp, string])[] = [
  [/^semgrep/i, "Semgrep"],
  [/^trivy/i, "Trivy"],
  [/^checkov/i, "Checkov"],
  [/^codeql/i, "CodeQL"],
];
const DEPENDENCY_RULE = /^(CVE|GHSA|PYSEC|RUSTSEC|GO|NSWG|OSV|SNYK)-/i;
/** The scanners ArkWarden names as the `<scanner>:` prefix of a rule id. */
const ARKWARDEN_SCANNERS: ReadonlySet<string> = new Set(["arkwarden", "betterleaks", "checkov", "terraform-fmt", "terraform-validate", "tflint", "trivy"]);
/** What MegaLinter appends to a linter's own driver name. */
const MEGALINTER_SUFFIX = " (MegaLinter ";
const IAC_FILE = /\.(tf|tf\.json|hcl)$/i;
const IAC_TOOLS = new Set(["Checkov", "KICS", "tfsec", "Terrascan"]);

/** A value of the wrong type reads as absent, so one odd field never sinks a whole log. */
const lenient = <T extends z.ZodType>(schema: T) => schema.optional().catch(undefined);

const text = z.looseObject({ text: lenient(z.string()) });
const physicalLocation = z.looseObject({
  artifactLocation: lenient(z.looseObject({ uri: lenient(z.string()), uriBaseId: lenient(z.string()) })),
  region: lenient(z.looseObject({ startLine: lenient(z.number().int().min(1)) })),
});
const securitySeverity = lenient(z.looseObject({ "security-severity": lenient(z.union([z.string(), z.number()])), tags: lenient(z.array(z.string())) }));
const logicalLocation = z.looseObject({
  name: lenient(z.string()),
  fullyQualifiedName: lenient(z.string()),
  kind: lenient(z.string()),
  index: lenient(z.number().int().min(0)),
});
const logicalLocations = lenient(z.array(logicalLocation));

const ruleSchema = z.looseObject({
  id: lenient(z.string()),
  name: lenient(z.string()),
  shortDescription: lenient(text),
  defaultConfiguration: lenient(z.looseObject({ level: lenient(z.string()) })),
  properties: securitySeverity,
});
type Rule = z.infer<typeof ruleSchema>;

const resultSchema = z.looseObject({
  ruleId: lenient(z.string()),
  ruleIndex: lenient(z.number().int()),
  level: lenient(z.string()),
  // What the result is (SARIF 3.27.9, "fail" when absent) and how it stands against the baseline run the scanner compared with (3.27.24).
  kind: lenient(z.string()),
  baselineState: lenient(z.string()),
  message: lenient(text),
  locations: lenient(z.array(z.looseObject({ physicalLocation: lenient(physicalLocation), logicalLocations }))),
  logicalLocations,
  codeFlows: lenient(
    z.array(
      z.looseObject({
        threadFlows: lenient(
          z.array(z.looseObject({ locations: lenient(z.array(z.looseObject({ location: lenient(z.looseObject({ physicalLocation: lenient(physicalLocation) })) }))) })),
        ),
      }),
    ),
  ),
  partialFingerprints: lenient(z.record(z.string(), z.string())),
  // A status is kept whatever its type: only an absent one or "accepted" suppresses.
  suppressions: lenient(z.array(z.looseObject({ status: z.unknown().optional(), justification: lenient(z.string()) }))),
  properties: lenient(
    z.looseObject({
      "security-severity": lenient(z.union([z.string(), z.number()])),
      "arkwarden/scanner": lenient(z.string()),
      "arkwarden/rule": lenient(z.string()),
      "arkwarden/category": lenient(z.string()),
    }),
  ),
});
type Result = z.infer<typeof resultSchema>;

const sarifSchema = z.looseObject({
  runs: z.array(
    z.looseObject({
      tool: lenient(z.looseObject({ driver: lenient(z.looseObject({ name: lenient(z.string()), rules: lenient(z.array(ruleSchema)) })) })),
      results: lenient(z.array(resultSchema)),
      originalUriBaseIds: lenient(z.record(z.string(), z.looseObject({ uri: lenient(z.string()) }))),
      logicalLocations,
      properties: lenient(z.looseObject({ megalinterLinters: lenient(z.array(z.looseObject({ key: lenient(z.string()), name: lenient(z.string()) }))) })),
    }),
  ),
});
type BaseIds = Record<string, { uri?: string | undefined }> | undefined;
type LogicalLocation = z.infer<typeof logicalLocation>;

/** One SARIF result, before it is bound to a component. */
export type RawFinding = {
  tool: string;
  rule: string;
  kind: FindingKind;
  severity: Severity;
  title: string;
  note?: string;
  fix?: string;
  cwe?: string;
  location: Location | null;
  flow: Location[];
  /** The result's SARIF `partialFingerprints`, as `name=value` pairs sorted by name and joined with `,`. */
  partialFingerprints?: string;
  /** The address of a `logicalLocations` entry of kind `resource`: what the result is about, as the scanner names it. */
  resource?: string;
  /**
   * What tells a dependency finding apart from another of the same advisory in the same file:
   * the package it is about (its `Package:` line, else its `partialFingerprints`). Not set for other kinds.
   */
  identity?: string;
  /** Why the result is suppressed in the log (its SARIF `suppressions`), when it is. */
  accepted?: string;
};

function severityFromScore(score: number): Severity {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  return "low";
}

function toolName(raw: string): string {
  // MegaLinter renames a linter's driver "Trivy (MegaLinter REPOSITORY_TRIVY)".
  const suffix = raw.lastIndexOf(MEGALINTER_SUFFIX);
  const name = suffix > 0 && raw.endsWith(")") ? raw.slice(0, suffix) : raw;
  for (const [re, known] of TOOL_NAMES) if (re.test(name)) return known;
  return name;
}

/** Who reported a result and under which rule id, for a run that speaks for several scanners. */
type Attribute = (ruleId: string, result: Result) => { tool: string; rule: string } | undefined;

/**
 * ArkWarden's run: the scanner and bare rule from the result's own properties, else from a
 * known `<scanner>:` prefix of its rule id, so `trivy:AVD-AWS-0092` reads as Trivy's
 * `AVD-AWS-0092` and the rule lists and twins apply to it.
 */
const arkwarden: Attribute = (ruleId, result) => {
  const colon = ruleId.indexOf(":");
  const prefix = colon > 0 && ARKWARDEN_SCANNERS.has(ruleId.slice(0, colon).toLowerCase()) ? ruleId.slice(0, colon) : undefined;
  const scanner = result.properties?.["arkwarden/scanner"]?.trim() || prefix;
  const rule = result.properties?.["arkwarden/rule"]?.trim() || (prefix === undefined ? ruleId : ruleId.slice(colon + 1)) || ruleId;
  return { tool: scanner ? toolName(scanner) : "arkwarden", rule };
};

/** MegaLinter's merged run: `<linter key>/<rule>`, the key one of the linters the run lists. */
function megalinter(linters: readonly { key?: string | undefined; name?: string | undefined }[]): Attribute {
  const byKey = new Map<string, string>();
  for (const l of linters) {
    // A linter with no driver name goes by its key past the language: TERRAFORM_TRIVY reads Trivy.
    if (l.key) byKey.set(l.key, toolName(l.name || l.key.slice(l.key.indexOf("_") + 1)));
  }
  return (ruleId) => {
    const slash = ruleId.indexOf("/");
    const tool = byKey.get(slash > 0 ? ruleId.slice(0, slash) : ruleId);
    return tool === undefined ? undefined : { tool, rule: (slash > 0 ? ruleId.slice(slash + 1) : "") || ruleId };
  };
}

/** How a run's results are attributed, when its driver speaks for several scanners. */
function attributionOf(run: z.infer<typeof sarifSchema>["runs"][number]): Attribute | undefined {
  const name = run.tool?.driver?.name?.trim();
  if (name?.toLowerCase() === "arkwarden") return arkwarden;
  const linters = run.properties?.megalinterLinters;
  return name === "MegaLinter" && linters ? megalinter(linters) : undefined;
}

/**
 * The justification of a suppressed result, or undefined when it is open. A result is
 * suppressed when it has suppressions and every one of them is accepted (no status, or
 * `accepted`); one `underReview` or `rejected` leaves it open (SARIF 2.1.0, 3.27.23).
 */
function suppressionOf(result: Result): string | undefined {
  const list = result.suppressions ?? [];
  if (list.length === 0 || !list.every((s) => s.status === undefined || s.status === "accepted")) return undefined;
  const why = list.map((s) => oneLine(s.justification ?? "")).find((j) => j !== "");
  return clip(why ?? "Suppressed in the scanner's SARIF, with no justification given.", MAX_PROSE);
}

/** The address of the first logical location of kind `resource`, the result's own before the run's table. */
function resourceOf(result: Result, table: readonly LogicalLocation[]): string | undefined {
  for (const own of [...(result.locations?.[0]?.logicalLocations ?? []), ...(result.logicalLocations ?? [])]) {
    const indexed = own.index === undefined ? undefined : table[own.index];
    const kind = own.kind ?? indexed?.kind;
    const address = (own.fullyQualifiedName ?? own.name ?? indexed?.fullyQualifiedName ?? indexed?.name)?.trim();
    if (kind === "resource" && address && address.length <= MAX_LINE) return address;
  }
  return undefined;
}

function decode(uri: string): string {
  try {
    return decodeURIComponent(uri);
  } catch {
    return uri;
  }
}

/** A `security-severity` score, or undefined when it is absent, empty or not a number. */
function scoreOf(value: string | number | undefined): number | undefined {
  const score = typeof value === "string" ? (value.trim() === "" ? Number.NaN : Number(value)) : value;
  return score !== undefined && Number.isFinite(score) ? score : undefined;
}

/** Control, line-separator, bidirectional and hidden characters: none may reach a path that is shown or copied. */
const UNSAFE_IN_PATH = /[\p{Cc}\p{Zl}\p{Zp}\p{Bidi_Control}\u200B\u2060\uFEFF\u{E0000}-\u{E007F}]/gu;

/**
 * A path or `file:` URI with forward slashes and no scheme: `file:///C:/x` and `C:\\x` both
 * read `c:/x` (a drive letter is lower-cased), `file:///home/x` reads `/home/x`.
 */
function plainPath(uri: string): string {
  let path = decode(uri).replace(/\\/g, "/");
  if (/^file:/i.test(path)) path = path.replace(/^file:(?:\/\/(?=\/))?/i, "");
  if (/^\/[A-Za-z]:/.test(path)) path = path.slice(1);
  return /^[A-Za-z]:/.test(path) ? `${path.charAt(0).toLowerCase()}${path.slice(1)}` : path;
}

const isAbsolutePath = (path: string) => path.startsWith("/") || /^[a-z]:/.test(path);

/**
 * `path` with `.` and empty segments dropped and each `..` taking out the segment before
 * it, keeping a leading `/` or `c:/`; undefined when a `..` would climb above the start.
 */
function collapse(path: string): string | undefined {
  const root = /^(?:[a-z]:)?\//.exec(path)?.[0] ?? "";
  const out: string[] = [];
  for (const segment of path.slice(root.length).split("/")) {
    if (segment === "" || segment === ".") continue;
    if (segment !== "..") out.push(segment);
    else if (out.pop() === undefined) return undefined;
  }
  return root + out.join("/");
}

/**
 * SARIF URIs arrive as "api\\src\\x.ts", "./api/x.ts" or "file:///…/x.ts". Relative paths
 * are normalised (`./` and `a/../` collapsed). An absolute one is made relative to the run's
 * base URI when it lies under it (compared folder by folder, so a base of `/src` does not
 * take `/srcs/x.ts`).
 *
 * An absolute path no base accounts for returns undefined: which part of it is the
 * repository cannot be told, and copying it would put the scanning machine's directories
 * (a CI runner's workspace, a home folder) into a document that is often shared. A base
 * that is a filesystem root (`/`, `file:`, `C:/`) accounts for nothing, for the same
 * reason. So does a relative path that climbs above where it starts (`../../etc/passwd`):
 * it names nothing in the repository.
 */
export function normalizeUri(uri: string, baseUri?: string): string | undefined {
  let path = collapse(plainPath(uri));
  if (path === undefined) return undefined;
  if (isAbsolutePath(path)) {
    if (baseUri === undefined) return undefined;
    let base = collapse(plainPath(baseUri)) ?? "";
    if (!base.endsWith("/")) base += "/";
    if (!isAbsolutePath(base) || /^(?:[a-z]:)?\/$/.test(base)) return undefined;
    const drive = /^[a-z]:/.test(base);
    const under = drive ? path.toLowerCase().startsWith(base.toLowerCase()) : path.startsWith(base);
    if (!under) return undefined;
    path = path.slice(base.length);
  }
  return path;
}

/** `value` cut to `max` characters, ending in an ellipsis when it was longer; never splits a surrogate pair. */
function clip(value: string, max: number): string {
  if (value.length <= max) return value;
  let end = max - 1;
  if (/[\ud800-\udbff]/.test(value.charAt(end - 1))) end--;
  return `${value.slice(0, end)}…`;
}

/** Runs of whitespace, line breaks included, as one space: for a field shown on one line. */
const oneLine = (value: string) => value.replace(/\s+/g, " ").trim();

function messageField(message: string, field: string): string | undefined {
  return new RegExp(`^${field}:\\s*(.+)$`, "m").exec(message)?.[1]?.trim();
}

const firstLine = (message: string) => (message.split("\n")[0] ?? "").trim();

function ruleTitle(rule: Rule | undefined, result: Result, ruleId: string): string {
  const short = rule?.shortDescription?.text?.trim();
  if (short && !/^Semgrep Finding:/i.test(short)) return short;
  return firstLine(result.message?.text ?? "") || ruleId;
}

function classify(tool: string, rule: Rule | undefined, ruleId: string, file: string | undefined, iac: boolean): FindingKind {
  const ruleName = rule?.name ?? "";
  if (DEPENDENCY_RULE.test(ruleId) || /PackageVulnerability$/.test(ruleName)) return "dependency";
  if (iac || ruleName === "Misconfiguration" || IAC_TOOLS.has(tool) || IAC_FILE.test(file ?? "")) return "config";
  return "code";
}

function locationOf(physical: z.infer<typeof physicalLocation> | undefined, baseIds: BaseIds, tooLong: { paths: number }): Location | null {
  const uri = physical?.artifactLocation?.uri;
  if (!uri) return null;
  const baseId = physical.artifactLocation?.uriBaseId;
  const base = baseId !== undefined && baseIds && Object.hasOwn(baseIds, baseId) ? baseIds[baseId]?.uri : undefined;
  // Left percent-encoded rather than removed, so the path cannot turn into another file's.
  const file = normalizeUri(uri, base)?.replace(UNSAFE_IN_PATH, (c) => encodeURIComponent(c));
  if (file === undefined || file === "") return null;
  if (file.length > MAX_LINE) {
    tooLong.paths++;
    return null;
  }
  const line = physical.region?.startLine;
  return { file, ...(line === undefined ? {} : { line }) };
}

/**
 * One entry per SARIF result, across every run in the log. Throws when `log` is not SARIF.
 * `onWarning` hears, as counts, about results skipped or locations dropped for being too long,
 * about ArkWarden results left out for not being security findings, and about results left out
 * for not being open findings.
 */
export function readSarif(log: unknown, onWarning?: (warning: string) => void): RawFinding[] {
  const parsed = sarifSchema.safeParse(log);
  if (!parsed.success) throw new Error("not a SARIF log: missing runs[]");
  // What was cut short, reported once at the end as counts.
  const tooLong = { rules: 0, paths: 0 };
  let notSecurity = 0;
  let notOpen = 0;
  const out: RawFinding[] = [];
  for (const run of parsed.data.runs) {
    const driver = run.tool?.driver;
    const runTool = toolName(driver?.name ?? "unknown");
    const rules = driver?.rules ?? [];
    const byId = new Map(rules.map((r) => [r.id, r]));
    const baseIds = run.originalUriBaseIds;
    const attribute = attributionOf(run);

    for (const result of run.results ?? []) {
      // A pass, a check that does not apply, and a result the baseline run had but this one does
      // not (a finding that went away, which Scan writes at level "none") are not open findings.
      if (result.kind === "pass" || result.kind === "notApplicable" || result.baselineState === "absent") {
        notOpen++;
        continue;
      }
      const rule = (result.ruleIndex === undefined ? undefined : rules[result.ruleIndex]) ?? byId.get(result.ruleId);
      const fullId = result.ruleId ?? rule?.id ?? "unknown";
      if (attribute === arkwarden) {
        // ArkWarden runs style, format and validation checks too; they spread nowhere.
        const category = result.properties?.["arkwarden/category"]?.trim().toLowerCase();
        if (category && category !== "security") {
          notSecurity++;
          continue;
        }
      }
      const attributed = attribute?.(fullId, result);
      const tool = clip(attributed?.tool ?? runTool, MAX_LINE);
      const ruleId = attributed?.rule ?? fullId;
      if (ruleId.length > MAX_LINE) {
        tooLong.rules++;
        continue;
      }
      const location = locationOf(result.locations?.[0]?.physicalLocation, baseIds, tooLong);
      const message = result.message?.text ?? "";

      const score = scoreOf(result.properties?.["security-severity"]) ?? scoreOf(rule?.properties?.["security-severity"]);
      const level = result.level ?? rule?.defaultConfiguration?.level ?? "warning";
      const severity = score !== undefined ? severityFromScore(score) : (LEVEL_SEVERITY.get(level) ?? "medium");

      // Everything ArkWarden scans is infrastructure code.
      const kind = classify(tool, rule, attributed ? ruleId : (result.ruleId ?? ""), location?.file, attribute === arkwarden);
      let title = ruleTitle(rule, result, ruleId);
      let fix: string | undefined;
      let note: string | undefined;
      let identity: string | undefined;
      if (kind === "dependency") {
        const pkg = messageField(message, "Package");
        identity = pkg ?? undefined;
        const version = messageField(message, "Installed Version");
        const fixed = messageField(message, "Fixed Version");
        if (pkg) title = `${pkg}${version ? ` ${version}` : ""}: ${title.replace(new RegExp(`^${escapeRegExp(pkg)}:\\s*`, "i"), "")}`;
        if (pkg && fixed) fix = `Upgrade ${pkg} to ${(fixed.split(",")[0] ?? fixed).trim()} or later.`;
      } else {
        note = messageField(message, "Message") ?? (firstLine(message) !== title ? firstLine(message) || undefined : undefined);
      }

      title = clip(oneLine(title), MAX_PROSE);
      if (note) note = clip(note, MAX_PROSE);
      if (fix) fix = clip(fix, MAX_PROSE);

      const cwe = (rule?.properties?.tags ?? []).map((t) => /CWE-\d+/.exec(t)?.[0]).find((t) => t !== undefined && t.length <= MAX_LINE);
      const flow = (result.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? [])
        .map((l) => locationOf(l.location?.physicalLocation, baseIds, tooLong))
        .filter((l): l is Location => l !== null);

      const partial = Object.entries(result.partialFingerprints ?? {})
        .sort(([a], [b]) => compareText(a, b))
        .map(([name, value]) => `${name}=${value}`)
        .join(",");
      const resource = resourceOf(result, run.logicalLocations ?? []);
      const accepted = suppressionOf(result);
      if (kind === "dependency" && !identity && partial) identity = partial;
      if (identity) identity = clip(identity, MAX_LINE);

      out.push({
        tool,
        rule: ruleId,
        kind,
        severity,
        title,
        ...(note ? { note } : {}),
        ...(fix ? { fix } : {}),
        ...(cwe ? { cwe } : {}),
        location,
        flow,
        ...(partial ? { partialFingerprints: partial } : {}),
        ...(resource ? { resource } : {}),
        ...(identity ? { identity } : {}),
        ...(accepted ? { accepted } : {}),
      });
    }
  }
  if (tooLong.rules) onWarning?.(`skipped ${tooLong.rules} SARIF result(s) whose rule id is longer than ${MAX_LINE} characters`);
  if (notSecurity) onWarning?.(`left out ${notSecurity} ArkWarden SARIF result(s) whose arkwarden/category is not security`);
  if (notOpen) onWarning?.(`left out ${notOpen} SARIF result(s) that are not open findings (a pass, not applicable, or absent from the baseline run)`);
  if (tooLong.paths) onWarning?.(`dropped ${tooLong.paths} SARIF location(s) whose path is longer than ${MAX_LINE} characters`);
  return out;
}
