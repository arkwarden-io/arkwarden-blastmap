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
  message: lenient(text),
  locations: lenient(z.array(z.looseObject({ physicalLocation: lenient(physicalLocation) }))),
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
  properties: securitySeverity,
});
type Result = z.infer<typeof resultSchema>;

const sarifSchema = z.looseObject({
  runs: z.array(
    z.looseObject({
      tool: lenient(z.looseObject({ driver: lenient(z.looseObject({ name: lenient(z.string()), rules: lenient(z.array(ruleSchema)) })) })),
      results: lenient(z.array(resultSchema)),
      originalUriBaseIds: lenient(z.record(z.string(), z.looseObject({ uri: lenient(z.string()) }))),
    }),
  ),
});
type BaseIds = Record<string, { uri?: string | undefined }> | undefined;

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
};

function severityFromScore(score: number): Severity {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  return "low";
}

function toolName(raw: string): string {
  for (const [re, name] of TOOL_NAMES) if (re.test(raw)) return name;
  return raw;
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

function classify(tool: string, rule: Rule | undefined, ruleId: string, file: string | undefined): FindingKind {
  const ruleName = rule?.name ?? "";
  if (DEPENDENCY_RULE.test(ruleId) || /PackageVulnerability$/.test(ruleName)) return "dependency";
  if (ruleName === "Misconfiguration" || IAC_TOOLS.has(tool) || IAC_FILE.test(file ?? "")) return "config";
  return "code";
}

function locationOf(physical: z.infer<typeof physicalLocation> | undefined, baseIds: BaseIds, tooLong: { paths: number }): Location | null {
  const uri = physical?.artifactLocation?.uri;
  if (!uri) return null;
  const baseId = physical.artifactLocation?.uriBaseId;
  const base = baseId !== undefined && baseIds && Object.hasOwn(baseIds, baseId) ? baseIds[baseId]?.uri : undefined;
  const file = normalizeUri(uri, base);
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
 * `onWarning` hears, as counts, about results skipped or locations dropped for being too long.
 */
export function readSarif(log: unknown, onWarning?: (warning: string) => void): RawFinding[] {
  const parsed = sarifSchema.safeParse(log);
  if (!parsed.success) throw new Error("not a SARIF log: missing runs[]");
  // What was cut short, reported once at the end as counts.
  const tooLong = { rules: 0, paths: 0 };
  const out: RawFinding[] = [];
  for (const run of parsed.data.runs) {
    const driver = run.tool?.driver;
    const tool = clip(toolName(driver?.name ?? "unknown"), MAX_LINE);
    const rules = driver?.rules ?? [];
    const byId = new Map(rules.map((r) => [r.id, r]));
    const baseIds = run.originalUriBaseIds;

    for (const result of run.results ?? []) {
      const rule = (result.ruleIndex === undefined ? undefined : rules[result.ruleIndex]) ?? byId.get(result.ruleId);
      const ruleId = result.ruleId ?? rule?.id ?? "unknown";
      if (ruleId.length > MAX_LINE) {
        tooLong.rules++;
        continue;
      }
      const location = locationOf(result.locations?.[0]?.physicalLocation, baseIds, tooLong);
      const message = result.message?.text ?? "";

      const score = scoreOf(result.properties?.["security-severity"]) ?? scoreOf(rule?.properties?.["security-severity"]);
      const level = result.level ?? rule?.defaultConfiguration?.level ?? "warning";
      const severity = score !== undefined ? severityFromScore(score) : (LEVEL_SEVERITY.get(level) ?? "medium");

      const kind = classify(tool, rule, result.ruleId ?? "", location?.file);
      let title = ruleTitle(rule, result, ruleId);
      let fix: string | undefined;
      let note: string | undefined;
      if (kind === "dependency") {
        const pkg = messageField(message, "Package");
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
      });
    }
  }
  if (tooLong.rules) onWarning?.(`skipped ${tooLong.rules} SARIF result(s) whose rule id is longer than ${MAX_LINE} characters`);
  if (tooLong.paths) onWarning?.(`dropped ${tooLong.paths} SARIF location(s) whose path is longer than ${MAX_LINE} characters`);
  return out;
}
