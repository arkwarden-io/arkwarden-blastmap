// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { test } from "node:test";

import { fingerprintKey, fnv1a64, withFingerprints } from "@arkwarden/blastmap-engine/fingerprint";
import type { BlastDocument } from "@arkwarden/blastmap-engine/format";
import { importSarif } from "@arkwarden/blastmap-engine/import";

import { exampleRoot, readerFor, readExample } from "./helpers.ts";

test("FNV-1a 64 matches the published test vectors", () => {
  assert.equal(fnv1a64(""), "cbf29ce484222325");
  assert.equal(fnv1a64("a"), "af63dc4c8601ec8c");
  assert.equal(fnv1a64("foobar"), "85944171f73967e8");
});

test("FNV-1a 64 hashes the UTF-8 bytes, as TextEncoder writes them", () => {
  const reference = (text: string) => {
    let h = 0xcbf29ce484222325n;
    for (const byte of new TextEncoder().encode(text)) h = BigInt.asUintN(64, (h ^ BigInt(byte)) * 0x100000001b3n);
    return h.toString(16).padStart(16, "0");
  };
  for (const text of ["é", "€ bucket", "😀 emoji", "lone \ud800 surrogate", "AWS-0092\u0000invoices\u0000main.tf#invoices"]) assert.equal(fnv1a64(text), reference(text), text);
});

const base = { kind: "config" as const, component: "db", title: "x" };

test("the key: the line and, given a rule and a place, the title are left out", () => {
  const a = fingerprintKey({ ...base, rule: "AWS-0180", resource: "aws_db_instance.orders", location: { file: "main.tf", line: 41 } });
  const b = fingerprintKey({ ...base, rule: "CKV_AWS_17", resource: "aws_db_instance.orders", title: "other words", location: { file: "main.tf", line: 44 } });
  assert.equal(a, b);
});

test("the key: a finding with no location is told apart by its title", () => {
  assert.notEqual(fingerprintKey({ ...base, rule: "R" }), fingerprintKey({ ...base, rule: "R", title: "y" }));
});

test("the key: a code finding with no resource adds its SARIF partialFingerprints", () => {
  const f = { kind: "code" as const, rule: "r", component: "api", title: "t", location: { file: "a.ts", line: 3 } };
  assert.notEqual(fingerprintKey(f, "primaryLocationLineHash=1"), fingerprintKey(f, "primaryLocationLineHash=2"));
  assert.equal(fingerprintKey({ ...f, kind: "config" }, "x"), fingerprintKey({ ...f, kind: "config" }));
});

test("equal keys are told apart by order, so every fingerprint is unique", () => {
  const f = { kind: "dependency" as const, rule: "CVE-1", component: "api", title: "lodash 4.17.20: x", location: { file: "package-lock.json" } };
  const [one, two, three] = withFingerprints([f, { ...f, title: "lodash 4.17.15: x" }, f]);
  assert.match(one!.fingerprint, /^[0-9a-f]{16}$/);
  assert.equal(two!.fingerprint, `${one!.fingerprint}-2`);
  assert.equal(three!.fingerprint, `${one!.fingerprint}-3`);
});

test("one new result renumbers the ids after it but changes no other fingerprint", () => {
  const sarif = ["semgrep", "trivy", "checkov"].map((t) => readExample(`checkout-platform/sarif/${t}.sarif`)) as { runs: { results: { ruleId: string }[] }[] }[];
  const arch = readExample("checkout-platform.arch.json");
  const options = { readSource: readerFor(exampleRoot) };
  const before = importSarif(arch, sarif, options);
  const semgrep = structuredClone(sarif[0]!);
  const run = semgrep.runs[0]!;
  run.results.unshift({ ...structuredClone(run.results[0]!), ruleId: "rules.added-first", locations: [{ physicalLocation: { artifactLocation: { uri: "api/src/new.ts" }, region: { startLine: 1 } } }] } as never);
  const after = importSarif(arch, [semgrep, sarif[1], sarif[2]], options);
  assert.equal(after.findings.length, before.findings.length + 1);
  const ids = (doc: BlastDocument) => new Map(doc.findings.map((f) => [f.fingerprint, f.id]));
  const was = ids(before);
  const now = ids(after);
  for (const fp of was.keys()) assert.ok(now.has(fp), `fingerprint ${fp} kept`);
  assert.ok([...was].some(([fp, id]) => now.get(fp) !== id), "some ids moved");
});

test("a finding whose key reads its partialFingerprints carries their digest, and only then", () => {
  const code = { kind: "code" as const, rule: "r", component: "api", title: "t", location: { file: "a.ts", line: 3 }, partial: "primaryLocationLineHash=1" };
  const [withPartial, configFinding, none] = withFingerprints([code, { ...code, kind: "config" as const }, { ...code, partial: undefined }], (f) => f.partial);
  assert.equal(withPartial!.partialDigest, fnv1a64("primaryLocationLineHash=1"));
  assert.equal(configFinding!.partialDigest, undefined);
  assert.equal(none!.partialDigest, undefined);
});
