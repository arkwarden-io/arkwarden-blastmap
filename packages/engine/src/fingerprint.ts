// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A finding's fingerprint: what stays the same when the same check fires on the same thing
 * in the next scan. A finding's `id` (F01, F02…) is its place in the sorted list and moves
 * whenever a finding is added above it; the fingerprint does not.
 *
 * The key is the canonical rule (so Trivy's and Checkov's ids for one check agree), the
 * component, and what the finding is about: its file plus the name of the resource it sits
 * in (`subjectOf` in merge.ts), or its file alone. Lines are left out:
 * they move whenever code above them changes. The title is left out too, because a merged
 * finding takes its title from whichever scanner is primary, and a dependency's title
 * carries the installed version; it is only a tiebreak for a finding with no rule or no
 * location. A code finding with no resource adds the SARIF `partialFingerprints` its
 * scanner gave, which tell apart two hits of one rule in one file without using the line;
 * the finding then carries `partialDigest`, their own FNV-1a 64, so a comparison can check
 * them too without the raw values. A dependency finding carries `partialDigest` too, of the
 * package it is about, which stays out of the key (so the fingerprints of findings that were
 * already unique do not change) but tells two packages hit by one advisory in one lockfile
 * apart in a comparison.
 *
 * The fingerprint is FNV-1a 64 of the key's UTF-8 bytes, as 16 hex digits: pure (no
 * crypto module, which the engine may not import), the same in any language, short and
 * fixed in length whatever the key holds, and opaque, so it never repeats a file path or
 * rule in a place that shows only counts. It is not a security boundary: a collision only
 * makes two findings look alike to a comparison. Findings whose keys are equal (one
 * advisory twice in one lockfile, say) are told apart by order: the second gets `-2`.
 */

import type { Finding } from "./format.ts";
import { canonicalRule, subjectOf } from "./merge.ts";

/** What the key reads from a finding. */
export type FingerprintInput = Pick<Finding, "rule" | "kind" | "component" | "resource" | "location" | "title">;

/** The UTF-8 bytes of `text`; a lone surrogate becomes U+FFFD, as TextEncoder writes it. */
function utf8(text: string): number[] {
  const bytes: number[] = [];
  for (const char of text) {
    let cp = char.codePointAt(0) as number;
    if (cp >= 0xd800 && cp <= 0xdfff) cp = 0xfffd;
    if (cp < 0x80) bytes.push(cp);
    else if (cp < 0x800) bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp < 0x10000) bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    else bytes.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
  }
  return bytes;
}

/**
 * FNV-1a 64 (offset basis 0xcbf29ce484222325, prime 0x100000001b3) as 16 lowercase hex
 * digits. The 64-bit state is kept in four 16-bit limbs so every product stays exact in a
 * double; the prime is 2^40 + 0x1b3, so multiplying is one small product per limb plus a
 * shift by 40 bits (two limbs and 8 bits).
 */
export function fnv1a64(text: string): string {
  let h0 = 0x2325;
  let h1 = 0x8422;
  let h2 = 0x9ce4;
  let h3 = 0xcbf2;
  for (const byte of utf8(text)) {
    h0 ^= byte;
    const t0 = h0 * 0x1b3;
    let t1 = h1 * 0x1b3 + (t0 >>> 16);
    let t2 = h2 * 0x1b3 + (h0 << 8) + (t1 >>> 16);
    const t3 = h3 * 0x1b3 + (h1 << 8) + (t2 >>> 16);
    h0 = t0 & 0xffff;
    t1 &= 0xffff;
    t2 &= 0xffff;
    h1 = t1;
    h2 = t2;
    h3 = t3 & 0xffff;
  }
  return [h3, h2, h1, h0].map((limb) => limb.toString(16).padStart(4, "0")).join("");
}

/** Whether the key reads `partial`: only a code finding with no resource does. */
function usesPartial(f: FingerprintInput, partial: string | undefined): partial is string {
  return f.kind === "code" && !f.resource && !!partial;
}

/**
 * The text a fingerprint is the hash of. `partial` is the scanner's SARIF
 * `partialFingerprints`, flattened; it is used only by a code finding with no resource.
 */
export function fingerprintKey(f: FingerprintInput, partial?: string): string {
  const rule = canonicalRule(f.rule ?? "");
  let locus = subjectOf(f);
  if (usesPartial(f, partial)) locus = `${locus}#${partial}`;
  const parts = [rule, f.component ?? "", locus];
  if (!rule || !locus) parts.push(f.title);
  return parts.join("\u0000");
}

/**
 * Gives each finding its fingerprint, in list order. Equal keys get `-2`, `-3`… after the
 * first, so every fingerprint in the list is unique. `partial` returns a finding's flattened
 * SARIF `partialFingerprints`, if it had any; a finding whose key reads them also gets
 * `partialDigest`. `identity` returns the package of a dependency finding, which gets
 * `partialDigest` from it in the same way.
 */
export function withFingerprints<T extends FingerprintInput>(
  findings: readonly T[],
  partial: (f: T) => string | undefined = () => undefined,
  identity: (f: T) => string | undefined = () => undefined,
): (T & { fingerprint: string; partialDigest?: string })[] {
  const seen = new Map<string, number>();
  return findings.map((f) => {
    const p = partial(f);
    const hash = fnv1a64(fingerprintKey(f, p));
    const n = (seen.get(hash) ?? 0) + 1;
    seen.set(hash, n);
    const who = f.kind === "dependency" ? identity(f) : undefined;
    const digest = usesPartial(f, p) ? fnv1a64(p) : who ? fnv1a64(who) : undefined;
    return { ...f, fingerprint: n === 1 ? hash : `${hash}-${n}`, ...(digest ? { partialDigest: digest } : {}) };
  });
}
