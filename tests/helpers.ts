// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

/** A file under examples/, parsed. */
export function readExample(name: string): unknown {
  return JSON.parse(readFileSync(new URL(`../examples/${name}`, import.meta.url), "utf8"));
}

/** A source port over a directory, as a host binds it. */
export function readerFor(root: string): (file: string) => string | undefined {
  return (file) => {
    try {
      return readFileSync(join(root, file), "utf8");
    } catch {
      return undefined;
    }
  };
}

/** examples/checkout-platform/, the scanned checkout of the example. */
export const exampleRoot = fileURLToPath(new URL("../examples/checkout-platform/", import.meta.url));

/** A file under tests/fixtures/plan/, parsed: a hand-written Terraform plan or architecture. */
// biome-ignore lint/suspicious/noExplicitAny: hand-written JSON the tests reshape freely
export function planFixture(name: string): any {
  return JSON.parse(readFileSync(new URL(`fixtures/plan/${name}`, import.meta.url), "utf8"));
}
