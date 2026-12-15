// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Import gate: no cycles, and the edges that keep the engine, the viewer and the CLI
 * what they claim to be.
 *
 *   npm run check:imports
 *
 * Type-only imports count like any other: a type edge is still compile-time coupling.
 *
 * Parser: TypeScript 7 ships no JS compiler API, which is what dependency-cruiser's TS
 * extractor needs, so it parses with swc (`@swc/core`). That is also why every run ends
 * in a `missing-typescript-transpiler` warning.
 *
 * The engine is a workspace package, so a `@arkwarden/blastmap-engine/<subpath>` import resolves to
 * its real path under packages/engine/src and reads as a local dependency here.
 */

/** The engine's own source, and the only npm packages it may import. */
const ENGINE = "^packages/engine/";
const ENGINE_ALLOWED_PACKAGES = ["zod"];

/** The npm packages the CLI bundles beside the engine: ArkWarden's own plan redaction, which imports nothing. */
const CLI_BUNDLED_PACKAGES = ["@arkwarden/core"];

const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const NPM = ["npm", "npm-dev", "npm-optional", "npm-peer", "npm-bundled", "npm-no-pkg", "npm-unknown"];

/** @type {import("dependency-cruiser").IConfiguration} */
module.exports = {
  forbidden: [
    {
      name: "no-circular",
      comment:
        "An import cycle. Module evaluation order inside a cycle is whichever file loads first, " +
        "so a binding can be read before it is initialised. Move the shared piece into a module " +
        "both sides import.",
      severity: "error",
      from: { path: "^(packages/(engine|viewer|cli)|action)/src/" },
      to: { circular: true },
    },
    {
      name: "engine-npm-allowlist",
      comment:
        "packages/engine imports an npm package it does not declare. Its runtime dependencies " +
        "(" + ENGINE_ALLOWED_PACKAGES.join(", ") + ") are the whole list: a new one is a decision " +
        "about what every host of the engine now installs, so add it here AND to " +
        "packages/engine/package.json together.",
      severity: "error",
      from: { path: ENGINE },
      to: {
        dependencyTypes: NPM,
        pathNot: ENGINE_ALLOWED_PACKAGES.map((name) => `(^|/)node_modules/${escapeRegex(name)}/`),
      },
    },
    {
      name: "engine-no-node",
      comment:
        "packages/engine imports a Node built-in. The engine runs in a browser as well as on a " +
        "server, so anything that needs the outside world (reading a source file) comes in " +
        "through a port its host binds.",
      severity: "error",
      from: { path: "^packages/engine/src/" },
      to: { dependencyTypes: ["core"] },
    },
    {
      name: "engine-self-contained",
      comment:
        "A relative import in packages/engine that leaves packages/engine/src. Everything the " +
        "engine needs ships with it.",
      severity: "error",
      from: { path: "^packages/engine/src/" },
      to: { dependencyTypes: ["local"], pathNot: "^packages/engine/src/" },
    },
    {
      name: "viewer-types-only",
      comment:
        "packages/viewer imports something it would have to bundle. The viewer runs in the page " +
        "the engine writes, which loads nothing else: it may take types from the engine, and " +
        "its own files.",
      severity: "error",
      from: { path: "^packages/viewer/src/" },
      to: { dependencyTypesNot: ["type-only"], pathNot: "^packages/viewer/src/" },
    },
    {
      name: "cli-no-npm-imports",
      comment:
        "packages/cli imports an npm package. Its bundle has no runtime dependencies: the engine " +
        "(which dependency-cruiser sees as a local path, being a workspace) is bundled in, and " +
        "anything else would have to be bundled too. Take it from the engine or from node:, or " +
        "list it in CLI_BUNDLED_PACKAGES once the bundle test shows it adds no import beyond node:.",
      severity: "error",
      from: { path: "^packages/cli/src/" },
      to: { dependencyTypes: NPM, pathNot: CLI_BUNDLED_PACKAGES.map((name) => `(^|/)node_modules/${escapeRegex(name)}/`) },
    },
    {
      name: "action-no-npm-imports",
      comment:
        "action/ imports an npm package. Its bundle has no runtime dependencies and the runner " +
        "does not run `npm ci`: the engine (a workspace, which dependency-cruiser sees as a " +
        "local path) is bundled in, and anything else would have to be bundled too. Use the " +
        "engine's exports or node:, or add the package here deliberately.",
      severity: "error",
      from: { path: "^action/src/" },
      to: { dependencyTypes: NPM },
    },
  ],
  options: {
    doNotFollow: { path: "node_modules" },
    tsPreCompilationDeps: true,
    parser: "swc",
    enhancedResolveOptions: {
      exportsFields: ["exports"],
      conditionNames: ["import", "require", "node", "default", "types"],
      extensions: [".ts", ".mjs", ".js", ".json"],
    },
  },
};
