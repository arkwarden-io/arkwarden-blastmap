# arkwarden-blastmap

TypeScript monorepo: the ArkWarden Blastmap engine (`packages/engine`), the browser viewer
(`packages/viewer`), a command line over them (`packages/cli`) and the JSON Schemas (`schemas/`).
It reads SARIF, binds each result to a component of an architecture, traces how the finding spreads,
and draws the result as one standalone HTML map. Tests run with `node --test`; Biome lints (its
formatter is off). Node **24** is the floor (`engines`, `.nvmrc`, CI all agree). npm, not pnpm: use
`npm ci`, and a lockfile mismatch is a real failure to fix in the commit.

## Gates

```bash
npm run typecheck:all && npm test && npm run check:imports && npm run knip && npm run lint:ci && npm run lint:ox
```

CI (`.github/workflows/ci.yml`) runs the same set, plus:

- `test:coverage`: the unit suite under c8, then two floors (in `package.json`): one for the engine and the CLI,
  and a lower one for the Action, set where its coverage stood when it was added (raise it as tests land).
  The CLI's and the Action's `main.ts` are entry points and `viewer-assets.ts` is generated, so all three are excluded.
- The **Packages** job: `schemas:check`, `viewer:check`, `build:packages`, `test:packages`, a smoke run
  of the bundle, then `npm run example` and `git diff --exit-code -- examples/`.
- `lint:lockfile`, `reuse lint`, pinact (SHA-pinned actions) and zizmor (workflow lint).
- The **Docs and scripts lint** job: markdownlint (`npm run lint:md`; rules in `.markdownlint.yaml`, files
  in `.markdownlint-cli2.yaml`), actionlint (pinned, checksum-verified) and shellcheck over `scripts/*.sh`.
- The diff-scoped gates in `security-scan.yml`: Semgrep, Trivy secrets and the dependency-CVE gate
  (`scripts/dep-cve-gate.ts`), each failing only on what the branch adds, plus a daily full scan.
  `examples/` and `rules/` are excluded: the example app is vulnerable on purpose.

Never run Biome or any formatter with `--write` over the whole tree; format only the files you changed.

## The engine: `packages/engine`

`@arkwarden/blastmap-engine` is imported by subpath (`./import`, `./diff`, `./html`, `./format`, …; the
`exports` map is its public surface) and ships TypeScript source.

- **Builds.** `npm run build:packages` also writes `packages/engine/dist` (esbuild ESM, zod external,
  plus `.d.ts` from `tsconfig.build.json`) for hosts that vendor the engine as a library. The
  `exports` still point at `src/`; they flip to `dist/` when it is published.
  `tests/engine-dist.test.ts` checks every subpath imports and has a `.d.ts`, and that `dist/`
  imports nothing but zod and its own files.

- **Pure.** No Node built-ins, no DOM (`types: []` in its tsconfig), no `process.env`, and zod its only
  npm dependency. `check:imports` enforces it (`engine-*` rules in `.dependency-cruiser.cjs`). A new
  dependency goes in its `package.json` and the `engine-npm-allowlist` rule together.
- **Reading a file is a port.** `SourceReader` (`bind.ts`) is how the importer looks up the Terraform
  or Kubernetes block a result falls in; the host passes one in. The CLI's reader refuses a path that
  resolves outside the source root, symlinks included (`packages/cli/src/contain.ts`, shared with the
  Action); keep those tests when touching it.
- **Deterministic.** Sort with `compareText` (`text.ts`, code-unit order), never `localeCompare`; the
  same input must give byte-identical output on every machine.
- **One format, in zod.** `format.ts` holds `blastDocumentSchema` and `architectureFileSchema`, and
  `validate.ts` the checks that span fields (unknown component ids, duplicate ids). Change a shape
  there, run `npm run schemas:gen` and commit `schemas/`. Ids are `blast.document/v2` and
  `blast.architecture/v2`; a change an older document would fail is a new version, not an edit,
  and the schema files are named after it (`schemas/document.v2.schema.json`).
- **Rule knowledge** (`rules.ts`): `EXPOSES`, `GRANTS` and `EQUIVALENT_RULES` decide how a config
  finding spreads and which rules of different scanners are one check. A new rule needs a test in
  `tests/rules.test.ts`.

## The viewer: `packages/viewer`

Browser code (`app.ts`), styles and the HTML template. It imports only **types** from the engine
(`viewer-types-only`), so a constant it needs is its own. `npm run viewer:gen` bundles it into
`packages/engine/src/viewer-assets.ts`, which is committed and never edited by hand; `viewer:check`
fails when it is stale. Text from a document reaches the page through `textContent` or SVG
attributes, never `innerHTML`, and the map loads nothing from the network.

## The CLI: `packages/cli`

`arkwarden-blastmap` (`import`, `diff`, `build`, `arch-from`) is a host of the engine.

- Import only `@arkwarden/blastmap-engine/<subpath>` and `node:` modules (`cli-no-npm-imports`).
- **Output must equal the engine's.** `tests/cli.test.ts` runs the commands in a scratch copy of
  `examples/` and compares byte for byte with the engine. A CLI-only tweak to a document is a bug.
- Exit status: 0 success, 1 a failed command (`CommandError`, `DocumentError`), 2 bad arguments.
- `npm run build:packages` bundles `packages/cli/dist/arkwarden-blastmap.mjs` (esbuild; the engine and
  zod inside, zod's licence appended). `tests/cli-bundle.test.ts` checks it imports only `node:`
  modules and runs with no `node_modules`.

## The Action: `action.yml` and `action/`

A composite GitHub Action (`action.yml` at the repository root, so it can be listed on the Marketplace): one node step runs the committed bundle `action/dist/index.mjs`
(`npm run build:action`; the engine and zod inside), then `actions/upload-artifact` saves the
base document and the map. CI's `action-dist` job fails when the bundle differs from what the
source builds to, so rebuild and commit it with any change under `action/src` or the engine;
`action-selftest.yml` runs it on the example.

- Import only `@arkwarden/blastmap-engine/<subpath>`, `@arkwarden/blastmap/contain` (the containment
  check and read cap it shares with the CLI) and `node:` modules (`action-no-npm-imports`).
- **Privacy is the product rule.** On a public repository (or one whose visibility the event does not
  state) the comment, the job summary and the log carry counts only, the map is not uploaded and the
  base artifact is a redacted baseline of fingerprints and severities (`baseline.ts`), unless the
  workflow opts in (`privacy.ts`). Never log a finding's title, rule, file or component.
- Workspace files go through `safe-fs.ts` (no symlinks, nothing outside the workspace, 64 MiB at
  most); logged text goes through `workflow.log` (a `stop-commands` window); document text reaches
  markdown through `md` in `report.ts`. The comment only ever updates a comment `github-actions[bot]`
  (the repository token) or a personal access token's own user wrote; never another bot's.
- The base document is saved only from a push to the default branch (`isDefaultBranchPush`); a
  Cloud upload, when it comes, belongs behind the same gate.

## Examples

`examples/` is generated by `npm run example` from the SARIF under `examples/checkout-platform/`,
and CI fails if it differs from what the code writes. Regenerate and commit it with any change to
what the importer, diff or renderer writes. `scripts/scan.sh` and `scripts/scan-base.sh` re-run the
scanners (Semgrep, Trivy, Checkov) and are run by hand only. The example app is deliberately
vulnerable; that is its purpose.

## Hand-synced with another repo: change one, change both

No test spans two repositories, so nothing catches a drift in these; change both sides together.

- **Blast documents** (`format.ts`, `schemas/`) <=> the ArkWarden Cloud's ingest of them. Widen the
  Cloud first: a document carrying a field or value the Cloud's schema does not accept is refused for
  every user at once, while a Cloud that accepts more than the engine writes fails safe.
- **`arch-from`** (`packages/engine/src/arch-from.ts`) <=> ArkWarden Diagram's `diagram.model/v1`
  (`modelDocumentSchema` in arkwarden-diagram) and ArkWarden Graph's `arkwarden-import/graph/v1` export.
  A new version of either is a new branch in the reader, with a fixture of the real document.

## Conventions

- Every TypeScript and JavaScript file starts with the two-line SPDX header (see CONTRIBUTING.md);
  everything else is covered by `REUSE.toml`.
- Conventional Commits (`.github/COMMIT_CONVENTION.md`). release-please (`release.yml`) owns every
  `version`, `CHANGELOG.md` and `.release-please-manifest.json`; never hand-edit them.
- Pin every action to a full commit SHA with its version comment.
