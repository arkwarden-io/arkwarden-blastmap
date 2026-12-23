# Contributing to ArkWarden Blastmap

Thank you for helping. This page is the process: setting up, checking a change, and getting it merged. By participating you agree to abide by the [Code of Conduct](CODE_OF_CONDUCT.md).

## Workflow

- Fork the repository (or branch, if you have write access) and open the pull request against `main`.
- Name the branch after the change's type: `fix/sarif-region`, `feat/gcp-exposure-rules`, `docs/format`.
- Keep pull requests focused: one logical change each. A bug fix includes a test that fails without the fix.
- Title the pull request as a Conventional Commit (see [Commit messages](#commit-messages)): it is squash-merged with the title as the commit subject, which release-please reads.
- Say in the description what changes and why, and how you tested it. The PR validation check fails on a title that is not a Conventional Commit and on an empty or unfilled template.
- A pull request merges once every check is green, the [CLA](#contributor-license-agreement) check included.

## Contributor License Agreement

Contributions are accepted under the [Contributor License Agreement](CLA.md). ArkWarden Blastmap is AGPL-3.0-only, and the project owner may also offer it under other licence terms. That only works if every contribution can be relicensed, which is the right the CLA grants. A DCO sign-off isn't enough: it says you had the right to submit the change, but grants no relicensing right.

The `cla` workflow asks on your first pull request: comment

> I have read the CLA Document and I hereby sign the CLA

once, and it covers all your later pull requests. The `CLA` status check can't go green, so the pull request can't merge, until every author of its commits has signed.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/), as [.github/COMMIT_CONVENTION.md](.github/COMMIT_CONVENTION.md) describes:

```text
fix(engine): bind a result on the last line of a Terraform block
feat(viewer): filter findings by component
ci: pin actions to commit SHAs
```

Types: `feat`, `fix`, `refactor`, `perf`, `test`, `docs`, `style`, `ci`, `build`, `chore`, `revert`. Never mark a change as breaking, with `!` or a `BREAKING CHANGE:` footer: the title check refuses `!`. Say in the pull request what users must change, for the release and upgrade notes. Describe only what the diff changes.

## Setting up

ArkWarden Blastmap is a TypeScript monorepo (the engine, the viewer, the CLI and the GitHub Action). It needs **Node 24** (`engines`, `.nvmrc`) and **npm**, not pnpm:

```bash
npm ci
```

[README.md](README.md) covers what is in the repository. [AGENTS.md](AGENTS.md) covers the conventions the code follows (the engine boundary, the generated files, the CLI rules), and applies to people as much as to coding agents.

## Checking a change

Run the gates CI runs before you push:

```bash
npm run typecheck:all      # tests and scripts, the engine, the viewer, the CLI and the Action
npm test                   # unit tests (node --test)
npm run lint:ci            # Biome
npm run lint:ox            # oxlint
npm run check:imports      # import rules (.dependency-cruiser.cjs)
npm run knip               # unused files, exports and dependencies
npm run build:packages     # the CLI bundle
npm run test:packages      # the schemas and the bundle
npm run build:action       # the Action bundle, action/dist
npm run lint:md            # markdownlint
```

A change to a document's shape needs `npm run schemas:gen`, a change under `packages/viewer` needs `npm run viewer:gen`, a change to what the importer writes needs `npm run example`, and a change under `action/src` or the engine needs `npm run build:action`; commit what they write. CI checks all four (the Action's through the `action-dist` job, which fails when `action/dist` differs from what the source builds to), and also runs the coverage floor (`npm run test:coverage`: one floor for the engine and the CLI, a lower one for the Action), `reuse lint`, pinact and zizmor. Its **Docs and scripts lint** job runs markdownlint (`npm run lint:md`), actionlint over the workflows and shellcheck over `scripts/*.sh`; it only reports, so fix what it flags by hand.

Never commit credentials, tokens or customer data, in code, tests or fixtures. The example app is deliberately vulnerable; its placeholder values are not secrets, and a new one must not look like a real key.

## Releases

Releases are automated with [release-please](https://github.com/googleapis/release-please) (`.github/workflows/release.yml`). On every push to `main` it keeps a `chore(main): release X.Y.Z` pull request up to date, with the next version derived from the Conventional Commit subjects since the last release and the `CHANGELOG.md` entry they make. Merging that pull request tags `vX.Y.Z`, creates the GitHub release, and attaches the CLI bundle `arkwarden-blastmap.mjs`, its `SHA256SUMS` and a build provenance attestation to it.

Never hand-edit a `version` in a `package.json`, `CHANGELOG.md` or `.release-please-manifest.json`: release-please owns all three, and `release-please-config.json` lists the files it keeps in step. While the version is below 1.0.0, a breaking change bumps the minor and a `feat` or `fix` bumps the patch.

## Licence headers

Every TypeScript and JavaScript file starts with:

```ts
// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only
```

Put it below a shebang line, if there is one. Files that take no comment (JSON, Markdown, images, the lockfile) are covered by [REUSE.toml](REUSE.toml). `reuse lint` checks the whole repository; `pipx run reuse lint` runs it locally.

## Security scans

`.github/workflows/security-scan.yml` runs Semgrep and Trivy on every pull request and fails it only on what the branch adds: a Semgrep finding, a committed secret, or a HIGH/CRITICAL vulnerability with a fix available. A daily scan covers the whole tree. `examples/` and `rules/` are out of scope, since the example app is vulnerable on purpose. A test must not hold a secret-shaped value: generate keys at run time instead.

## Pinning GitHub Actions

Pin every third-party action to a **full commit SHA** with a trailing version comment, never a moving tag:

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
```

A SHA can't be force-moved; a tag can. The `pinact` job checks it, and Dependabot rewrites the SHA and the comment on each upstream release.

## Reporting a vulnerability

Don't open a public issue or pull request for one: follow [SECURITY.md](SECURITY.md).
