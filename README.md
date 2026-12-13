# ArkWarden Blastmap

Plot security findings on an architecture map, then trace how each one spreads:
where it starts, which components it travels through, and what it puts at risk.

![The checkout-platform example](docs/screenshot.png)

`arkwarden-blastmap import` reads SARIF from any scanner (Semgrep, Trivy, Checkov,
CodeQL and others), and the aggregated SARIF of ArkWarden and MegaLinter. It binds each result to a component of your architecture by
file path, Terraform resource or Kubernetes object, works out how the finding
spreads across the connections, and writes one JSON document
([format](docs/FORMAT.md)). `arkwarden-blastmap build` draws that document as a
single standalone HTML file. Everything runs offline and gives the same output for
the same input.

## Try it

Needs Node 24 or later.

```sh
npm ci
npm run build:packages
node packages/cli/dist/arkwarden-blastmap.mjs import examples/checkout-platform.arch.json \
  examples/checkout-platform/sarif/*.sarif -o map.blast.json
node packages/cli/dist/arkwarden-blastmap.mjs build map.blast.json -o map.html
```

No architecture file yet? `arkwarden-blastmap arch-from` generates a first one from an
ArkWarden Diagram model or an ArkWarden Graph export; see
[Generating the architecture file](docs/FORMAT.md#generating-the-architecture-file).

Open `map.html`. It makes no network requests. The bundle in `packages/cli/dist`
is one file with no runtime dependencies, so you can copy it anywhere Node runs.

Or download the bundle from a [release](https://github.com/arkwarden-io/arkwarden-blastmap/releases)
and check it before you run it:

```sh
gh release download <tag> -R arkwarden-io/arkwarden-blastmap -p arkwarden-blastmap.mjs -p SHA256SUMS
sha256sum --check SHA256SUMS
gh attestation verify arkwarden-blastmap.mjs -R arkwarden-io/arkwarden-blastmap
node arkwarden-blastmap.mjs --version
```

## GitHub Action

`action/` is a GitHub Action over the same engine. Your earlier steps run the
scanners and write SARIF; the Action imports it onto your architecture file,
compares a pull request with its base branch, writes the job summary and keeps
one comment on the pull request up to date.

```yaml
name: Blastmap

on:
  push:
    branches: [main]
  pull_request:

permissions: {}

jobs:
  blastmap:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read         # find and download the base branch's blast document
      pull-requests: write  # the sticky comment
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      # Any scanner that writes SARIF. Let them exit 0 on findings: the Action decides.
      - name: Semgrep
        run: mkdir -p sarif && pipx run semgrep==1.186.0 scan --config auto --sarif --output sarif/semgrep.sarif
      - uses: aquasecurity/setup-trivy@81e514348e19b6112ce2a7e3ecbafe19c1e1f567 # v0.3.1
        with:
          version: v0.76.2
      - name: Trivy
        run: trivy fs --scanners vuln,misconfig --format sarif --output sarif/trivy.sarif .
      - name: Checkov
        run: pipx run checkov -d infra --soft-fail -o sarif --output-file-path sarif/

      - uses: arkwarden-io/arkwarden-blastmap/action@92c80c0765512c25f91db7373361a079865a2d3c46a567d91638ad7bb06bcb3f # v0.2.0
        with:
          architecture: blastmap.arch.json
          sarif: sarif/*.sarif
          fail-on: new-high
```

On a push to the default branch the Action saves the blast document as the
`blastmap-document` artifact. On a pull request it looks for a successful push
run of the **same workflow file** on the pull request's base branch, preferring
the run of the pull request's base commit (`pull_request.base.sha`), downloads
that artifact and compares the pull request against it. When the base commit
has no run with that artifact, it falls back to the latest successful run that
has one, and the summary says so: a finding the base branch gained or lost
since the base commit may then show as new or fixed. When there is none (the
first run, an expired artifact, a missing `actions: read`) the summary says why
and shows the pull request's findings alone; `fail-on` is then not evaluated.
`base: <path>` compares with a blast document an earlier step wrote instead,
and `base: none` turns both the lookup and the saving off.

| Input | Default | What it does |
| --- | --- | --- |
| `architecture` | (required) | The architecture file, relative to the workspace. |
| `sarif` | (required) | SARIF files, one path or glob (`*`, `?`, `**`) per line. Symlinks are never followed. The run fails when the patterns reach more than 200,000 files and folders, rather than search part of the tree. |
| `source` | the file's `source` | The scanned checkout, to find the Terraform or Kubernetes block a result falls in. |
| `base` | `artifact` | `artifact`, `none`, or the path of a base blast document. |
| `comment` | `auto` | `full`, `summary`, `off`; `auto` is `full` on private and internal repositories, `summary` on public ones. |
| `publish-map` | `auto` | `true`, `false`; `auto` uploads the HTML map as the `blastmap-map` artifact on private and internal repositories only. |
| `fail-on` | `none` | `new-critical` or `new-high` fails the step when the pull request introduces such a finding. |
| `github-token` | `github.token` | Token for the artifact lookup and the comment. |

Outputs: `findings`, `new`, `fixed`, `unchanged` (accepted risks are not
counted), `compared`, `comment` and `details` (what was published),
`document-path` and `map-path` (files under `RUNNER_TEMP`), and
`map-artifact-id`.

### Public repositories

On a public repository anyone can read a pull-request comment and a run's job
summary, and **any signed-in GitHub user can download a run's artifacts**. A
finding's title, rule, file and component tell an attacker where to look, so by
default the Action publishes counts only there:

- the comment says how many findings are new and fixed, and nothing else;
- the job summary carries the counts table only, unless you set `comment: full`;
- the HTML map is not uploaded, unless you set `publish-map: true`;
- the `blastmap-document` artifact, which holds every finding, is still saved
  from pushes to the default branch so pull requests have a base, but kept for
  7 days instead of the repository's default. To stop saving it, set
  `base: none` (pull requests are then not compared), or keep the whole
  workflow in a private repository.

A pull request from a fork gets a read-only token, so its comment is skipped
with a warning and the job summary still has the result. The Action refuses to
run under `pull_request_target`. It is a composite action: the engine runs from
the committed bundle `action/dist/index.mjs` on the runner's `node` (22 or
later; GitHub-hosted runners have it), and the artifacts are uploaded with
`actions/upload-artifact`.

## In the viewer

- Filter by severity, scanner and path evidence (proven, reachable or inferred).
- **Only reachable from the internet** keeps only findings with a path from an
  entry component.
- **Show every path at once** overlays every visible path, faintly, so you can
  see where they converge.
- Click a finding or a badge on the map to trace it. The component it starts in
  glows, and the components it puts at risk get a dashed outline.
- **Copy fix task** copies a markdown task, including the path, for a coding agent.
- When two scanners report the same check, they appear as one finding marked
  "2 scanners agree".
- Findings you have accepted in the architecture file stay hidden until you
  turn on **Show accepted findings**.
- The detail panel lists the other findings whose paths run through the
  selected finding's component, so you can see where one fix cuts several paths.
- **Group by resource** collects findings under the Terraform resource,
  Kubernetes object or file they came from.
- `arkwarden-blastmap diff` compares two scans. The viewer then shows what a change
  introduces and what it fixes; see [Comparing two scans](docs/FORMAT.md#comparing-two-scans).

Rule knowledge (what exposes a resource to the internet, what grants broad
access, which Trivy and Checkov rules are the same check) covers AWS, Azure,
GCP and Kubernetes, and lives in `packages/engine/src/rules.ts`.

## What is in the repository

| Path | What it is |
| --- | --- |
| `packages/engine` | `@arkwarden/blastmap-engine`: SARIF reading, binding, spreading, merging, diffing and the HTML renderer. Pure TypeScript: no Node built-ins, no DOM, and zod its only dependency. |
| `packages/viewer` | The browser code and styles of the map, bundled into the engine by `npm run viewer:gen`. |
| `packages/cli` | `@arkwarden/blastmap`: the `arkwarden-blastmap` command, bundled to one file by esbuild. |
| `action/` | The GitHub Action (`action.yml`), its source and the committed bundle `dist/index.mjs`. |
| `schemas/` | JSON Schemas for the blast document and the architecture file, generated from the engine's zod schemas (Apache-2.0). |
| `examples/` | A small, deliberately vulnerable app, real scanner output for it, and the maps built from it. |

## The example

`examples/checkout-platform/` is a small, deliberately vulnerable app: an
Express API, a Python worker and Terraform for AWS.
`examples/checkout-platform/sarif/` holds real Semgrep (custom rules in
`rules/`), Trivy and Checkov output for it, and `scripts/scan.sh` regenerates
that output. `examples/checkout-platform.arch.json` maps the code and
resources to components, and `npm run example` imports the SARIF and builds
the map: 70 raw results, 55 findings after merging, 3 of them accepted.

`examples/checkout-platform/sarif-base/` is the same app before a change that
made the database private and added invoice callbacks (`scripts/scan-base.sh`
recreates it). `examples/checkout-platform.diff.html` compares the two: the
change adds 6 findings, including an SSRF path from the internet to the invoices
bucket, and fixes the public database.

## Development

```sh
npm ci
npm test                 # node --test
npm run typecheck:all    # tests and scripts, the engine, the viewer, the CLI and the Action
npm run example          # re-import the example SARIF, diff it, rebuild both maps
npm run build:action     # rebuild the committed Action bundle, action/dist
npm run lint:md          # markdownlint
```

[CONTRIBUTING.md](CONTRIBUTING.md) lists every gate CI runs, and [AGENTS.md](AGENTS.md)
the conventions the code follows.

Visual design follows [Archify](https://github.com/tt-a1i/archify)'s design system; see `NOTICE`.

## License

GNU Affero General Public License v3.0 only. See `LICENSE`. The JSON Schemas in
`schemas/` are Apache-2.0, so anyone can validate or build against the formats.
