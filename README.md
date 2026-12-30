<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/arkwarden-io/.github/main/brand/logo-white.svg">
  <img alt="ArkWarden" src="https://raw.githubusercontent.com/arkwarden-io/.github/main/brand/logo-black.svg" width="240">
</picture>

# ArkWarden Blastmap

Plot security findings on an architecture map, then trace how each one spreads:
where it starts, which components it travels through, and what it puts at risk.
[ArkWarden Diagram](https://github.com/arkwarden-io/arkwarden-diagram) draws; ArkWarden Blastmap explains impact.

![The checkout-platform example](docs/screenshot.png)

`arkwarden-blastmap import` reads SARIF from any scanner (Semgrep, Trivy, Checkov,
CodeQL and others), and the aggregated SARIF of ArkWarden and MegaLinter. It binds each result to a component of your architecture by
file path, Terraform resource or Kubernetes object, works out how the finding
spreads across the connections, and writes one JSON document
([format](docs/FORMAT.md)). `arkwarden-blastmap build` draws that document as a
single standalone HTML file, dark by default with a button for a light theme.
Everything runs offline and gives the same output for the same input.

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
gh release download v0.2.11 -R arkwarden-io/arkwarden-blastmap -p arkwarden-blastmap.mjs -p SHA256SUMS # x-release-please-version
sha256sum --check SHA256SUMS
gh attestation verify arkwarden-blastmap.mjs -R arkwarden-io/arkwarden-blastmap
node arkwarden-blastmap.mjs --version
```

## GitHub Action

The repository root is a GitHub Action (`action.yml`) over the same engine. An earlier step scans and
writes SARIF; the Action imports it onto your architecture file, compares a pull
request with its base branch, writes the job summary and keeps one comment on
the pull request up to date. The recipe below scans with
[ArkWarden Scan](https://github.com/arkwarden-io/arkwarden-scan) and shows its
findings gate in the comment; [Other scanners](#other-scanners) feeds any SARIF
in instead. It uses two jobs. `scan` runs `terraform init` and the scanners over
the pull request's code, so it gets read access to the repository and nothing
else. `map` runs no code from the pull request, so it alone holds the token
permissions: the comment and the code-scanning upload. On a private or internal
repository `map` takes Scan's SARIF as an artifact. The SARIF holds every
finding and any signed-in GitHub user can download a public repository's
artifacts, so there none is uploaded: `map` scans again with
`trust-tree: false`, which runs no Terraform, so it can find fewer findings than
the gate judged. The second scan also does not read the repository's
`.checkov.yaml`, `trivy.yaml` or `.trivyignore`, so findings they skip appear
again and can count for `fail-on`. Nothing is sent to ArkWarden Cloud unless you ask for it: see
[ArkWarden Cloud](#arkwarden-cloud). Replace each
`<full commit SHA>` with the commit the release tag points at, shown on its release page.

```yaml
name: Blastmap

on:
  push:
    branches: [main]
  pull_request:

permissions: {}

jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    permissions:
      contents: read
    outputs:
      gate: ${{ steps.scan.outputs.findings-gate }}
      sarif: ${{ steps.scan.outputs.findings-sarif-path != '' }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false

      # Runs the scanners and writes their findings as one SARIF file;
      # findings-gate is its verdict on them.
      - id: scan
        uses: arkwarden-io/arkwarden-scan@<full commit SHA> # the latest Scan release
        with:
          # A failed or inconclusive gate fails a pull request's check. A push run
          # must succeed: it saves the base document later pull requests compare with.
          fail-on: ${{ github.event_name == 'pull_request' && 'inconclusive' || 'never' }}
          # On a public repository anyone can read the job summary, and a push
          # run would name every finding there.
          details: ${{ (github.event.repository.private || github.event_name == 'pull_request') && 'auto' || 'counts' }}

      # Also after a failed gate, as long as Scan wrote its SARIF. Never on a
      # public repository: anyone signed in could download every finding.
      - if: ${{ !cancelled() && github.event.repository.private && steps.scan.outputs.findings-sarif-path != '' }}
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: scan-sarif
          path: ${{ steps.scan.outputs.findings-sarif-path }}
          retention-days: 1

  map:
    needs: scan
    if: ${{ !cancelled() && needs.scan.outputs.sarif == 'true' }}
    runs-on: ubuntu-latest
    timeout-minutes: 20
    permissions:
      contents: read
      actions: read          # find and download the base branch's blast document
      pull-requests: write   # the sticky comment
      security-events: write # upload the SARIF to code scanning
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0 # full history, so the second scan can read the pull request's base
          persist-credentials: false
      - if: ${{ github.event.repository.private }}
        uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          name: scan-sarif
          path: sarif

      # A public repository has no SARIF artifact: scan the files again,
      # without running any Terraform.
      - id: public-scan
        if: ${{ !github.event.repository.private }}
        uses: arkwarden-io/arkwarden-scan@<full commit SHA> # the latest Scan release
        with:
          trust-tree: false
          details: counts
          fail-on: never # the scan job's verdict is the gate

      # A fork's pull request has a read-only token, which cannot upload.
      - if: ${{ !github.event.pull_request.head.repo.fork }}
        uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        with:
          sarif_file: ${{ github.event.repository.private && 'sarif' || steps.public-scan.outputs.findings-sarif-path }}

      - uses: arkwarden-io/arkwarden-blastmap@<full commit SHA> # v0.2.11 x-release-please-version
        with:
          architecture: blastmap.arch.json
          sarif: ${{ github.event.repository.private && 'sarif/*.sarif' || steps.public-scan.outputs.findings-sarif-path }}
          gate: ${{ needs.scan.outputs.gate }}
          fail-on: new-high
```

`gate` puts Scan's verdict near the top of the comment and the job summary:
`pass`, `fail` (a new finding is high or critical, or an open finding maps to a
required control) or `inconclusive` (the scan could not reach a verdict, which
is never a pass). `fail-on` alone decides what counts as new, and a `pass` or
`fail` gate does not change it: the gate itself blocks a pull request through
Scan's own `fail-on: fail`, which the recipe sets on pull requests only: a failed
push run on the default branch would leave later pull requests without a base.
An `inconclusive` gate is different. The scan did not cover everything, so what
Blastmap compared is not the whole change, and the findings a scanner did not run
for read as fixed. With `fail-on` set, a pull request's step therefore **fails**
on an `inconclusive` gate, even when nothing new is at that severity, and the
comment and the job summary say why. Set `on-inconclusive: warn` to keep the step
green: it then warns, and the comment says it is not a pass. A push only warns
(a failed push run saves no base), and nothing is judged while `fail-on` is `none`.

On a push to the default branch the Action saves the blast document as the
`blastmap-document` artifact. On a pull request it looks for a successful push
run of the **same workflow file** on the pull request's base branch, preferring
the run of the pull request's base commit (`pull_request.base.sha`), downloads
that artifact and compares the pull request against it. When the base commit
has no run with that artifact, it falls back to the latest successful run that
has one, and the summary says so: a finding the base branch gained or lost
since the base commit may then show as new or fixed. Only a push to the **default branch** saves a base, so
a pull request into any other branch (a release branch, a stacked pull request) has
none of its own: it is compared with the default branch's latest base document, and
the summary says so (a finding its base branch gained or lost relative to the default
branch may then show as new or fixed). When there is none (the
first run, an expired artifact, a missing `actions: read`) the summary says why
and shows the pull request's findings alone. What `fail-on` does then is the
`on-missing-base` input's to say: by default (`fail`) the step fails with that
reason, so a required check is never green merely because there was nothing to
compare with; `treat-all-as-new` judges every open finding of the pull request
as new; `warn` only warns, and the comment says the gate was not evaluated.
The comment and the job summary show the gate's state either way.
`base: <path>` compares with a blast document an earlier step wrote instead,
and `base: none` turns both the lookup and the saving off.

**Policy comes from the base.** A pull request controls its own checkout, so an
`accept` or `severity` entry added to its architecture file (`accept: [{"rule": "*"}]`,
or a `severity` override that lowers everything) could hide its own findings from
`fail-on`. On a pull request the Action therefore reads the architecture file at
the pull request's base commit through the contents API (no extra permission
beyond `contents: read`; with `actions/checkout` `path:` the file is looked up by its path in the repository, found by the nearest `.git`) and takes `accept` and `severity` from it; the
components, boundaries and connections still come from the pull request, so a
pull request that adds a service can draw it. An `accept` entry scoped to a
component applies to a finding only when the finding also belongs to that
component under the **base's** `match` rules, so a pull request cannot widen a
component's `match` to bring a new resource under an acceptance; the summary
says when it did. When the pull request adds, changes
or removes policy entries, the job summary and the comment say how many, and the
run warns; they take effect once merged. When the base has no readable
architecture file (a new file, or no `github-token`), no `accept` or `severity`
entry of the pull request is applied. A push to the default branch uses its own
file.

**So does `source`.** On a pull request the resource names are read from the tree the
base file's `source` names. When the base has none, or cannot be read, the file's
`source` is not used. The summary and the comment say so when this differs from the
pull request's file. The `source` input wins over both.

**Suppressions in the SARIF come from the base too.** A scanner such as ArkWarden
Scan writes an inline skip (`#checkov:skip`, `#trivy:ignore`) as a *suppression* on a
result it still reports, and the pull request writes the code that carries it. On a
pull request a suppressed result therefore stays accepted (not counted) only when
the base document has the same finding accepted; a skip the pull request adds is
counted as an open finding, and the summary and the comment say how many, until the
pull request is merged. This is how Scan treats a skip a pull request adds. With
no base document to compare with (the first run, `base: none`, an unreadable
base), the fail-closed reading applies: none of the scanner's suppressions is
honoured on a pull request, and every suppressed result counts as open. A push to
the default branch is the merged state and honours them all, so they are in the
document it saves as the base. Skips that a scanner applies before it writes SARIF
(it drops the result) are a separate matter: see "Other scanners".

| Input | Default | What it does |
| --- | --- | --- |
| `architecture` | (required) | The architecture file, relative to the workspace. On a pull request its `accept` and `severity` are read from the base commit's copy instead. |
| `sarif` | (required) | SARIF files, one path or glob (`*`, `?`, `**`) per line, relative to the workspace or absolute inside it (such as Scan's `findings-sarif-path`). Symlinks are never followed. A result found in more than one file counts once, as its most severe open copy. Match only files your scanners wrote: a pattern that reaches a path a pull request can commit to lets the pull request add results of its own. The run fails when the patterns reach more than 200,000 files and folders, rather than search part of the tree, and when they match more than 500 files or 128 MiB of SARIF together. |
| `source` | the file's `source` | The scanned checkout, to find the Terraform or Kubernetes block a result falls in. On a pull request the file's `source` is read from the base commit's copy. |
| `base` | `artifact` | `artifact`, `none`, or the path of a base blast document. |
| `comment` | `auto` | `full`, `summary`, `off`; `auto` is `full` on private and internal repositories, `summary` on public ones. |
| `plan` | (empty) | Terraform plan digests written by `arkwarden-blastmap plan-digest`, one path or glob per line, one digest per Terraform root. What each plan changes is added to the job summary and the comment: see [Terraform plans in the Action](#terraform-plans-in-the-action). A pattern that matches nothing, or a digest that is not valid, fails the step. Empty turns it off. |
| `plan-summary` | `comment` | `comment` puts the plan's changes in the sticky comment and the job summary; `off` keeps them to the job summary. The Action never edits the pull request's description. |
| `plan-detail` | `auto` | `full` lists each change, what it affects and what it opens; `counts` says how many were replaced, updated, created and deleted. `auto` is `full` on private and internal repositories and `counts` on public ones. |
| `document-artifact` | `auto` | What the `blastmap-document` base artifact holds: `full` (every finding in full) or `redacted` (fingerprints and severities only). `auto` is `full` on private and internal repositories and `redacted` on public ones. |
| `publish-map` | `auto` | `true`, `false`; `auto` uploads the HTML map as the `blastmap-map` artifact on private and internal repositories only. |
| `cloud-upload` | `false` | `false`, `auto`, `true`; `false` sends nothing. `auto` sends the blast document to ArkWarden Cloud when the job has `id-token: write`, and only warns when Cloud refuses it. `true` fails the step when Cloud does not keep it. See [ArkWarden Cloud](#arkwarden-cloud). |
| `cloud-url` | `https://arkwarden.io` | The Cloud to send to: https (http for localhost), on arkwarden.io, a subdomain, localhost or a host in `API_ALLOWED_HOSTS`. |
| `fail-on` | `none` | `new-critical` or `new-high` fails the step when the pull request introduces such a finding. With no base to compare with, `on-missing-base` decides. |
| `on-missing-base` | `fail` | What `fail-on` does on a pull request with no base document (a first run, an expired artifact, no `actions: read`, a renamed workflow, `base: none`): `fail` fails the step with the reason, `treat-all-as-new` counts every open finding as new, `warn` warns and passes. Not used outside a pull request. |
| `on-inconclusive` | `fail` | What `fail-on` does on a pull request when `gate` is `inconclusive` (the scan did not cover everything): `fail` fails the step, `warn` warns and passes. No effect while `fail-on` is `none`; a push only warns. |
| `gate` | (empty) | ArkWarden Scan's `findings-gate` output: `pass`, `fail` or `inconclusive`, shown in the comment and the job summary; any other value fails the run. It does not change what `fail-on` counts; `inconclusive` also fails the step when `fail-on` is set (see `on-inconclusive`). Empty shows nothing. |
| `github-token` | `github.token` | Token for the artifact lookup and the comment. |

Outputs: `findings`, `new`, `fixed`, `unchanged` (accepted risks are not
counted), `compared`, `comment` and `details` (what was published),
`document-path` and `map-path` (files under `RUNNER_TEMP`),
`map-artifact-id`, and `cloud-status` and `cloud-document-id` (see below).

### ArkWarden Cloud

The upload is off by default. To turn it on, set the input and give the job the token
permission:

```yaml
  map:
    permissions:
      # ... those of the map job above, plus:
      id-token: write        # send the blast document to ArkWarden Cloud
    steps:
      # ...
      - uses: arkwarden-io/arkwarden-blastmap@<full commit SHA> # v0.2.11 x-release-please-version
        with:
          # ... those of the map job above, plus:
          cloud-upload: auto
```

The Action then sends the head's blast document (`blast.document/v2`,
the findings of the checked-out commit, not the comparison) to
[ArkWarden Cloud](https://arkwarden.io), gzip-compressed, to `POST /api/v1/ingest/blastmap`.
Cloud reads the repository, the commit and the ref from the job's GitHub OIDC token, so a
pull request's document is kept under its own ref and never replaces the default branch's.
It then uploads on every visibility and every event except a pull request from a fork, which
gets no token and is skipped with a notice. A public repository's document is free; a
private repository's takes a place under the plan's private-repository limit.

- `cloud-upload: auto` never fails the step. A job without
  `id-token: write` is skipped with a notice, and a refusal (a private repository over the
  plan's limit is a 402) is a warning with Cloud's own text.
- `cloud-upload: true` fails the step on anything but a kept document, with that text.
- `cloud-upload: false` (the default) sends nothing and asks for no token.

When Cloud is busy (503) or rate limits the upload (429), the Action tries up to two more
times. It waits as long as Cloud asks, at most 30 seconds each time. A 429
with the code `blastmap_quota` (the organisation holds the most documents it may) is not retried.

`cloud-status` is `created`, `replayed` (the same document again), `replaced` (a different
one for that commit and ref), `refused`, `failed` or `skipped`; `cloud-document-id` is the id
Cloud kept it under, empty when it did not. The token is requested for the audience
`arkwarden-api`, or `GITHUB_OIDC_AUDIENCE` from the job's environment when Cloud is started
with the same value. It is masked, goes only in the one request's `Authorization` header,
and is never sent to a host other than the ones `cloud-url` allows.

### Other scanners

Any scanner that writes SARIF can feed the Action directly. Blastmap then
cannot see the suppressions or skips a pull request adds (an inline skip
comment, a changed scanner config): the scanner drops those findings before it
writes SARIF, so the pull request looks as if it fixed them.
The comment and the job summary name the ignore files the pull request changes
(`.trivyignore`, `trivy.yaml`, `.checkov.yaml`, `.checkov.baseline`,
`.semgrepignore`), so check those before counting a finding as fixed.

```yaml
      # Any scanner that writes SARIF. Let them exit 0 on findings: the Action decides.
      - name: Semgrep
        run: mkdir -p sarif && pipx run semgrep==1.186.0 scan --config auto --sarif --output sarif/semgrep.sarif
      - uses: aquasecurity/setup-trivy@81e514348e19b6112ce2a7e3ecbafe19c1e1f567 # v0.3.1
        with:
          version: v0.76.2
      - name: Trivy
        run: trivy fs --scanners vuln,misconfig --format sarif --output sarif/trivy.sarif .
      - name: Checkov
        run: pipx run checkov==3.4.14 -d infra --soft-fail -o sarif --output-file-path sarif/

      - uses: arkwarden-io/arkwarden-blastmap@<full commit SHA> # v0.2.11 x-release-please-version
        with:
          architecture: blastmap.arch.json
          sarif: sarif/*.sarif
          fail-on: new-high
```

These steps replace the Scan, upload, download, code-scanning and Blastmap steps
of the recipe above, in one job without `security-events: write`, `needs` or
`if`. On a public repository, do not upload the SARIF as an artifact.

### Public repositories

On a public repository anyone can read a pull-request comment and a run's job
summary, and **any signed-in GitHub user can download a run's artifacts**. A
finding's title, rule, file and component tell an attacker where to look, so by
default the Action publishes counts only there:

- the comment says how many findings are new and fixed and, with `gate`, the
  findings gate's verdict, which holds no count and names no finding; nothing
  else;
- the job summary carries the counts table only, unless you set `comment: full`;
- a Terraform plan's changes are shown as counts (how many replaced, updated, created and deleted), unless you set `plan-detail: full`: a plan shows live-state facts the `.tf` diff does not;
- the HTML map is not uploaded, unless you set `publish-map: true`;
- the `blastmap-document` artifact, the base later pull requests compare with,
  is saved from pushes to the default branch as a **redacted baseline**: for
  each finding only its fingerprint, a SHA-256 of the key behind it, its
  severity and whether it is accepted. That is enough to tell a pull request
  what is new, unchanged and fixed (and how severe), and holds no title, rule,
  file or component. The hashes are opaque, not secret: someone who can guess a
  rule, a file and a component can confirm the guess, but cannot read findings
  out. Set `document-artifact: full` to save the whole document instead (it is
  then kept 7 days, and any signed-in GitHub user can download it), or
  `base: none` to save nothing (pull requests are then not compared). A fixed
  finding appears in a comparison by its severity alone.

That is what the Action itself publishes. In the recipe with Scan above, no
findings file is uploaded on a public repository. Scan's job summary and
annotations on a pull request still name the findings that pull request
introduces; a run on the default branch only counts them. A workflow you write
yourself must not upload SARIF as an artifact there.

A pull request from a fork gets a read-only token, so its comment is skipped
with a warning and the job summary still has the result. The Action refuses to
run under `pull_request_target`. It is a composite action: the engine runs from
the committed bundle `action/dist/index.mjs` on the runner's `node` (22 or
later; GitHub-hosted runners have it), and the artifacts are uploaded with
`actions/upload-artifact`.

## Terraform plans

`arkwarden-blastmap plan-digest` and `import --plan` put what a Terraform plan changes on the same
map. A plan carries secrets, so the job that holds the cloud credentials digests it, and only the
digest travels on:

```sh
terraform plan -out tfplan
terraform show -json tfplan > plan.json
arkwarden-blastmap plan-digest plan.json -o plan.digest.json --root envs/prod   # fails closed, writes nothing on error
```

`plan-digest` redacts the plan and keeps only addresses, actions, Terraform's reasons, the names of
the attributes that change, and the values of a short allow-list of exposure settings (CIDR blocks,
ports, protocols, public-access and encryption flags). A value Terraform marks sensitive is dropped
even when its attribute is on the list, and a plan Terraform reports as incomplete is flagged. It
needs only Node: it is part of the same one-file bundle.

Then, in a job with no credentials, bind the changes to your architecture. `--plan` is repeatable, one
digest per Terraform root, each labelled with its `--root` (else its directory):

```sh
arkwarden-blastmap import app.arch.json scan.sarif --plan envs/prod/plan.digest.json --plan envs/dev/plan.digest.json -o app.blast.json
```

Each change binds to a component through `components[].match.resources`, as a finding does. A deleted
or replaced component marks the components connected to it as affected, and a change that opens
access (a CIDR of `0.0.0.0/0`, a public flag, a public-access block turned off) records what the
entry then reaches. The document stays `blast.document/v2`; the new fields are optional
([`changes[]` and `plan`](docs/FORMAT.md#changes-and-plan)). The engine's `renderPlanSummary` writes
them as a plain-language summary, ordered by risk, with no model. The map built from it tints each changing component by its action (with the sign `terraform plan` prints beside the word), outlines the affected ones and lists the changes beside the findings.

### Terraform plans in the Action

Pass the digests as `plan`, and the Action binds each change to your architecture the way `import --plan`
does, then adds a **Terraform plan** section to the job summary (always) and to the Blastmap comment (unless
`plan-summary: off`). It never edits the pull request's description. Each digest is one Terraform root,
labelled with its own `root` (set it with `plan-digest --root`), else the directory it sits in. On a public
repository the section is counts only, unless `plan-detail: full`. A pattern that matches nothing, or a digest
that is not valid, fails the step with an error that names the path and quotes nothing from the file, so a
plan job that did not upload never reads as "no changes".

The plan carries secrets, so use two jobs: the plan job has the cloud credentials and uploads only the
digest; the map job has none and downloads it. The plan job runs on private and
internal repositories only: anyone signed in could download a public
repository's digest.

```yaml
  plan:
    if: ${{ github.event.repository.private }}
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write # your cloud credentials, however you get them
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      # Your usual Terraform and cloud-credential setup goes here.
      - working-directory: envs/prod
        run: |
          terraform init -input=false
          terraform plan -input=false -out tfplan
          terraform show -json tfplan > "$RUNNER_TEMP/plan.json"
      # The plan-digest command ships in the same one-file bundle as the rest of the CLI (see "Try it").
      - env:
          GH_TOKEN: ${{ github.token }}
        run: |
          gh release download v0.2.11 -R arkwarden-io/arkwarden-blastmap -p arkwarden-blastmap.mjs -p SHA256SUMS --dir "$RUNNER_TEMP/bm" # x-release-please-version
          (cd "$RUNNER_TEMP/bm" && sha256sum --check SHA256SUMS)
          mkdir -p digest && node "$RUNNER_TEMP/bm/arkwarden-blastmap.mjs" plan-digest "$RUNNER_TEMP/plan.json" -o digest/plan.digest.json --root envs/prod
      # Only the digest leaves this job: addresses, actions, attribute names and a short allow-list of values.
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: plan-digest
          path: digest/plan.digest.json
          retention-days: 1

  map:
    needs: [scan, plan]   # the scan job of the recipe above
    # Keep this line: `plan` is skipped on a public repository, and without it
    # `map` is skipped too, with no comment and no gate.
    if: ${{ !cancelled() && needs.scan.outputs.sarif == 'true' }}
    runs-on: ubuntu-latest
    # ... the permissions and steps of the map job above, plus:
    steps:
      - if: ${{ needs.plan.result == 'success' }}
        uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          name: plan-digest
          path: plans/prod
      - uses: arkwarden-io/arkwarden-blastmap@<full commit SHA> # v0.2.11 x-release-please-version
        with:
          architecture: blastmap.arch.json
          sarif: ${{ github.event.repository.private && 'sarif/*.sarif' || steps.public-scan.outputs.findings-sarif-path }}
          # Empty when no plan ran (a public repository, a failed plan job).
          plan: ${{ needs.plan.result == 'success' && 'plans/*/plan.digest.json' || '' }}
```

`plan-digest` arrived in v0.2.4: keep the CLI download and the Action pin on the same
release. For several Terraform roots, run the plan job once per root (a matrix), upload each digest under its
own artifact name with a distinct `--root`, and download them with `pattern: plan-digest-*`.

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
| `action.yml`, `action/` | The GitHub Action: `action.yml` at the root (the Marketplace needs it there), and in `action/` its source and the committed bundle `dist/index.mjs`. |
| `schemas/` | JSON Schemas for the blast document, the architecture file and the plan digest, generated from the engine's zod schemas (Apache-2.0). |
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
