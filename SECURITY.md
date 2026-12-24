# Security Policy

ArkWarden Blastmap places security findings from scanners (SARIF) on an architecture map and traces how
each one spreads. This repository is the engine, the viewer, the command line and the GitHub Action. It
runs no hosted service. The engine, the viewer and the CLI make no network requests and need no
credentials; the Action calls the GitHub API with the job's token, and sends the blast document to
ArkWarden Cloud only when `cloud-upload` is turned on. The maps it writes are often shared,
and they describe weaknesses in someone's system, so we take vulnerabilities in how it reads input,
handles the token and publishes those maps seriously.

## Reporting a vulnerability

**Please report privately — do not open a public issue or PR for a suspected vulnerability.**

Use GitHub's private vulnerability reporting for this repository
(<https://github.com/arkwarden-io/arkwarden-blastmap/security/advisories/new>) or email <security@arkwarden.io> with:

- a description of the issue and its impact,
- steps to reproduce (a proof-of-concept if possible),
- affected component (engine, viewer, CLI, Action or schema) and version or commit.

## What to expect

- **Acknowledgement** within 3 working days.
- **Triage and initial assessment** within 10 working days of the report.
- **Coordinated disclosure**: a fix in a new release and a GitHub security advisory, with a CVE where one
  applies, on a timeline agreed with you. Reporters are credited unless they ask not to be.

Once triaged, we aim to ship a fix within:

| Severity | Target |
| --- | --- |
| Critical: actively exploited, or exploitable without authentication | 7 days |
| High | 30 days |
| Medium | 90 days |
| Low | the next scheduled release |

These are targets from triage, not guarantees; if we are going to miss one, we tell you rather than let the
date pass quietly.

How a security fix is released without waiting for the normal cadence is in
[EMERGENCY-RELEASE.md](EMERGENCY-RELEASE.md).

## Safe harbour

If you make a good-faith effort to follow this policy while researching a vulnerability, we will not pursue or
support legal action against you, and we will work with you to understand and resolve the issue quickly. Good
faith means: only test against your own repositories, workflows and files, do not access, modify or retain data that
is not yours, give us reasonable time to fix before public disclosure, and stop as soon as you have enough to
write the report. If you are unsure whether something is in bounds, ask first at <security@arkwarden.io> —
asking is always in bounds.

This is not a bug-bounty programme; we pay no monetary rewards. We do credit researchers unless you would rather
we didn't.

## Scope

In scope for this repository:

- **The HTML map** (`packages/engine/src/html.ts`, `packages/viewer`): a SARIF log, architecture file or blast
  document whose text (a title, a rule message, a file path, a label) runs script in the map, escapes the
  embedded JSON, or makes the map load anything from the network.
- **The engine** (`packages/engine`): hostile SARIF or documents that crash or hang it, or that validation
  accepts and the engine then mishandles.
- **The CLI** (`packages/cli`): reading a file outside the source root when it looks up the Terraform or
  Kubernetes block a result points at, and path handling when it writes output.
- **The GitHub Action** (`action.yml` and `action/`):
  - **the token**: the `github-token` input reaching a log, an output, an artifact or any host other than the
    GitHub API, or a call that needs more than the permissions `action.yml` lists;
  - **GitHub API calls**: requests built from event or input text that reach an endpoint or repository other
    than the one intended;
  - **the base artifact**: a downloaded archive (from another workflow, another repository, or crafted to be
    oversized or malformed) that the Action trusts, unpacks outside memory or lets exhaust it, and a base
    document saved from anything but a push to the default branch;
  - **the gate**: a pull request that hides its own findings from `fail-on` through the architecture file
    (`accept`, `severity`);
  - **the pull-request comment**: document text (a title, rule, file or label) that injects markdown, HTML or
    mentions, and updating or deleting a comment the Action did not write;
  - **file access**: reading or writing through a symlink or outside the workspace, and workflow-command
    injection through anything the Action logs;
  - **public-repository privacy**: on a public repository (or one whose visibility the event does not state)
    a finding's title, rule, file or component reaching the comment, the job summary, the log or an uploaded
    artifact (the base artifact included) without the workflow opting in;
  - the committed bundle in `action/dist` not matching its source.
- **The JSON Schemas** (`schemas/`) where a schema accepts a document the engine would treat unsafely.

Out of scope: vulnerabilities in third-party dependencies with no effect on these components (report them
upstream), the findings themselves (a map is only as accurate as the scanners that fed it), and the
deliberately vulnerable example app in `examples/checkout-platform`.

## Design notes

- The engine never touches the file system, the network or the environment. Reading a source file goes
  through a `SourceReader` the host passes in; the CLI's reader refuses any path that resolves outside the
  source root.
- The map is one file. The document is embedded as JSON with `<`, `>`, `&`, U+2028 and U+2029 escaped, the
  viewer writes text with `textContent`, never `innerHTML` from the document, and nothing is fetched.
- The Action refuses `pull_request_target`, sends the token only to the GitHub API (never to the artifact
  storage host a download redirects to), reads workspace files only through `safe-fs.ts` (no symlinks, nothing
  outside the workspace), and only updates its marked comment when the job token's own account wrote it:
  `github-actions[bot]` through the GitHub Actions app for the repository token, or, for a personal access
  token, the login `/user` returns. A comment by any other bot, app or person is left alone.
- On a public repository (or one whose visibility the event does not state) the comment, the job summary
  and the log carry counts only, and the HTML map is not uploaded, unless the workflow opts in
  (`comment: full`, `publish-map: true`, `document-artifact: full`). With the default `base: artifact`, a
  push to the default branch uploads the base that later pull requests compare with as the
  `blastmap-document` artifact, which any signed-in GitHub user can download on a public repository. There
  it is a redacted baseline (`action/src/baseline.ts`): each finding's fingerprint, a SHA-256 of the key
  behind it, its `partialDigest`, severity and accepted flag, and no title, rule, file or component. The
  hashes are opaque rather than secret (a reader who can guess a rule, a file and a component can confirm
  the guess); they do not let anyone list the findings. `document-artifact: full` saves the whole document
  instead (kept 7 days on a public repository, with a notice in the log); `base: none` saves nothing.
- A pull request must not decide its own gate. The architecture file's `accept` and `severity` entries
  change what `fail-on` counts, so on a pull request the Action reads them from the base commit's copy of
  the file (the contents API, `action/src/policy.ts`) and ignores the pull request's own; only the layout
  (components, boundaries, connections) comes from the head, except that a component-scoped `accept` binds a
  finding by the base's `match` rules, so widening a component's `match` cannot bring new findings under an
  acceptance. A pull request that changes the policy is told
  so in the job summary and the comment, and with no readable base file none of its entries is applied. This
  covers the architecture file only: a scanner's own skips (`#checkov:skip`, `.trivyignore`, a Semgrep
  `nosemgrep`) still come from the pull request's checkout unless the scanner reads them from the base.
- The engine validates every blast document and architecture file with zod, and refuses one that fails.
  SARIF is read leniently: a field of the wrong type reads as absent, and a value longer than a document
  holds is cut short or left out rather than failing the run. The Action's inputs and its event payload
  are checked by hand (`action/src/inputs.ts`, `action/src/event.ts`): each input against its allowed
  values, each workspace path for containment, and only the payload fields the Action reads.

Please report any deviation from the above.
