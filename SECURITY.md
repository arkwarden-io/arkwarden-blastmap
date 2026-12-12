# Security Policy

ArkWarden Blastmap places security findings from scanners (SARIF) on an architecture map and traces how
each one spreads. This repository is the engine, the viewer and the command line. It runs no hosted
service, makes no network requests and needs no credentials. The maps it writes are often shared, and
they describe weaknesses in someone's system, so we take vulnerabilities in how it reads input and writes
those maps seriously.

## Reporting a vulnerability

**Please report privately — do not open a public issue or PR for a suspected vulnerability.**

Use GitHub's private vulnerability reporting for this repository
(<https://github.com/arkwarden-io/arkwarden-blastmap/security/advisories/new>) or email **security@arkwarden.io** with:

- a description of the issue and its impact,
- steps to reproduce (a proof-of-concept if possible),
- affected component (engine, viewer, CLI or schema) and version or commit.

We aim to acknowledge within **3 working days** and to agree a remediation timeline after triage. Please give us
a reasonable window to fix and release before any public disclosure (coordinated disclosure).

## Safe harbour

If you make a good-faith effort to follow this policy while researching a vulnerability, we will not pursue or
support legal action against you, and we will work with you to understand and resolve the issue quickly. Good
faith means: only test against your own repositories and files, do not access, modify or retain data that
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
- Every input is validated with zod before it is used. SARIF is read leniently (a field of the wrong type
  reads as absent), and a blast document or architecture file that fails validation is refused.

Please report any deviation from the above.
