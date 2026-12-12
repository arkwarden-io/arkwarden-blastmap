<!--
Thanks for contributing to ArkWarden Blastmap! Keep the diff minimal and scoped to one
concern. The PR-validation check requires a Conventional Commit title and a filled-in description.
-->

## What & why

<!-- What does this change do, and why? Link any related issue: "Fixes #123". -->

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Refactor / tech debt
- [ ] Documentation
- [ ] CI / tooling

## Checklist

- [ ] `npm run typecheck:all` passes.
- [ ] `npm run lint:ci` (Biome) passes.
- [ ] `npm test` passes (added/updated tests where it makes sense).
- [ ] If a document field changed, `npm run schemas:gen` was re-run; if the viewer changed, `npm run viewer:gen` was re-run.
- [ ] For security-sensitive changes (what the HTML map embeds, file access in the CLI), I considered the adversarial surface.
