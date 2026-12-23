// Validates a pull request's title + description. Run by .github/workflows/pr-validation.yml
// with PR_TITLE / PR_BODY in the env (never interpolated into the shell — avoids script
// injection from an untrusted PR title/body). Exits non-zero with an actionable message.

const title = (process.env.PR_TITLE ?? "").trim();
const body = process.env.PR_BODY ?? "";

const errors = [];

if (title.length < 10) {
  errors.push(`Title is too short: "${title}". Write a descriptive PR title.`);
}
if (/^(update|wip|fix|changes|misc)\.?$/i.test(title)) {
  errors.push(`Title "${title}" is not descriptive — say what changed and where.`);
}

// Conventional Commits. Pull requests are squash-merged with the PR title as the
// commit subject, and release-please reads those subjects on main: the type decides
// the next version (feat/fix a patch) and which
// CHANGELOG.md section the change lands in, so a non-conforming title silently
// vanishes from the release notes. release-please's own PRs ("chore(main): release …")
// and Dependabot's ("build(deps): …", "ci(deps): …") already conform.
const CONVENTIONAL =
  /^(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(\([a-z0-9 ,_./-]+\))?: .+/i;
// `!` marks a breaking change, which would move the version by more than a patch. No change is
// released that way: a change of behaviour is described in the release and upgrade notes.
if (/^[a-z]+(\([^)]*\))?!:/i.test(title)) {
  errors.push(
    `Title marks a breaking change with "!": "${title}". ` +
      `Drop the "!" and describe the change for the release and upgrade notes.`,
  );
} else if (!CONVENTIONAL.test(title)) {
  errors.push(
    `Title is not a Conventional Commit: "${title}". ` +
      `Use e.g. "fix(engine): handle an empty SARIF run" — release-please and the changelog depend on it. ` +
      `Allowed types: feat, fix, docs, style, refactor, perf, test, build, ci, chore, revert.`,
  );
}

// HTML comments (the template's hints) carry no prose. An unclosed `<!--` hides the
// rest of the description when GitHub renders it, so it counts as running to the end.
function stripComments(text) {
  let out = "";
  let rest = text;
  for (;;) {
    const open = rest.indexOf("<!--");
    if (open === -1) return out + rest;
    out += rest.slice(0, open);
    const close = rest.indexOf("-->", open + 4);
    if (close === -1) return out;
    rest = rest.slice(close + 3);
  }
}

// Description must contain real prose — strip HTML comments, markdown headings,
// and checkbox lines so an unfilled template counts as empty.
const meaningful = stripComments(body)
  .replace(/^#{1,6}\s.*$/gm, "")
  .replace(/^\s*[-*]\s*\[[ xX]\].*$/gm, "")
  .trim();
if (meaningful.length < 15) {
  errors.push(
    "Description is empty. Fill in the “What & why” section of the PR template — " +
      "what the change does and why (link the issue with “Fixes #123”).",
  );
}

if (errors.length > 0) {
  console.error("✗ PR validation failed:\n" + errors.map((e) => `  • ${e}`).join("\n"));
  process.exit(1);
}
console.log("✓ PR title and description look good.");
