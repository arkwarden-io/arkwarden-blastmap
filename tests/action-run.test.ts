// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { closeSync, cpSync, ftruncateSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import type { BlastDocument } from "@arkwarden/blastmap-engine/format";

import { stickyMarker, upsertStickyComment } from "../action/src/comment.ts";
import type { GitHub } from "../action/src/github.ts";
import { resolveInside } from "../action/src/inputs.ts";
import { run } from "../action/src/run.ts";
import { readRegularFile, safeSourceReader } from "../action/src/safe-fs.ts";
import { createWorkflow, type Host } from "../action/src/workflow.ts";
import { readExample } from "./helpers.ts";

const scratch = mkdtempSync(join(tmpdir(), "blastmap-action-run-"));
after(() => rmSync(scratch, { recursive: true, force: true }));
let dirs = 0;
const freshDir = () => {
  const dir = join(scratch, `d${dirs++}`);
  mkdirSync(dir, { recursive: true });
  return dir;
};

/** A host whose standard output is captured. */
function host(env: Record<string, string | undefined>, fetch: typeof globalThis.fetch = (async () => new Response("{}", { status: 404 })) as typeof globalThis.fetch) {
  const out: string[] = [];
  const h: Host = { env, cwd: scratch, fetch, stdout: (text) => void out.push(text) };
  return { host: h, stdout: () => out.join("") };
}

/** A one-file stored zip archive, as upload-artifact writes one. */
function zipOne(name: string, text: string): Buffer {
  const data = Buffer.from(text);
  const nameBytes = Buffer.from(name);
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt32LE(data.length, 18);
  local.writeUInt32LE(data.length, 22);
  local.writeUInt16LE(nameBytes.length, 26);
  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt32LE(data.length, 20);
  central.writeUInt32LE(data.length, 24);
  central.writeUInt16LE(nameBytes.length, 28);
  const directory = Buffer.concat([central, nameBytes]);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(1, 8);
  end.writeUInt16LE(1, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(30 + nameBytes.length + data.length, 16);
  return Buffer.concat([local, nameBytes, data, directory, end]);
}

describe("the runner protocol (workflow.ts)", () => {
  it("prints log lines inside a stop-commands window with an unguessable token", () => {
    const { host: h, stdout } = host({});
    const workflow = createWorkflow(h);
    workflow.log("::error::forged\r::warning::also ##[error]legacy");
    workflow.log("second");
    const text = stdout();
    const windows = [...text.matchAll(/::stop-commands::([0-9a-f]{32})\n([\s\S]*?)\n::\1::\n/g)];
    assert.equal(windows.length, 2);
    assert.notEqual(windows[0]?.[1], windows[1]?.[1]);
    assert.equal(windows[0]?.[2], "::error::forged\n::warning::also\n##[error]legacy");
    // Nothing outside the windows: every forged command sits inside one.
    assert.equal(text.replace(/::stop-commands::([0-9a-f]{32})\n[\s\S]*?\n::\1::\n/g, ""), "");
  });

  it("escapes a command's message so it cannot start another command", () => {
    const { host: h, stdout } = host({});
    const workflow = createWorkflow(h);
    workflow.warning("100%\r\n::error::forged");
    workflow.error("a\nb");
    workflow.notice("%0A");
    assert.equal(stdout(), "::warning::100%25%0D%0A::error::forged\n::error::a%0Ab\n::notice::%250A\n");
  });

  it("writes each output in a heredoc whose delimiter a value cannot guess", () => {
    const file = join(freshDir(), "output");
    const { host: h } = host({ GITHUB_OUTPUT: file });
    const workflow = createWorkflow(h);
    const sneaky = "line\narkwarden_blastmap_00000000-0000-0000-0000-000000000000\ninjected<<EOF\nx";
    workflow.setOutput("a", sneaky);
    workflow.setOutput("b", "plain");
    const text = readFileSync(file, "utf8");
    const blocks = [...text.matchAll(/^(\w+)<<(arkwarden_blastmap_[0-9a-f-]{36})\n([\s\S]*?)\n\2\n/gm)];
    assert.deepEqual(
      blocks.map((b) => [b[1], b[3]]),
      [
        ["a", sneaky],
        ["b", "plain"],
      ],
    );
    assert.notEqual(blocks[0]?.[2], blocks[1]?.[2]);
    assert.ok(!sneaky.includes(blocks[0]?.[2] ?? ""));
  });

  it("without GITHUB_OUTPUT, logs the output inside a window rather than as a command", () => {
    const { host: h, stdout } = host({});
    createWorkflow(h).setOutput("x", "::error::y");
    assert.match(stdout(), /^::stop-commands::[0-9a-f]{32}\noutput x=::error::y\n::[0-9a-f]{32}::\n$/);
  });
});

type FakeComment = { id: number; body: string; user: { type: string; login: string }; performed_via_github_app?: { slug: string } | null };

/** A fake of the issue-comment API, recording what was patched and posted. */
function commentApi(comments: FakeComment[], self: string | null) {
  const calls: { method: string; url: string; body?: unknown }[] = [];
  const github: GitHub = {
    apiUrl: "https://api.github.test",
    token: "t",
    repository: "acme/shop",
    fetch: (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      calls.push({ method, url, ...(init?.body ? { body: JSON.parse(String(init.body)) } : {}) });
      if (url.endsWith("/user")) return self ? Response.json({ login: self }) : new Response('{"message":"Resource not accessible by integration"}', { status: 403 });
      if (method === "GET" && url.includes("/issues/7/comments")) return Response.json(url.includes("page=1") ? comments : []);
      if (method === "PATCH") return Response.json({});
      if (method === "POST") return Response.json({ id: 99 }, { status: 201 });
      return new Response("{}", { status: 404 });
    }) as typeof fetch,
  };
  return { github, calls };
}

describe("the sticky comment's ownership (comment.ts)", () => {
  const marker = stickyMarker("blastmap.arch.json");
  const body = `${marker}\ncounts`;
  const comment = (id: number, login: string, type: string, extra: Partial<FakeComment> = {}): FakeComment => ({ id, body: `${marker}\nold`, user: { login, type }, ...extra });

  it("updates the marker comment the repository token wrote", async () => {
    const { github, calls } = commentApi([comment(1, "github-actions[bot]", "Bot", { performed_via_github_app: { slug: "github-actions" } })], null);
    assert.deepEqual(await upsertStickyComment(github, 7, body, marker), { action: "updated", id: 1 });
    assert.ok(calls.some((c) => c.method === "PATCH" && c.url.endsWith("/issues/comments/1")));
  });

  it("leaves a marker pasted by another bot, another app or a person alone and posts its own", async () => {
    for (const forged of [
      comment(2, "evil-app[bot]", "Bot"),
      comment(3, "github-actions[bot]", "Bot", { performed_via_github_app: { slug: "evil-app" } }),
      comment(4, "mallory", "User"),
      comment(5, "github-actions[bot]", "User"),
    ]) {
      const { github, calls } = commentApi([forged], null);
      assert.deepEqual(await upsertStickyComment(github, 7, body, marker), { action: "created", id: 99 }, forged.user.login);
      assert.ok(!calls.some((c) => c.method === "PATCH"));
    }
  });

  it("updates the comment of the user a personal access token belongs to, and no one else's", async () => {
    const { github, calls } = commentApi([comment(6, "mallory", "User"), comment(7, "me", "User")], "me");
    assert.deepEqual(await upsertStickyComment(github, 7, body, marker), { action: "updated", id: 7 });
    assert.ok(calls.some((c) => c.method === "PATCH" && c.url.endsWith("/issues/comments/7")));
  });

  it("refuses a body without the marker, and truncates one GitHub would reject", async () => {
    const { github, calls } = commentApi([], null);
    await assert.rejects(upsertStickyComment(github, 7, "no marker", marker), /does not carry the marker/);
    await upsertStickyComment(github, 7, `${marker}\n${"x".repeat(70_000)}`, marker);
    const posted = calls.find((c) => c.method === "POST")?.body as { body: string };
    assert.ok(posted.body.length < 65_536);
    assert.match(posted.body, /\(truncated\)\n$/);
  });
});

describe("workspace access (safe-fs.ts, inputs.ts)", () => {
  const root = freshDir();
  mkdirSync(join(root, "src"));
  mkdirSync(join(root, "..cfg"));
  mkdirSync(join(scratch, "outside-ws"), { recursive: true });
  writeFileSync(join(root, "src", "main.tf"), "inside\n");
  writeFileSync(join(root, "..cfg", "a.json"), "{}");
  writeFileSync(join(scratch, "outside-ws", "secret.tf"), "secret\n");
  let linked = true;
  try {
    symlinkSync(join(scratch, "outside-ws", "secret.tf"), join(root, "src", "link.tf"), "file");
  } catch {
    linked = false;
  }

  it("resolveInside keeps a path in the workspace, ..names included", () => {
    assert.equal(resolveInside(root, "..cfg/a.json", "base"), join(root, "..cfg", "a.json"));
    assert.throws(() => resolveInside(root, "../x.json", "base"), /outside the workspace/);
    assert.throws(() => resolveInside(root, join(scratch, "outside-ws", "secret.tf"), "base"), /outside the workspace/);
  });

  it("readRegularFile reads a file and refuses what is missing, not a file, outside or too large", () => {
    assert.equal(readRegularFile(root, join(root, "src", "main.tf"), "x"), "inside\n");
    assert.throws(() => readRegularFile(root, join(root, "src", "nope.tf"), "x"), /does not exist/);
    assert.throws(() => readRegularFile(root, join(root, "src"), "x"), /is not a regular file/);
    assert.throws(() => readRegularFile(root, join(scratch, "outside-ws", "secret.tf"), "x"), /outside the workspace/);
    const huge = join(root, "huge.sarif");
    const fd = openSync(huge, "w");
    ftruncateSync(fd, 64 * 1024 * 1024 + 1);
    closeSync(fd);
    assert.throws(() => readRegularFile(root, huge, "sarif"), /huge\.sarif is larger than 64 MiB/);
  });

  it("readRegularFile refuses a symlink", { skip: !linked }, () => {
    assert.throws(() => readRegularFile(root, join(root, "src", "link.tf"), "x"), /symlink/);
  });

  it("the source reader reads inside the source root only", () => {
    const read = safeSourceReader(root, join(root, "src"));
    assert.equal(read("main.tf"), "inside\n");
    assert.equal(read("../..cfg/a.json"), undefined);
    assert.equal(read("../../outside-ws/secret.tf"), undefined);
    assert.equal(read(join(scratch, "outside-ws", "secret.tf")), undefined);
    assert.equal(read(""), undefined);
    if (linked) assert.equal(read("link.tf"), undefined);
  });
});

describe("the Action's run (run.ts)", () => {
  it("refuses to run under pull_request_target", async () => {
    const { host: h, stdout } = host({ GITHUB_EVENT_NAME: "pull_request_target", INPUT_ARCHITECTURE: "a.json", INPUT_SARIF: "*.sarif", GITHUB_WORKSPACE: freshDir() });
    assert.equal(await run(h), 1);
    assert.match(stdout(), /^::error::this Action must not run under pull_request_target/);
  });

  it("on a public repository, the log, the job summary and the comment carry counts only", async () => {
    const workspace = freshDir();
    const examples = fileURLToPath(new URL("../examples/", import.meta.url));
    cpSync(join(examples, "checkout-platform.arch.json"), join(workspace, "checkout-platform.arch.json"));
    cpSync(join(examples, "checkout-platform"), join(workspace, "checkout-platform"), { recursive: true });
    const temp = freshDir();
    const event = join(temp, "event.json");
    const baseSha = "b".repeat(40);
    writeFileSync(event, JSON.stringify({ repository: { visibility: "public", default_branch: "main" }, pull_request: { number: 7, base: { ref: "main", sha: baseSha } } }));
    const summaryFile = join(temp, "summary.md");
    const outputFile = join(temp, "output");
    const baseDocument = readExample("checkout-platform.base.blast.json") as BlastDocument;

    const posted: string[] = [];
    const fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (url.includes("/actions/workflows/ci.yml/runs?")) {
        return Response.json({
          workflow_runs: [{ id: 11, run_number: 4, event: "push", conclusion: "success", head_branch: "main", head_sha: baseSha, head_repository: { full_name: "acme/shop" } }],
        });
      }
      if (url.includes("/actions/runs/11/artifacts")) return Response.json({ artifacts: [{ id: 21, name: "blastmap-document" }] });
      if (url.includes("/actions/artifacts/21/zip")) return new Response(new Uint8Array(zipOne("blastmap.blast.json", JSON.stringify(baseDocument))));
      if (method === "GET" && url.includes("/issues/7/comments")) return Response.json([]);
      if (method === "POST" && url.endsWith("/issues/7/comments")) {
        posted.push((JSON.parse(String(init?.body)) as { body: string }).body);
        return Response.json({ id: 1 }, { status: 201 });
      }
      return new Response('{"message":"Not Found"}', { status: 404 });
    }) as typeof globalThis.fetch;

    const { host: h, stdout } = host(
      {
        GITHUB_WORKSPACE: workspace,
        GITHUB_EVENT_NAME: "pull_request",
        GITHUB_EVENT_PATH: event,
        GITHUB_REPOSITORY: "acme/shop",
        GITHUB_WORKFLOW_REF: "acme/shop/.github/workflows/ci.yml@refs/pull/7/merge",
        GITHUB_STEP_SUMMARY: summaryFile,
        GITHUB_OUTPUT: outputFile,
        RUNNER_TEMP: temp,
        INPUT_ARCHITECTURE: "checkout-platform.arch.json",
        INPUT_SARIF: "checkout-platform/sarif/*.sarif",
        INPUT_GITHUB_TOKEN: "t0ken",
      },
      fetch,
    );
    assert.equal(await run(h), 0);

    const log = stdout();
    const summary = readFileSync(summaryFile, "utf8");
    assert.equal(posted.length, 1);
    const comment = posted[0] as string;
    assert.match(summary, /\| \*\*total\*\* \| \d+ \| \d+ \| \d+ \|/);
    assert.match(summary, /at the pull request&#39;s base commit \\\(run 4\\\)/); // as md() escapes it
    assert.match(comment, /\d+ new, \d+ fixed/);
    assert.match(log, /finding\(s\): \d+ new, \d+ fixed, \d+ unchanged/);

    const diff = JSON.parse(readFileSync(join(temp, "arkwarden-blastmap", "blastmap.diff.json"), "utf8")) as BlastDocument;
    const secrets = new Set<string>();
    for (const doc of [diff, baseDocument]) {
      for (const f of doc.findings) {
        secrets.add(f.title);
        if (f.rule) secrets.add(f.rule);
        if (f.location) secrets.add(f.location.file);
        if (f.resource) secrets.add(f.resource);
      }
      for (const c of doc.architecture.components) {
        if (c.label) secrets.add(c.label);
        if (c.id.length >= 4) secrets.add(c.id);
      }
    }
    assert.ok(secrets.size > 20);
    for (const [where, text] of [
      ["log", log],
      ["job summary", summary],
      ["comment", comment],
    ] as const) {
      const lower = text.toLowerCase();
      const leaked = [...secrets].filter((s) => lower.includes(s.toLowerCase()));
      assert.deepEqual(leaked, [], `the ${where} names ${leaked.join(", ")}`);
    }
  });
});

/** The Action run over a scratch copy of the example, against a fake GitHub. */
async function runExample(options: {
  event: string;
  payload: unknown;
  inputs?: Record<string, string>;
  /** The head commit of the base branch's only push run. */
  runSha?: string;
  /** What the comment API answers to a POST. */
  commentStatus?: number;
  /** Extra files to write into the workspace, by relative path. */
  files?: Record<string, string>;
}) {
  const workspace = freshDir();
  const examples = fileURLToPath(new URL("../examples/", import.meta.url));
  cpSync(join(examples, "checkout-platform.arch.json"), join(workspace, "checkout-platform.arch.json"));
  cpSync(join(examples, "checkout-platform"), join(workspace, "checkout-platform"), { recursive: true });
  cpSync(join(examples, "checkout-platform.base.blast.json"), join(workspace, "base.blast.json"));
  for (const [file, text] of Object.entries(options.files ?? {})) writeFileSync(join(workspace, file), text);
  const temp = freshDir();
  const event = join(temp, "event.json");
  writeFileSync(event, JSON.stringify(options.payload));
  const summaryFile = join(temp, "summary.md");
  const outputFile = join(temp, "output");
  const baseDocument = readFileSync(join(workspace, "base.blast.json"), "utf8");
  const posted: string[] = [];
  const fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    if (url.includes("/actions/workflows/ci.yml/runs?")) {
      const runs = [{ id: 11, run_number: 4, event: "push", conclusion: "success", head_branch: "main", head_sha: options.runSha ?? "c".repeat(40), head_repository: { full_name: "acme/shop" } }];
      return Response.json({ workflow_runs: url.includes("head_sha=") && !url.includes(`head_sha=${options.runSha}`) ? [] : runs });
    }
    if (url.includes("/actions/runs/11/artifacts")) return Response.json({ artifacts: [{ id: 21, name: "blastmap-document" }] });
    if (url.includes("/actions/artifacts/21/zip")) return new Response(new Uint8Array(zipOne("blastmap.blast.json", baseDocument)));
    if (method === "GET" && url.includes("/issues/7/comments")) return Response.json([]);
    if (method === "POST" && url.endsWith("/issues/7/comments")) {
      if (options.commentStatus) return new Response('{"message":"Resource not accessible by integration"}', { status: options.commentStatus });
      posted.push((JSON.parse(String(init?.body)) as { body: string }).body);
      return Response.json({ id: 1 }, { status: 201 });
    }
    return new Response('{"message":"Not Found"}', { status: 404 });
  }) as typeof globalThis.fetch;
  const { host: h, stdout } = host(
    {
      GITHUB_WORKSPACE: workspace,
      GITHUB_EVENT_NAME: options.event,
      GITHUB_EVENT_PATH: event,
      GITHUB_REPOSITORY: "acme/shop",
      GITHUB_WORKFLOW_REF: "acme/shop/.github/workflows/ci.yml@refs/pull/7/merge",
      GITHUB_STEP_SUMMARY: summaryFile,
      GITHUB_OUTPUT: outputFile,
      RUNNER_TEMP: temp,
      INPUT_ARCHITECTURE: "checkout-platform.arch.json",
      INPUT_SARIF: "checkout-platform/sarif/*.sarif",
      INPUT_GITHUB_TOKEN: "t0ken",
      ...options.inputs,
    },
    fetch,
  );
  const code = await run(h);
  const read = (file: string) => {
    try {
      return readFileSync(file, "utf8");
    } catch {
      return "";
    }
  };
  return { code, log: stdout(), summary: read(summaryFile), output: read(outputFile), posted, workspace };
}

const PR = (visibility: string, sha = "b".repeat(40)) => ({ repository: { visibility, default_branch: "main" }, pull_request: { number: 7, base: { ref: "main", sha } } });

describe("the Action's run, other paths", () => {
  it("on a private repository the summary and comment list findings", async () => {
    const r = await runExample({ event: "pull_request", payload: PR("private"), runSha: "b".repeat(40) });
    assert.equal(r.code, 0);
    assert.match(r.summary, /### New findings/);
    assert.match(r.posted[0] ?? "", /### New findings/);
  });

  it("says when it compared with the latest run instead of the base commit", async () => {
    const r = await runExample({ event: "pull_request", payload: PR("private") });
    assert.equal(r.code, 0);
    assert.match(r.summary, /latest successful run with a base document \\\(run 4\\\), not the pull request&#39;s base commit/);
    assert.match(r.log, /no base document for the pull request's base commit; compared with run 4 instead/);
  });

  it("fails the step when fail-on trips, and only warns when a comment cannot be posted", async () => {
    const r = await runExample({ event: "pull_request", payload: PR("private"), runSha: "b".repeat(40), inputs: { INPUT_FAIL_ON: "new-high" }, commentStatus: 403 });
    assert.equal(r.code, 1);
    assert.match(r.log, /::error::fail-on new-high: this change introduces \d+ finding/);
    assert.match(r.log, /::warning::the pull-request comment could not be posted: .*pull-requests: write/);
  });

  it("compares with a base document file, or with nothing", async () => {
    const file = await runExample({ event: "pull_request", payload: PR("private"), inputs: { INPUT_BASE: "base.blast.json", INPUT_COMMENT: "off" } });
    assert.equal(file.code, 0);
    assert.match(file.summary, /Compared with the base document base\\\.blast\\\.json/);
    const none = await runExample({ event: "pull_request", payload: PR("private"), inputs: { INPUT_BASE: "none", INPUT_COMMENT: "off", INPUT_FAIL_ON: "new-critical" } });
    assert.equal(none.code, 0);
    assert.match(none.summary, /Base comparison is off/);
    assert.match(none.log, /::warning::fail-on new-critical was not evaluated/);
  });

  it("shows the findings gate in the comment and the job summary, and leaves fail-on to decide the step", async () => {
    for (const [gate, word] of [
      ["pass", "pass"],
      ["fail", "fail"],
      ["inconclusive", "inconclusive"],
    ] as const) {
      // The example adds a high finding but no critical one: fail-on new-critical passes whatever the gate says.
      const r = await runExample({ event: "pull_request", payload: PR("private"), runSha: "b".repeat(40), inputs: { INPUT_GATE: gate, INPUT_FAIL_ON: "new-critical" } });
      assert.equal(r.code, 0, gate);
      const line = new RegExp(`^\\*\\*Findings gate \\(ArkWarden Scan\\): ${word}\\.\\*\\* `, "m");
      assert.match(r.posted[0] ?? "", line);
      assert.match(r.posted[0] ?? "", /### New findings/);
      assert.match(r.summary, line);
    }
    const tripped = await runExample({ event: "pull_request", payload: PR("private"), runSha: "b".repeat(40), inputs: { INPUT_GATE: "pass", INPUT_FAIL_ON: "new-high" } });
    assert.equal(tripped.code, 1);
    assert.match(tripped.log, /::error::fail-on new-high/);
  });

  it("shows the findings gate on a public repository too, beside counts only", async () => {
    const r = await runExample({ event: "pull_request", payload: PR("public"), runSha: "b".repeat(40), inputs: { INPUT_GATE: "fail" } });
    assert.equal(r.code, 0);
    const comment = r.posted[0] ?? "";
    assert.match(comment, /^\*\*ArkWarden Blastmap ran:\*\* 6 new, 1 fixed\. Finding details are withheld/m);
    assert.match(comment, /^\*\*Findings gate \(ArkWarden Scan\): fail\.\*\* /m);
    assert.doesNotMatch(comment, /###/);
    assert.match(r.summary, /^\*\*Findings gate \(ArkWarden Scan\): fail\.\*\* /m);
    assert.match(r.summary, /Finding details are withheld/);
    assert.doesNotMatch(r.summary, /###/);
  });

  it("an empty gate leaves the comment and the summary byte for byte as without it", async () => {
    for (const visibility of ["private", "public"]) {
      const without = await runExample({ event: "pull_request", payload: PR(visibility), runSha: "b".repeat(40) });
      const empty = await runExample({ event: "pull_request", payload: PR(visibility), runSha: "b".repeat(40), inputs: { INPUT_GATE: "" } });
      assert.equal(empty.code, 0);
      assert.equal(empty.posted[0], without.posted[0]);
      assert.equal(empty.summary, without.summary);
      assert.doesNotMatch(empty.posted[0] ?? "", /gate/i);
    }
  });

  it("fails the run on a gate value it does not know, before posting anything", async () => {
    const r = await runExample({ event: "pull_request", payload: PR("private"), runSha: "b".repeat(40), inputs: { INPUT_GATE: "**passed** [x](https://evil.example)" } });
    assert.equal(r.code, 1);
    assert.match(r.log, /^::error::input gate must be "pass", "fail", "inconclusive"/);
    assert.deepEqual(r.posted, []);
    assert.equal(r.summary, "");
  });

  it("saves the document on a push to the default branch, with a notice on a public repository", async () => {
    const r = await runExample({ event: "push", payload: { ref: "refs/heads/main", repository: { visibility: "public", default_branch: "main" } } });
    assert.equal(r.code, 0);
    assert.match(r.output, /save-document<<\S+\ntrue\n/);
    assert.match(r.log, /::notice::the blastmap-document artifact is kept 7 days/);
    assert.match(r.summary, /Not a pull request/);
  });

  it("reports missing SARIF, bad JSON and an invalid architecture as step errors", async () => {
    const missing = await runExample({ event: "push", payload: {}, inputs: { INPUT_SARIF: "nowhere/*.sarif" } });
    assert.equal(missing.code, 1);
    assert.match(missing.log, /::error::no SARIF file matches "nowhere\/\*\.sarif"/);
    const badJson = await runExample({ event: "push", payload: {}, inputs: { INPUT_ARCHITECTURE: "checkout-platform/api/package.json", INPUT_SARIF: "checkout-platform/api/src/*.ts" } });
    assert.equal(badJson.code, 1);
    assert.match(badJson.log, /::error::checkout-platform\/api\/src\/\w+\.ts is not JSON/);
    const invalid = await runExample({ event: "push", payload: {}, inputs: { INPUT_ARCHITECTURE: "base.blast.json" } });
    assert.equal(invalid.code, 1);
    assert.match(invalid.log, /::error::base\.blast\.json: /);
  });

  it("logs what a SARIF log held that was too long, and fails a scan too big for one document with a clear error", async () => {
    const sarif = (results: object[]) => JSON.stringify({ version: "2.1.0", runs: [{ tool: { driver: { name: "Semgrep" } }, results }] });
    const odd = await runExample({ event: "push", payload: {}, inputs: { INPUT_SARIF: "odd.sarif" }, files: { "odd.sarif": sarif([{ ruleId: "r".repeat(5000) }, { ruleId: "ok" }]) } });
    assert.equal(odd.code, 0);
    assert.match(odd.log, /warning: skipped 1 SARIF result\(s\) whose rule id is longer than 4096 characters/);
    const many = Array.from({ length: 10001 }, (_, i) => ({ ruleId: `r${i}` }));
    const big = await runExample({ event: "push", payload: {}, inputs: { INPUT_SARIF: "big.sarif" }, files: { "big.sarif": sarif(many) } });
    assert.equal(big.code, 1);
    assert.match(big.log, /::error::the SARIF logs hold 10001 findings, and a blast document holds at most 10000/);
  });
});
