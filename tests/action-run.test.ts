// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { closeSync, cpSync, ftruncateSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { redactPlan } from "@arkwarden/core/planRedact";
import type { BlastDocument } from "@arkwarden/blastmap-engine/format";
import { importSarif } from "@arkwarden/blastmap-engine/import";
import { digestPlan } from "@arkwarden/blastmap-engine/plan-digest";

import { stickyMarker, upsertStickyComment } from "../action/src/comment.ts";
import { redactDocument } from "../action/src/baseline.ts";
import type { GitHub } from "../action/src/github.ts";
import { resolveInside } from "../action/src/inputs.ts";
import { fetchBasePolicy, judgeWithBasePolicy } from "../action/src/policy.ts";
import { run } from "../action/src/run.ts";
import { readRegularFile, safeSourceReader } from "../action/src/safe-fs.ts";
import { createWorkflow, type Host } from "../action/src/workflow.ts";
import { planFixture, readExample } from "./helpers.ts";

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

/** The contents API's answer for a file. */
const contents = (text: string) => Response.json({ type: "file", encoding: "base64", content: Buffer.from(text).toString("base64") });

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

  /** A GitHub that keeps what it is sent, for several writers at once. */
  function statefulApi(author: FakeComment["user"], existing: FakeComment[] = [], refuse?: string) {
    const comments = [...existing];
    let next = 1000;
    const github: GitHub = {
      ...commentApi([], null).github,
      fetch: (async (input: string | URL | Request, init?: RequestInit) => {
        const method = init?.method ?? "GET";
        if (method === refuse) return new Response("{}", { status: 403 });
        if (method === "GET") return Response.json(comments);
        const sent = init?.body ? (JSON.parse(String(init.body)) as { body: string }) : { body: "" };
        if (method === "POST") {
          const made = { id: next++, body: sent.body, user: author };
          comments.push(made);
          return Response.json(made, { status: 201 });
        }
        const at = comments.findIndex((c) => String(input).endsWith(`/${c.id}`));
        if (method === "DELETE") {
          comments.splice(at, 1);
          return new Response(null, { status: 204 });
        }
        comments[at] = { ...(comments[at] as FakeComment), body: sent.body };
        return Response.json(comments[at]);
      }) as typeof fetch,
    };
    return { github, comments };
  }

  it("leaves one comment when two jobs on one map post at once", async () => {
    const { github, comments } = statefulApi({ login: "github-actions[bot]", type: "Bot" });
    const results = await Promise.all([1, 2].map((job) => upsertStickyComment(github, 7, `${body} ${job}`, marker)));
    assert.deepEqual(results.map((r) => r.id), [1000, 1000]);
    assert.deepEqual(comments.map((c) => c.body), [`${body} 2`]);
  });

  it("keeps one comment over many runs with another GitHub App's token, and leaves other bots' alone", async () => {
    const other = comment(2, "review-bot[bot]", "Bot");
    const { github, comments } = statefulApi({ login: "acme-ci[bot]", type: "Bot" }, [other]);
    for (const run of [1, 2, 3]) await upsertStickyComment(github, 7, `${body} ${run}`, marker);
    assert.deepEqual(comments.map((c) => [c.id, c.body]), [[2, other.body], [1000, `${body} 3`]]);
  });

  it("has the new report on the pull request even when the extra comment cannot be removed", async () => {
    const own = comment(5, "acme-ci[bot]", "Bot");
    const { github, comments } = statefulApi({ login: "acme-ci[bot]", type: "Bot" }, [own], "DELETE");
    await upsertStickyComment(github, 7, body, marker);
    assert.deepEqual(comments.map((c) => c.body), [body, body]);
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
      if (url.includes("/contents/checkout-platform.arch.json?ref=")) return contents(readFileSync(join(workspace, "checkout-platform.arch.json"), "utf8"));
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
  /** The architecture file at the pull request's base: its text, or null when the base has none. Defaults to the example's. */
  baseArch?: string | null;
  /** What the base artifact's JSON file holds, in place of the example's base document. */
  baseArtifact?: string;
  /** The files the pull request changes; without it the files API answers 404. */
  pullFiles?: { filename: string; previous_filename?: string }[];
}) {
  const workspace = freshDir();
  const examples = fileURLToPath(new URL("../examples/", import.meta.url));
  cpSync(join(examples, "checkout-platform.arch.json"), join(workspace, "checkout-platform.arch.json"));
  cpSync(join(examples, "checkout-platform"), join(workspace, "checkout-platform"), { recursive: true });
  cpSync(join(examples, "checkout-platform.base.blast.json"), join(workspace, "base.blast.json"));
  for (const [file, text] of Object.entries(options.files ?? {})) {
    mkdirSync(dirname(join(workspace, file)), { recursive: true });
    writeFileSync(join(workspace, file), text);
  }
  const temp = freshDir();
  const event = join(temp, "event.json");
  writeFileSync(event, JSON.stringify(options.payload));
  const summaryFile = join(temp, "summary.md");
  const outputFile = join(temp, "output");
  const baseDocument = options.baseArtifact ?? readFileSync(join(workspace, "base.blast.json"), "utf8");
  const baseArch = options.baseArch === undefined ? readFileSync(join(examples, "checkout-platform.arch.json"), "utf8") : options.baseArch;
  const posted: string[] = [];
  const calls: string[] = [];
  const fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    calls.push(url);
    if (options.pullFiles && url.includes("/pulls/7/files?")) {
      const page = Number(new URL(url).searchParams.get("page"));
      return Response.json(options.pullFiles.slice((page - 1) * 100, page * 100));
    }
    if (url.includes("/actions/workflows/ci.yml/runs?")) {
      const runs = [{ id: 11, run_number: 4, event: "push", conclusion: "success", head_branch: "main", head_sha: options.runSha ?? "c".repeat(40), head_repository: { full_name: "acme/shop" } }];
      return Response.json({ workflow_runs: url.includes("head_sha=") && !url.includes(`head_sha=${options.runSha}`) ? [] : runs });
    }
    if (url.includes("/actions/runs/11/artifacts")) return Response.json({ artifacts: [{ id: 21, name: "blastmap-document" }] });
    if (url.includes("/actions/artifacts/21/zip")) return new Response(new Uint8Array(zipOne("blastmap.blast.json", baseDocument)));
    if (url.includes("/contents/checkout-platform.arch.json?ref=")) return baseArch === null ? new Response('{"message":"Not Found"}', { status: 404 }) : contents(baseArch);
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
  return { code, log: stdout(), summary: read(summaryFile), output: read(outputFile), posted, workspace, calls };
}

/** The JSON the step's `head-document-path` output names: what the Action would upload as the base. */
function savedDocument(output: string): { schema: string; findings: unknown[] } {
  const path = /head-document-path<<\S+\n(.+)\n/.exec(output)?.[1] ?? "";
  return JSON.parse(readFileSync(path, "utf8")) as { schema: string; findings: unknown[] };
}

const PR = (visibility: string, sha = "b".repeat(40)) => ({ repository: { visibility, default_branch: "main" }, pull_request: { number: 7, base: { ref: "main", sha } } });

describe("the Action's run, other paths", () => {
  it("on a private repository the summary and comment list findings", async () => {
    const r = await runExample({ event: "pull_request", payload: PR("private"), runSha: "b".repeat(40) });
    assert.equal(r.code, 0);
    assert.match(r.summary, /### New findings/);
    assert.match(r.posted[0] ?? "", /### New findings/);
  });

  it("names the scanner ignore files a pull request changes in the comment and the summary", async () => {
    // Over one page, so the ignore files on the second are found too.
    const pullFiles = [
      ...Array.from({ length: 100 }, (_, i) => ({ filename: `src/f${i}.ts` })),
      { filename: "infra/.trivyignore" },
      { filename: "old.yaml", previous_filename: ".checkov.yaml" },
      { filename: "docs/trivyignore.md" },
    ];
    for (const comment of ["full", "summary"]) {
      const r = await runExample({ event: "pull_request", payload: PR("private"), runSha: "b".repeat(40), pullFiles, inputs: { INPUT_COMMENT: comment } });
      assert.equal(r.code, 0);
      for (const escaped of [r.summary, r.posted[0] ?? ""]) {
        const text = escaped.replaceAll("\\", ""); // as md() escapes it
        assert.match(text, /changes scanner ignore files: \.checkov\.yaml, infra\/\.trivyignore\./);
        assert.ok(!text.includes("trivyignore.md"));
      }
    }
    const none = await runExample({ event: "pull_request", payload: PR("private"), runSha: "b".repeat(40), pullFiles: [{ filename: "main.tf" }] });
    assert.doesNotMatch(none.posted[0] ?? "", /ignore files/);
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
    const none = await runExample({ event: "pull_request", payload: PR("private"), inputs: { INPUT_BASE: "none", INPUT_COMMENT: "off", INPUT_FAIL_ON: "new-critical", INPUT_ON_MISSING_BASE: "warn" } });
    assert.equal(none.code, 0);
    assert.match(none.summary, /Base comparison is off/);
    assert.match(none.log, /::warning::fail-on new-critical was not evaluated/);
  });

  describe("fail-on with no base (on-missing-base)", () => {
    const noBase = { INPUT_BASE: "none", INPUT_FAIL_ON: "new-high" };

    it("fails by default, with the reason in the log, the job summary and the comment", async () => {
      const r = await runExample({ event: "pull_request", payload: PR("private"), inputs: noBase });
      assert.equal(r.code, 1);
      assert.match(r.log, /::error::fail-on new-high: Base comparison is off \(base: none\).*cannot tell what this change introduces.*on-missing-base/);
      assert.match(r.summary, /^\*\*Gate \(fail-on `new-high`\): fail\.\*\* There is no base to compare with/m);
      assert.match(r.summary, /on-missing-base: fail/);
      assert.match(r.posted[0] ?? "", /\*\*Gate \(fail-on `new-high`\): fail\.\*\* There is no base to compare with/);
    });

    it("fails when the base artifact cannot be found (no token)", async () => {
      const r = await runExample({ event: "pull_request", payload: PR("private"), inputs: { INPUT_FAIL_ON: "new-high", INPUT_GITHUB_TOKEN: "" } });
      assert.equal(r.code, 1);
      assert.match(r.log, /::error::fail-on new-high: No base document to compare with \(no github-token/);
    });

    it("warn keeps the old behaviour and says the gate was not evaluated, in the comment too", async () => {
      const r = await runExample({ event: "pull_request", payload: PR("private"), inputs: { ...noBase, INPUT_ON_MISSING_BASE: "warn" } });
      assert.equal(r.code, 0);
      assert.match(r.log, /::warning::fail-on new-high was not evaluated/);
      assert.match(r.posted[0] ?? "", /\*\*Gate \(fail-on `new-high`\): not evaluated\.\*\*.*not a pass/);
    });

    it("treat-all-as-new judges every open finding, and passes when none is at that severity", async () => {
      const r = await runExample({ event: "pull_request", payload: PR("private"), inputs: { ...noBase, INPUT_ON_MISSING_BASE: "treat-all-as-new" } });
      assert.equal(r.code, 1);
      assert.match(r.log, /::error::fail-on new-high: with no base to compare with, every open finding counts as new, and \d+ are at or above that severity/);
      assert.match(r.posted[0] ?? "", /every open finding counts as new/);
      const sarif = JSON.stringify({ version: "2.1.0", runs: [{ tool: { driver: { name: "Semgrep" } }, results: [{ ruleId: "minor", level: "note" }] }] });
      const ok = await runExample({ event: "pull_request", payload: PR("private"), inputs: { ...noBase, INPUT_ON_MISSING_BASE: "treat-all-as-new", INPUT_SARIF: "minor.sarif" }, files: { "minor.sarif": sarif } });
      assert.equal(ok.code, 0);
      assert.match(ok.log, /::warning::fail-on new-high: .*Every open finding was counted as new/);
      assert.match(ok.posted[0] ?? "", /Gate \(fail-on `new-high`\): pass\.\*\* There is no base/);
    });

    it("shows the line on a public repository too, with counts and no finding", async () => {
      const r = await runExample({ event: "pull_request", payload: PR("public"), inputs: noBase });
      assert.equal(r.code, 1);
      assert.match(r.posted[0] ?? "", /Gate \(fail-on `new-high`\): fail/);
      assert.doesNotMatch(r.posted[0] ?? "", /###/);
    });

    it("is not asked of a push, where nothing is introduced: it passes without a warning that reads like a broken base lookup", async () => {
      const r = await runExample({ event: "push", payload: { ref: "refs/heads/main", repository: { visibility: "private", default_branch: "main" } }, inputs: { INPUT_FAIL_ON: "new-high" } });
      assert.equal(r.code, 0);
      assert.doesNotMatch(r.log, /::warning::/);
      assert.match(r.log, /finding\(s\), not compared with a base/);
    });

    it("leaves a run with a base, and a run without fail-on, as they were", async () => {
      const withBase = await runExample({ event: "pull_request", payload: PR("private"), runSha: "b".repeat(40), inputs: { INPUT_FAIL_ON: "new-critical" } });
      assert.equal(withBase.code, 0);
      assert.match(withBase.posted[0] ?? "", /Gate \(fail-on `new-critical`\): pass\.\*\* This change introduces no finding at or above critical/);
      const off = await runExample({ event: "pull_request", payload: PR("private"), inputs: { INPUT_BASE: "none" } });
      assert.equal(off.code, 0);
      assert.doesNotMatch(off.posted[0] ?? "", /Gate \(fail-on/);
    });
  });

  describe("the repository's checkout sits below the workspace (actions/checkout path:)", () => {
    const sha = "b".repeat(40);
    const arch = readFileSync(new URL("../examples/checkout-platform.arch.json", import.meta.url), "utf8");

    it("reads the base's policy at the file's path in the repository, not in the workspace", async () => {
      const r = await runExample({
        event: "pull_request",
        payload: PR("private", sha),
        runSha: sha,
        inputs: { INPUT_ARCHITECTURE: "repo/checkout-platform.arch.json", INPUT_SOURCE: "checkout-platform" },
        files: { "repo/checkout-platform.arch.json": arch, "repo/.git/HEAD": "ref: refs/heads/x\n" },
      });
      assert.equal(r.code, 0);
      assert.ok(r.calls.some((u) => u.includes("/contents/checkout-platform.arch.json?ref=")), r.calls.join("\n"));
      assert.doesNotMatch(r.summary, /does not exist at the base/);
      assert.doesNotMatch(r.summary, /Policy not applied/);
    });

    it("a nested checkout's own folder wins over an outer one, and a worktree's .git file counts", async () => {
      const r = await runExample({
        event: "pull_request",
        payload: PR("private", sha),
        runSha: sha,
        inputs: { INPUT_ARCHITECTURE: "outer/inner/checkout-platform.arch.json", INPUT_SOURCE: "checkout-platform" },
        files: { "outer/inner/checkout-platform.arch.json": arch, "outer/.git/HEAD": "x", "outer/inner/.git": "gitdir: /elsewhere\n" },
      });
      assert.ok(r.calls.some((u) => u.includes("/contents/checkout-platform.arch.json?ref=")));
    });

    it("with no .git (a workspace that is the repository), keeps the path relative to the workspace", async () => {
      const r = await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha });
      assert.ok(r.calls.some((u) => u.includes("/contents/checkout-platform.arch.json?ref=")));
    });
  });

  describe("a pull request into a branch other than the default (BLASTMAP-5)", () => {
    const sha = "b".repeat(40);
    const stacked = (defaultBranch = "main") => ({ repository: { visibility: "private", default_branch: defaultBranch }, pull_request: { number: 7, base: { ref: "release/1.x", sha } } });

    it("compares with the default branch's base document and says it is not the pull request's base", async () => {
      const r = await runExample({ event: "pull_request", payload: stacked(), inputs: { INPUT_FAIL_ON: "new-high" } });
      assert.equal(r.calls.filter((u) => u.includes("/actions/workflows/ci.yml/runs?")).some((u) => u.includes("branch=main")), true);
      assert.match(r.summary, /Compared with main as of its latest successful run with a base document \\\(run 4\\\), not release\/1\\\.x/);
      assert.match(r.summary, /only pushes to the default branch save one/);
      assert.match(r.log, /compared with run 4 of main instead/);
      assert.doesNotMatch(r.log, /no base document to compare with/);
    });

    it("with no base on the default branch either, says why and leaves on-missing-base to decide", async () => {
      const r = await runExample({ event: "pull_request", payload: stacked("trunk"), inputs: { INPUT_FAIL_ON: "new-high" } });
      assert.equal(r.code, 1);
      assert.match(r.log, /a base document is saved only from a push to the default branch \(trunk\), not from release\/1\.x/);
      assert.doesNotMatch(r.log, /a push to release\/1\.x saves/);
    });
  });

  describe("suppressions in the scanner's SARIF (a pull request writes the code that carries them)", () => {
    const sha = "b".repeat(40);
    const arch = readExample("checkout-platform.arch.json");
    const skip = { suppressions: [{ kind: "inSource", justification: "ok" }] };
    const sarifOf = (...results: object[]) => JSON.stringify({ version: "2.1.0", runs: [{ tool: { driver: { name: "Semgrep OSS", rules: [] } }, results }] });
    const hit = (rule: string, extra: object = {}) => ({ ruleId: rule, level: "error", message: { text: rule }, locations: [{ physicalLocation: { artifactLocation: { uri: "api/src/orders.ts" }, region: { startLine: 4 } } }], ...extra });
    const inputs = { INPUT_SARIF: "head.sarif", INPUT_FAIL_ON: "new-high", INPUT_COMMENT: "full" };
    /** The base document a push of those results would have saved. */
    const baseOf = (...results: object[]) => JSON.stringify(importSarif(arch, [JSON.parse(sarifOf(...results))]));

    it("counts a suppression the base does not carry as an open new finding, and says so", async () => {
      const r = await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha, inputs, files: { "head.sarif": sarifOf(hit("js.xss", skip)) }, baseArtifact: baseOf() });
      assert.equal(r.code, 1);
      assert.match(r.log, /::error::fail-on new-high: this change introduces 1 finding/);
      assert.match(r.log, /::warning::Suppression not applied: 1 finding\(s\) the scanner suppressed/);
      assert.match(r.summary, /Suppression not applied\\: 1 finding\\\(s\\\)/);
    });

    it("a SARIF file a pull request commits beside the scanner's cannot shadow a finding with a suppressed or down-rated copy", async () => {
      for (const shadow of [sarifOf(hit("js.xss", skip)), sarifOf(hit("js.xss", { level: "note" }))]) {
        // `aaa` sorts before `head`, so its copy used to be the one kept.
        const r = await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha, inputs: { ...inputs, INPUT_SARIF: "*.sarif" }, files: { "head.sarif": sarifOf(hit("js.xss")), "aaa.sarif": shadow }, baseArtifact: baseOf() });
        assert.equal(r.code, 1);
        assert.match(r.log, /::error::fail-on new-high: this change introduces 1 finding/);
      }
    });

    it("keeps a suppression the base already carries accepted", async () => {
      const r = await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha, inputs, files: { "head.sarif": sarifOf(hit("js.xss", skip)) }, baseArtifact: baseOf(hit("js.xss", skip)) });
      assert.equal(r.code, 0);
      assert.doesNotMatch(r.log, /Suppression not applied/);
      assert.match(r.summary, /accepted risk\(s\) are not counted/);
    });

    it("vouches for one head finding per accepted base entry: a second suppressed copy of an accepted finding counts as open and new", async () => {
      // Two hits of one rule in one file with one partial fingerprint share a key and a digest; the base accepted one.
      const twin = (line: number) => hit("js.xss", { ...skip, partialFingerprints: { primaryLocationLineHash: "abc:1" }, locations: [{ physicalLocation: { artifactLocation: { uri: "api/src/orders.ts" }, region: { startLine: line } } }] });
      const r = await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha, inputs, files: { "head.sarif": sarifOf(twin(4), twin(9)) }, baseArtifact: baseOf(twin(4)) });
      assert.equal(r.code, 1);
      assert.match(r.log, /::error::fail-on new-high: this change introduces 1 finding/);
      assert.match(r.log, /::warning::Suppression not applied: 1 finding\(s\) the scanner suppressed/);
      assert.match(r.output, /findings<<\S+\n1\n/);
      assert.match(r.output, /new<<\S+\n1\n/);
    });

    it("keeps a finding the base had open, and the pull request then skips, open: it is not hidden, though not new", async () => {
      const r = await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha, inputs, files: { "head.sarif": sarifOf(hit("js.xss", skip)) }, baseArtifact: baseOf(hit("js.xss")) });
      assert.equal(r.code, 0);
      assert.match(r.log, /Suppression not applied: 1 finding/);
      assert.match(r.output, /findings<<\S+\n1\n/);
      assert.match(r.output, /unchanged<<\S+\n1\n/);
    });

    it("reads a redacted base the same way", async () => {
      const redactedBase = (...results: object[]) => JSON.stringify(redactDocument(JSON.parse(baseOf(...results)) as BlastDocument));
      const kept = await runExample({ event: "pull_request", payload: PR("public", sha), runSha: sha, inputs, files: { "head.sarif": sarifOf(hit("js.xss", skip)) }, baseArtifact: redactedBase(hit("js.xss", skip)) });
      assert.equal(kept.code, 0);
      const added = await runExample({ event: "pull_request", payload: PR("public", sha), runSha: sha, inputs, files: { "head.sarif": sarifOf(hit("js.xss", skip)) }, baseArtifact: redactedBase() });
      assert.equal(added.code, 1);
      assert.doesNotMatch(added.posted[0] ?? "", /js\.xss/);
    });

    it("with no base to say what was already suppressed, honours none of the scanner's suppressions on a pull request", async () => {
      const files = { "head.sarif": sarifOf(hit("js.xss", skip)) };
      const none = { ...inputs, INPUT_BASE: "none", INPUT_ON_MISSING_BASE: "treat-all-as-new" };
      const pr = await runExample({ event: "pull_request", payload: PR("private", sha), inputs: none, files });
      assert.equal(pr.code, 1);
      assert.match(pr.log, /::warning::Suppression not applied: 1 finding\(s\).*no base document/);
      // A bad base document vouches for nothing either.
      const bad = await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha, inputs, files, baseArtifact: "{}" });
      assert.equal(bad.code, 1);
    });

    it("honours them on a push, where the code is the merged state, and the base file input is read the same way", async () => {
      const files = { "head.sarif": sarifOf(hit("js.xss", skip)) };
      const push = await runExample({ event: "push", payload: { ref: "refs/heads/main", repository: { visibility: "private", default_branch: "main" } }, inputs: { INPUT_SARIF: "head.sarif" }, files });
      assert.equal(push.code, 0);
      assert.match(push.summary, /1 accepted risk\(s\) are not counted/);
      const saved = JSON.parse(readFileSync(/head-document-path<<\S+\n(.+)\n/.exec(push.output)?.[1] ?? "", "utf8")) as BlastDocument;
      assert.equal(saved.findings.filter((f) => f.accepted !== undefined).length, 1);
      const file = await runExample({ event: "pull_request", payload: PR("private", sha), inputs: { ...inputs, INPUT_BASE: "base.json" }, files: { ...files, "base.json": baseOf(hit("js.xss", skip)) } });
      assert.equal(file.code, 0);
    });
  });

  describe("an inconclusive findings gate (on-inconclusive)", () => {
    const withBase = { runSha: "b".repeat(40) } as const;

    it("fails a pull request's step by default when fail-on is set, even with nothing new at that severity", async () => {
      const r = await runExample({ event: "pull_request", payload: PR("private"), ...withBase, inputs: { INPUT_GATE: "inconclusive", INPUT_FAIL_ON: "new-critical" } });
      assert.equal(r.code, 1);
      assert.match(r.log, /::error::fail-on new-critical: the findings gate is inconclusive/);
      assert.match(r.posted[0] ?? "", /^\*\*Gate \(fail-on `new-critical`\): fail\.\*\* The findings gate is inconclusive/m);
      assert.match(r.summary, /^\*\*Gate \(fail-on `new-critical`\): fail\.\*\* The findings gate is inconclusive/m);
      // The outputs and the artifacts a failing step still needs are written before it fails.
      assert.match(r.output, /findings<<\S+\n\d+\n/);
    });

    it("warn keeps the step green, says so, and does not call it a pass", async () => {
      const r = await runExample({ event: "pull_request", payload: PR("private"), ...withBase, inputs: { INPUT_GATE: "inconclusive", INPUT_FAIL_ON: "new-critical", INPUT_ON_INCONCLUSIVE: "warn" } });
      assert.equal(r.code, 0);
      assert.match(r.log, /::warning::fail-on new-critical: the findings gate is inconclusive/);
      assert.match(r.posted[0] ?? "", /findings gate is inconclusive.*not a pass.*on-inconclusive: warn/);
    });

    it("leaves a run without fail-on, a pass or fail gate, and a push, as they were", async () => {
      assert.equal((await runExample({ event: "pull_request", payload: PR("private"), ...withBase, inputs: { INPUT_GATE: "inconclusive" } })).code, 0);
      for (const gate of ["pass", "fail"]) assert.equal((await runExample({ event: "pull_request", payload: PR("private"), ...withBase, inputs: { INPUT_GATE: gate, INPUT_FAIL_ON: "new-critical" } })).code, 0);
      // A push saves the base later pull requests compare with, so it must not fail: it warns.
      const push = await runExample({ event: "push", payload: { ref: "refs/heads/main", repository: { visibility: "private", default_branch: "main" } }, inputs: { INPUT_GATE: "inconclusive", INPUT_FAIL_ON: "new-critical" } });
      assert.equal(push.code, 0);
      assert.match(push.log, /::warning::fail-on new-critical: the findings gate is inconclusive/);
    });

    it("also fails a public repository's pull request, with a line that holds no count", async () => {
      const r = await runExample({ event: "pull_request", payload: PR("public"), ...withBase, inputs: { INPUT_GATE: "inconclusive", INPUT_FAIL_ON: "new-critical" } });
      assert.equal(r.code, 1);
      assert.doesNotMatch(r.posted[0] ?? "", /###/);
    });
  });

  it("shows the findings gate in the comment and the job summary, and leaves fail-on to decide the step", async () => {
    for (const [gate, word] of [
      ["pass", "pass"],
      ["fail", "fail"],
      ["inconclusive", "inconclusive"],
    ] as const) {
      // The example adds a high finding but no critical one: fail-on new-critical passes whatever the gate says.
      const r = await runExample({ event: "pull_request", payload: PR("private"), runSha: "b".repeat(40), inputs: { INPUT_GATE: gate, INPUT_FAIL_ON: "new-critical", INPUT_ON_INCONCLUSIVE: "warn" } });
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

  it("saves the full document on a push to the default branch of a private repository", async () => {
    const r = await runExample({ event: "push", payload: { ref: "refs/heads/main", repository: { visibility: "private", default_branch: "main" } } });
    assert.equal(r.code, 0);
    assert.match(r.output, /save-document<<\S+\ntrue\n/);
    assert.match(r.output, /document-artifact<<\S+\nfull\n/);
    assert.match(r.output, /document-retention-days<<\S+\n\n/);
    assert.equal(savedDocument(r.output).schema, "blast.document/v2");
  });

  it("saves a redacted baseline, not the document, on a public repository, and says so", async () => {
    const r = await runExample({ event: "push", payload: { ref: "refs/heads/main", repository: { visibility: "public", default_branch: "main" } } });
    assert.equal(r.code, 0);
    assert.match(r.output, /save-document<<\S+\ntrue\n/);
    assert.match(r.output, /document-artifact<<\S+\nredacted\n/);
    assert.match(r.log, /::notice::the blastmap-document artifact holds fingerprints and severities only/);
    const saved = savedDocument(r.output);
    assert.equal(saved.schema, "blastmap.baseline/v1");
    assert.equal(saved.findings.length, 55);
    const text = JSON.stringify(saved).toLowerCase();
    for (const secret of ["worker/requirements.txt", "aws-0180", "invoice worker", "requests 2.19.1", "orders-db"]) assert.ok(!text.includes(secret), secret);
  });

  it("keeps the full document on a public repository only when document-artifact is full, for 7 days, with a notice", async () => {
    const r = await runExample({ event: "push", payload: { ref: "refs/heads/main", repository: { visibility: "public", default_branch: "main" } }, inputs: { INPUT_DOCUMENT_ARTIFACT: "full" } });
    assert.equal(r.code, 0);
    assert.match(r.output, /document-artifact<<\S+\nfull\n/);
    assert.match(r.output, /document-retention-days<<\S+\n7\n/);
    assert.match(r.log, /::notice::the blastmap-document artifact holds every finding in full and is kept 7 days/);
    assert.equal(savedDocument(r.output).schema, "blast.document/v2");
    assert.match(r.summary, /Not a pull request/);
  });

  it("a pull request on a public repository compares with a redacted base exactly as with the full one", async () => {
    const sha = "b".repeat(40);
    const baseline = JSON.stringify(redactDocument(readExample("checkout-platform.base.blast.json") as BlastDocument));
    const full = await runExample({ event: "pull_request", payload: PR("public", sha), runSha: sha });
    const redacted = await runExample({ event: "pull_request", payload: PR("public", sha), runSha: sha, baseArtifact: baseline });
    assert.equal(redacted.code, 0);
    assert.match(redacted.posted[0] ?? "", /6 new, 1 fixed/);
    assert.equal(redacted.posted[0], full.posted[0]);
    assert.equal(redacted.summary, full.summary);
    // fail-on works against it: the example adds a high finding.
    const gated = await runExample({ event: "pull_request", payload: PR("public", sha), runSha: sha, baseArtifact: baseline, inputs: { INPUT_FAIL_ON: "new-high" } });
    assert.equal(gated.code, 1);
    assert.match(gated.log, /fail-on new-high: this change introduces 1 finding/);
    // and a private repository reads one too, for a workflow that opted in to it.
    assert.equal((await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha, baseArtifact: baseline })).code, 0);
  });

  it("treats a baseline that is not valid as no base, as it does a bad document", async () => {
    const sha = "b".repeat(40);
    const bad = JSON.stringify({ schema: "blastmap.baseline/v1", findings: [{ fingerprint: "x" }] });
    const r = await runExample({ event: "pull_request", payload: PR("public", sha), runSha: sha, baseArtifact: bad });
    assert.equal(r.code, 0);
    assert.match(r.log, /::warning::the base document is not a valid blast document; comparing nothing/);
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

  it("refuses more SARIF files, or more bytes across them, than one run reads", async () => {
    const tiny = Object.fromEntries(Array.from({ length: 501 }, (_, i) => [`many${i}.sarif`, "{}"]));
    const files = await runExample({ event: "push", payload: {}, inputs: { INPUT_SARIF: "many*.sarif" }, files: tiny });
    assert.equal(files.code, 1);
    assert.match(files.log, /::error::501 SARIF files match "many\*\.sarif", and at most 500 are read: narrow the glob/);
    // Each file is under the 64 MiB a file may hold; together they are over 128 MiB.
    const bulky = Object.fromEntries([0, 1, 2].map((i) => [`bulk${i}.sarif`, `{"pad":"${"x".repeat(45 * 1024 * 1024)}"}`]));
    const bytes = await runExample({ event: "push", payload: {}, inputs: { INPUT_SARIF: "bulk*.sarif" }, files: bulky });
    assert.equal(bytes.code, 1);
    assert.match(bytes.log, /::error::the SARIF files are over 128 MiB together \(at bulk2\.sarif\): scan less at once/);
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

describe("the pull request's own policy (policy.ts)", () => {
  const example = readFileSync(fileURLToPath(new URL("../examples/checkout-platform.arch.json", import.meta.url)), "utf8");
  const parsed = JSON.parse(example) as { accept: object[]; severity: object[] };
  /** The example's own policy plus these entries, ahead of it (a severity override listed first wins). */
  const withPolicy = (extra: { accept?: object[]; severity?: object[] }) =>
    JSON.stringify({ ...parsed, accept: [...(extra.accept ?? []), ...parsed.accept], severity: [...(extra.severity ?? []), ...parsed.severity] });
  const sha = "b".repeat(40);
  const failOn = { INPUT_FAIL_ON: "new-high" };

  it("reads the base's architecture file at the base commit, not the head's", async () => {
    const r = await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha });
    assert.ok(r.calls.some((u) => u.includes(`/contents/checkout-platform.arch.json?ref=${sha}`)));
    assert.doesNotMatch(r.summary, /Policy not applied/);
    assert.equal(r.posted[0]?.includes("Policy not applied"), false);
  });

  it("a head-side accept of every rule does not hide new findings from fail-on", async () => {
    const r = await runExample({
      event: "pull_request",
      payload: PR("private", sha),
      runSha: sha,
      inputs: failOn,
      files: { "checkout-platform.arch.json": withPolicy({ accept: [{ rule: "*", reason: "x" }] }) },
    });
    assert.equal(r.code, 1);
    assert.match(r.log, /::error::fail-on new-high: this change introduces \d+ finding/);
    assert.match(r.log, /::warning::Policy not applied: this pull request adds, changes or removes 1 accept and 0 severity entries/);
    assert.match(r.summary, /Policy not applied.* adds, changes or removes 1 accept/);
    assert.match(r.posted[0] ?? "", /Policy not applied/);
    assert.match(r.posted[0] ?? "", /### New findings/);
  });

  it("a head-side severity downgrade of every rule does not lower a new finding below fail-on", async () => {
    const r = await runExample({
      event: "pull_request",
      payload: PR("private", sha),
      runSha: sha,
      inputs: failOn,
      files: { "checkout-platform.arch.json": withPolicy({ severity: [{ rule: "*", severity: "low" }] }) },
    });
    assert.equal(r.code, 1);
    assert.match(r.summary, /removes 0 accept and 1 severity entries/);
  });

  it("keeps the base's own accept and severity, whatever the head says", async () => {
    const baseText = withPolicy({ accept: [{ rule: "*", reason: "accepted at the base" }] });
    const headText = withPolicy({});
    const r = await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha, inputs: failOn, files: { "checkout-platform.arch.json": headText }, baseArch: baseText });
    assert.equal(r.code, 0);
    assert.match(r.summary, /Policy not applied/);
    assert.match(r.summary, /\| \*\*total\*\* \| 0 \| 0 \|/);
  });

  it("applies no head-side accept or severity when the base has no architecture file, and says so", async () => {
    const r = await runExample({
      event: "pull_request",
      payload: PR("public", sha),
      runSha: sha,
      inputs: { ...failOn, INPUT_COMMENT: "summary" },
      files: { "checkout-platform.arch.json": withPolicy({ accept: [{ rule: "*", reason: "x" }] }) },
      baseArch: null,
    });
    assert.equal(r.code, 1);
    assert.match(r.log, /::warning::Policy not applied: the architecture file does not exist at the base, so the 4 accept and 9 severity entries/);
    // The note is counts only, so it is shown on a public repository too, in the comment as in the summary.
    assert.match(r.posted[0] ?? "", /Policy not applied.* does not exist at the base/);
    assert.match(r.summary, /Policy not applied/);
  });

  it("says nothing when the head's policy equals the base's, or the head has none and the base has no file", async () => {
    const same = withPolicy({ accept: [{ rule: "r", reason: "x" }] });
    const equal = await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha, files: { "checkout-platform.arch.json": same }, baseArch: same });
    assert.doesNotMatch(equal.summary, /Policy not applied/);
    const bare = JSON.stringify({ ...parsed, accept: [], severity: [] });
    const none = await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha, files: { "checkout-platform.arch.json": bare }, baseArch: null });
    assert.doesNotMatch(none.summary, /Policy not applied/);
    assert.doesNotMatch(none.log, /Policy not applied/);
  });

  /** The example's file with the `api` component widened to the worker's paths, and one accept of every rule scoped to `api`. */
  const apiAccepted = (widened: boolean, extraComponent = false) => {
    const file = JSON.parse(example) as { architecture: { components: { id: string; match?: { paths?: string[] } }[] }; accept: object[] };
    file.accept = [{ rule: "*", component: "api", reason: "accepted at the base" }];
    const api = file.architecture.components.find((c) => c.id === "api");
    if (widened && api?.match) api.match.paths = ["api/**", "worker/**"];
    if (extraComponent) file.architecture.components.push({ ...(file.architecture.components.find((c) => c.id === "queue") as object), id: "extra" } as never);
    return file;
  };

  it("drops a base accept entry for a component the head no longer draws, rather than failing the run", async () => {
    const base = apiAccepted(false, true);
    base.accept.push({ rule: "*", component: "extra", reason: "x" });
    const r = await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha, files: { "checkout-platform.arch.json": JSON.stringify(apiAccepted(false)) }, baseArch: JSON.stringify(base) });
    assert.equal(r.code, 0);
    assert.match(r.summary, /Policy not applied/);
    assert.doesNotMatch(r.summary, /match rules/);
  });

  it("a head that widens a component's match gets no suppression from the base's accept of that component", async () => {
    const r = await runExample({
      event: "pull_request",
      payload: PR("private", sha),
      runSha: sha,
      inputs: failOn,
      files: { "checkout-platform.arch.json": JSON.stringify(apiAccepted(true)) },
      baseArch: JSON.stringify(apiAccepted(false)),
    });
    // The worker's new findings sit in `api` on the head's map, but not under the base's rules: they stay open.
    assert.equal(r.code, 1);
    assert.match(r.log, /::warning::Policy not applied: this pull request changes the match rules of a component the base branch accepts findings for, so \d+ finding\(s\)/);
    assert.match(r.summary, /Policy not applied.* changes the match rules of a component the base branch accepts findings for/);
    assert.match(r.posted[0] ?? "", /match rules/);
  });

  it("an unchanged component keeps the base's accept and says nothing", async () => {
    const same = JSON.stringify(apiAccepted(false));
    const r = await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha, files: { "checkout-platform.arch.json": same }, baseArch: same });
    assert.equal(r.code, 0);
    assert.doesNotMatch(r.summary, /Policy not applied/);
    assert.match(r.summary, /\d+ accepted risk\(s\) are not counted/);
  });

  /** The example's Terraform copied under `decoy/`, with the file's `source` pointed at it. */
  const movedSource = () => {
    const copy = readFileSync(fileURLToPath(new URL("../examples/checkout-platform/terraform/main.tf", import.meta.url)), "utf8");
    return {
      "checkout-platform.arch.json": JSON.stringify({ ...parsed, source: "decoy" }),
      "decoy/terraform/main.tf": `resource "decoy" "all" {\n${copy}\n}\n`,
    };
  };
  it("reads the Terraform from the base's source, not one the pull request declares", async () => {
    const plain = await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha });
    const moved = await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha, files: movedSource() });
    assert.deepEqual(savedDocument(moved.output).findings, savedDocument(plain.output).findings);
    assert.match(moved.log, /::warning::Source not applied: this pull request's architecture file declares a different source/);
    assert.match(moved.summary, /Source not applied/);
    assert.match(moved.posted[0] ?? "", /Source not applied/);
    assert.doesNotMatch(plain.summary, /Source not applied/);
  });

  it("uses no declared source when the base has no architecture file", async () => {
    const r = await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha, files: movedSource(), baseArch: null });
    assert.equal(
      (savedDocument(r.output).findings as { resource?: string }[]).some((f) => f.resource?.startsWith("decoy.")),
      false,
    );
    assert.match(r.summary, /Source not applied/);
  });

  it("lets the source input choose, whatever either file declares", async () => {
    const r = await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha, files: movedSource(), inputs: { INPUT_SOURCE: "decoy" } });
    assert.ok((savedDocument(r.output).findings as { resource?: string }[]).some((f) => f.resource?.startsWith("decoy.")));
    assert.doesNotMatch(r.summary, /Source not applied/);
  });

  it("does not read the base on a push, where the head is the merged state", async () => {
    const r = await runExample({ event: "push", payload: { ref: "refs/heads/main", repository: { visibility: "private", default_branch: "main" } } });
    assert.equal(r.code, 0);
    assert.equal(r.calls.some((u) => u.includes("/contents/")), false);
  });
});

describe("reading the base's policy (policy.ts)", () => {
  const api = (answer: () => Response): GitHub => ({ apiUrl: "https://api.github.test", token: "t", repository: "acme/shop", fetch: (async () => answer()) as typeof fetch });
  const file = (text: string, encoding = "base64") => Response.json({ type: "file", encoding, content: Buffer.from(text).toString("base64") });

  it("reads accept and severity, and an absent list as empty", async () => {
    const layout = { architecture: { components: [{ id: "a", type: "backend", label: "A", pos: [0, 0], size: [10, 10] }], boundaries: [], connections: [] }, accept: [{ rule: "r" }] };
    assert.deepEqual(await fetchBasePolicy(api(() => file(JSON.stringify(layout))), "a/b c.json", "main"), { found: true, layout, accept: [{ rule: "r" }], severity: [] });
  });

  it("encodes the path and the ref in the request", async () => {
    const seen: string[] = [];
    const github: GitHub = {
      ...api(() => file("{}")),
      fetch: (async (input: string | URL | Request) => {
        seen.push(String(input));
        return file("{}");
      }) as typeof fetch,
    };
    await fetchBasePolicy(github, "dir/arch file.json", "feat/x");
    assert.deepEqual(seen, ["https://api.github.test/repos/acme/shop/contents/dir/arch%20file.json?ref=feat%2Fx"]);
  });

  it("says why it could not read the file: missing, an API error, not inline, not JSON, not an object", async () => {
    const reason = async (answer: () => Response) => {
      const read = await fetchBasePolicy(api(answer), "a.json", "main");
      return read.found ? "found" : `${read.missing ? "missing" : "unreadable"}: ${read.reason}`;
    };
    assert.match(await reason(() => new Response("{}", { status: 404 })), /^missing: /);
    assert.match(await reason(() => new Response("{}", { status: 403 })), /^unreadable: .*API answered 403/);
    assert.match(await reason(() => Response.json({ type: "file", encoding: "none", content: "" })), /^unreadable: .*not a file the contents API returns inline/);
    assert.match(await reason(() => Response.json([{ type: "file" }])), /^unreadable: .*inline/);
    assert.match(await reason(() => file("{not json")), /^unreadable: .*not JSON/);
    assert.match(await reason(() => file("[1]")), /^unreadable: .*not an architecture file/);
    assert.match(await reason(() => file('{"accept":[]}')), /^unreadable: .*not a valid architecture file/);
    assert.match(await reason(() => file(`{"x":"${"a".repeat(1024 * 1024)}"}`)), /^unreadable: .*too large/);
  });

  it("leaves a head that is not an object for the importer to refuse", () => {
    assert.deepEqual(judgeWithBasePolicy([1], { found: true, layout: {}, accept: [], severity: [] }), { arch: [1], notes: [] });
  });
});

describe("the Action's run, with Terraform plan digests", () => {
  const EMPTY_SARIF = JSON.stringify({ version: "2.1.0", runs: [{ tool: { driver: { name: "Semgrep" } }, results: [] }] });
  const digest = (root?: string) => `${JSON.stringify(digestPlan(redactPlan(planFixture("orders.plan.json")), root === undefined ? {} : { root }))}\n`;
  const ARCH = readFileSync(fileURLToPath(new URL("fixtures/plan/orders.arch.json", import.meta.url)), "utf8");
  const exec = (event: string, visibility: string, extra: Record<string, string> = {}, more: Record<string, string> = {}) =>
    runExample({
      event,
      payload: event === "push" ? {} : PR(visibility),
      inputs: { INPUT_ARCHITECTURE: "orders.arch.json", INPUT_SARIF: "empty.sarif", INPUT_PLAN: "envs/*/plan.digest.json", INPUT_BASE: "none", ...extra },
      files: { "orders.arch.json": ARCH, "empty.sarif": EMPTY_SARIF, "envs/prod/plan.digest.json": digest(), ...more },
    });
  const pr = (visibility: string, extra?: Record<string, string>, more?: Record<string, string>) => exec("pull_request", visibility, extra, more);

  it("on a private repository, lists each change in the job summary and the comment, labelled by its root", async () => {
    const r = await pr("private", { INPUT_PLAN: "envs/*/plan.digest.json" }, { "envs/dev/plan.digest.json": digest("envs/dev") });
    assert.equal(r.code, 0, r.log);
    for (const text of [r.summary, r.posted[0] ?? ""]) {
      assert.match(text, /### Terraform plan/);
      assert.match(text, /\*\*What this plan changes\*\*: \d+ replaced/);
      assert.ok(text.includes("`aws_db_instance.orders`"), text);
      assert.ok(text.includes("`envs/dev`") && text.includes("`envs/prod`"), text);
    }
    assert.equal(r.posted.length, 1);
    const doc = JSON.parse(readFileSync(/document-path<<\S+\n(.+)\n/.exec(r.output)?.[1] ?? "", "utf8")) as BlastDocument;
    assert.deepEqual(doc.plan?.roots.map((root) => root.label), ["envs/dev", "envs/prod"]);
  });

  it("on a public repository, carries the counts only, in the job summary and the comment, unless plan-detail is full", async () => {
    const r = await pr("public");
    assert.equal(r.code, 0, r.log);
    for (const text of [r.summary, r.posted[0] ?? ""]) {
      assert.match(text, /\*\*What this plan changes\*\*: \d+ replaced, \d+ updated, \d+ created, \d+ deleted\./);
      assert.doesNotMatch(text, /aws_db_instance|orders|Opens|Replaces/);
    }
    const full = await pr("public", { INPUT_PLAN_DETAIL: "full" });
    assert.match(full.summary, /Replaces\*\* Orders database/);
    assert.match(full.posted[0] ?? "", /Replaces\*\* Orders database/);
    const counts = await pr("private", { INPUT_PLAN_DETAIL: "counts" });
    assert.doesNotMatch(counts.posted[0] ?? "", /aws_db_instance/);
  });

  it("with plan-summary: off keeps the plan out of the comment and in the job summary", async () => {
    const r = await pr("private", { INPUT_PLAN_SUMMARY: "off" });
    assert.equal(r.code, 0, r.log);
    assert.equal(r.posted.length, 1);
    assert.doesNotMatch(r.posted[0] ?? "", /Terraform plan|What this plan changes/);
    assert.match(r.summary, /### Terraform plan/);
  });

  it("without a plan input adds nothing, and writes the job summary on a push too", async () => {
    const none = await pr("private", { INPUT_PLAN: "" });
    assert.doesNotMatch(none.summary + (none.posted[0] ?? ""), /Terraform plan/);
    const push = await exec("push", "private");
    assert.equal(push.code, 0, push.log);
    assert.match(push.summary, /### Terraform plan/);
    assert.equal(push.posted.length, 0);
  });

  it("fails closed on a pattern that matches nothing, naming the pattern", async () => {
    const r = await pr("private", { INPUT_PLAN: "nowhere/*.json" });
    assert.equal(r.code, 1);
    assert.match(r.log, /::error::no plan digest matches "nowhere\/\*\.json"/);
    assert.equal(r.posted.length, 0);
  });

  it("fails closed on a digest that is not JSON, or not a plan digest, naming the path and quoting nothing", async () => {
    const canary = "hunter2-canary-secret";
    const notJson = await pr("private", {}, { "envs/prod/plan.digest.json": `{"password": "${canary}" nope` });
    assert.equal(notJson.code, 1);
    assert.match(notJson.log, /::error::plan envs\/prod\/plan\.digest\.json is not JSON/);
    const raw = await pr("private", {}, { "envs/prod/plan.digest.json": JSON.stringify({ format_version: "1.2", variables: { db: { value: canary } }, [canary]: canary }) });
    assert.equal(raw.code, 1);
    assert.match(raw.log, /::error::plan envs\/prod\/plan\.digest\.json is not a valid plan digest/);
    assert.match(raw.log, /plan-digest/);
    for (const r of [notJson, raw]) {
      assert.doesNotMatch(r.log, new RegExp(canary));
      assert.equal(r.posted.length, 0);
    }
  });

  it("fails closed when two digests carry one root label", async () => {
    const r = await pr("private", {}, { "envs/other/plan.digest.json": digest() , "envs/prod/plan.digest.json": digest("same"), "envs/third/plan.digest.json": digest("same") });
    assert.equal(r.code, 1);
    assert.match(r.log, /::error::plan envs\/third\/plan\.digest\.json and plan envs\/prod\/plan\.digest\.json carry the same root label/);
  });

  it("refuses a digest path outside the workspace", async () => {
    const r = await pr("private", { INPUT_PLAN: "../outside.json" });
    assert.equal(r.code, 1);
    assert.match(r.log, /::error::plan pattern "\.\.\/outside\.json" must be relative to the workspace/);
  });
});

describe("BLM-20: the fail-closed gate matrix", () => {
  const sha = "b".repeat(40);
  const sarifOf = (...results: object[]) => JSON.stringify({ version: "2.1.0", runs: [{ tool: { driver: { name: "Semgrep OSS", rules: [{ id: "matrix.new", properties: { "security-severity": "9.8" } }] } }, results }] });
  const newCritical = { ruleId: "matrix.new", level: "error", message: { text: "a finding the base never had" }, locations: [{ physicalLocation: { artifactLocation: { uri: "api/src/orders.ts" }, region: { startLine: 4 } } }] };
  const quiet = { "head.sarif": sarifOf() };
  const loud = { "head.sarif": sarifOf(newCritical) };
  const push = { ref: "refs/heads/main", repository: { visibility: "private", default_branch: "main" } };

  // README: nothing is judged while fail-on is none; with fail-on set a pull request's step fails on an
  // inconclusive gate (on-inconclusive: fail, the default) even with nothing new; warn keeps it green;
  // a new finding at the severity fails whatever the gate says; a push only warns.
  for (const gate of ["", "pass", "fail", "inconclusive"]) {
    for (const failOn of ["none", "new-high", "new-critical"]) {
      for (const onInconclusive of ["fail", "warn"]) {
        for (const head of ["quiet", "loud"] as const) {
          const expected = failOn === "none" ? 0 : head === "loud" ? 1 : gate === "inconclusive" && onInconclusive === "fail" ? 1 : 0;
          it(`pull request, gate=${gate || "(empty)"}, fail-on=${failOn}, on-inconclusive=${onInconclusive}, ${head === "loud" ? "a new critical finding" : "nothing new"}: exit ${expected}`, async () => {
            const r = await runExample({
              event: "pull_request",
              payload: PR("private", sha),
              runSha: sha,
              files: head === "loud" ? loud : quiet,
              inputs: { INPUT_SARIF: "head.sarif", INPUT_GATE: gate, INPUT_FAIL_ON: failOn, INPUT_ON_INCONCLUSIVE: onInconclusive },
            });
            assert.equal(r.code, expected, r.log);
            // a failure is the gate's verdict, never an unreadable input
            assert.doesNotMatch(r.log, /cannot read|not valid|Invalid|ENOENT/i);
            if (head === "loud" && failOn !== "none") assert.match(r.log, /::error::fail-on new-critical|::error::fail-on new-high/);
            if (gate === "inconclusive" && failOn !== "none" && head === "quiet") {
              assert.match(r.log, onInconclusive === "fail" ? /::error::fail-on .*findings gate is inconclusive/ : /::warning::fail-on .*findings gate is inconclusive/);
            }
          });
        }
      }
    }
  }

  for (const gate of ["inconclusive", "pass", "fail"]) {
    it(`push to the default branch, gate=${gate}, fail-on=new-critical, nothing new: exit 0, a push run saves the base`, async () => {
      const r = await runExample({ event: "push", payload: push, files: quiet, inputs: { INPUT_SARIF: "head.sarif", INPUT_GATE: gate, INPUT_FAIL_ON: "new-critical" } });
      assert.equal(r.code, 0, r.log);
      if (gate === "inconclusive") assert.match(r.log, /::warning::fail-on new-critical: the findings gate is inconclusive/);
    });
  }

  it("a suppression the pull request adds itself counts as a new open finding and trips fail-on", async () => {
    const suppressed = { ...newCritical, suppressions: [{ kind: "inSource", justification: "added in this pull request" }] };
    const r = await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha, files: { "head.sarif": sarifOf(suppressed) }, inputs: { INPUT_SARIF: "head.sarif", INPUT_GATE: "pass", INPUT_FAIL_ON: "new-critical" } });
    assert.equal(r.code, 1, r.log);
  });

  it("a copy of a finding with a higher severity hidden behind a down-rated twin in a second SARIF file cannot pass the gate", async () => {
    const down = { ...newCritical, level: "note", ruleId: "matrix.new", properties: {} };
    const r = await runExample({
      event: "pull_request",
      payload: PR("private", sha),
      runSha: sha,
      files: { "a.sarif": sarifOf(newCritical), "b.sarif": sarifOf(down) },
      inputs: { INPUT_SARIF: "*.sarif", INPUT_GATE: "pass", INPUT_FAIL_ON: "new-critical" },
    });
    assert.equal(r.code, 1, r.log);
  });

  it("an unknown gate value fails the run before anything is posted", async () => {
    const r = await runExample({ event: "pull_request", payload: PR("private", sha), runSha: sha, files: quiet, inputs: { INPUT_SARIF: "head.sarif", INPUT_GATE: "green", INPUT_FAIL_ON: "new-critical" } });
    assert.equal(r.code, 1);
    assert.deepEqual(r.posted, []);
  });
});
