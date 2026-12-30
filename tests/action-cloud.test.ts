// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { gunzipSync, gzipSync } from "node:zlib";

import { DEFAULT_CLOUD_URL, ingestUrl, uploadDocument } from "../action/src/cloud.ts";
import { isForkPullRequest } from "../action/src/event.ts";
import { readInputs } from "../action/src/inputs.ts";
import { run } from "../action/src/run.ts";
import { createWorkflow, type Host } from "../action/src/workflow.ts";

const scratch = mkdtempSync(join(tmpdir(), "blastmap-action-cloud-"));
after(() => rmSync(scratch, { recursive: true, force: true }));
let dirs = 0;
const freshDir = () => {
  const dir = join(scratch, `d${dirs++}`);
  mkdirSync(dir, { recursive: true });
  return dir;
};

const REQUEST_TOKEN = "request-token-secret";
const OIDC_TOKEN = "eyJ.oidc-token-secret.sig";
const OIDC_ENV = { ACTIONS_ID_TOKEN_REQUEST_URL: "https://token.actions.test/oidc?api-version=2.0", ACTIONS_ID_TOKEN_REQUEST_TOKEN: REQUEST_TOKEN };

type Call = { url: string; method: string; headers: Record<string, string>; body: Uint8Array | undefined; redirect: string | undefined };

/** A fake of the runner's token service and of Cloud's ingest route. `answer` is what the ingest route says. */
function fakeNetwork(answer: () => Response | Promise<Response> | Error) {
  const calls: Call[] = [];
  const fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    calls.push({
      url,
      method: init?.method ?? "GET",
      headers: Object.fromEntries(Object.entries((init?.headers ?? {}) as Record<string, string>).map(([k, v]) => [k.toLowerCase(), v])),
      body: init?.body as Uint8Array | undefined,
      redirect: init?.redirect,
    });
    if (url.startsWith("https://token.actions.test/")) return Response.json({ value: OIDC_TOKEN });
    const result = answer();
    if (result instanceof Error) throw result;
    return result;
  }) as typeof globalThis.fetch;
  return { fetch, calls, ingest: () => calls.filter((c) => c.url.includes("/api/v1/ingest/blastmap")) };
}

function harness(env: Record<string, string | undefined>, fetch: typeof globalThis.fetch) {
  const out: string[] = [];
  const host: Host = { env, cwd: scratch, fetch, stdout: (text) => void out.push(text) };
  return { host, workflow: createWorkflow(host), stdout: () => out.join("") };
}

const created = () => Response.json({ stored: true, replayed: false, replaced: false, document_id: "doc-1", repository: "acme/shop", commit: "c".repeat(40), ref: "refs/heads/main" }, { status: 201 });
const DOCUMENT = `${JSON.stringify({ format: "blast.document/v2", findings: [] }, null, 2)}\n`;

describe("the upload to ArkWarden Cloud (cloud.ts)", () => {
  it("posts the document gzip-compressed with the OIDC token as the bearer credential", async () => {
    const net = fakeNetwork(created);
    const { host, workflow } = harness(OIDC_ENV, net.fetch);
    const result = await uploadDocument(host, workflow, { mode: "auto", url: DEFAULT_CLOUD_URL, document: DOCUMENT });
    assert.deepEqual(result, { outcome: "created", status: 201, documentId: "doc-1" });

    const [tokenRequest, post] = net.calls;
    assert.equal(tokenRequest?.url, "https://token.actions.test/oidc?api-version=2.0&audience=arkwarden-api");
    assert.equal(tokenRequest?.headers.authorization, `Bearer ${REQUEST_TOKEN}`);
    assert.equal(post?.url, "https://arkwarden.io/api/v1/ingest/blastmap");
    assert.equal(post?.method, "POST");
    assert.equal(post?.headers.authorization, `Bearer ${OIDC_TOKEN}`);
    assert.equal(post?.headers["content-type"], "application/json");
    assert.equal(post?.headers["content-encoding"], "gzip");
    assert.equal(post?.redirect, "error");
    assert.equal(gunzipSync(post?.body as Uint8Array).toString("utf8"), DOCUMENT);
  });

  it("asks for the audience GITHUB_OIDC_AUDIENCE names", async () => {
    const net = fakeNetwork(created);
    const { host, workflow } = harness({ ...OIDC_ENV, GITHUB_OIDC_AUDIENCE: "my-audience" }, net.fetch);
    await uploadDocument(host, workflow, { mode: "true", url: DEFAULT_CLOUD_URL, document: DOCUMENT });
    assert.match(net.calls[0]?.url ?? "", /audience=my-audience$/);
  });

  it("tells a document Cloud kept before from one it replaced, on a 200", async () => {
    const replayed = fakeNetwork(() => Response.json({ stored: true, replayed: true, replaced: false, document_id: "doc-1" }));
    const a = harness(OIDC_ENV, replayed.fetch);
    assert.deepEqual(await uploadDocument(a.host, a.workflow, { mode: "auto", url: DEFAULT_CLOUD_URL, document: DOCUMENT }), { outcome: "replayed", status: 200, documentId: "doc-1" });
    const replaced = fakeNetwork(() => Response.json({ stored: true, replayed: false, replaced: true, document_id: "doc-2" }));
    const b = harness(OIDC_ENV, replaced.fetch);
    assert.deepEqual(await uploadDocument(b.host, b.workflow, { mode: "auto", url: DEFAULT_CLOUD_URL, document: DOCUMENT }), { outcome: "replaced", status: 200, documentId: "doc-2" });
  });

  it("reports a 402 with Cloud's own error text", async () => {
    const message = "Your plan keeps 1 private repository and 1 is in use";
    const net = fakeNetwork(() => Response.json({ error: message, code: "private_repo_limit_reached" }, { status: 402 }));
    const { host, workflow } = harness(OIDC_ENV, net.fetch);
    assert.deepEqual(await uploadDocument(host, workflow, { mode: "true", url: DEFAULT_CLOUD_URL, document: DOCUMENT }), { outcome: "refused", status: 402, message });
  });

  it("reports a 403, and the status line when the refusal has no JSON error", async () => {
    const forbidden = fakeNetwork(() => Response.json({ error: "A blast document must come from a repository's workflow run" }, { status: 403 }));
    const a = harness(OIDC_ENV, forbidden.fetch);
    assert.deepEqual(await uploadDocument(a.host, a.workflow, { mode: "auto", url: DEFAULT_CLOUD_URL, document: DOCUMENT }), {
      outcome: "refused",
      status: 403,
      message: "A blast document must come from a repository's workflow run",
    });
    const plain = fakeNetwork(() => new Response("<html>bad gateway</html>", { status: 502 }));
    const b = harness(OIDC_ENV, plain.fetch);
    assert.deepEqual(await uploadDocument(b.host, b.workflow, { mode: "auto", url: DEFAULT_CLOUD_URL, document: DOCUMENT }), { outcome: "refused", status: 502, message: "HTTP 502" });
  });

  it("retries a 503 and a 429 after the wait Cloud asks for, capped", async () => {
    const answers = [
      Response.json({ error: "busy", retryAfterMs: 5000 }, { status: 503, headers: { "retry-after": "9" } }),
      new Response("slow down", { status: 429, headers: { "retry-after": "3600" } }),
      created(),
    ];
    const net = fakeNetwork(() => answers.shift() as Response);
    const { host, workflow } = harness(OIDC_ENV, net.fetch);
    const waits: number[] = [];
    const sleep = async (ms: number) => void waits.push(ms);
    const result = await uploadDocument({ ...host, sleep }, workflow, { mode: "true", url: DEFAULT_CLOUD_URL, document: DOCUMENT });
    assert.equal(result.outcome, "created");
    assert.equal(net.ingest().length, 3);
    assert.deepEqual(waits, [5000, 30_000]);
  });

  it("gives up after two retries and reports Cloud's refusal", async () => {
    const net = fakeNetwork(() => Response.json({ error: "busy" }, { status: 503 }));
    const { host, workflow } = harness(OIDC_ENV, net.fetch);
    const waits: number[] = [];
    const sleep = async (ms: number) => void waits.push(ms);
    const result = await uploadDocument({ ...host, sleep }, workflow, { mode: "true", url: DEFAULT_CLOUD_URL, document: DOCUMENT });
    assert.deepEqual(result, { outcome: "refused", status: 503, message: "busy" });
    assert.equal(net.ingest().length, 3);
    assert.deepEqual(waits, [5000, 5000]);
  });

  it("does not retry the 429 of a full organisation: waiting cannot change it", async () => {
    const message = "This organisation already holds the most blast documents it may.";
    const net = fakeNetwork(() => Response.json({ error: message, code: "blastmap_quota" }, { status: 429 }));
    const { host, workflow } = harness(OIDC_ENV, net.fetch);
    const waits: number[] = [];
    const sleep = async (ms: number) => void waits.push(ms);
    const result = await uploadDocument({ ...host, sleep }, workflow, { mode: "true", url: DEFAULT_CLOUD_URL, document: DOCUMENT });
    assert.deepEqual(result, { outcome: "refused", status: 429, message });
    assert.equal(net.ingest().length, 1);
    assert.deepEqual(waits, []);
  });

  it("cuts a long error text short", async () => {
    const net = fakeNetwork(() => Response.json({ error: "x".repeat(5000) }, { status: 400 }));
    const { host, workflow } = harness(OIDC_ENV, net.fetch);
    const result = await uploadDocument(host, workflow, { mode: "true", url: DEFAULT_CLOUD_URL, document: DOCUMENT });
    assert.equal(result.outcome === "refused" && result.message.length, 503);
  });

  it("on auto, skips quietly without an OIDC token; on true, fails and says how to get one", async () => {
    const net = fakeNetwork(created);
    const a = harness({}, net.fetch);
    const auto = await uploadDocument(a.host, a.workflow, { mode: "auto", url: DEFAULT_CLOUD_URL, document: DOCUMENT });
    assert.equal(auto.outcome, "skipped");
    const b = harness({}, net.fetch);
    const strict = await uploadDocument(b.host, b.workflow, { mode: "true", url: DEFAULT_CLOUD_URL, document: DOCUMENT });
    assert.equal(strict.outcome, "failed");
    assert.match(strict.outcome === "failed" ? strict.message : "", /id-token: write/);
    assert.equal(net.calls.length, 0);
  });

  it("fails when GitHub refuses the token request or the upload cannot be made", async () => {
    const refused = (async () => new Response("no", { status: 403 })) as unknown as typeof fetch;
    const a = harness(OIDC_ENV, refused);
    const noToken = await uploadDocument(a.host, a.workflow, { mode: "true", url: DEFAULT_CLOUD_URL, document: DOCUMENT });
    assert.match(noToken.outcome === "failed" ? noToken.message : "", /answered 403 to the OIDC token request/);
    const net = fakeNetwork(() => new Error(`connect ECONNREFUSED while sending ${OIDC_TOKEN}`));
    const b = harness(OIDC_ENV, net.fetch);
    const down = await uploadDocument(b.host, b.workflow, { mode: "true", url: DEFAULT_CLOUD_URL, document: DOCUMENT });
    assert.equal(down.outcome, "failed");
    assert.match(down.outcome === "failed" ? down.message : "", /ECONNREFUSED/);
    assert.ok(!(down.outcome === "failed" && down.message.includes(OIDC_TOKEN)));
  });

  it("masks both tokens and never prints either", async () => {
    const net = fakeNetwork(() => Response.json({ error: "no" }, { status: 403 }));
    const { host, workflow, stdout } = harness(OIDC_ENV, net.fetch);
    await uploadDocument(host, workflow, { mode: "true", url: DEFAULT_CLOUD_URL, document: DOCUMENT });
    const text = stdout();
    assert.ok(text.includes(`::add-mask::${REQUEST_TOKEN}`));
    assert.ok(text.includes(`::add-mask::${OIDC_TOKEN}`));
    // The only place a token appears is the mask command that hides it.
    assert.equal(text.replaceAll(`::add-mask::${REQUEST_TOKEN}\n`, "").replaceAll(`::add-mask::${OIDC_TOKEN}\n`, ""), "");
    assert.ok(text.indexOf(OIDC_TOKEN) === text.indexOf(`::add-mask::${OIDC_TOKEN}`) + "::add-mask::".length);
  });

  it("sends the token only to arkwarden.io, localhost or a host the job pins, over https", () => {
    const ok = (url: string, env: Record<string, string> = {}) => ingestUrl(url, env);
    assert.deepEqual(ok("https://arkwarden.io"), { ok: true, url: "https://arkwarden.io/api/v1/ingest/blastmap" });
    assert.deepEqual(ok("https://app.arkwarden.io/"), { ok: true, url: "https://app.arkwarden.io/api/v1/ingest/blastmap" });
    assert.deepEqual(ok("http://localhost:3000"), { ok: true, url: "http://localhost:3000/api/v1/ingest/blastmap" });
    assert.deepEqual(ok("https://cloud.example.com", { API_ALLOWED_HOSTS: "other.test, Cloud.Example.com" }), { ok: true, url: "https://cloud.example.com/api/v1/ingest/blastmap" });
    for (const bad of ["https://evil.test", "https://arkwarden.io.evil.test", "http://arkwarden.io", "ftp://arkwarden.io", "https://user:pw@arkwarden.io", "not a url"]) {
      assert.equal(ok(bad).ok, false, bad);
    }
  });

  it("does not send a document over Cloud's size caps", async () => {
    const net = fakeNetwork(created);
    const a = harness(OIDC_ENV, net.fetch);
    const big = await uploadDocument(a.host, a.workflow, { mode: "true", url: DEFAULT_CLOUD_URL, document: "x".repeat(8_000_001) });
    assert.match(big.outcome === "failed" ? big.message : "", /over Cloud's 8000000-byte limit/);
    // Incompressible text under the plain cap but over the compressed one.
    const noise = randomBytes(2_200_000).toString("base64");
    assert.ok(Buffer.byteLength(noise) < 8_000_000 && gzipSync(noise).length > 2_000_000);
    const b = harness(OIDC_ENV, net.fetch);
    const dense = await uploadDocument(b.host, b.workflow, { mode: "true", url: DEFAULT_CLOUD_URL, document: noise });
    assert.match(dense.outcome === "failed" ? dense.message : "", /over Cloud's 2000000-byte limit/);
    assert.equal(net.calls.length, 0);
  });
});

describe("the cloud inputs and the fork check", () => {
  it("defaults to false and https://arkwarden.io, and rejects another value", () => {
    const base = { INPUT_ARCHITECTURE: "a.json", INPUT_SARIF: "*.sarif" };
    assert.deepEqual([readInputs(base).cloudUpload, readInputs(base).cloudUrl], ["false", "https://arkwarden.io"]);
    assert.match(readFileSync(new URL("../action.yml", import.meta.url), "utf8"), /\n {2}cloud-upload:\n(?: {4}.*\n)*? {4}default: "false"\n/);
    assert.equal(readInputs({ ...base, INPUT_CLOUD_UPLOAD: "auto" }).cloudUpload, "auto");
    assert.equal(readInputs({ ...base, INPUT_CLOUD_UPLOAD: "false", INPUT_CLOUD_URL: "http://localhost:3000" }).cloudUrl, "http://localhost:3000");
    assert.throws(() => readInputs({ ...base, INPUT_CLOUD_UPLOAD: "yes" }), /cloud-upload must be "auto", "true", "false"/);
  });

  it("knows a fork's pull request from one of the repository's own", () => {
    const pr = (head: { full_name?: string } | null) => ({ repository: { full_name: "acme/shop" }, pull_request: { head: { repo: head }, base: { repo: { full_name: "acme/shop" } } } });
    assert.equal(isForkPullRequest("pull_request", pr({ full_name: "Acme/Shop" })), false);
    assert.equal(isForkPullRequest("pull_request", pr({ full_name: "mallory/shop" })), true);
    assert.equal(isForkPullRequest("pull_request", pr(null)), true);
    assert.equal(isForkPullRequest("pull_request", null), true);
    assert.equal(isForkPullRequest("push", null), false);
  });
});

const MAIN_PUSH = { ref: "refs/heads/main", repository: { full_name: "acme/shop", visibility: "private", default_branch: "main" } };

/** Run the Action on the example with a push or pull request event and the fake network. */
async function runWithCloud(options: { event?: string; payload?: unknown; inputs?: Record<string, string>; env?: Record<string, string>; answer?: () => Response | Error }) {
  const workspace = freshDir();
  const examples = fileURLToPath(new URL("../examples/", import.meta.url));
  cpSync(join(examples, "checkout-platform.arch.json"), join(workspace, "checkout-platform.arch.json"));
  cpSync(join(examples, "checkout-platform"), join(workspace, "checkout-platform"), { recursive: true });
  cpSync(join(examples, "checkout-platform.base.blast.json"), join(workspace, "base.blast.json"));
  const temp = freshDir();
  const eventFile = join(temp, "event.json");
  writeFileSync(eventFile, JSON.stringify(options.payload ?? MAIN_PUSH));
  const outputFile = join(temp, "output");
  const net = fakeNetwork(options.answer ?? created);
  const { host, stdout } = harness(
    {
      GITHUB_WORKSPACE: workspace,
      GITHUB_EVENT_NAME: options.event ?? "push",
      GITHUB_EVENT_PATH: eventFile,
      GITHUB_REPOSITORY: "acme/shop",
      GITHUB_OUTPUT: outputFile,
      RUNNER_TEMP: temp,
      INPUT_ARCHITECTURE: "checkout-platform.arch.json",
      INPUT_SARIF: "checkout-platform/sarif/*.sarif",
      INPUT_BASE: "none",
      INPUT_COMMENT: "off",
      INPUT_CLOUD_UPLOAD: "auto",
      ...OIDC_ENV,
      ...options.env,
      ...options.inputs,
    },
    net.fetch,
  );
  const code = await run(host);
  const output = readFileSync(outputFile, "utf8");
  const value = (name: string) => new RegExp(`^${name}<<(\\S+)\\n([\\s\\S]*?)\\n\\1$`, "m").exec(output)?.[2];
  return { code, log: stdout(), net, value, headFile: join(temp, "arkwarden-blastmap", "blastmap.blast.json") };
}

describe("the Action's run with the upload", () => {
  it("uploads the head document and sets cloud-status and cloud-document-id", async () => {
    const r = await runWithCloud({});
    assert.equal(r.code, 0);
    assert.equal(r.value("cloud-status"), "created");
    assert.equal(r.value("cloud-document-id"), "doc-1");
    const [post] = r.net.ingest();
    assert.equal(gunzipSync(post?.body as Uint8Array).toString("utf8"), readFileSync(r.headFile, "utf8"));
    assert.ok(!r.log.replaceAll(`::add-mask::${OIDC_TOKEN}\n`, "").includes(OIDC_TOKEN));
  });

  it("uploads from a pull request of the repository, public or private", async () => {
    const payload = { repository: { full_name: "acme/shop", visibility: "public", default_branch: "main" }, pull_request: { number: 7, base: { ref: "main", repo: { full_name: "acme/shop" } }, head: { repo: { full_name: "acme/shop" } } } };
    const r = await runWithCloud({ event: "pull_request", payload });
    assert.equal(r.code, 0);
    assert.equal(r.net.ingest().length, 1);
  });

  it("skips a pull request from a fork with a notice, on auto and on true, and asks for no token", async () => {
    const payload = { repository: { full_name: "acme/shop", visibility: "public", default_branch: "main" }, pull_request: { number: 7, base: { ref: "main", repo: { full_name: "acme/shop" } }, head: { repo: { full_name: "mallory/shop" } } } };
    for (const mode of ["auto", "true"]) {
      const r = await runWithCloud({ event: "pull_request", payload, inputs: { INPUT_CLOUD_UPLOAD: mode } });
      assert.equal(r.code, 0);
      assert.match(r.log, /::notice::the upload to ArkWarden Cloud was skipped: a pull request from a fork/);
      assert.equal(r.net.calls.length, 0);
      assert.equal(r.value("cloud-status"), "skipped");
    }
  });

  it("on auto without id-token: write, only notices; on true it fails the step", async () => {
    const none = { ACTIONS_ID_TOKEN_REQUEST_URL: "", ACTIONS_ID_TOKEN_REQUEST_TOKEN: "" };
    const auto = await runWithCloud({ env: none });
    assert.equal(auto.code, 0);
    assert.match(auto.log, /::notice::the upload to ArkWarden Cloud was skipped: the job has no OIDC token/);
    const strict = await runWithCloud({ env: none, inputs: { INPUT_CLOUD_UPLOAD: "true" } });
    assert.equal(strict.code, 1);
    assert.match(strict.log, /::error::the upload to ArkWarden Cloud failed: the job has no OIDC token/);
  });

  it("on auto a refusal is a warning; on true it fails the step with Cloud's text", async () => {
    const answer = () => Response.json({ error: "Your plan keeps 1 private repository", code: "private_repo_limit_reached" }, { status: 402 });
    const auto = await runWithCloud({ answer });
    assert.equal(auto.code, 0);
    assert.match(auto.log, /::warning::ArkWarden Cloud refused the blast document \(HTTP 402\): Your plan keeps 1 private repository/);
    assert.equal(auto.value("cloud-status"), "refused");
    assert.equal(auto.value("cloud-document-id"), "");
    const strict = await runWithCloud({ answer, inputs: { INPUT_CLOUD_UPLOAD: "true" } });
    assert.equal(strict.code, 1);
    assert.match(strict.log, /::error::ArkWarden Cloud refused the blast document \(HTTP 402\): Your plan keeps 1 private repository/);
  });

  it("a network failure on auto is a warning too", async () => {
    const r = await runWithCloud({ answer: () => new Error("socket hang up") });
    assert.equal(r.code, 0);
    assert.match(r.log, /::warning::the upload to ArkWarden Cloud failed: the upload to https:\/\/arkwarden\.io failed: socket hang up/);
  });

  it("sends nothing and asks for no token by default", async () => {
    const r = await runWithCloud({ inputs: { INPUT_CLOUD_UPLOAD: "" } });
    assert.equal(r.code, 0);
    assert.equal(r.net.calls.length, 0);
    assert.equal(r.value("cloud-status"), "skipped");
  });

  it("sends nothing with cloud-upload: false, and fails on a bad cloud-url only when it is used", async () => {
    const off = await runWithCloud({ inputs: { INPUT_CLOUD_UPLOAD: "false" } });
    assert.equal(off.code, 0);
    assert.equal(off.net.calls.length, 0);
    assert.equal(off.value("cloud-status"), "skipped");
    const bad = await runWithCloud({ inputs: { INPUT_CLOUD_URL: "https://evil.test", INPUT_CLOUD_UPLOAD: "true" } });
    assert.equal(bad.code, 1);
    assert.match(bad.log, /cloud-url host evil\.test is not allowed/);
    assert.equal(bad.net.calls.length, 0);
  });

  it("uploads before fail-on decides, so a failing change is still in Cloud", async () => {
    const payload = { repository: { full_name: "acme/shop", visibility: "private", default_branch: "main" }, pull_request: { number: 7, base: { ref: "main", repo: { full_name: "acme/shop" } }, head: { repo: { full_name: "acme/shop" } } } };
    const r = await runWithCloud({ event: "pull_request", payload, inputs: { INPUT_BASE: "base.blast.json", INPUT_FAIL_ON: "new-high" } });
    assert.equal(r.code, 1);
    assert.match(r.log, /::error::fail-on new-high/);
    assert.equal(r.net.ingest().length, 1);
    assert.equal(r.value("cloud-status"), "created");
  });
});
