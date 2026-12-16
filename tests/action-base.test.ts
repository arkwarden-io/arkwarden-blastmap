// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { deflateRawSync } from "node:zlib";

import { type Artifact, documentFromArchive, findBaseDocument, pickArtifact, pickRuns, readCapped, type WorkflowRun, workflowFileOf } from "../action/src/base-artifact.ts";
import { findFiles } from "../action/src/safe-fs.ts";
import { ActionError } from "../action/src/workflow.ts";
import { listZip } from "../action/src/zip.ts";

/**
 * A zip archive of `files`, deflated or stored, as upload-artifact writes one. `tamper`
 * rewrites the central directory entries first (to point two at one local header, say).
 */
function zip(files: Record<string, string>, deflate = true, tamper?: (centrals: Buffer[]) => void): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const [name, text] of Object.entries(files)) {
    const raw = Buffer.from(text);
    const data = deflate ? deflateRawSync(raw) : raw;
    const nameBytes = Buffer.from(name);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(deflate ? 8 : 0, 8);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(raw.length, 22);
    local.writeUInt16LE(nameBytes.length, 26);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(deflate ? 8 : 0, 10);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(raw.length, 24);
    central.writeUInt16LE(nameBytes.length, 28);
    central.writeUInt32LE(offset, 42);
    locals.push(local, nameBytes, data);
    centrals.push(central, nameBytes);
    offset += 30 + nameBytes.length + data.length;
  }
  tamper?.(centrals);
  const directory = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(Object.keys(files).length, 8);
  end.writeUInt16LE(Object.keys(files).length, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, directory, end]);
}

const REPO = "acme/shop";

describe("the Action's base run and artifact selection", () => {
  it("reads the workflow file from GITHUB_WORKFLOW_REF", () => {
    assert.equal(workflowFileOf("acme/shop/.github/workflows/ci.yml@refs/pull/7/merge", REPO), "ci.yml");
    assert.equal(workflowFileOf("acme/shop/.github/workflows/scan.yaml@refs/heads/main", REPO), "scan.yaml");
    assert.equal(workflowFileOf("other/repo/.github/workflows/ci.yml@refs/heads/main", REPO), null);
    assert.equal(workflowFileOf("acme/shop/.github/workflows/../x.yml@refs/heads/main", REPO), null);
    assert.equal(workflowFileOf(undefined, REPO), null);
  });

  it("keeps successful pushes to the base branch of this repository, newest first", () => {
    const run = (id: number, extra: Partial<WorkflowRun> = {}): WorkflowRun => ({
      id,
      run_number: id,
      event: "push",
      conclusion: "success",
      head_branch: "main",
      head_repository: { full_name: REPO },
      ...extra,
    });
    const picked = pickRuns(
      [
        run(1),
        run(5),
        run(2, { conclusion: "failure" }),
        run(3, { head_branch: "feature" }),
        run(4, { event: "pull_request" }),
        run(6, { head_repository: { full_name: "fork/shop" } }),
        run(7, { head_repository: { full_name: "ACME/Shop" } }),
      ],
      "main",
      REPO,
    );
    assert.deepEqual(
      picked.map((r) => r.id),
      [7, 5, 1],
    );
    assert.equal(pickRuns(Array.from({ length: 9 }, (_, i) => run(i + 1)), "main", REPO).length, 5);
  });

  it("takes the newest unexpired artifact of the right name and size", () => {
    const artifacts: Artifact[] = [
      { id: 1, name: "blastmap-document", created_at: "2026-01-01T00:00:00Z", size_in_bytes: 10 },
      { id: 2, name: "blastmap-document", created_at: "2026-02-01T00:00:00Z", expired: true },
      { id: 3, name: "blastmap-map", created_at: "2026-03-01T00:00:00Z" },
      { id: 4, name: "blastmap-document", created_at: "2026-01-02T00:00:00Z", size_in_bytes: 10 },
      { id: 5, name: "blastmap-document", created_at: "2026-04-01T00:00:00Z", size_in_bytes: 1024 ** 3 },
    ];
    assert.equal(pickArtifact(artifacts)?.id, 4);
    assert.equal(pickArtifact([]), null);
    assert.equal(pickArtifact([{ id: 9, name: "blastmap-document", expired: true }]), null);
  });
});

describe("the Action's artifact archive", () => {
  it("reads the one JSON file, deflated or stored", () => {
    for (const deflate of [true, false]) {
      assert.deepEqual(documentFromArchive(zip({ "blastmap.blast.json": '{"schema":"blast.document/v2"}' }, deflate)), { schema: "blast.document/v2" });
    }
  });

  it("refuses an archive with no or several JSON files, or that is not a zip", () => {
    assert.throws(() => documentFromArchive(zip({ "a.txt": "x" })), /holds 0 JSON files/);
    assert.throws(() => documentFromArchive(zip({ "a.json": "{}", "b.json": "{}" })), /holds 2 JSON files/);
    assert.throws(() => documentFromArchive(Buffer.from("not a zip at all, just some bytes")), /not a zip archive/);
    assert.throws(() => documentFromArchive(zip({ "a.json": "{" })), /not JSON/);
  });

  it("refuses an entry over the size cap without inflating it all", () => {
    assert.throws(() => documentFromArchive(zip({ "a.json": "x".repeat(2000) }), 1000), /larger than 1000 bytes/);
  });

  const limits = { maxEntries: 8, maxEntryBytes: 1000, maxTotalBytes: 1500 };

  it("refuses an archive of more entries than the Action ever writes", () => {
    const many = Object.fromEntries(Array.from({ length: 9 }, (_, i) => [`f${i}.txt`, "x"]));
    assert.throws(() => listZip(zip(many), limits), /holds 9 entries, more than 8/);
    assert.throws(() => documentFromArchive(zip({ ...many, "a.json": "{}" })), /more than 8/);
  });

  it("refuses two entries sharing or overlapping one local header, the reused-stream zip bomb", () => {
    // Central entry 1 (after its 46-byte header and 5-byte name) is pointed at entry 0's local header.
    const shared = zip({ "a.txt": "aaaa", "b.txt": "bbbb" }, true, (centrals) => {
      (centrals[2] as Buffer).writeUInt32LE(0, 42);
    });
    assert.throws(() => listZip(shared, limits), /overlap/);
    const overlapping = zip({ "a.txt": "a".repeat(100), "b.txt": "b" }, false, (centrals) => {
      (centrals[2] as Buffer).writeUInt32LE(30 + 5 + 10, 42);
    });
    assert.throws(() => listZip(overlapping, limits), /damaged entry|overlap/);
    const duplicateName = zip({ "a.txt": "a", "b.txt": "b" }, true, (centrals) => {
      centrals[3] = Buffer.from("a.txt");
    });
    assert.throws(() => listZip(duplicateName, limits), /holds a\.txt twice/);
  });

  it("caps the inflated size of all the files together", () => {
    assert.throws(() => listZip(zip({ "a.txt": "x".repeat(800), "b.txt": "y".repeat(800) }), limits), /more than 1500 bytes/);
  });

  it("finds the one JSON entry before inflating anything", () => {
    // Undeflatable bytes in a non-JSON entry: inflating it would throw "cannot inflate".
    const archive = zip({ "a.json": '{"ok":1}', "junk.bin": "z" }, true, (centrals) => {
      (centrals[2] as Buffer).writeUInt16LE(99, 10); // an unsupported method, never read
    });
    assert.deepEqual(documentFromArchive(archive), { ok: 1 });
    assert.throws(() => documentFromArchive(zip({ "a.json": "{}", "b.json": "{}", "c.txt": "x" })), /holds 2 JSON files/);
  });
});

describe("the Action's base lookup against a fake GitHub", () => {
  const github = (routes: Record<string, (init: RequestInit | undefined) => Response>, seen: { url: string; auth: string | null }[]) => ({
    apiUrl: "https://api.github.test",
    token: "t0ken",
    repository: REPO,
    fetch: (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      seen.push({ url, auth: new Headers(init?.headers).get("authorization") });
      const route = Object.keys(routes).find((prefix) => url.startsWith(prefix));
      return route ? routes[route]!(init) : new Response('{"message":"Not Found"}', { status: 404 });
    }) as typeof fetch,
  });
  const runs = { workflow_runs: [{ id: 11, run_number: 3, event: "push", conclusion: "success", head_branch: "main", head_repository: { full_name: REPO } }] };

  it("finds the run, follows the redirect without the token and reads the document", async () => {
    const seen: { url: string; auth: string | null }[] = [];
    const result = await findBaseDocument(
      github(
        {
          "https://api.github.test/repos/acme/shop/actions/workflows/ci.yml/runs?": () => Response.json(runs),
          "https://api.github.test/repos/acme/shop/actions/runs/11/artifacts": () => Response.json({ artifacts: [{ id: 21, name: "blastmap-document" }] }),
          "https://api.github.test/repos/acme/shop/actions/artifacts/21/zip": (init) => {
            assert.equal(init?.redirect, "manual");
            return new Response(null, { status: 302, headers: { location: "https://blob.test/a.zip?sig=1" } });
          },
          "https://blob.test/": () => new Response(new Uint8Array(zip({ "blastmap.blast.json": '{"ok":true}' }))),
        },
        seen,
      ),
      "ci.yml",
      "main",
    );
    assert.deepEqual(result, { found: true, document: { ok: true }, runId: 11, runNumber: 3, exact: false });
    assert.equal(seen.find((s) => s.url.startsWith("https://blob.test/"))?.auth, null);
    assert.ok(seen.filter((s) => s.url.startsWith("https://api.github.test/")).every((s) => s.auth === "Bearer t0ken"));
  });

  it("says why when there is no run, no artifact or no permission", async () => {
    const none = await findBaseDocument(github({ "https://api.github.test/repos/acme/shop/actions/workflows/": () => Response.json({ workflow_runs: [] }) }, []), "ci.yml", "main");
    assert.equal(none.found, false);
    assert.match(!none.found ? none.reason : "", /no successful push run on main/);

    const noArtifact = await findBaseDocument(
      github(
        {
          "https://api.github.test/repos/acme/shop/actions/workflows/": () => Response.json(runs),
          "https://api.github.test/repos/acme/shop/actions/runs/11/artifacts": () => Response.json({ artifacts: [] }),
        },
        [],
      ),
      "ci.yml",
      "main",
    );
    assert.match(!noArtifact.found ? noArtifact.reason : "", /has an unexpired blastmap-document artifact/);

    const forbidden = await findBaseDocument(
      github({ "https://api.github.test/": () => new Response('{"message":"Resource not accessible by integration"}', { status: 403 }) }, []),
      "ci.yml",
      "main",
    );
    assert.match(!forbidden.found ? forbidden.reason : "", /actions: read/);
  });

  it("says a branch other than the default saves no base document, instead of promising a push will", async () => {
    const empty = github({ "https://api.github.test/repos/acme/shop/actions/workflows/": () => Response.json({ workflow_runs: [] }) }, []);
    const stacked = await findBaseDocument(empty, "ci.yml", "release/1.x", undefined, "main");
    assert.match(!stacked.found ? stacked.reason : "", /no successful push run on release\/1\.x: a base document is saved only from a push to the default branch \(main\), not from release\/1\.x/);
    const onDefault = await findBaseDocument(empty, "ci.yml", "main", undefined, "main");
    assert.match(!onDefault.found ? onDefault.reason : "", /a push to main saves the base document/);
    const unknown = await findBaseDocument(empty, "ci.yml", "main");
    assert.match(!unknown.found ? unknown.reason : "", /a push to main saves the base document/);
  });

  it("refuses a redirect to anything but https", async () => {
    const result = await findBaseDocument(
      github(
        {
          "https://api.github.test/repos/acme/shop/actions/workflows/": () => Response.json(runs),
          "https://api.github.test/repos/acme/shop/actions/runs/11/artifacts": () => Response.json({ artifacts: [{ id: 21, name: "blastmap-document" }] }),
          "https://api.github.test/repos/acme/shop/actions/artifacts/21/zip": () => new Response(null, { status: 302, headers: { location: "http://blob.test/a.zip" } }),
        },
        [],
      ),
      "ci.yml",
      "main",
    );
    assert.match(!result.found ? result.reason : "", /other than https/);
  });
});

describe("the Action's SARIF globs", () => {
  const root = mkdtempSync(join(tmpdir(), "blastmap-action-glob-"));
  after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, "out", "deep"), { recursive: true });
  mkdirSync(join(root, "outside"));
  writeFileSync(join(root, "out", "a.sarif"), "{}");
  writeFileSync(join(root, "out", "deep", "b.sarif"), "{}");
  writeFileSync(join(root, "out", "c.json"), "{}");
  writeFileSync(join(root, "outside", "secret.sarif"), "{}");
  let linked = true;
  try {
    symlinkSync(join(root, "outside"), join(root, "out", "link"), "dir");
  } catch {
    linked = false; // creating a symlink needs a privilege Windows may not grant
  }

  it("matches *, ** and plain paths, sorted", () => {
    assert.deepEqual(findFiles(root, ["out/*.sarif"]), ["out/a.sarif"]);
    assert.deepEqual(findFiles(root, ["out/**/*.sarif"]), ["out/a.sarif", "out/deep/b.sarif"]);
    assert.deepEqual(findFiles(root, ["out/c.json", "out/a.sarif", "out/missing.sarif"]), ["out/a.sarif", "out/c.json"]);
  });

  it("refuses a pattern that leaves the workspace", () => {
    assert.throws(() => findFiles(root, ["../*.sarif"]), /stay inside it/);
    assert.throws(() => findFiles(root, ["/etc/*.sarif"]), /stay inside it/);
  });

  it("takes an absolute path inside the workspace as the relative path it names", () => {
    assert.deepEqual(findFiles(root, [join(root, "out", "a.sarif")]), ["out/a.sarif"]);
    assert.deepEqual(findFiles(root, [`${root}/out/**/*.sarif`]), ["out/a.sarif", "out/deep/b.sarif"]);
    assert.throws(() => findFiles(root, [join(root, "..", "x.sarif")]), /stay inside it/);
    assert.throws(() => findFiles(root, [join(tmpdir(), "elsewhere.sarif")]), /stay inside it/);
  });

  it("never follows a symlink", { skip: !linked }, () => {
    assert.deepEqual(findFiles(root, ["out/**/*.sarif"]), ["out/a.sarif", "out/deep/b.sarif"]);
    assert.throws(() => findFiles(root, ["out/link/*.sarif"]), /symlink/);
  });
});

describe("the Action's base commit and download cap", () => {
  const run = (id: number, sha: string): WorkflowRun => ({
    id,
    run_number: id,
    event: "push",
    conclusion: "success",
    head_branch: "main",
    head_sha: sha,
    head_repository: { full_name: REPO },
  });
  const base = "a".repeat(40);

  it("puts the run of the pull request's base commit first, once", () => {
    assert.deepEqual(
      pickRuns([run(3, "c".repeat(40)), run(1, base), run(2, "b".repeat(40)), run(1, base)], "main", REPO, base).map((r) => r.id),
      [1, 3, 2],
    );
  });

  it("asks for the base commit's run by name and says when it compared with it", async () => {
    const urls: string[] = [];
    const result = await findBaseDocument(
      {
        apiUrl: "https://api.github.test",
        token: "t",
        repository: REPO,
        fetch: (async (input: string | URL | Request) => {
          const url = String(input);
          urls.push(url);
          if (url.includes("/runs?") && url.includes(`head_sha=${base}`)) return Response.json({ workflow_runs: [run(1, base)] });
          if (url.includes("/runs?")) return Response.json({ workflow_runs: [run(9, "f".repeat(40))] });
          if (url.includes("/runs/1/artifacts")) return Response.json({ artifacts: [{ id: 21, name: "blastmap-document" }] });
          if (url.includes("/artifacts/21/zip")) return new Response(new Uint8Array(zip({ "d.json": '{"at":"base"}' })));
          return new Response("{}", { status: 404 });
        }) as typeof fetch,
      },
      "ci.yml",
      "main",
      base,
    );
    assert.deepEqual(result, { found: true, document: { at: "base" }, runId: 1, runNumber: 1, exact: true });
    assert.ok(urls.some((u) => u.includes(`head_sha=${base}`)));
  });

  it("stops reading a body past the cap when no length is stated", async () => {
    let pulled = 0;
    const endless = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled++;
        controller.enqueue(new Uint8Array(1024));
      },
    });
    const response = new Response(endless);
    assert.equal(response.headers.get("content-length"), null);
    await assert.rejects(readCapped(response, 10_000), /larger than 10000 bytes/);
    assert.ok(pulled < 20, `read ${pulled} chunks`);
    await assert.rejects(readCapped(new Response("x".repeat(50), { headers: { "content-length": "50" } }), 10), /larger than 10 bytes/);
    assert.equal((await readCapped(new Response("hello"), 10)).toString(), "hello");
  });
});

describe("the Action's SARIF walk", () => {
  const root = mkdtempSync(join(tmpdir(), "blastmap-action-walk-"));
  after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, "out"), { recursive: true });
  mkdirSync(join(root, "node_modules", "pkg"), { recursive: true });
  writeFileSync(join(root, "out", "a.sarif"), "{}");
  for (let i = 0; i < 50; i++) writeFileSync(join(root, "node_modules", "pkg", `${i}.js`), "");

  it("does not walk a folder no match can be under", () => {
    // 50 files under node_modules, but out/*.sarif can only match under out/: a cap of 10 entries is enough.
    assert.deepEqual(findFiles(root, ["out/*.sarif"], 10), ["out/a.sarif"]);
    assert.deepEqual(findFiles(root, ["*/a.sarif"], 10), ["out/a.sarif"]);
  });

  it("fails the run at the entry cap instead of importing what it found so far", () => {
    // A pull request can add files until the walk stops short of the real SARIF; a partial import could pass fail-on.
    assert.throws(
      () => findFiles(root, ["**/*.sarif"], 10),
      (error: unknown) =>
        error instanceof ActionError && /more than 10 files and folders/.test(error.message) && /more narrowly/.test(error.message) && /dedicated folder/.test(error.message),
    );
  });
});
