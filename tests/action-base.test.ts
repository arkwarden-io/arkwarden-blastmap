// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { deflateRawSync } from "node:zlib";

import { type Artifact, documentFromArchive, findBaseDocument, pickArtifact, pickRuns, type WorkflowRun, workflowFileOf } from "../action/src/base-artifact.ts";
import { findFiles } from "../action/src/safe-fs.ts";
import { readZip } from "../action/src/zip.ts";

/** A zip archive of `files`, deflated or stored, as upload-artifact writes one. */
function zip(files: Record<string, string>, deflate = true): Buffer {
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
      assert.deepEqual(documentFromArchive(zip({ "blastmap.blast.json": '{"schema":"blast.document/v1"}' }, deflate)), { schema: "blast.document/v1" });
    }
  });

  it("refuses an archive with no or several JSON files, or that is not a zip", () => {
    assert.throws(() => documentFromArchive(zip({ "a.txt": "x" })), /holds 0 JSON files/);
    assert.throws(() => documentFromArchive(zip({ "a.json": "{}", "b.json": "{}" })), /holds 2 JSON files/);
    assert.throws(() => documentFromArchive(Buffer.from("not a zip at all, just some bytes")), /not a zip archive/);
    assert.throws(() => documentFromArchive(zip({ "a.json": "{" })), /not JSON/);
  });

  it("refuses an entry over the size cap without inflating it all", () => {
    assert.throws(() => readZip(zip({ "a.json": "x".repeat(2000) }), 1000), /larger than 1000 bytes/);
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
    assert.deepEqual(result, { found: true, document: { ok: true }, runId: 11, runNumber: 3 });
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

  it("never follows a symlink", { skip: !linked }, () => {
    assert.deepEqual(findFiles(root, ["out/**/*.sarif"]), ["out/a.sarif", "out/deep/b.sarif"]);
    assert.throws(() => findFiles(root, ["out/link/*.sarif"]), /symlink/);
  });
});
