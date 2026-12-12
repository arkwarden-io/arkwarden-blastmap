# The blast document (`blast.document/v2`)

One JSON file holds everything the viewer draws. Write it by hand, or let
`arkwarden-blastmap import` generate it from SARIF (see the end of this page).

```jsonc
{
  "schema": "blast.document/v2",
  "title": "checkout-platform",
  "subtitle": "optional line under the title",
  "architecture": { /* components, boundaries, connections */ },
  "findings": [ /* see below */ ]
}
```

`schema` is required and names the format version. The JSON Schema is
[`schemas/document.v2.schema.json`](../schemas/document.v2.schema.json). Unknown
properties are dropped when a document is read, and `paths`, `impact`,
`boundaries` and `connections` default to empty lists. A document that fails
validation is refused with every problem listed, such as
`findings[0].paths[0]: unknown component "x"`.

### Versions

A change that would make a reader refuse a document it used to accept is a new
version, not an edit. `v2` replaced `v1` before there were any consumers outside
this repository, so the reader accepts `v2` only; a `v1` document or
architecture file is refused at its `schema` field. What changed:

- every finding carries a `fingerprint` (below), and comparisons match on it;
- component `type` and boundary `kind` are fixed lists, ids have a fixed
  alphabet, `size` is above zero, `location.line` starts at 1, and an
  architecture has at least one component;
- every string and list has an upper bound (see [Limits](#limits));
- a document's `compare` counts must match the findings it marks;
- an architecture file says `"schema": "blast.architecture/v2"` when it says
  anything.

To move a `v1` architecture file over, change its `schema` (or remove it) and fix
anything the reader then lists, such as an unknown `type`. A
`v1` blast document is regenerated from its SARIF with `arkwarden-blastmap import`.

### Ids

Component and finding ids start with a letter, followed by letters, digits and
`_ . : -`, at most 128 characters: `^[A-Za-z][A-Za-z0-9_.:-]{0,127}# The blast document (`blast.document/v2`)

One JSON file holds everything the viewer draws. Write it by hand, or let
`arkwarden-blastmap import` generate it from SARIF (see the end of this page).

```jsonc
{
  "schema": "blast.document/v2",
  "title": "checkout-platform",
  "subtitle": "optional line under the title",
  "architecture": { /* components, boundaries, connections */ },
  "findings": [ /* see below */ ]
}
```

`schema` is required and names the format version. The JSON Schema is
. No
whitespace and no `>`, which joins two ids into a hop.

### Limits

So that a hostile document costs a reader a bounded amount of work:

| What | At most |
| --- | --- |
| Components | 5,000 (and at least 1) |
| Connections | 20,000 |
| Boundaries | 1,000 |
| Findings | 10,000 |
| A finding's `paths` / a path's `nodes` | 256 / 256 |
| A finding's `impact` | 5,000 |
| A finding's `also` | 100 |
| `title`, `note`, `fix`, `accepted` (and an `accept` entry's `reason`) | 16,384 characters |
| Any other string (labels, `tool`, `rule`, `file`, `resource`, `cwe`, globs…) | 4,096 characters |
| An architecture file's `severity`, `accept`, and a component's `match.paths` / `match.resources` | 1,000 each |

## `architecture`

The components, boundaries and connections follow Archify's architecture
diagram, and an Archify diagram can be used as an architecture file under
conditions (see [Archify diagrams](#archify-diagrams)). Positions are
hand-placed.

| Field | Meaning |
| --- | --- |
| `components[].id` | Stable id that findings and paths refer to (see [Ids](#ids)). |
| `components[].type` | Optional tone: `frontend`, `backend`, `database`, `cloud`, `security`, `messagebus` or `external`. |
| `components[].label`, `sublabel` | Card title and second line. |
| `components[].kind` | Optional small caption; defaults to a word derived from `type`. |
| `components[].pos`, `size` | `[x, y]` and `[width, height]` in map units; width and height above zero. |
| `components[].entry` | `true` for a place attacks start from, such as the internet. A finding whose path starts at an entry counts as internet-exposed. |
| `components[].asset` | `true` for something worth protecting, such as a database or a bucket. |
| `boundaries[]` | `{ kind?: "region" \| "security-group", label, wraps: [ids] }`; `kind` defaults to `region`. |
| `connections[]` | `{ from, to, label? }`: the authored architecture. |

## `findings[]`

| Field | Meaning |
| --- | --- |
| `id` | Unique, such as `F01`. The importer numbers findings in order, so an id moves when a finding is added above it: track a finding by its `fingerprint`. |
| `fingerprint` | Required. Unique within the document, and the same for the same finding in the next scan (see [Fingerprints](#fingerprints)). Letters, digits and `_ . : -`, at most 128 characters. |
| `severity` | `critical`, `high`, `medium` or `low`. |
| `tool`, `rule` | Which scanner reported it, and its rule or advisory id. |
| `title`, `note`, `fix`, `cwe` | Text for the detail panel. `fix` also goes into the copied fix task. |
| `component` | Where the finding sits. `null` lists it under "Not on the map". |
| `resource` | Optional address the finding was bound through: a Terraform address or a Kubernetes `Kind/name`. |
| `change` | Set by `arkwarden-blastmap diff`: `new`, `fixed` or `unchanged`. |
| `kind` | Optional: `code`, `dependency` or `config`. Set by the importer. |
| `also[]` | Other scanners that reported the same check: `{ tool, rule, location? }`. |
| `accepted` | A reason string. Accepted findings are hidden unless "Show accepted findings" is on. |
| `location` | `{ file, line? }` in the scanned repository; `line` starts at 1. |
| `paths[]` | `{ evidence, nodes: [ids] }`: an ordered walk across the map. |
| `impact[]` | Components put at risk (the blast radius). |

### Evidence

Each path carries one evidence level:

- **`proven`**: a scanner traced the flow itself, for example a SARIF
  `codeFlows` trace or a Semgrep taint trace.
- **`reachable`**: the architecture connects the components, so the finding
  could travel that way.
- **`inferred`**: plausible, but nothing proves it.

Hops between two components that have no connection, such as a bucket made
public, are drawn as an arc over the map rather than along a connection.

### Fingerprints

The importer writes each finding's `fingerprint` from:

1. the **canonical rule**: Trivy's id for a check Checkov also has, so either
   scanner gives the same fingerprint (`EQUIVALENT_RULES`);
2. the **component**;
3. **what it is about**: the file plus the name of the resource it sits in
   (`terraform/main.tf#invoices` for both `aws_s3_bucket.invoices` and
   `aws_s3_bucket_acl.invoices`, since scanners flag one bucket through different
   blocks; the name of a Kubernetes `Kind/name`), else the file alone. A `code`
   finding with no resource adds the SARIF `partialFingerprints` its scanner gave,
   which tell two hits of one rule in one file apart without using the line;
4. the **title**, only when the finding has no rule or no file. With both, the
   title is left out: a merged finding takes its title from whichever scanner is
   primary, and a dependency's title carries the installed version. So bumping a
   package that is still vulnerable to the same advisory keeps the finding
   `unchanged`.

The line is never used: it moves whenever code above it changes. The
fingerprint is FNV-1a 64 of those parts joined with NUL characters, over their
UTF-8 bytes, as 16 lowercase hex digits (see `packages/engine/src/fingerprint.ts`).
FNV-1a is a small, published, non-cryptographic hash that needs no crypto
library and gives the same value in any language; the fingerprint is not a
security boundary. Findings with the same parts, such as one advisory found
twice in one lockfile, are told apart by their order in the document: the
second gets `-2`, the third `-3`.

A hand-written document may use any fingerprints that follow the rules above
(unique, the allowed characters).

Fingerprints identify findings; they are not a security boundary. FNV-1a can be
aimed at, so `diff` counts a fingerprint match only when the key behind it (rule,
component, subject, and the title where the key uses it) agrees too.

## Importing SARIF

`arkwarden-blastmap import` takes an **architecture file** and any number of SARIF
2.1.0 logs, and writes the document above:

```sh
arkwarden-blastmap import app.arch.json semgrep.sarif trivy.sarif checkov.sarif -o app.blast.json
arkwarden-blastmap build app.blast.json -o app.html
```

An architecture file is a document without `findings`, plus the extras below. Its
`schema`, `"blast.architecture/v2"`, is optional; its JSON Schema is
[`schemas/architecture.v2.schema.json`](../schemas/architecture.v2.schema.json).

| Field | Meaning |
| --- | --- |
| `source` | The scanned checkout, relative to the architecture file. Used to read Terraform and Kubernetes files; a path outside it is never read. `--source` overrides it. |
| `components[].match.paths` | Globs (`**`, `*`, `?`) for files that belong to the component, such as `api/**`. |
| `components[].match.resources` | Terraform addresses, such as `aws_s3_bucket.invoices`, or Kubernetes objects as `Kind/name`, such as `Deployment/api`. |
| `accept[]` | Baseline: `{ rule: "<glob>", component?, reason }`. A match sets `accepted` on the finding. |
| `severity[]` | Overrides, first match wins: `{ tool?, rule: "<glob>", severity }`. Checkov's SARIF carries no severity without a platform key, so every result arrives as `error`. |

### Archify diagrams

An [Archify](https://github.com/tt-a1i/archify) architecture diagram
(`"schema_version": 1`, `"diagram_type": "architecture"`) is read as an
architecture file when **every component has its own `pos` and `size`**:

- `meta.title` and `meta.subtitle` become the title and subtitle;
- `components[]` keep `id`, `type`, `label`, `sublabel`, `pos` and `size`;
  `boundaries[]` keep `kind`, `label` and `wraps`; `connections[]` keep `from`,
  `to` and `label`;
- everything else is dropped, and each dropped field is reported as a warning
  (`arkwarden-blastmap import` prints them on stderr), for example
  `Archify field connections[].via is not used by blastmap and was dropped (1 of 7)`.
  That covers connection routing (`variant`, `fromSide`, `toSide`, `route`, `via`,
  `labelAt`, `labelDx`, `labelDy`, `labelSegment`, `width`), component extras
  (`tag`, `icon`, `brand`, `explanation`, `drilldowns`, `href`, `sources`,
  `row`, `col`, `change`, `emphasis`), a boundary's `pad`, ids on connections, the
  rest of `meta`, `layout` and `cards`.

A diagram that lets Archify place its cards (`layout` `grid` or `auto`, with
`row`/`col` or no positions) is refused: blastmap does not lay out an Archify
diagram. Place the components by hand, or generate the architecture file with
`arch-from`. Other Archify diagram types (`workflow`, `sequence`…) are refused
too.

An Archify diagram names no `match`, so nothing binds to it until components say
which code and resources are theirs. A field an architecture file knows
(`match`, `entry`, `asset` on a component; `source`, `severity`, `accept` at the
top) is kept if the diagram has it, though Archify's own validator refuses
fields it does not know; usually it is simpler to move the diagram's parts into
an architecture file once.

### Generating the architecture file

`arkwarden-blastmap arch-from` writes a first architecture file from a document another
ArkWarden tool produces, so you edit one instead of placing every card by hand:

```sh
arkwarden-diagram parse infra/ -o model.json
arkwarden-blastmap arch-from model.json --source . -o app.arch.json
```

It reads the document's format, not the other tool's code, and checks only the fields it
uses; anything else in the input is ignored.

- **An ArkWarden Diagram model** (`diagram.model/v1`, written by `arkwarden-diagram parse`).
  Each node becomes a component with the node's id and label, and each edge a connection,
  labelled with its access type (`runs as`, `read`, `write`, `admin`, `unscoped`, plus
  `, conditional`). The model records no Terraform address, so `match.resources` comes from
  `--source`: every `*.tf` file under it is read the way the importer reads it, and an
  address goes to the node whose id is built from the same Terraform name (`aws_db_instance.orders`
  to `postgres-orders`, `aws_s3_bucket_acl.invoices` to `object-storage-invoices`). A block
  Diagram drew on its own (`aws_security_group alb`) takes its own address. An address no node
  takes, or more than one could, is listed on stderr and left for you to place.
- **An ArkWarden Graph export** (`arkwarden-import/graph/v1`). One component per resource,
  module call and principal, toned by the Terraform resource type, with the export's address
  as `match.resources` (without the module path and index, as the importer sees the block
  inside the module). When the export spans more than one account or region, each becomes a
  `region` boundary. Hashed or dropped addresses give no `match.resources`, and an address
  in more than one component is given to none.

| Diagram kind (else its category) | `type` | |
| --- | --- | --- |
| `internet` | `external` | `entry` |
| `external`, category `edge` | `external` | |
| `static-site` | `frontend` | |
| `app-service`, `containers`, `functions`, `kubernetes`, `virtual-machine`, category `compute` | `backend` | |
| `queue` | `messagebus` | |
| `key-vault` | `security` | `asset` |
| category `identity` (`entra-id`, `project`) | `security` | |
| category `storage` (`postgres`, `mysql`, `nosql`, `object-storage`, `redis-cache`, `data-warehouse`) | `database` | `asset` |
| category `network` or `observability` (`load-balancer`, `front-door`, `dns`, `vnet`, `monitoring`) | `cloud` | |

For a Graph export, a public principal is an `external` entry; a role, user, group or
service account is `security`; a resource type naming a secret or key is a `security` asset,
IAM and firewall types are `security`, databases, buckets and caches are `database` assets,
queues and topics `messagebus`, compute `backend`, and anything else `cloud`.

Positions are the model's own when every node has one. Otherwise the cards are laid out in
columns from left to right, each node one column past the furthest node pointing at it
(cycles broken in id order), rows ordered by their neighbours, and nodes with no connection
in a grid underneath; each boundary gets a band of its own. The output is the same for the
same input, whatever order the input lists things in.

What stays yours: `match.paths` (which code belongs to which component), `severity`
overrides, `accept` baselines, the title, and any address listed on stderr. Nothing marks an
entry when the input has no internet node or public principal, so set `entry` on whatever
faces the internet.

### What the importer does

1. **Reads** each result: tool, rule, title, CWE, location and any
   `codeFlows`. Severity comes from `security-severity` (9+ critical, 7+
   high, 4+ medium, else low), falling back to the SARIF level (`error` is
   high, `warning` medium, `note` low). Duplicate results (same tool, rule,
   file and line) are dropped.
2. **Classifies** it as `dependency` (CVE, GHSA and similar advisories),
   `config` (Terraform or a scanner's misconfiguration rule) or `code`.
3. **Binds** it to a component. If the line sits inside a Terraform
   `resource`/`module` block, or a Kubernetes object in a `.yaml` manifest,
   whose address a component lists, that component wins. Otherwise the longest matching path glob wins. Anything unmatched
   gets `component: null`.
4. **Spreads** it across the connections:
   - `code`: the shortest walk in from an entry component (reachable), and
     every asset within two hops outward (reachable).
   - `dependency`: the same walk, marked inferred, because nothing shows the
     vulnerable function is called.
   - `config`: contained, except for rules known to expose a resource to the
     internet (a direct hop from the entry) or to grant broad access (outward
     to assets). The lists are `EXPOSES` and `GRANTS` in `packages/engine/src/rules.ts`, and
     cover AWS, Azure, GCP and Kubernetes.
   - A `codeFlows` trace that crosses components becomes a proven path, and
     wins over weaker evidence for the same hop.
   - Low severity stays contained, to keep the map quiet.
   - A config finding on an asset puts that asset itself at risk.
5. **Merges** findings that report the same check on the same thing under
   different scanners' rule ids (Trivy `AWS-0092` and Checkov `CKV_AWS_20`, for
   example): the same component, file and resource name (see
   [Fingerprints](#fingerprints)), so two buckets behind one component stay two
   findings. Without the scanned checkout (`source`) no resource is known, and the
   same check on two resources of one file merges. The merged finding keeps the
   worst severity, lists the others under `also`, and unions their paths. The
   pairs are `EQUIVALENT_RULES` in `packages/engine/src/rules.ts`.
6. **Accepts** findings matched by `accept`.
7. **Fingerprints and numbers** the findings, worst first, and checks the
   document it wrote reads back; an import never returns a document that fails
   validation.

## Comparing two scans

`arkwarden-blastmap diff` compares two documents, such as the default branch and a pull
request, and writes a third that the viewer opens in comparison mode:

```sh
arkwarden-blastmap diff main.blast.json pr.blast.json -o pr.diff.json --base-label main --head-label "PR 12"
arkwarden-blastmap build pr.diff.json
```

A finding matches across the two sides by its `fingerprint`: the canonical
rule (so Trivy and Checkov ids for one check match), component, and file and
resource name, never the line or, when there is a rule and a file, the title.
Head findings are marked `new` or `unchanged`, and base findings with no
match are added as `fixed`, with `-fixed` after their id (and `-2`, `-3`… if
that id is taken; likewise their fingerprint, if a head finding carries it). The document gains:

```json
"compare": { "base": "main", "head": "PR 12", "new": 6, "fixed": 1, "unchanged": 49 }
```

Each count must equal the number of findings marked so; a document whose
counts disagree is refused.

The viewer then shows a Change filter (New and Fixed by default), tags each
finding, and draws the paths of fixed findings as grey dashes.
