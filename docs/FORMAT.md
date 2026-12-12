# The blast document (`blast.document/v1`)

One JSON file holds everything the viewer draws. Write it by hand, or let
`arkwarden-blastmap import` generate it from SARIF (see the end of this page).

```jsonc
{
  "schema": "blast.document/v1",
  "title": "checkout-platform",
  "subtitle": "optional line under the title",
  "architecture": { /* components, boundaries, connections */ },
  "findings": [ /* see below */ ]
}
```

`schema` is required and names the format version. The JSON Schema is
[`schemas/document.v1.schema.json`](../schemas/document.v1.schema.json). Unknown
properties are dropped when a document is read, and `paths`, `impact`,
`boundaries` and `connections` default to empty lists. A document that fails
validation is refused with every problem listed, such as
`findings[0].paths[0]: unknown component "x"`.

## `architecture`

This is a subset of Archify's architecture IR, so an Archify diagram can be
reused as-is. Positions are hand-placed, as they are in Archify.

| Field | Meaning |
| --- | --- |
| `components[].id` | Stable id that findings and paths refer to. |
| `components[].type` | Tone: `frontend`, `backend`, `database`, `cloud`, `security`, `messagebus` or `external`. |
| `components[].label`, `sublabel` | Card title and second line. |
| `components[].kind` | Optional small caption; defaults to a word derived from `type`. |
| `components[].pos`, `size` | `[x, y]` and `[width, height]` in map units. |
| `components[].entry` | `true` for a place attacks start from, such as the internet. A finding whose path starts at an entry counts as internet-exposed. |
| `components[].asset` | `true` for something worth protecting, such as a database or a bucket. |
| `boundaries[]` | `{ kind: "region" \| "security-group", label, wraps: [ids] }`. |
| `connections[]` | `{ from, to, label? }`: the authored architecture. |

## `findings[]`

| Field | Meaning |
| --- | --- |
| `id` | Unique, such as `F01`. |
| `severity` | `critical`, `high`, `medium` or `low`. |
| `tool`, `rule` | Which scanner reported it, and its rule or advisory id. |
| `title`, `note`, `fix`, `cwe` | Text for the detail panel. `fix` also goes into the copied fix task. |
| `component` | Where the finding sits. `null` lists it under "Not on the map". |
| `resource` | Optional address the finding was bound through: a Terraform address or a Kubernetes `Kind/name`. |
| `change` | Set by `arkwarden-blastmap diff`: `new`, `fixed` or `unchanged`. |
| `kind` | Optional: `code`, `dependency` or `config`. Set by the importer. |
| `also[]` | Other scanners that reported the same check: `{ tool, rule, location? }`. |
| `accepted` | A reason string. Accepted findings are hidden unless "Show accepted findings" is on. |
| `location` | `{ file, line? }` in the scanned repository. |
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

## Importing SARIF

`arkwarden-blastmap import` takes an **architecture file** and any number of SARIF
2.1.0 logs, and writes the document above:

```sh
arkwarden-blastmap import app.arch.json semgrep.sarif trivy.sarif checkov.sarif -o app.blast.json
arkwarden-blastmap build app.blast.json -o app.html
```

An architecture file is a document without `findings`, plus the extras below. Its
`schema`, `"blast.architecture/v1"`, is optional; its JSON Schema is
[`schemas/architecture.v1.schema.json`](../schemas/architecture.v1.schema.json).

| Field | Meaning |
| --- | --- |
| `source` | The scanned checkout, relative to the architecture file. Used to read Terraform and Kubernetes files; a path outside it is never read. `--source` overrides it. |
| `components[].match.paths` | Globs (`**`, `*`, `?`) for files that belong to the component, such as `api/**`. |
| `components[].match.resources` | Terraform addresses, such as `aws_s3_bucket.invoices`, or Kubernetes objects as `Kind/name`, such as `Deployment/api`. |
| `accept[]` | Baseline: `{ rule: "<glob>", component?, reason }`. A match sets `accepted` on the finding. |
| `severity[]` | Overrides, first match wins: `{ tool?, rule: "<glob>", severity }`. Checkov's SARIF carries no severity without a platform key, so every result arrives as `error`. |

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
5. **Merges** findings that report the same check on the same component under
   different scanners' rule ids (Trivy `AWS-0092` and Checkov `CKV_AWS_20`, for
   example). The merged finding keeps the worst severity, lists the others under
   `also`, and unions their paths. The pairs are `EQUIVALENT_RULES` in
   `packages/engine/src/rules.ts`.
6. **Accepts** findings matched by `accept`.

## Comparing two scans

`arkwarden-blastmap diff` compares two documents, such as the default branch and a pull
request, and writes a third that the viewer opens in comparison mode:

```sh
arkwarden-blastmap diff main.blast.json pr.blast.json -o pr.diff.json --base-label main --head-label "PR 12"
arkwarden-blastmap build pr.diff.json
```

A finding matches across the two sides by its rule (canonical, so Trivy and
Checkov ids for one check match), component, resource or file, and title.
Line numbers are ignored, because they move whenever code above them changes.
Head findings are marked `new` or `unchanged`, and base findings with no
match are added as `fixed`. The document gains:

```json
"compare": { "base": "main", "head": "PR 12", "new": 6, "fixed": 1, "unchanged": 49 }
```

The viewer then shows a Change filter (New and Fixed by default), tags each
finding, and draws the paths of fixed findings as grey dashes.
