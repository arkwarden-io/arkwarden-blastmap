# The blast document (`blast.document/v2`)

One JSON file holds everything the viewer draws. Write it by hand, or let
`arkwarden-blastmap import` generate it from SARIF (see the end of this page).

```jsonc
{
  "schema": "blast.document/v2",
  "title": "checkout-platform",
  "subtitle": "optional line under the title",
  "architecture": { /* components, boundaries, connections */ },
  "findings": [ /* see below */ ],
  "changes": [ /* optional: the changes of a Terraform plan, see below */ ],
  "plan": { /* optional: which Terraform roots they come from */ }
}
```

`schema` is required and names the format version. The JSON Schema is
[`schemas/document.v2.schema.json`](../schemas/document.v2.schema.json). Unknown
properties are dropped when a document is read, and `paths`, `impact`,
`boundaries` and `connections` default to empty lists. A document that fails
validation is refused with every problem listed, such as
`findings[0].paths[0]: unknown component "x"`.

## Versions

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

## Ids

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

## Limits

So that a hostile document costs a reader a bounded amount of work:

| What | At most |
| --- | --- |
| Components | 5,000 (and at least 1) |
| Connections | 20,000 |
| Boundaries | 1,000 |
| Findings | 10,000 (see [Too many findings](#too-many-findings)) |
| A finding's `paths` / a path's `nodes` | 256 / 256 |
| A finding's `impact` | 5,000 |
| A finding's `also` | 100 |
| `title`, `note`, `fix`, `accepted` (and an `accept` entry's `reason`) | 16,384 characters |
| Any other string (labels, `tool`, `rule`, `file`, `resource`, `cwe`, globs…) | 4,096 characters |

These bound what a document may hold, not what a SARIF log may: the importer fits
a scanner's output to them rather than failing on one odd value (see
[What the importer does](#what-the-importer-does)).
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
| `partialDigest` | Optional: 16 lowercase hex digits, the FNV-1a 64 of what tells the finding from another with the same fingerprint key: the SARIF `partialFingerprints` of a `code` finding with no resource, or the package of a `dependency` finding. Set by the importer; `diff` checks it (see [Fingerprints](#fingerprints)). |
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
on two packages of one lockfile, or two hits of one check in one file where no
resource is known, are told apart by their order in the document: the second
gets `-2`, the third `-3`. The importer orders such findings by the package or
`partialFingerprints` and then the title, not by the order the scanner wrote
them in. The package of a dependency finding is not part of the key (so the
fingerprint of a finding that was unique keeps its value) but is written as
`partialDigest`, which `diff` uses to match them (below).

Order, not the line, is what tells those apart, and the trade-off is
deliberate. With the line in the key, every hit would change fingerprint
whenever code above it moved, so an unrelated edit would read as one finding
fixed and another new. With order, a moved hit keeps its fingerprint and an
added hit takes the next free suffix, so the count of new findings is right.
What order cannot do is say *which* hit is new: one added above the others
takes the first fingerprint and the last existing hit reads as new in its
place. A gate on `new` counts still trips; only the label lands on a
neighbour. Knowing the resource (give the importer the scanned checkout,
`source`) avoids this for Terraform and Kubernetes, since each resource is a
subject of its own.

A hand-written document may use any fingerprints that follow the rules above
(unique, the allowed characters).

Fingerprints identify findings; they are not a security boundary. FNV-1a can be
aimed at, so `diff` counts a fingerprint match only when the key behind it (rule,
component, subject, and the title where the key uses it) agrees too. The
`partialFingerprints` the key may also hold, and a dependency's package, are not
kept in the document, so the importer writes their own hash as `partialDigest`,
and `diff` requires it to agree as well when both sides carry one. A head
finding with no match by fingerprint also looks for a base finding with the
same key and `partialDigest` under another number, so when a second package is
added under an advisory, it is that package that reads as `new`, not its
neighbour. A side without it (a document
written before the field existed, or by hand) is not held to it, so upgrading
the engine does not turn every such finding `new` against an older base.

## `changes[]` and `plan`

Optional: what a Terraform plan changes, on the same map. `arkwarden-blastmap import --plan`
writes them; a document without them is as valid as before, and a reader that does not know
them drops them, so the document stays `blast.document/v2`.

| Field | Meaning |
| --- | --- |
| `plan.roots[]` | One per Terraform root planned: `label` (its directory), `terraform_version?`, `unchanged?` (resources the plan leaves alone), `incomplete?` (`not-complete`, `deferred`, `errored`: what is missing is not "no change") and `deferred?` (`{ address, action?, reason? }`). |
| `changes[].root` | The `label` of the root it is from. |
| `changes[].address` | The Terraform address, module path and `count` or `for_each` key included. `previous_address` is set when the resource moved. |
| `changes[].action` | `create`, `update`, `replace`, `delete`, `read`, `no-op` or `forget`. A `no-op` is listed only for a move or an import. |
| `changes[].replace_order` | For a `replace`: `delete-first` (downtime) or `create-first` (`create_before_destroy`). |
| `changes[].reason` | Terraform's `action_reason`, such as `replace_because_cannot_update`. `forces_replacement` lists the attributes that force it. |
| `changes[].changed` | The names of the attributes that change, never their values. |
| `changes[].values[]` | `{ path, before?, after?, unknown?, before_hidden?, after_hidden? }` for a short allow-list of exposure attributes: CIDR blocks, ports, protocols, public-access and encryption flags. `unknown: true` is a value known only after apply. A value Terraform marks sensitive is never here: a side with no value has `before_hidden` or `after_hidden`, `true` when it was withheld (sensitive, too long or not a plain value) and `false` when the attribute was not set. An older document has neither. |
| `changes[].drift` | `true` for a change outside Terraform: the plan's `resource_drift`. |
| `changes[].component` | The component the address binds to, through `components[].match.resources` (module paths and keys fold to the configured address; a resource no component lists falls back to its module call, `module.app`). `null` lists it as not on the map. |
| `changes[].affected` | For a `delete` or `replace`: the components connected to the component, one hop either way. |
| `changes[].reaches` | For a change that opens access (a CIDR of `0.0.0.0/0`, a public flag turned on, a public-access block turned off): `{ entry, assets }`, the entry that now reaches the component and the assets it leads to, worked out as for a finding on an exposing rule. |

`renderPlanSummary(document, { detail })` (`@arkwarden/blastmap-engine/plan-summary`) turns these into
the markdown section for a pull request: headline counts; asset deletions and replacements
with the components connected to them; new exposures; other replacements, updates and creations,
collapsed past a limit; what is not on the map; what changed outside Terraform; moves and imports;
and a warning when the plan was incomplete. It is a template, with no model, and gives the same text
for the same document. `detail: "counts"` writes the headline (and the warning) only.

### The plan digest

A plan carries secrets, so Blastmap never reads one. `arkwarden-blastmap plan-digest <plan.json>`
takes `terraform show -json` output, redacts it (`redactPlan` from `@arkwarden/core`), and keeps
only what the table above lists: addresses, actions, reasons, changed attribute names and the
allow-listed values. The allow-list is CIDR and port attributes of network rules, `protocol`,
`publicly_accessible`, the public-IP and public-network flags, the four S3 public-access-block flags,
`acl`, `container_access_type` and the encryption and HTTPS flags. It fails closed: on any error it
writes nothing and exits 1, and its message names where the fault is, never a value. The digest is
`blast.plan-digest/v1` ([`schemas/plan-digest.v1.schema.json`](../schemas/plan-digest.v1.schema.json));
it adds `root` (the Terraform directory, set with `--root`), `unchanged` and `drift`.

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
| `source` | The scanned checkout, relative to the architecture file. Used to read Terraform and Kubernetes files; a path outside it is never read. `--source` overrides it. On a pull request the Action takes it from the base commit's copy. |
| `components[].match.paths` | Globs (`**`, `*`, `?`) for files that belong to the component, such as `api/**`. |
| `components[].match.resources` | Terraform addresses, such as `aws_s3_bucket.invoices`, or Kubernetes objects as `Kind/name`, such as `Deployment/api`. |
| `accept[]` | Baseline: `{ rule: "<glob>", component?, reason }`. A match sets `accepted` on the finding. |
| `severity[]` | Overrides, first match wins: `{ tool?, rule: "<glob>", severity }`. Checkov's SARIF carries no severity without a platform key, so every result arrives as `error`. |

### Archify diagrams

An [Archify](https://github.com/tt-a1i/archify) architecture diagram
(`"schema_version": 1`, `"diagram_type": "architecture"`) is read as an
architecture file when **every component has its own `pos` and `size`**:

- `meta.title` and `meta.subtitle` become the title and subtitle;
- `components[]` keep `id`, `type`, `kind`, `label`, `sublabel`, `pos` and `size`;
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

### Aggregated SARIF

Some logs carry several scanners' results in one run. The importer reads each
result as its own scanner's, so the tool column, the rule lists and the merging
of twins work as they do on the scanners' own SARIF.

- **ArkWarden** (driver `arkwarden`): rule ids are `<scanner>:<rule>`
  (`trivy:AVD-AWS-0092`, `checkov:CKV_AWS_20`). The scanner is the result's
  `arkwarden/scanner` property, else the prefix; the rule is its
  `arkwarden/rule` property, else the id without the prefix. Only the scanners
  ArkWarden runs are taken as a prefix (`trivy`, `checkov`, `tflint`,
  `terraform-fmt`, `terraform-validate`, `betterleaks`, `arkwarden`); any other id
  is kept whole. Every result is `config` (an advisory id is still `dependency`).
  A result whose `arkwarden/category` is set and is not `security` (`style`,
  `format`, `validate`…) is left out, since it spreads nowhere; how many is
  reported as a warning. A result with no category is kept.
- **MegaLinter** (`megalinter-report.sarif`, `SARIF_REPORTER: true`): with one
  run per linter, each driver is the linter's own, named `Trivy (MegaLinter
  REPOSITORY_TRIVY)`, and is read as `Trivy`. With the runs merged into one
  (driver `MegaLinter`), rule ids are `<linter key>/<rule>` and the run's
  `megalinterLinters` property names each key's linter; an id whose key it does
  not list is kept whole.

### What the importer does

1. **Reads** each result: tool, rule, title, CWE, location and any
   `codeFlows`. Severity comes from `security-severity` (9+ critical, 7+
   high, 4+ medium, else low), falling back to the SARIF level (`error` is
   high, `warning` medium, `note` low). Duplicate results are
   dropped: the same tool, rule, file and line **and** the same resource,
   `partialFingerprints`, package, title and note, so a log given twice is one
   finding but one advisory on two packages of a lockfile is two. A path is made repository-relative (`./` and
   `a/../` collapsed); an absolute path outside the run's base URI, a base
   that is a filesystem root, and a relative path that climbs above where it
   starts (`../../etc/passwd`) all leave the result with no location. One
   oversized value never fails the import: the title is put on one line, the
   title, note and fix are cut to 16,384 characters and the tool name to
   4,096, each ending in `…`; a path or resource address over 4,096
   characters is left out, and a result whose rule id is over 4,096 characters
   is skipped. Skipped results and dropped paths are reported as warnings,
   counts only (`arkwarden-blastmap import` prints them on stderr, the Action
   in its log). A result the log suppresses (a non-empty `suppressions`, each
   with no `status` or `accepted`) is imported as accepted, with the first
   justification as its reason; one `underReview` or `rejected` leaves it open.
   A host that judges a pull request can refuse that acceptance for a finding
   (`vouchSuppression` in the import options), which then stays open; the Action
   does, on a pull request, for every suppression the base document does not
   already have accepted.
   A result that is not an open finding is left out, counted in a warning: a
   `kind` of `pass` or `notApplicable`, and a `baselineState` of `absent`
   (the scanner compared the run with a baseline and the finding is gone).
   A result that appears in more than one log (the same tool, rule, place,
   resource and text) is one finding, whatever order the logs are read in: the
   copy kept is the open one over a suppressed one, then the more severe, so a
   second log cannot shadow a result with a suppressed or down-rated copy.
   Aggregated logs are read per result, as below.
2. **Classifies** it as `dependency` (CVE, GHSA and similar advisories),
   `config` (Terraform or a scanner's misconfiguration rule) or `code`.
3. **Binds** it to a component. A resource address the result names (a
   `logicalLocations` entry of kind `resource`) is used first, read as the block
   it names (`module.store.aws_s3_bucket.logs[0]` is `aws_s3_bucket.logs`); a
   component listing either form wins. Otherwise, if the line sits inside a Terraform
   `resource`/`module` block, or a Kubernetes object in a `.yaml` manifest,
   whose address a component lists, that component wins. If more than one component lists the address, the one whose
   `paths` also match the result's file wins (the longest glob, if several do), otherwise the first by id, whatever
   the order of the components, and the import warns about the address. Otherwise the longest matching path glob wins.
   Anything unmatched gets `component: null`.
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
   findings. When no resource is known (no scanned checkout, `source`; a
   `.tf.json` file; a line outside every block) the line stands in for it:
   only reports on the same file and line merge, so two hits of one check in
   one file stay two findings and a hit a pull request adds reads as `new`.
   Checkov and Trivy then merge only where they report the same line; where
   they do not, the one problem is listed twice, which over-reports rather
   than hides a change. The merged finding keeps the worst severity, lists the
   others under `also`, and unions their paths; a group with more reports
   than `also` can hold (100 besides the primary) is split into several
   findings, in a fixed order, rather than written over the limit. The pairs
   are `EQUIVALENT_RULES` in `packages/engine/src/rules.ts`.
   A merged finding is accepted only when every report in it was suppressed.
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
resource name, never the line or, when there is a rule and a file, the title; a
finding's `partialDigest` must agree when both sides have one, which tells the
packages of one advisory apart.
Head findings are marked `new` or `unchanged`, and base findings with no
match are added as `fixed`, with `-fixed` after their id (and `-2`, `-3`… if
that id is taken; likewise their fingerprint, if a head finding carries it).
An id or fingerprint too long to take the suffix within 128 characters is cut
short first, so the result still follows [Ids](#ids). The document gains:

```json
"compare": { "base": "main", "head": "PR 12", "new": 6, "fixed": 1, "unchanged": 49 }
```

Each count must equal the number of findings marked so; a document whose
counts disagree is refused.

The viewer then shows a Change filter (New and Fixed by default), tags each
finding, and draws the paths of fixed findings as grey dashes.

## Too many findings

A document holds at most 10,000 findings. An import whose findings, once
merged, are more than that, or a comparison whose head and fixed findings
together are, fails with a message giving the count (a `LimitError`, not a
`DocumentError`: the inputs are valid). It is not cut to fit, because a
finding left out could be the very one a `fail-on` gate should fail on, and a
truncated comparison would misreport what changed. Scan less at once (fewer
paths or rules per run), or split the architecture into several files.

An import also stops, with the same error, when the SARIF logs hold more than
30,000 results before duplicates are dropped, so that the work a pull request
can ask of the importer is bounded. The Action reads at most 500 SARIF files
and 128 MiB across them.
