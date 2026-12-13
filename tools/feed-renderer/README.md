# Feed renderer preparation

The renderer belongs to this repository. `site/UPSTREAM.json` records the
compact public source adopted from the exact previous site revision. No feed
corpus, generated HTML, private application code or old cloud runtime is copied.
Run `python3 tools/feed-renderer/verify-site-source.py` to verify its provenance.

Install the exact frontend lock with `npm ci` in `site/` during image/build
preparation. Rendering uses local Hugo, PostCSS and Pagefind executables; it
must never download a dependency during a production render. The eight font
files are included locally. No Dart Sass or Hugo deployment edition is needed.

The offline renderer is a preparation stage. A successful build alone does
not prove canonical storage lineage, importer preservation, runtime capacity,
cloud permissions or production cutover. Production continues to serve the
existing site until those independent gates pass. A fresh offline output contains
the current fingerprinted CSS and Pagefind assets. Before cutover, storage
publication must separately carry verified old asset bytes so previously issued
asset URLs remain available; the renderer does not copy an old generated tree.

## Offline command

Prepare a separate reviewed project containing the current `site/` source,
complete approved `content/` and generated `static/` inputs, and dependencies
installed from the unchanged npm lock. Exclude generated `public/`, `resources/`,
`hugo_stats.json`, Hugo lock files and Git/config directories. Keep the prepared
project immutable while building. Relative npm bin links are allowed only when
their resolved targets stay inside that project; rendered output allows no links.

Build `./cmd/feed-renderer` with the repository's pinned Go toolchain, then run:

```sh
feed-renderer \
  --project-dir /absolute/prepared-site \
  --destination /absolute/new-output \
  --work-dir /absolute/new-private-work \
  --hugo /absolute/verified-hugo \
  --node /absolute/prepared-node \
  --pagefind /absolute/prepared-pagefind \
  --python /absolute/python3 \
  --clock 2026-12-12T18:00:00Z \
  --revision FULL_LOWERCASE_40_HEX_REVISION \
  > /absolute/private-build-report.json
```

All three directories must be absolute, canonical, disjoint paths. Work and
destination must not exist, and their parents must already exist. Diagnostics go
to stderr. The report goes to stdout only after every gate and the validated
output copy succeed. Failed work remains in its owned work directory for
inspection; a failed build does not publish a destination. No shell, package
installation or remote resource fetch runs during rendering. The exact local
tool paths supply a controlled PATH; Hugo may execute only local Node/PostCSS.

The renderer freezes the clock/revision across native discovery and the genuine
full Hugo render. It uses exact native term permalink rules, then verifies every
native page, membership digest, format URL and emitted file against metadata
from that same full build. It moves internal discovery metadata into the private work directory before sitemap
sharding, current STIX staging, local Pagefind and the existing Node, Python,
detail and public contracts. Output files receive opaque safe-path, regular-file,
MIME and 50 MiB artifact-limit checks. Report inventories bind their bytes and
the copied inputs, executable hashes, controlled environment and routing state.
Hugo's worker multiplier, Go parallelism and Pagefind's Rayon pool are fixed at
two; these bounds do not establish a memory or deployment capacity guarantee.

Generated STIX inputs must contain the actual local bundle bytes. Unresolved
`craftedsignal.feed-object` pointers fail before rendering. The source index
must bind each current release by content hash, byte size and report count;
rolling/monthly aliases must match those bytes. The report inventories the
materialized bundles and confirms that staging preserves their bytes. An input
archive or local materialization must be independently verified against its
accepted source; its presence alone does not establish that provenance.

## Accepted historical input

New and changed briefs must pass `publicfeed.CheckBrief`'s current strict
publication contract, including its quality, source, revision and ATT&CK checks.
Changed existing briefs also pass `CheckBriefAppendOnly` against verified prior
bytes. Without an accepted baseline, all briefs are treated as new inputs.

An existing accepted corpus can be retained using an explicitly trusted manifest:

```json
{"schema":"feed-renderer-accepted-baseline-v1","revision":"FULL_40_HEX_REVISION","files":[{"path":"content/briefs/example.md","sha256":"FULL_64_HEX_SHA256","size":1234}]}
```

Pass all three flags `--baseline-manifest /absolute/baseline.json`,
`--baseline-sha256 EXPECTED_RAW_MANIFEST_SHA256`, and
`--baseline-project-dir /absolute/read-only-previous-site`. Entries must be
sorted, unique brief paths with exact size/hash bindings. Obtain the expected
manifest digest from reviewed bootstrap configuration or a verified previous
web/feed source root. Computing a digest from the candidate tree does not create
an accepted baseline. The bootstrap manifest must bind the previously accepted
Git bytes; future runtime callers must establish the previous root's lineage.

Only byte-identical baseline entries retain historical acceptance. Every brief
still receives path, UTF-8, YAML front matter and active HTML safety checks.
Missing baseline history fails closed. Changed files require previous bytes
that verify against the manifest before append-only checking. The report binds
the accepted manifest digest, source revision and entry count. There is no
quality bypass flag or caller-provided issue ignore list.

A reviewed bootstrap can also preserve explicit native route owners with
`--legacy-routes-manifest /absolute/routes.json` and
`--legacy-routes-sha256 EXPECTED_RAW_MANIFEST_SHA256`. Its schema is
`feed-renderer-legacy-routes-v1`, with `revision`, `inventory_sha256` and
`routes` entries containing exact native `path` and canonical escaped `url`.
The revision must match the accepted brief baseline. Each entry must be proved
against the old accepted output inventory and the exact native page identity
and membership. This is an explicit accepted source input, never inferred from
characters in candidate terms. Conflicting prior ownership fails closed.

Some approved escaped URLs produce percent-encoded physical filenames in
native Hugo. For those explicit legacy owners only, the renderer checks all
planned native/static path claims before rendering, verifies the same-build
metadata, then moves genuine newly rendered files to the safe opaque physical
names. It refuses existing destinations, symlinks, ambiguity and ancestor
collisions. No file body changes or old generated files are used. The report
records each move with the unchanged hash and size. Distinct literal `+` and
literal `%2b` paths remain separate native identities.

After the first routing bootstrap, also pass `--previous-route-state` with the
verified prior report's `route_state` object. Persist absent mappings/owners as
tombstones, including legacy owners. The report binds the bootstrap revision,
manifest digest and old inventory digest. Runtime callers must obtain expected
baseline/route digests and persisted state from reviewed bootstrap configuration
or a verified previous web/feed source root; an offline caller cannot establish
that parent-source lineage by hashing arbitrary current inputs. Offline reports
alone do not prove that runtime publication stores or reuses this state correctly.

## Local verification

Unit tests run with `go test ./internal/feedrenderer ./cmd/feed-renderer`.
Set `TEST_HUGO` to the verified patched executable to enable native Hugo tests.
The full pipeline integration test additionally requires
`TEST_RENDERER_PROJECT`, `TEST_NODE`, `TEST_PAGEFIND` and `TEST_PYTHON`, all
absolute prepared paths. It builds with the real local tools, verifies public
artifacts, and proves an injected real contract failure prevents publication.
Keep fixture/corpus inputs and build reports private; do not commit generated
artifacts or claim cloud readiness from these checks.

The brief-source boundary accepts `.md` files only; place non-content resources
in `static`. Section `_index.md` files receive the same UTF-8/front-matter/HTML
safety checks with section metadata rules. HTML safety renders an isolated
fragment using the pinned Hugo Goldmark version, preserving inert code examples
and real raw-HTML block context. Retained hash routes and native owners reserve
all three feed formats while absent. Prepared relative links must resolve to the
same corresponding file entirely inside the completed isolated project copy.
