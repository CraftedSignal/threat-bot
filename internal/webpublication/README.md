# Source-only exact Web publication

Runtime remains OFF. This package is a concrete adapter over the existing
feedstore backend and SQLite journal; it does not provision or activate a writer.
Existing GCS roles may lack `private-control/web-publication/` permissions. A
permission failure holds publication; there is no public-catalog fallback.

The operator configures a fixed `Coordinator.Policy`: an independently accepted
canonical Feed anchor and reviewed renderer revision, tool inventory, non-Feed
site/dependency inventory, baseline and legacy bindings. Events may provide an
operation ID as a hint; they cannot choose another root or policy. `FreezeSource`
reads actual Feed currentHead, proves bounded contiguous ancestry to the anchor,
and derives every supported public Markdown, STIX index, current/historical
release and alias entry from that exact root. This is the steady-state inventory
acceptance path; no human per-file approval is needed for each publication.
Unknown public-input/public-stix or site path/kind claims hold publication.

`Materialize` creates a new private directory and writes exact verified bytes
from that frozen inventory. It neither follows feed-object URLs nor rewrites
STIX JSON nor imports old HTML. The reviewed site skeleton and installed local
dependencies are supplied separately. `Prepare` selects canonical source, freezes
the journal time, invokes the actual checked renderer, and requires its complete
input/tool/output inventories to match the frozen policy/source and actual fresh
output tree. Native directory traversal order and the original ordered input digest remain unchanged; comparison uses sorted copies. The complete sealed Report is checked structurally, including counts, digests, tools, baseline/legacy, mappings, STIX, relocations and the isolated offline environment. A stale prepared project fails instead of changing source authority.
The renderer still owns its existing content, baseline and STIX semantic rules.

A canonical recipe contains the complete Report, exact base Head/generation,
previous recipe reference, source/policy, desired Entries and exact deletions.
It contains no output bodies or recursively embedded previous recipes. The
recipe's SHA-256 is the core Operation payload; the digest is excluded from its
own preimage. Private immutable chunks (at most 64, each at most 4 MiB), a manifest
(at most 1 MiB), and a create-only operation-ID binding are all verified before
any Web Commit. The application aggregate recipe cap is explicitly 256 MiB;
public 50 MiB artifact and existing metadata/shard bounds are unchanged.
SQLite stores only a compact recipe Ref, digest, frozen time, state and receipt.
Referenced private records have no TTL or garbage collection.

`Resume` discovers the exact recipe by a known operation ID even with a new empty
SQLite database and before a core fence exists. It checks frozen policy, source,
previous complete snapshot/state, local journal and remote bytes; then reconciles
and resumes the exact fence or repeats only the same immutable Commit recipe.
Missing binding, corrupt/missing recipe/source/output, uncertain reconciliation,
or a changed base holds publication. It never renders, refreshes the clock,
selects a new source/base/ID, or changes the payload. Receipt persistence precedes
local completion. A terminal local receipt additionally requires exact canonical Reconcile proof, never just candidate existence. Recovery verifies staged output bytes and actual path/byte MIME before mutation or a success claim. A lost local seal is repairable only for the identical original
empty preparing identity; another preparer's clock/payload is never adopted.

A synchronous Build/validation failure is audited as aborted only when the current invocation knows no operation-binding request was attempted. A verified terminal core conflict also closes its local row so a later operation can proceed. Attempted remote seals, missing bindings after uncertainty, unknown outcomes and local receipt failures stay held. Aborted rows and exact frozen evidence remain for audit.

Previous route owners and tombstones come only from the private recipe whose
operation ID/payload, source, ancestry and complete desired output map match the
exact prior Web root. Prior hashed SHA-384 CSS and pinned English Pagefind 1.6
hashed files (including gzip `.pf_filter` artifacts with their verified original MIME) are resolved and carried byte-identically at their original URLs.
Mutable Pagefind entrypoints, foreign paths and old HTML cannot be carried. Every
old path absent from the complete desired set receives an explicit deletion.

Limits: ancestry checks inspect at most 10,000 roots; inventories at most 1,000,000
entries. The adapter verifies bytes individually and has not established runtime
resource/latency/cost capacity for the physical corpus. Staging and repeated full-byte verification costs must be measured before enabling a runtime cadence. It provides no scheduler,
source-event admission lease, concurrent pre-render lease, deployment, IAM or
configuration integration. Bootstrap anchor/baseline and reviewed site/tool pins
must be supplied from independent accepted evidence. Existing offline legacy
bytes are not canonical Feed/Web lineage. There is deliberately no automatic
legacy-Web genesis adoption: if a legacy bootstrap would introduce a nonempty
previous route state without an accepted canonical prior Web recipe, Prepare
holds. Establishing that provenance boundary remains separate reviewed work.
