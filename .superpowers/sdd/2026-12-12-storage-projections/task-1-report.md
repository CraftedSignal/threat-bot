# Producer Task2 — physical parts, bounded staging, EPSS projections

Status: implementation complete; final-source full-repository race, vet, lint and format/diff checks passed. Independent review and all production migration/cutover gates remain required. GCS production remains disabled.

Worktree: `/Users/niels/Source/craftedsignal/.worktrees/threat-bot-storage-publish-20261212`.
Branch: `fix/storage-publication-20261212`.
Exact BASE: `41222d6aec75a97c652b71a90cefb704903d25ba`.
Source commit: `ae230feca60bec9576406f474dd87f8c0a0e7882` — `feat(publisher): bound physical parts and atomic storage projections`.

No cloud, credentials, paid inference, cloud build, push, deployment, configuration enablement, key/license/nonce change, or notification-pipeline change was performed. Frozen feedstore/feedrelease/reader code and Task1 journal/fence/Resume/exact-row receipt semantics were preserved. The separately reviewed reader fix was not edited.

## Implementation and caller coverage

- Added `pkg/feedsegment.Parse(string) (Path, error)` with explicit yearly, monthly and positive six-digit physical-part branches. `Path` exposes `Key`, `Month`, `Year`, `Part`. Invalid dates, year zero, part zero, ambiguous widths, case variants, traversal and noncanonical prefixes fail.
- Producer monthly matching now delegates to that parser. Flush, legacy redistribution, unlisted reconciliation, canonical identity, identity repair, STIX grouping, maintenance, EPSS, enrichment, artifact allowlisting and manifest repair distinguish physical ownership from logical month.
- Controller explicitly extended ownership to the minimal `cmd/feed-identity-repair` monthly detection helper and its focused regression. It now uses the shared parser; its physical-key file/checksum handling remains compatible.
- `writeSegmentParts` plans deterministic complete contiguous partitions and checks every finalized encrypted JSON envelope against 50MiB before staging. The planning length includes AES-GCM nonce/tag, base64 and JSON header; actual serialized bytes remain the final authority. A single unsplittable brief/digest fails closed. No record is truncated or omitted.
- Fitting unsplit months retain their filename. A first split replaces the monthly selection with positive physical parts; further growth splits the affected part without rewriting unrelated parts. Retirements update the actual physical owner. Shrinking parts may remain empty, with correct zero count, to preserve stable ownership. Brief locations contain physical stems. Ambiguous monthly-plus-parts layouts and duplicate paths fail closed.
- Legacy yearly records/digests merge into existing physical monthly owners; the yearly file is removed from the current atomic tree only with its complete replacement. Previous snapshot roots and immutable content remain retained. Unchanged parts/months keep their existing ciphertext.
- Explicit legacy yearly mutation through EPSS/enrichment fails before writes, requiring the migration path first. Migration and enrichment now share bounded part writing. Manifest repair preserves its existing selected catalog and optional metadata instead of resurrecting retired files. GCS Markdown backfill uses the selected manifest rather than unselected directory leftovers.
- Manifest, segment-entry and optional-reference extension values are retained as `json.RawMessage`, preserving unknown fields and large numbers. Duplicate JSON and case-fold aliases of known fields fail instead of being decoded then silently rewritten. Existing decrypted-segment unknown-field/number guards remain intact.
- Added the minimal read-only `DB.PublicationJournalPath() (string, error)` helper. SQLite canonical filename determines the spool volume; memory journals are rejected. No schema, transaction, locking, recovery or receipt change was made.
- Replaced `storagePublication.bytes` with a private `.publication-spool-<attempt UUID>` directory beside the journal, mode0700. Files use verified SHA-256 names and mode0600. Aliases share a single file by immutable content ref. Read-your-writes verifies regular-file size, bounded length and hash. Delete/stat/list continue to use reference metadata. Only this invocation's owned spool is removed, under the existing exclusive caller lock; no foreign/inactive directory sweep was added. Disk pressure fails closed. Sealed plans contain durable Stage refs, so Resume does not need temporary bodies.
- Reduced public-Markdown after-commit captures to ID/date, the only fields consumed by publication freshness accounting. Otherwise those closures retained full paid bodies even after spool replacement.
- EPSS writes the accepted changed segment version, rebuilds CVE metadata from accepted values, re-emits existing approved public Markdown, and requires STIX before publication. Absent historical public documents remain absent; existing generic/placeholder suppression and editorial gates are preserved. Private priority/percentile fields are not newly disclosed in public Markdown.
- EPSS adds maintenance revisions while preserving editorial fields/tags and public activity time. Revision timestamps use the journal render time and remain strictly greater than first publication and previous revision timestamps. Existing derived priority/score/signals are recomputed; no new risk-tag taxonomy was invented, per controller ruling.
- A below-threshold no-op with no frozen outbox rows aborts its unused preparing attempt and does not advance the head. Frozen outbox completion behavior remains on the existing path. If one CVE has divergent accepted score/percentile/KEV values across briefs, refresh fails closed rather than letting a last-write-wins metadata index contradict an unchanged below-threshold brief.
- Before GCS seal/CAS, `feedrelease.Validate` resolves the actual staged-plus-pinned-base candidate. Selected base and staged asset bytes are resolved and envelope-validated one at a time; latest-release serialization is checked against its1MiB bound with maximal-width root/tag fields. CVE metadata is correctly classified as `encrypted-envelope`. Manifest16MiB, encrypted assets50MiB, release/index/changelog metadata1MiB and remaining core artifact limits are unchanged. Synthetic transaction fixtures now contain a real complete minimal selection rather than bypassing validation.

## Observed RED → GREEN evidence

All Go commands used `GOWORK=off GOTOOLCHAIN=go1.27.5` on darwin/arm64. Logs below are behavioral, not source-text assertions.

1. Spool privacy/dedup/verified reads, real SQLite and local HTTP:

```text
$ go test ./internal/publisher -run TestStorageSpool -count=1
RED: expected one private disk spool, got0
RED: expected private disk spool, got0
GREEN: ok github.com/craftedsignal/threat-bot/internal/publisher 0.823s
```

The tests assert one0600 file for two aliases inside0700, read-your-writes equality, rejection after tampering, and rejection of an oversized spool file.

2. Physical preservation and STIX grouping:

```text
$ go test ./internal/publisher -run TestPruneLegacyPreservesPhysicalParts -count=1
RED: physical parts pruned as legacy: removed=[briefs/2026-12.part-000001.json briefs/2026-12.part-000002.json briefs/2025.json] kept=[]
GREEN: ok github.com/craftedsignal/threat-bot/internal/publisher 0.255s
$ go test ./internal/publisher -run TestSTIXGroupsAllPhysicalPartsByMonth -count=1
RED: calls=0 recent=0 err=brief "part-2" published in2026-12 is stored in segment2026-12.part-000002
GREEN: ok github.com/craftedsignal/threat-bot/internal/publisher 0.248s
```

The shared-parser grammar tests also cover explicit legacy branches and rejected dates/parts/traversal. New partition API tests first failed to compile because the partition implementation did not exist; that compile failure is not claimed as behavioral proof. The actual oversized Flush regression below supplies behavioral proof.

3. Exact BASE regression execution in a detached local worktree, using the same real local HTTP/SQLite fixtures and identical test body:

```text
$ go test ./internal/publisher -run TestStorageLargeMonthPartitionsCompleteAndRetiresPhysicalOwner -count=1 -v
BASE RED: pushing segment2025-12: publication artifact output/briefs/2025-12.json exceeds52428800 bytes
CURRENT GREEN: PASS (2.01s)
$ go test ./internal/publisher -run TestLegacyYearMigrationKeepsPhysicalMonthlyOwnership -count=1
BASE RED: legacy/ambiguous ownership selected: briefs/2025-12.json
CURRENT GREEN: ok github.com/craftedsignal/threat-bot/internal/publisher 0.255s
```

The oversized end-to-end Flush test decrypts every part, verifies complete unique IDs and digest count, exact manifest counts/locations, retires an actual physical owner, resolves all old-root URLs and compares the untouched part's ciphertext ref. The legacy test combines a yearly file with an existing physical monthly part and verifies complete migration without reverting to an ambiguous monthly filename.

Additional runtime tests accept an envelope of exactly52,428,800 serialized bytes and reject one additional base64 block, reject a single unsplittable40MiB accepted typed brief while keeping the real SQLite outbox row/head unchanged, and exercise small exact-envelope boundaries including digests. The large accepted typed brief/outbox fixture avoids unrelated40MiB YAML parsing stress. Its focused race check passed in4.140s.

4. EPSS public parity and no-op:

```text
$ go test ./internal/publisher -run TestStorageEPSSRefreshProjectsSameAcceptedVersion -count=1
RED: public scores stayed stale (... epss:0.1 after paid score became0.9)
GREEN: PASS (paid score/percentile, same-version Markdown and STIX assertions)
$ go test ./internal/publisher -run TestStorageEPSSThresholdNoopRetainsHead -count=1
RED: threshold no-op advanced data head
GREEN: ok github.com/craftedsignal/threat-bot/internal/publisher 0.261s
$ go test ./internal/publisher -run TestStorageEPSSThresholdConflictFailsClosed -count=1
RED: inconsistent accepted threshold scores committed
GREEN: PASS
$ go test ./internal/publisher -run TestRefreshSegmentEPSSMaintenanceTimestampRemainsMonotonic -count=1
RED: maintenance timestamp regressed: previous=2099-01-01 got=2026-12-12T15:44:58Z
GREEN: ok github.com/craftedsignal/threat-bot/internal/publisher 0.501s
```

The required-projection integration injects both Markdown failure and late STIX failure after earlier staging, verifies unchanged head/no acknowledgment/unresolved attempt, retries successfully, and verifies score/percentile/KEV metadata plus maintenance revision and unchanged editorial tags. Existing Git/EPSS streaming and source-read failure tests remain covered.

5. Final candidate and extension preservation:

```text
$ go test ./internal/publisher -run TestStorageCandidateRejects -count=1
RED: invalid selected candidate committed (three malformed/empty/case-ambiguous candidates)
GREEN: PASS
$ go test ./internal/publisher -run TestSegmentManifestPreservesUnknownJSONValues -count=1
RED: unknown JSON lost/rounded: {"version":"2","segments":[...]}
GREEN: PASS
$ go test ./cmd/feed-identity-repair -count=1
RED: valid physical monthly segment excluded: briefs/2026-12.part-000001.json
GREEN: ok github.com/craftedsignal/threat-bot/cmd/feed-identity-repair 0.203s
```

Candidate tests additionally cover missing selected asset, wrong kind, oversized selected metadata, checksum mismatch, duplicate basename/path, malformed encrypted bytes, and a good candidate whose manifest is untouched. No validator bypass was added for generic fixtures.

## Measured client memory and elapsed workload

`storage_memory_test.go` implements the storage HTTP protocol with bodies streamed to disk via `io.Copy`. The server retains only filenames and generations. Thus measurements do not count an in-memory fake's accumulated remote artifacts. Requests are serial at the publisher, with one Stage/Resolve artifact at a time; only the sampler and HTTP handlers run concurrently.

The production-shaped refresh seeds19,488 synthetic accepted briefs across29 encrypted segments, totaling167,138,732 serialized envelope bytes, largest26,698,908 bytes. One third of briefs change across all29 segments; the remainder demonstrate accepted no-op values. HeapAlloc is sampled every2ms, and forced-GC retained HeapAlloc is captured inside the final head CAS while the publication transaction is still alive. This measures the real client/core/HTTP working set rather than guessing from plaintext sizes. Peak sampled HeapAlloc is an observed value, not a hard RSS bound or an allocation cap.

Identical test on exact BASE:

```text
baseline=1875136 peak=403542568 retained_at_CAS_after_GC=170375488 retained_delta=168500352
FAIL: operation retains staged body volume
elapsed=3.88s
```

Current measured runs:

```text
Initial isolated GREEN:
baseline=1876240 peak=217185280 retained_at_CAS_after_GC=2071648 retained_delta=195408
elapsed=7.98s
Earlier focused production workload:
baseline=2055808 peak=256510408 retained_at_CAS_after_GC=2160416 retained_delta=104608
elapsed=7.88s
Final-source measured workload:
baseline=1887712 peak=282897424 retained_at_CAS_after_GC=2116480 retained_delta=228768
elapsed=7.55s
```

Transient peaks vary with runtime GC and preceding test allocations. The test gates retained client growth to less than twice the largest envelope, while actual observed retained delta was approximately0.1–0.23MB rather than the167MB total history. Each finalized artifact remains capped at50MiB; aggregate transient process memory is not claimed to be50MiB. Spool disk consumption grows with distinct changed content and must fit the journal volume.

Separate real-client workload proofs:

```text
48 public Markdown after-commit callbacks:
RED baseline=1691968 retained=14877808 delta=13185840
Final-source GREEN baseline=1967528 retained=2039424 delta=71896 elapsed=1.50s
32 STIX aliases reusing one8MiB body:
Final-source GREEN baseline=1947088 retained=2055304 delta=108216 spool_files=1 elapsed=1.14s
```

The latter also reads an alias back through the verified spool. It demonstrates that alias count does not create body clones.

A workload changing all19,488 briefs in one publication correctly failed before CAS because its required changelog exceeded1MiB. This bound was not raised and changes were not truncated. The successful production-shaped memory workload changes one third of briefs while touching every segment. A future complete all-record refresh can still require an explicitly reviewed compatible changelog/projection strategy; the current behavior is fail closed.

## Final verification and remaining gates

- `go vet ./...`: passed on final source.
- `golangci-lint run --config .github/.golangci.yml`: passed, `0 issues.`
- `python3 .github/scripts/check-format.py`: passed.
- `git diff --check`: passed.
- `GOWORK=off GOTOOLCHAIN=go1.27.5 go test -race -p 2 -parallel 2 ./...`: passed, exit0, on final source. Publisher package209.420s; every repository package passed or had no tests. This was the single full-repository race run at final source. One earlier superseded run was intentionally interrupted after discovering the monotonic revision issue and unrelated oversized YAML fixture cost; it is not claimed as a passing verification.
- Existing unknown Resume, sealed-before-fence crash, committed receipt/callback failure, canonical process lock, concurrent publisher and exact-row/newer-outbox regressions are included in the repository race run. Spool removal does not change those durable-ref recovery paths.

Remaining gates: independent review of this source/coverage, isolated genuine consumer import and full historical-route inventory comparison, and subsequent reviewed migration/production cutover. No live producer, app importer, reader deployment, rendering job, notification delivery or cloud operation was run here. The cost/paid-admission pipeline task is separate and was not edited.


Final-source verification excerpt:

```text
$ GOWORK=off GOTOOLCHAIN=go1.27.5 go test -race -p 2 -parallel 2 ./...
ok github.com/craftedsignal/threat-bot/internal/publisher 209.420s
ok github.com/craftedsignal/threat-bot/internal/storage (cached)
ok github.com/craftedsignal/threat-bot/pkg/feedrelease (cached)
ok github.com/craftedsignal/threat-bot/pkg/feedsegment (cached)
ok github.com/craftedsignal/threat-bot/pkg/feedstore (cached)
... all remaining repository packages passed; command exit0
$ GOWORK=off GOTOOLCHAIN=go1.27.5 go vet ./...
exit0
$ GOWORK=off GOTOOLCHAIN=go1.27.5 golangci-lint run --config .github/.golangci.yml
0 issues.
$ python3 .github/scripts/check-format.py
exit0
$ git diff --check
exit0
```

The detached exact-BASE regression worktree `/tmp/craftedsignal-storage-memory-red-20261212` contains only synthetic local regression tests and was retained for reproducibility. No repository/history deletion was performed.
