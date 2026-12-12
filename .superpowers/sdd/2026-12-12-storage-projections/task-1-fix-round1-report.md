# Task 2 fix round 1 implementation report

Status: three accepted Important review findings implemented locally; independent narrow re-review remains the controller's next gate. GCS production remains disabled. No cloud/provider, paid/AI, credential, push, deployment, configuration, or production-data calls were made.

## Exact source and scope

- Original Task 2 BASE: `41222d6aec75a97c652b71a90cefb704903d25ba`.
- Accepted Task 2 source preserved: `ae230feca60bec9576406f474dd87f8c0a0e7882`; report preserved: `db286412c455cbd80893de8cf475b09d51418e0a`.
- Fix source commit: `bbe6424d943c06bd1537081f6e2aa2f8fe30653a`.
- This report is committed separately after the source; its exact commit is returned in the handoff.
- Worktree `/Users/niels/Source/craftedsignal/.worktrees/threat-bot-storage-publish-20261212`, branch `fix/storage-publication-20261212`.

Only existing Task 2 publisher ownership changed: `publisher.go`, `storage_transaction.go`, new `storage_spool.go`, adjusted spool tests, new manifest-repair and spool-recovery behavioral tests. No core/feedstore/feedrelease/reader/CLI/Docker/infrastructure/journal-path-helper changes or new exported APIs, schema, recovery protocol, receipts, fencing or notification semantics. No subagents or self-independent-review were used. The controller's independent paid-admission worktree and index were not touched.

## Findings and resulting behavior

1. **Complete original repair selection.** An existing manifest's selected paths, rather than a directory inventory, determine every required repair input. Every selected asset is fetched, parsed and decrypted before the repaired manifest is staged. Missing or unreadable selected assets fail before head CAS; unselected leftovers remain excluded. Directory enumeration remains only for bootstrapping a missing manifest. Existing invalid selected paths fail parsing instead of becoming omitted entries. Pending in-memory work and real SQLite outbox rows remain intact on failure.
2. **Exact extension preservation.** Repair retains the original selected `SegmentEntry` by path and updates only its owned path/checksum/count/time fields. Its existing `json.RawMessage` extensions remain intact, including `18446744073709551615`, nested `9007199254740993`, and selected physical parts. There is no float coercion.
3. **Owned crash-spool reclamation.** The SHA-256 of the existing canonical journal filename selects a private sibling namespace, `.publication-spool-<db-path-sha256>`. Its exact versioned ownership marker must match that DB hash. Each UUID attempt has an external exact DB/attempt marker written and synced before its private body directory is created. Keeping that marker outside the body directory lets cleanup resume after interruption during the last-body/rmdir/marker-removal sequence. Owned marker-only and empty-directory leftovers are also reclaimed.

Both `RecoverPublication` and new storage publication reclaim only their verified namespace while holding the existing exact canonical DB's exclusive publication caller lock. Normal defer cleanup runs before that lock is released. Distinct DBs sharing a parent have distinct namespaces and can remain active concurrently. Body reads/writes and destructive operations use descriptor-relative `openat`/`unlinkat`, no-follow opens, canonical UUID/content-hash names, 0700 directories and 0600 regular files. Cleanup prevalidates the entire attempt before deleting any body; malformed/foreign entries and symlinks are preserved. A wrong or unreadable namespace/owned-attempt privacy boundary fails closed. Cleanup recognizes interrupted hash-named regular writes as owned transient bytes without loading or hashing whole-history bodies. Durable sealed/unknown recovery still uses Stage references, never surviving spool bytes.

Unmarked pre-fix UUID siblings cannot prove canonical DB ownership and are deliberately untouched; this implementation never sweeps all UUID siblings. A malformed newly created namespace also fails closed rather than adopting it. A recoverable owner marker/directory I/O failure can stall publication safely and requires correcting that local filesystem condition. No actual disk exhaustion or production-volume access was performed.

## Behavioral RED → GREEN

All Go commands used `GOWORK=off GOTOOLCHAIN=go1.27.5` and real local HTTP storage plus SQLite. Test failures were observed before production fixes; no source-text assertions substitute for behavior.

Repair RED (`/tmp/storage-fix-round1-repair-red.log`):

```text
go test ./internal/publisher -run 'TestReviewRepairManifest|TestRepairManifestSelected' -count=1 -v
FAIL TestReviewRepairManifestPreservesSelectedExtension: selected segment extension lost
FAIL TestReviewRepairManifestRejectsMissingSelectedAsset: missing selected history silently removed; head_changed=true
FAIL TestRepairManifestSelectedPhysicalExtensionsAndUnreadable/false: future_number lost
PASS TestRepairManifestSelectedPhysicalExtensionsAndUnreadable/true
FAIL internal/publisher 0.346s, exit 1
```

Repair GREEN (`/tmp/storage-fix-round1-repair-green.log`): all three repair tests and existing pinned journaled repair transaction passed, publisher `0.322s`, exit 0. The final regression additionally asserts missing/unreadable failure leaves the same head and a pending real outbox row; successful repair also does not acknowledge unrelated pending work.

Crash-spool RED (`/tmp/storage-fix-round1-spool-red.log`):

```text
go test ./internal/publisher -run 'TestStorageSpoolCrashRecovery|TestStorageSpoolActiveSameDB' -count=1 -v
FAIL TestStorageSpoolCrashRecoveryCleansOnlyOwned: dead owned crash spool was not reclaimed
PASS TestStorageSpoolActiveSameDBLockPreservesFiles
FAIL internal/publisher 0.419s, exit 1
```

The crash test runs a real child process which stages a body, simulates a partial hash-file write, then calls `os.Exit(0)` to bypass all publication/DB defers. Recovery removes that dead owned tree, preserves another DB's active tree in the same parent, preserves unmarked UUID/malformed/foreign/symlink entries and the pending row, and does not promote the preparing attempt. Same-DB recovery while an attempt is active returns `ErrPublicationBusy` before cleanup.

Final safety/error coverage includes exact-marked attempt symlinks; content and ownership-marker symlinks; foreign body names and other-DB marker identity; orphan external markers and empty owned dirs; namespace symlinks, malformed root owners and owned-directory mode errors; forced real OS descriptor read/write failures without permissions/root assumptions or exhausting disk. Namespace/cleanup failures prevent entering the publication callback, preserve pending work and leave the head unchanged. Existing private/deduplicated/tampered/oversized spool and sealed/unknown exact-reference recovery tests remain included.

`/tmp/storage-fix-round1-focused-green.log`: repair and initial spool safety/error suite PASS, publisher `1.254s`, exit 0. After extending the pending-row and cleanup-mode assertions, the final-source focused race check covered publisher/storage/shared parser/CLI with the repair/spool/candidate/extensions/physical grouping/EPSS/no-op/required-output/unknown/sealed regression selectors:

```text
go test -race -p 2 -parallel 2 ./internal/publisher ./internal/storage ./pkg/feedsegment ./cmd/feed-identity-repair -run 'TestParse$|TestIsMonthlySegmentIncludesPhysicalParts$|TestPublicationJournalPathCanonicalFile$|TestStorageSpool|TestStorageCandidate|TestReviewRepairManifest|TestRepairManifestSelected|TestStorageRepairManifest|TestSegmentManifestPreservesUnknownJSONValues$|TestPruneLegacyPreservesPhysicalParts$|TestSTIXGroupsAllPhysicalPartsByMonth$|TestStorageEPSSRefreshProjectsSameAcceptedVersion$|TestStorageEPSSThreshold|TestStorageEPSSRequiredProjectionFailureRetainsHeadAndRetries$|TestStorageUnknownResumeExactCandidate$|TestStorageSealedCrashBeforeFenceReusesExactPlan$' -count=1
ok internal/publisher 9.164s
ok internal/storage 1.403s
ok pkg/feedsegment 1.062s
ok cmd/feed-identity-repair 1.150s
exit 0
```

Log: `/tmp/storage-fix-round1-focused-race.log`. A subsequent lint-only tagged-switch adjustment changed test syntax only; the full final-source race run below includes it.

## Final-source verification and measured workload

After the last source change, all final checks passed:

```text
GOWORK=off GOTOOLCHAIN=go1.27.5 go test -race -v -p 2 -parallel 2 ./...
all packages PASS or no test files; publisher 219.651s; exit 0
log: /tmp/storage-fix-round1-full-race.log

GOWORK=off GOTOOLCHAIN=go1.27.5 go vet ./...
exit 0; /tmp/storage-fix-round1-vet.log

GOWORK=off GOTOOLCHAIN=go1.27.5 golangci-lint run --config .github/.golangci.yml
0 issues; exit 0; /tmp/storage-fix-round1-lint.log

GOWORK=off GOTOOLCHAIN=go1.27.5 python3 .github/scripts/check-format.py
exit 0

git diff --check
exit 0
```

The initial lint invocation reported one QF1003 tagged-switch test-style finding; the corrected final invocation reported zero issues. An initial spool implementation run also exposed `DirEntry.Info` resolving a descriptor's display name relative to the working directory; descriptor-relative no-follow file inspection fixed it before final verification. No source was changed after the full final-source race run began.

The same final-source full race run captured the existing disk-backed local HTTP server workload, excluding accumulated fake-server artifact-body retention. The server stores bodies on disk and retains only filenames/object metadata. There are 19,488 synthetic accepted typed briefs across 29 complete serialized encrypted envelopes, totaling 167,138,732 bytes with largest 26,698,908 bytes. One third changes across all 29 segments; the remainder exercise no-op values. The workload stages segments serially; it has no independent client HTTP concurrency counter, so these heap figures do not establish an HTTP concurrency measurement or cap. HeapAlloc is sampled every 2ms; retained HeapAlloc is measured after forced GC inside head CAS while the transaction remains alive. These final race-enabled observations are actual byte values, not a hard RSS limit:

```text
TestStorageProductionShapedRefreshBoundedClientMemory PASS (103.62s)
baseline=2331224 peak=304551960
retained_at_CAS_after_GC=2430176 retained_delta=98952

TestStorageMarkdownCallbacksDoNotRetainPaidBodies PASS (24.57s)
48 callbacks: baseline=2222712 retained=2248304 delta=25592

TestStorageManySTIXAliasesShareBoundedSpool PASS (2.61s)
32 aliases /8MiB identical body:
baseline=2247816 retained=2261792 delta=13976 spool_files=1
```

The source workload/observer and earlier non-race RED/GREEN measurements remain in the preserved Task 2 report. Its exact-BASE retained delta was 168,500,352 bytes; its accepted final-source non-race run retained 228,768 bytes with sampled peak 282,897,424 bytes. The latest values above are from the whole repository race run and are disclosed separately rather than treated as identical-runtime comparisons. The original memory gate allows retained growth below twice the largest envelope; no aggregate transient 50 MiB or production RSS cap is claimed. Disk requirements remain the distinct changed content volume plus small markers. Owned crash cleanup prevents successive dead attempts accumulating that content indefinitely; it does not provision PVC space or promise arbitrary disk-failure recovery.

## Remaining gates and preserved rulings

This is implementation evidence, not an independent review or production acceptance. The controller must commission the fresh narrow review of these fixes. The accepted EPSS/public-schema ruling is unchanged: preserve editorial tags/content, recompute only existing accepted derived risk/signal values consistently, expose no private priority/percentile fields, and do not invent a risk taxonomy. Existing approved historical pages refresh; absent historical pages stay absent.

All later binding migration/import/render/admission/cutover gates remain: full accepted historical catalog and issued-route inventory, isolated genuine application import/decrypt with existing rows/rules/acknowledgments preserved, real Hugo/Pagefind render and source binding, live runtime IAM/provider configuration, deployment/CDN/rollback behavior, notification/served-web acknowledgments, cost/admission controls, PVC/RSS capacity planning and controlled cutover. No live budget/auth/runtime state was verified here. Frozen core Commit/Reconcile/Resume/receipts/fencing and separately accepted reader fixes are dependencies, not re-reviewed by this implementation report.

The all-19,488-record simultaneous EPSS refresh still exceeds the required 1 MiB changelog and fails closed before CAS with work/head preserved. No truncation, raised limits, or reviewed complete compatible projection strategy is supplied by these fixes. The successful production-shaped one-third-change workload touching all 29 segments proves staged-body retention behavior, not all-record overflow availability or historical page materialization. Hard encrypted-envelope 50 MiB, manifest 16 MiB, release/index/changelog 1 MiB bounds and existing artifact limits remain unchanged. Memory samples establish observed client heap retention/peak only, not a hard RSS cap or production-volume sizing.
