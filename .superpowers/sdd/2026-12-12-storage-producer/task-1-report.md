# Storage producer Task 1 report

Status: DONE_WITH_CONCERNS. Task 1 source and required verification are complete; independent review remains required. Production GCS cutover remains disabled. No cloud/production changes, paid calls, credentials, pushes, releases or deployments were performed.

Base: `ca8d76f743d9bf3fe466b5aad9701f41d7c72b11`, branch `fix/storage-publication-20261212`. Source commit: `65f6f87` (`feat(publisher): add journaled feedstore transactions and recovery`). Report bookkeeping is a separate commit. Frozen feedstore and reader files were not edited.

## Implementation and API

- `internal/publisher/storage_transaction.go`: `WithBackend("git"|"gcs")`, `WithPublicationJournal(*storage.DB)`, `RecoverPublication()`, and the GCS implementation behind the existing read/stat/write/list/delete/atomic-publication entry points. Empty backend keeps Git. GCS uses namespace `feed`, canonical `output/manifest.json`, caller-observed root/generation, metadata-only lookup and bounded shard walks. Nested callbacks share the active overlay. Artifact identities remain SHA-256; GCS STIX alias handling does not pass them to Git SHA-1 validation.
- Central artifact path/kind classification rejects unsupported paths and control/traversal forms before upload. Encrypted envelopes are capped at 50 MiB including base64; manifest at 16 MiB; STIX index/release metadata at 1 MiB. CVE public input remains an artifact. Required Markdown/STIX errors stop the transaction. Existing historical entries remain reachable through core complete-tree commits. `site/static/stix/releases/` cannot be rebound/deleted, and GCS retains superseded immutable releases.
- SQLite journal in `internal/storage/publication_journal.go`, installed additively by `migrations.go`: `BeginPublicationAttempt`, `UnresolvedPublicationAttempt`, write-once `SealPublicationAttempt`, `MarkPublicationUnknown`, `ConfirmPublicationAttempt`, `CompletePublicationAttempt`, `AbortPublicationAttempt`; terminal rows remain for audit. The unique partial index permits one unresolved attempt per namespace. Frozen rows contain exact ID/kind/seq/payload, plus UUID, render time and configuration fingerprint. Sealed plan contains exact staged refs/base/generation and accepted completion identities; operation digest binds the complete plan, frozen inputs, render time and config. Rejected inputs remain excluded from sealed completions.
- `LockPublication()` takes a nonblocking OS advisory lock on a sidecar derived from SQLite's canonical database path. It spans recovery, preparation, CAS and local completion. Second handles/processes fail busy, process death releases it, and SQLite remains writable across remote calls. Locking the actual SQLite inode conflicted with this host's SQLite locking; the sidecar avoids that conflict. Memory journals fail closed.
- Unknown is persisted before calling core Commit. Existing fences are reconciled; unknown same-base/bootstrap outcomes use only exact core Resume. A missing fence is used only while holding the exclusive active-caller lock. Sealed/unknown attempts without fences commit their original sealed plan and original ID. Preparing/no-plan attempts with verified missing fence are marked aborted without acknowledging anything, per controller ruling; maintenance may then retry normally. Identity mismatch/config mismatch remain blocking consistency errors. No callback rerender/re-encryption occurs while resolving a sealed attempt.
- Confirmed receipt is persisted before idempotent draft/retirement completion. Exact conditional receipt conversion/deletion includes ID/kind/seq/payload bytes, protecting newer enqueue and empty-table seq reuse. The existing `# ti-bot-draft-publication-v1 ` receipt encoding is preserved. Callback failure keeps the committed journal and completion-only receipt, and retry does not redo remote publication. Legacy Git receipt conversion also gained exact-row protection when backed by the real SQLite store.
- Service and publishing/maintenance command settings select backend explicitly. GCS does not initialize GitHub App/token auth and requires bucket/key/site URL plus a real journal. CLI GCS shares the service outbox/completion lifecycle; recovery precedes restore. Legacy rollback with a supplied journal is blocked while any GCS attempt is unresolved. Network-free notification field preparation remains unchanged. GCS `PublishDigest` enqueues its standalone artifact for the later journaled flush; Git behavior remains unchanged. Markdown backfill uses at most 100 rendered briefs per journaled batch and verifies its pinned source; GCS manifest repair also uses an explicit journaled transaction. Unsupported nonsegmented GCS Flush fails clearly before writes.

Owned source/test files:

- `internal/publisher/{storage_transaction.go,storage_transaction_test.go,git_transaction.go,github_io.go,publication_outbox.go,draft_publication.go,publisher.go,publisher_markdown.go,segmented_release.go,stix_publication.go}`
- `internal/storage/{publication_journal.go,publication_journal_test.go,migrations.go}`
- `internal/config/{config.go,validation.go,publication_backend_test.go}`
- `cmd/threat-bot/{publication_settings.go,publication_lifecycle.go,service.go,draft_commands.go,bundle.go,publisher_wiring_test.go}`

## Test evidence

All Go commands ran from this isolated checkout with `GOWORK=off GOTOOLCHAIN=go1.27.5`. Logs are in `.superpowers/sdd/2026-12-12-storage-producer/logs/` in this checkout. They are local evidence files, not production artifacts.

RED commands and observed output:

1. `go test ./internal/config -run 'TestGCSBackend|TestPublicationBackend'` → `config-red.log`: FAIL, `field backend not found in type config.PublishConfig` prevented independent GCS configuration.
2. `go test ./internal/storage -run TestPublicationJournal` → `journal-red.log`: compile RED because journal/lock/exact-row APIs did not exist. This is API-absence evidence, not a behavioral failure claim. After implementing them, the first real lock run failed `publication journal is busy` when locking the SQLite inode; switching to its canonical-path sidecar made the two-handle/process/crash-release behaviors pass.
3. `go test ./internal/publisher -run TestStorage` → `transaction-red.log`: compile RED because backend/journal/overlay APIs did not exist. This is API-absence evidence, not a behavioral failure claim.
4. `go test ./internal/publisher -run 'TestDraftExactReceipt|TestStorageRemoteCommit|TestStorageCommittedCallback'` → `completion-red.log`: behavioral FAIL, `old completion overwrote newer work: []`. The fixture was corrected to actually attach its real SQLite outbox before recording this RED.
5. `go test ./internal/publisher -run 'TestStorageSegmented|TestStorageDigest|TestStorageBackfill'` → `flush-red.log`: behavioral FAIL for standalone digest write and unjournaled Markdown backfill (`gcs writes require an active journaled publication`). Complete catalog flush itself already passed.
6. `go test ./cmd/threat-bot -run TestGCSCommand` → `wiring-red.log`: compile RED for missing command-construction seam.
7. `go test ./internal/storage ./internal/publisher -run 'TestPublicationJournalLockCanonical|TestStorageEnqueue|TestStorageRecoveryBlocks'` → `recovery-gates-red.log`: behavioral FAIL acknowledging GCS work without journal; legacy publication attempted its Git path across an unresolved GCS journal and panicked on the deliberately absent token function. Both are now rejected before Git/remote work.
8. `go test ./internal/publisher -run 'TestStorageRequiredProjection|TestStorageActiveCaller'` → `projection-red.log`: behavioral FAIL, `required projection failure acknowledged a release`, after removing the initial fail-closed change to verify the regression test. The active-caller contention test passed.
9. `go test ./internal/publisher -run TestStorageRepair` → `repair-red.log`: behavioral FAIL, GCS manifest repair attempted a write outside a journaled transaction.

GREEN/final commands and output:

- `go test ./internal/storage ./internal/config -run 'TestPublicationJournal|TestGCSBackend|TestPublicationBackend'` → `journal-config-green.log`, both packages PASS.
- Matching publisher/config/command family GREEN logs: `transaction-green.log`, `completion-green.log`, `flush-green.log`, `wiring-green.log`, `recovery-gates-green.log`, `projection-green.log`, `recovery-extended.log`; PASS. Extended cases cover sealed/unknown crashes before fences, exact Resume after a fenced uncertain CAS, operation-ID collision, rejected draft exclusion and local completion retries.
- `go test ./internal/publisher -run 'TestStorage|TestDraftExactReceipt'` → `final-storage-green.log`: PASS, 0.467s. Includes real local HTTP complete catalog/pinned reads/nested callback/overlay/unchanged ciphertext/historical retention/no Git HTTP, real SQLite trigger failure after remote success, postcommit callback failure/newer row preservation, digest deferral, bounded-backfill/manifest-repair integration, required projection failure, active-caller contention and recovery gates.
- `go test -race -p 2 -parallel 2 ./internal/publisher ./internal/storage ./internal/config ./cmd/threat-bot` → `final-focused-race.log`: PASS; publisher 31.030s, storage 11.131s, config 1.226s, command 9.629s. Existing Git/outbox/STIX/streaming/retirement/claim/rejection tests are included.
- `go vet ./internal/publisher ./internal/storage ./internal/config ./cmd/threat-bot` → `final-vet.log`: PASS (empty output).
- `/Users/niels/Source/go/bin/golangci-lint run --config .github/.golangci.yml ./internal/publisher/... ./internal/storage/... ./internal/config/... ./cmd/threat-bot/...` → `focused-lint.log`: PASS, `0 issues.`
- `go test -race -p 2 -parallel 2 ./...` → `final-full-race.log`: PASS, exit 0; run exactly once after source freeze. All 26 listed packages completed (including cached packages and two without tests); pipeline 105.437s, scraper 48.623s, repository integration tests 6.276s. No baseline failures were observed.
- `git diff --check` and `git diff --cached --check`: PASS at final source and before source commit.

## Self-review and gates

Self-reviewed transaction dispatch, exact SHA identity handling, immutable historical paths, expected-parent binding, seal/unknown ordering, missing-fence proof under exclusive OS lock, core Resume-only recovery, confirmed-receipt ordering, rejected completion exclusion, stale row/seq protection and default Git behavior. No core, reader, Dockerfile, notification delivery, physical segment format or infrastructure changes.

Material limitations / remaining gates:

- This is the Task 1 foundation, not a production cutover. Physical splitting, EPSS/public-projection parity, notification delivery, migration inventory/materialization and consumer selection validation remain separately reviewed tasks/gates. Existing production configuration remains Git.
- Per-artifact limits are enforced, but the staged overlay currently retains new artifact byte slices for read-your-writes until the operation ends; it does not establish a total-operation memory bound. Production memory sizing and physical split work remain prerequisites.
- An unresolved attempt with changed config stops consistently rather than redirecting its operation to a new bucket/key/site. The journal and lock sidecar must accompany the durable database; older-binary rollback still requires zero unresolved GCS entries.
- Initial journal/transaction/command RED evidence is missing-API compile evidence. Later behavioral RED/GREEN evidence is recorded separately above rather than representing those compile failures as behavioral tests.
- Independent task review is still required. No reviewer was spawned by this implementer.
