# Publication Paid Admission Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans for inline implementation, followed by one fresh independent final reviewer. Steps use checkbox (`- [ ]`) syntax for tracking. Do not dispatch implementers from this plan without the controller's explicit ownership assignment.

**Goal:** Stop buying new inference after the known GitHub repository-size-quota failure, preserve all work, harvest already-paid batch results, and reopen only after verified publication success.

**Architecture:** Share one admission gate across the service's primary/fast/repair clients and batch runner. Persist the known quota hold as one recognized control record in the existing SQLite publish_outbox table; use the existing data outbox, intents and GCS journal/receipt to establish progress. Publisher commit proof, followed by atomic exact-token hold removal only when retained publication work is drained, is the sole reopen path.

**Tech Stack:** Existing Go 1.27.5, SQLite, existing Git publisher and optional feedstore/GCS journal. No dependencies, infrastructure or cloud services added.

**Spec:** The Design section below defines the required behavior. Operational incident evidence is retained privately; no logs or billing exports belong in this repository.

## Global Constraints

- Implement locally in the isolated paid-admission branch. No cloud writes, paid inference/jobs, credential, billing, cap, scoring, source-coverage or live configuration changes during implementation; normal reviewed release is a separate controller phase.
- Preserve live quality_threshold=3.0 and max_grounding_attempts=2, all quality/grounding/claim contracts, source coverage, and the 128 MiB ingestion / 4 MiB delivery / 200-item delivery limits. Do not implement savings through lower quality or lost work.
- Start from merged c7690025703989a1592325095d0e5e5bc0c22a4e in a separate worktree/index. Root owns new admission code and outbox/provider/pipeline/service changes. The projection worker owns its publisher files and additive journal-path helper until handoff; defer publisher hooks until that task is accepted, then integrate its accepted commits before final review. Disjoint reserved-control guards in existing journal methods are authorized; do not alter its path helper.
- First release targets the current Git backend; GCS need not be enabled or provisioned. The same guard must accept the existing verified GCS receipt path after migration.
- Do not stop or scale down the production bot. Poll/retain intake and collect already-paid work while held. Never mark held intake seen, reset/consume grounding attempts, quarantine a candidate, abandon a paid job, or delete an outbox row merely to clear the hold.
- The first fix recognizes the actual GitHub 403 JSON message `Repository is above its size quota.` It is not a general-purpose policy engine for arbitrary sink failures.
- A nil/no-op Flush, empty memory buffer, deleted/rejected row, successful blob upload, new config/backend, or old unrelated receipt is not a reopen proof.
- An intentional deferral is not an LLM failure. All automatic paid paths, including startup smoke, fast/repair fallback, correlation and online retry attempts, must share the same gate.

## Review Focus

- After a known quota hold, empty/no-op Flush and editorial cleanup must not reopen; a verified Git ref commit or matching GCS receipt plus actual durable drain must.
- A restart must load the marker before RestoreOutbox and smoke calls; control rows must never render, enter a GCS frozen input set, be classified as corrupt briefs, or be removed by ordinary cleanup.
- Collect-only must call recover(false), validate/cache exact typed answers, and retain missing/invalid/unknown/review-held associations without online fallback or new submission.
- Closing during an active cycle must block subsequent paid stages/retries across every configured role, without consuming candidate attempts or making health report `llm unhealthy` for intentional deferral.
- A newer outbox row/intent, CAS token change, unresolved journal outcome, wrong sink/receipt or SQLite read/write failure must keep admission closed; intake remains bounded and durable.

---

## Design

### Current behavior and first-fix boundary

The current Process implementation logs publication Flush failures and continues through paid processing. A typed GitHub HTTP 403 response with decoded JSON status `"403"` and exact message `Repository is above its size quota.` is a terminal sink failure that another model generation cannot repair. This fix addresses admitting more paid work while publication is blocked; it does not change ordinary quality requirements or claim to solve every operating cost.

There is no safe existing runtime toggle: batch.enabled=false removes the recovery wrapper and leaves online calls; min_prompts is a batch threshold; auto_publish=false still generates drafts. Keep these settings unchanged.

### Two sensible alternatives

1. **Derived pending-work gate:** start closed while an outbox/journal is pending, attempt Flush, and reopen when pending work drains. Small and useful as a conservative bootstrap/read-error guard. Alone it does not meet the strict requirement: Git maintenance may fail without an outbox row; RestoreOutbox/editorial rejection can delete rows without a commit; nil Flush can therefore erase the evidence of a known failure after restart. Making all existing deletion paths into proof-bearing transitions would be a larger change.
2. **Known terminal-quota marker plus existing progress proof — preferred:** persist one small control row when the specific typed quota response occurs; retain it across restart and ordinary cleanup. Existing outbox/journal state proves whether work is drained, while a genuine commit/receipt proves the sink has recovered. This adds one control kind and a small shared gate, not a new table or general circuit-breaker framework. It also covers the known maintenance/no-data-outbox failure without inventing a synthetic public probe artifact.

Use alternative 2. Pending state and read errors conservatively close initialization, but do not become another independent persisted flag. No general retry taxonomy, budget governor or manual override UI is part of this fix.

### Durable record and shared gate

Create stdlib-only `internal/paidadmission` to avoid the existing publisher→pipeline import cycle. It owns the bounded Hold wire type, a concurrency-safe Gate and the expected deferral sentinel; it does not own SQLite or publication.

```go
var ErrDeferred error // errors.New with bounded text; no upstream body
type Hold struct {
    Version int           // exactly 1
    Sink string           // hash of configured backend/authority, not a credential
    Since time.Time
    RetryAt time.Time
    Failures uint32
}
type Gate struct { /* private synchronized state */ }
func New() *Gate                      // initially closed until initialized
func (g *Gate) Check() error           // nil or ErrDeferred
func (g *Gate) Closed() bool
func (g *Gate) Hold()
func (g *Gate) Release()               // only publisher verified-reopen/bootstrap owner calls
```

Use reserved outbox ID `control:paid-admission:v1`, kind `paid_admission`, JSON payload <= 2048 bytes. Reject ID/kind collisions from normal enqueue. Storage implements these exact helpers using the existing table:

```go
func (d *DB) LoadPaidAdmission() (hold *paidadmission.Hold, token string, err error)
func (d *DB) SavePaidAdmission(hold paidadmission.Hold, expectedToken string) (token string, err error)
func (d *DB) ClearPaidAdmissionIfDrained(expectedToken string) (bool, error)
```

The token binds ID/kind/seq/payload, including payload bytes because seq can be reused after an empty table. A fresh persisted random incident nonce in the private storage wire envelope distinguishes a new incident even if the requested Hold payload and sequence repeat; exact-token updates retain that nonce. Empty expectedToken means insert-if-absent, never overwrite another writer. Clear compares that exact token and, in the same SQLite transaction, requires zero **data** outbox rows, zero publication intents and no unresolved feed publication_attempt. Do not reinterpret a GCS unknown outcome as a Git completion. Unknown version, malformed control row or DB error closes admission and surfaces a bounded operational error.

`ListPublishOutbox` returns publication data only; the control helper reads its reserved row directly. Explicitly exclude the control kind from RestoreOutbox, outbox snapshots, frozen GCS rows, renderer input, sequence cleanup and outbox-drain counts. Add a test that drives every relevant lifecycle, not merely a filter-string assertion. Preserve the marker even if all actual data is editorially rejected or corrupt. No new table is required.

### Publisher ownership contract and reopen proof

Add `publisher.WithPaidAdmission(*paidadmission.Gate)` and `func (p *Publisher) InitializePaidAdmission() error`. Initialize reads the durable marker before RestoreOutbox. No marker plus successful initialization may open normal startup; retained data must undergo the existing initial restore/flush before any smoke/model call. A known marker never opens merely because restore removes data.

Add private `isRepositorySizeQuota(error) bool`: use errors.As to the existing githubAPIError; require HTTP403 and decoded JSON message exactly `Repository is above its size quota.` (surrounding whitespace may be trimmed). Reject conflicting JSON status if present. Do not match 422, all 403s or arbitrary pipeline strings. Invoke a single persistence/close helper on this error at the shared Git HTTP error returns (`gitJSON` and Contents API `do`) so normal Flush, EPSS and digest paths cannot omit it. Close in-memory admission immediately; a marker-write failure also remains closed in-process and fails startup after restart if state cannot be read. All automatic service publication paths need this option, not only Pipeline.Flush.

First failure schedules a publication retry at now+1m. Subsequent failed scheduled probes use 2m, 4m, 8m, then 15m; cap delay at 15m and persist RetryAt before returning. Normal cycles continue polling/collection; no internal sleep/retry loop. While not due, publication attempts return an expected held/deferred result before head/blob writes, avoiding the current repeated expensive upload loop. Preserve existing per-attempt conflict/recovery rules inside an admitted publication probe.

The publisher must expose an explicit verified-reopen operation rather than asking pipeline to infer it from Flush():

```go
func (p *Publisher) RetryPaidAdmission(ctx context.Context) error
```

It drives only a due restore/recovery/flush of retained work and performs the conditional clear. Ordinary successful publication/maintenance can use the same private clear helper. The proof is internal to publisher:

- **Git:** capture a nonempty actual commit SHA only after the non-forced branch-ref update succeeds and its returned ref SHA matches the created commit. Blob/tree creation and zero staged files produce no proof. After normal draft/retirement completion and exact outbox cleanup, ClearPaidAdmissionIfDrained may remove the current marker. Reset proof at each outer publication attempt; a later nil/no-op Flush must not reuse a prior success. Existing committed draft receipts may finish their own bookkeeping, but an unrelated old receipt cannot clear a quota marker.
- **GCS:** use the existing feedstore `Status=committed` outcome bound to the exact journal attempt/digest/configuration. Persist its receipt, finish exact completions and move the attempt to complete before clearing. A recovered receipt is sufficient only for the same unresolved publication being recovered; sealed/unknown/conflict/aborted and unrelated historical receipts are insufficient. Keep the existing rollback/fingerprint guard.
- **Backend migration:** changing config alone never clears a hold. A reviewed GCS publication can clear a prior Git quota hold only after it genuinely commits the retained data, finishes completions and drains the current shared outbox/journal. Unresolved old GCS authority mismatches still block through existing RecoverPublication.

If the hold came from maintenance and no retained publication can currently commit, keep it closed. A due existing model-free maintenance publication may supply genuine success; do not generate fake public content or a synthetic empty commit to clear the gate. This is an intentional safe hold, not permission to override it.

### Paid calls, collection and state preservation

Add `llm.WithPaidAdmission(client Client, gate *paidadmission.Gate) Client`. Service composition is provider → health tracking → admission wrapper → durable cache → prefetch. The admission wrapper checks before forwarding and puts its guard on online request context so `retryDo` checks again before each inference retry. Intentional rejection therefore never reaches health tracking or provider usage logging. Use the same gate for primary, fast and optional repair clients; do not create an unguarded fallback client.

For closure during an already-running retry chain, `trackingClient.record` must explicitly ignore `errors.Is(err, paidadmission.ErrDeferred)` as well: that return passes through the inner health wrapper. Test both initial refusal and closure between retries, with no synthetic RecordOK.

Add `WithPaidAdmission(*paidadmission.Gate)` to VertexBatch/PrefetchClient. At closed admission, normal Prefetch switches to `runRecoverable(..., false)`; submitNew checks again before creation claim/upload/POST and never converts a held request into a fresh submission. Calls already dispatched before closure may finish and be collected; do not cancel/rebuy them. After closure no new admission is granted and no subsequent retry/fallback may send inference.

Expose a small collection interface:

```go
type Recoverer interface { Recover(context.Context, []Request) }
func (c *PrefetchClient) Recover(ctx context.Context, reqs []Request)
```

Factor shared Prefetch machinery so Recover always takes the existing recover(false) branch, independent of min_prompts. No live fallback on misses, malformed answers, review holds or expired output. Preserve existing association/approval guards.

Add `func (p *Pipeline) collectPaidBatchResults(ctx context.Context, items []scraper.RawItem) error`. Build the existing bounded exact quality/extraction request plan, call Recover, then call Cached with the existing QualityScore/ExtractionResult types so validated answers become durable. Merely storing text in the prefetch memory map is not collection completion. Reuse typed validation and approved-recovery accounting; do not delete an association before accepted cache persistence. Continue fair queue rotation; this is normal collection for delivered retained requests, not a new full-database replay command.

Process must retain incoming RawItems before a held early return, recover/queue existing publication intents, run a due publication retry, and if still closed collect paid batch results then return a normal deferral. It must not enter processItem/processCandidate, reserve grounding attempts, mark seen, quarantine, change source watermarks or run Correlator. Check admission again between items/stages after a mid-cycle Flush closes the gate. The provider wrapper is defense in depth; it cannot be the only guard because RecordGroundingAttempt precedes the provider call.

### Startup, side paths and health

Reorder runScraper initialization: open DB → create closed gate → build guarded clients without smoke → create publisher with gate → initialize marker → restore/retry retained publication → run smoke only if open → construct normal pipeline/health loop. A held restart skips all paid smoke calls and stays alive to poll/collect. After verified reopening, run the usual missing-role smoke checks once before ordinary new model stages; do not create a repeated paid health-probe loop.

Change wiring signatures to `func withBatchPrefetch(cfg config.LLMConfig, model string, live llm.Client, logger *slog.Logger, gate *paidadmission.Gate) (llm.Client, error)` and `func newHealthServer(poll *atomic.Bool, monitor *llm.HealthMonitor, gate *paidadmission.Gate) *http.Server`; update every call/test with the same service gate. While intentional publication hold is active and the poll/collector is functioning, `/healthz` and `/readyz` return 200 with a bounded `publication_backpressure`/collect-only explanation. Leave the model monitor's actual last result/not_checked intact; do not record a fake model success or `llm unhealthy` for deferral. When open, preserve ordinary model readiness behavior.

Social polling/enrichment uses HTTP source resolvers, not a separately constructed LLM; retain intake coverage. Its later claim/quality work is deferred with Process. Skip correlation while closed so its swallowed model error cannot cache a deterministic fallback tag as if processing succeeded. KEV reconciliation is model-free today; defer its write/notification workflow while closed without consuming its scheduling checkpoint, while still refreshing the source catalog. Defer periodic new digest/EPSS work except a bounded due model-free publication recovery probe. These paths must not bypass the shared client guard or advance success timestamps on held results.

## File ownership map

- New `internal/paidadmission/admission.go`, `_test.go`: bounded shared gate/hold/error types only.
- New `internal/storage/paid_admission.go`, `_test.go`; modify `outbox.go`: control KV lifecycle, exact CAS and drain checks; no migration/table addition.
- New `internal/publisher/paid_admission.go`, `_test.go`; coordinated small hooks in `publisher.go`, `git_transaction.go`, `publication_outbox.go`, `segmented_release.go`, `storage_transaction.go`: known quota classification, control exclusion, due retry and genuine progress proof. **Publisher owner/controller must hand off these hooks after Task 2.**
- New `internal/llm/paid_admission.go`, `_test.go`; modify `retry.go`, `prefetch.go`, `batch.go`, `recovery.go`, `health.go` only where needed: guarded paid boundary and reuse recover(false), not new cache semantics.
- New `internal/pipeline/paid_admission.go`, `_test.go`; modify `pipeline.go`, `batch_prefetch.go`, `candidate_processing.go`: early deferral/collect-only and no attempt consumption; defer correlation before it can swallow a blocked call.
- Modify `cmd/threat-bot/service.go`, `dependencies.go`, `publication_lifecycle.go`, `health.go`; add focused `paid_admission_test.go`: startup ordering, single gate wiring, periodic side paths and truthful probes.

### Task 1: Durable recognized control record and gate

**Interfaces:** Produce the exact paidadmission and storage APIs above; keep existing data-row APIs compatible and control-free.

- [ ] Write `TestPaidAdmissionHoldSurvivesReopen`, `TestPaidAdmissionUnknownOrMalformedRecordFailsClosed`, `TestPaidAdmissionCASDoesNotClearNewerHold`, and `TestAdmissionControlIsNotPublicationData`. Assert same marker survives DB close/open; normal outbox APIs never return it; queued data/intent/unresolved journal prevents exact-token clear; marker cannot collide with normal brief/digest enqueue.
- [ ] Run `GOWORK=off GOTOOLCHAIN=go1.27.5 go test -count=1 ./internal/paidadmission ./internal/storage -run 'Test(PaidAdmission|AdmissionControl)'`. Expected RED before implementation: state absent/lost or clear succeeds despite pending/newer work. After declarations exist, preserve a behavioral failing assertion rather than accepting a compile error as the only evidence.
- [ ] Implement the minimal gate and existing-table adapters, including exact token comparisons and transactional drain checks.
- [ ] Re-run the focused tests; expect PASS. Run existing outbox/journal storage tests once.
- [ ] Commit this responsibility only: `feat: persist paid admission holds in publication outbox`.

### Task 2: Guard every provider path and harvest paid results without buying

**Interfaces:** Consume shared Gate. Produce llm.WithPaidAdmission, runner/prefetch WithPaidAdmission and Recoverer/PrefetchClient.Recover.

- [ ] Write `TestHeldAdmissionBlocksAllClientMethodsAndRoles`, `TestClosingStopsNextInferenceRetry`, `TestClosedPrefetchRecoversButNeverSubmits`, `TestClosedMalformedBatchNeverFallsBackOnline`, and `TestRecoveryPersistsTypedAnswerBeforeAssociationRelease`. Use fake/local provider calls counted by method; include primary/fast/repair and min_prompts=0/1/5/over-max branches.
- [ ] Run focused llm tests; expected RED: online calls or submit POST occur while held, or a valid recovered answer is only in memory. Add guards outside health tracking and reuse runRecoverable(false); do not change output validation or approval rules.
- [ ] Assert cache hits/metadata collection continue, missing/invalid/unknown/review-held results preserve their job references, and intentional deferral adds no model-health failure/provider-usage event. Previously dispatched work can complete; subsequent calls cannot start.
- [ ] Run `GOWORK=off GOTOOLCHAIN=go1.27.5 go test -count=1 ./internal/llm -run 'Test(HeldAdmission|ClosingStops|ClosedPrefetch|ClosedMalformed|RecoveryPersists)'` plus existing recovery/cache-only/accounting tests. Expect PASS.
- [ ] Commit: `fix: recover paid batches without admitting new inference`.

### Task 3: Known quota capture and verified publication reopening

**Interfaces:** Consume Task 1. Produce WithPaidAdmission, InitializePaidAdmission and RetryPaidAdmission; keep BriefPublisher.Flush() error unchanged.

- [ ] With local Git HTTP fixtures, write `TestRepositorySizeQuotaPersistsAdmissionHold`, `TestOther403AndEditorialRejectionDoNotCreateQuotaHold`, `TestNoopFlushCannotReleaseQuotaHold`, `TestGitVerifiedRefAndOutboxDrainReleaseHold`, and `TestControlRowSurvivesRestoreAndCleanup`. Test the direct maintenance error path with no data row, plus a newer rebuffered row surviving old cleanup.
- [ ] With existing fake feedstore/journal fixtures, write `TestGCSUnknownOrOldReceiptCannotReleaseHold` and `TestGCSMatchingReceiptCompletionAndDrainReleaseHold`. Assert wrong authority/attempt/digest and incomplete callbacks remain closed.
- [ ] Run focused publisher tests; expected RED: quota is only logged, nil Flush releases incorrectly, or control is treated as an invalid brief. Implement shared HTTP quota capture and current-attempt proof hooks after the publisher ownership handoff. No broad publisher refactor.
- [ ] Test retry clock at 1m/2m/4m/8m/15m and across DB reopen without sleeps. Expect no publication HTTP request before RetryAt and no arbitrary extra retry inside a service cycle.
- [ ] Run `GOWORK=off GOTOOLCHAIN=go1.27.5 go test -count=1 ./internal/publisher -run 'Test(RepositorySizeQuota|Other403|NoopFlush|GitVerifiedRef|ControlRow|GCS.*Hold|PaidAdmissionRetry)'` and existing outbox/draft-completion/transaction tests. Expect PASS, including editorial rejection isolation.
- [ ] Commit: `fix: hold new paid work after terminal publication quota`.

### Task 4: Service startup and pipeline deferral without work loss

**Interfaces:** Consume Tasks 1–3. Produce collectPaidBatchResults and gate-aware service/health wiring; preserve current CLI config/defaults.

- [ ] Extend the existing readinessClient/outboxOnlyPublisher seams in new tests: `TestPublicationHoldRetainsRawAndCandidateState`, `TestHeldPipelineHarvestsExistingPaidAnswer`, `TestMidCycleQuotaDefersNextStageWithoutAttempt`, `TestRestartHoldSkipsSmokeAndKeepsCollectorReady`, `TestHeldSidePathsMakeNoPaidCall`, and `TestVerifiedReopenRunsSmokeOnceThenResumesNormalGates`.
- [ ] RED assertions: exact raw payload/cursor retained; grounding attempts, checkpoints, seen/quarantine and outbox unchanged; accepted paid output cached; zero online/submission calls from smoke, fallback, correlation, social-derived claims or KEV side paths; no fake LLM health success/unhealthy log; no digest/KEV success timestamp advanced on deferral.
- [ ] Run `GOWORK=off GOTOOLCHAIN=go1.27.5 go test -count=1 ./internal/pipeline ./cmd/threat-bot -run 'Test(PublicationHold|HeldPipeline|MidCycleQuota|RestartHold|HeldSidePaths|VerifiedReopen)'`; observe behavioral RED before adding early admission checks and collect-only flow.
- [ ] Implement the initialization order and guarded service loop. Retain raw intake before deferring; preserve existing 128 MiB backpressure/cursor behavior, normal fair rotation and shutdown joins. Use the same gate on every model instance; no raw client escapes to publisher/correlator/readiness.
- [ ] Re-run focused tests and existing batch readiness, publication recovery/state, grounding checkpoint, health and shutdown tests. Expect PASS. Keep `TestRejectedRetainedIntentDoesNotBlockIndependentPublication` passing.
- [ ] Commit: `fix: preserve intake and readiness during publication backpressure`.

## Controller gates after the four implementation tasks

- [ ] After all focused checks pass, run one appropriate race/vet pass: `GOWORK=off GOTOOLCHAIN=go1.27.5 go test -count=1 -race ./internal/paidadmission ./internal/storage ./internal/llm ./internal/pipeline ./internal/publisher ./cmd/threat-bot`; `GOWORK=off GOTOOLCHAIN=go1.27.5 go vet` on those packages; `git diff --check`. Broaden only if changed integration paths or failures require it.
- [ ] Obtain one fresh whole-branch review with the five Review Focus cases and actual RED/GREEN evidence. Review exact source range and all paid-call construction paths, not just version/config labels.
- [ ] Build/test the ordinary exact-commit public producer artifact through the existing reviewed release/scan/attestation path. Keep Git backend and every live environment/config/scoring value unchanged. This is independently useful before GCS cutover; do not bundle enabling storage authority.
- [ ] Prepare the narrowly scoped production image change and existing required checks for controller review. Do not add a new credential/service or invoke inference for validation. A held-release rollback to a version that ignores the control marker is unsafe; preserve the marker and use a reviewed admission-capable image rather than treating an old binary as an automatic rollback.
- [ ] Post-rollout proof is read-only: exact image/revision/ready state; durable marker present for the known quota; no new generateContent/batch-creation calls after admission closes; existing job GET/output collection and typed cache writes continue; queue/cursor/checkpoint/attempt state preserved. On a later genuine publication, verify exact Git commit or GCS receipt, outbox/intent/journal drain, exact marker removal, then normal smoke/model stages. Do not claim recovered publication or cost resolution until this evidence exists.

## Self-review and handoff

The implementation is deliberately scoped to the known terminal quota response. It does not claim that every possible sink outage has a durable latch. It has no budget cap, quality/scoring/source change, new public artifact format or new database table. The recognized control-kind and commit-proof hooks are the one required publisher ownership addition; coordinate them after Task 2, not through concurrent edits.

All five Review Focus cases have explicit owning RED tests above. Shared type names/signatures are defined once; storage is an adapter to the existing outbox, while the shared gate remains stdlib-only to avoid import cycles. Controller ruling: this design is selected under the user's autonomous repair authorization. Every source task still requires observed RED/GREEN evidence and the final independent review. This plan grants no cloud deployment approval on its own.
