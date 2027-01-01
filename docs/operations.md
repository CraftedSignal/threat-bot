# Operations

Run one writer per SQLite state directory. Start with automatic publishing disabled, minimal sources, restricted filesystem permissions, and a bounded provider account. The application does not impose a universal monetary cap. Keep production orchestration, cloud IAM, credentials, registry configuration, and rollout controls in your own infrastructure project.

## Storage and shutdown

Persist the configured database and its SQLite companion files. Keep model cache, quarantined responses, source replay state, drafts, and publication outbox under the same protection as source text. Set a restrictive umask, use a dedicated user, and protect backups. Runtime configuration and databases must never become container build inputs.

Send SIGINT or SIGTERM and allow graceful shutdown to complete before stopping the service forcibly. A forced stop can leave pending work for restart; do not delete queues or mark items seen manually to silence failures.

For a simple consistent backup:

1. Stop the process and confirm it has exited.
2. Copy the database directory, including any `-wal`/`-shm` files, together with the deployed version/revision and a separately protected configuration record.
3. Restore into a different private directory and test with publishing disabled and outbound publication blocked.
4. Verify draft counts, pending queue state, and startup against the restored copy before relying on the backup.

Use SQLite's supported online backup mechanisms if downtime is unacceptable. Copying only the main database file while a writer is active is not a reliable backup procedure. Define retention, encryption, restore exercises, and access policy outside the application.

## Health and logs

The runner exposes `/healthz` and `/readyz` on port **8086**, listening on all interfaces. Health reflects poll-loop state; readiness reflects model health. Neither proves that all sources are current or that every feed artifact is published. The server uses bounded HTTP timeouts. Restrict probe reachability using the host/container network; do not expose it as a public management endpoint.

Logs go to the process output. Review provider health, source errors, repeated grounding failures, publication failures, and outbox recovery. A source is reported unhealthy after four consecutive failed polls; when every failure in the streak is a transient upstream outage (HTTP 5xx, 408 or 429, timeouts or dropped connections), the outage must also have lasted at least six hours or three poll intervals, whichever is longer. Blocks (403), certificate failures and scraper errors keep the immediate rule. When `monitoring.public_feed_url` is configured, freshness checks can detect delayed website updates; an empty URL disables those requests. Redact logs before sharing even though sensitive-error controls exist.

An `ERROR` line is meant for a person, so work that the bot repeats by itself
does not write one per attempt. A failed attempt at an item, a poll, a flush, a
digest or an EPSS refresh is a warning. It becomes an error once it persists:
after three failures in a row that span at least an hour, or when it lasts a
day. From then on it is reported once a day until the operation succeeds. A
pass of the service loop that had nothing to do does not count as a success.
Items that keep failing share one `items keep failing` line, at most one a day,
which names each item once. Such an item also waits longer between attempts: 15
minutes, then 1, 4, 12 and 24 hours, or at most 4 when it is about a widely
reported CVE that has no brief. New content or a new build retries it at once.
An outage of the model provider does not count against it during the first day.
The records survive a restart. `internal/failures/error_lines_test.go` lists
every place that may write an error line, with the reason why it does not
repeat.

Fresh intake has reserved delivery capacity alongside due retries and held-work
rotation. A dispatch without a saved processing checkpoint retains first-admission
priority. The service yields durably associated provider jobs after a status
check, allowing later passes to poll sources and deliver more intake while those
jobs run. Inspect queue age and actual drafts as well as pod readiness when
investigating missing briefs; a cleared alert alone is not publication proof.

Current qualifying unbriefed CVEs receive a bounded delivery share borrowed from
the due-retry allocation. Their exact queued revisions form the first processing
group within the same admission and publication limits. Ordinary and fresh
intake keep their reserved shares. Existing backoff, overlap and review gates
still apply; delivery does not guarantee consumption or a publication deadline.

EPSS refresh holds every occurrence of a CVE when a public brief needs editorial
review. Historical held briefs can carry risk snapshots from different times.
If those snapshots conflict, refresh preserves that CVE's previously accepted
canonical index entry from the same pinned feed head, after validating its
reference, checksums, refresh timestamp and score fields. Held CVE rows and pages
needing review stay unchanged while unrelated CVEs can refresh atomically. A missing or
invalid canonical entry still aborts the release; brief order or publication
date never chooses the value. The index's `last_refresh` records the refresh
run, including retained held entries, rather than a fresh observation time for
every score. Resolve the editorial issue through the normal review path.

Pending paid checkpoints receive an immediate due-retry marker when their
processing chunk exits, after its grouped resumption waves. Waiting for an
existing provider job does not spend another grounding attempt or receive the
failure backoff. Due retries retain their existing bounded queue share. Ordinary rotation may
revisit editorial holds. The narrow first-publication operational-response hold may enter the bounded current-evidence correction workflow described in [brief quality safeguards](brief-quality-safeguards.md); other editorial holds retain their existing review lifecycle. Typed
grounding evidence-contract failures instead retain their paid candidate and
use bounded recovery with a positive deadline and the existing grounding budget.
A pending round retains its paid association across restart; recovery does not
repeat quality scoring, extraction or assembly. `checkpointed` alone does
not guarantee queued progress. Inspect `checkpoint_statuses` for the recorded
disposition and `checkpoint_statuses_partial` for incomplete displayed details;
these fields do not establish current policy/evidence compatibility or a remote
job owner. Malformed grounding-checker evidence is not a proven brief defect,
and a saved hold does not imply an actionable pending draft exists. All review,
publication and replay gates remain in force.

On the first successful processing pass after restart, older zero-time
grounding checkpoints are scheduled only when their current source, policy,
evidence, input key and reserved round match an exact retained request manifest
and a runnable paid association. Scheduling validates the saved input and scope
digests; a cold process-local primary-evidence cache cannot invalidate that
delivery identity. Normal consumption still refreshes and validates primary
evidence before accepting a factual verdict. Recovery changes only the retry
timestamp, using a comparison against the full saved checkpoint. It neither contacts the
provider nor changes the candidate, request key or paid reference. Future
backoffs, editorial and operator-review holds, and missing or mismatched
retained metadata remain unchanged. Preserve these states during an incident;
clearing or replaying them is not required for normal paid-work resumption.

The incident regression uses a scratch SQLite database and normal pipeline and
ingestion delivery with 4,000 held checkpoints, for both new pending work and a
database restart with an older zero-time checkpoint:

```sh
GOWORK=off go test ./internal/pipeline -run 'TestPaidGroundingResumesThroughIngestionAheadOfEditorialHolds|TestLegacyPaidGroundingSchedulingIsNarrowPagedAndRetryable|TestNormalPipelineSchedulesPendingRuleAndClaimCheckpoints|TestPendingSchedulingPreservesOwningReviewAndUnrelatedRound' -count=1 -v
```

## Containers

Build and smoke-test the same Dockerfile used by CI:

```sh
make docker
make docker-smoke
```

The smoke test runs `version` and offline config validation without network. The initial target is Linux amd64. The image runs as UID/GID 1000 and contains the executable, TLS certificates, embedded timezone data, and license bundle. It has no shell.

For a live instance, mount a private config at `/app/config.yaml` read-only, set `db.path: /data/threat-bot.db`, and mount writable persistent storage at `/data` owned by the runtime user. Container `localhost` refers to the container itself: configure an Ollama endpoint reachable from its network. Inject credentials at runtime and expose port 8086 only to the monitoring network. A local image smoke test does not qualify hosted provider integration or production rollout.

## Upgrade and recovery

Read the exact version's release notes, back up state, validate the new configuration, and test the new binary against a restored copy before switching the live writer. Schema initialization can happen when opening a database; do not assume an older binary can read a database touched by a newer one. Rollback may require restoring the matching backup and then reconciling remote publication that occurred afterward.

Terminal batch output loss retains the original paid-job reference in a
`review:terminal_output_unavailable:` hold without a schema migration. Use the
patched operator CLI for reconciliation: version v0.2.40 and earlier cannot
unwrap this reason-qualified reference. Those versions also have an invalid
persisted-answer bypass of the pending-work guard, so recognizing the `review:`
prefix does not universally preserve inference blocking after rollback. Test
the exact rollback binary against a restored copy containing both the hold and
an invalid cached answer; retain the paid-job references throughout recovery.

For publishing failures, retain the database/outbox and inspect the configured branch and credential permissions. Restarting allows durable publication retry. Use `bundle drift` and the previewed correction commands to reconcile artifacts; do not reset source state or rewrite IDs as a generic repair.

A completed negative merge assessment retains the source and its selected extraction as an editorial hold. It leaves the canonical draft and publication state unchanged. Identical evidence, processing policy and semantic target do not repeat model calls or warning logs, including after restart. Review the evidence and related draft before making a correction. Changed evidence or policy, or a meaningful change to the target's identity, narrative, accepted claims or status, permits reassessment; polling timestamps and publication bookkeeping alone do not.

Assessment failures retain their error, saved extraction and retry deadline. Contract-recovery retries use the configured grounding backoff and attempt limit, with a positive one-minute floor when delays are disabled; reaching the limit atomically retains the candidate as an open durable source review and completes only that source revision. A valid unsupported discovery claim with complete acquired context is completed as a source-specific negative assessment instead of rotating indefinitely. Incomplete acquired context creates an open technical review with reason `discovery_context_incomplete`; it does not establish that the claim is false. Preserve this state during recovery instead of repeatedly deleting checkpoints or replaying unchanged inputs to force another paid attempt. See [brief safeguards](brief-quality-safeguards.md) for the evidence and retry boundaries.

A restore drill should show that an existing draft and pending publication state survive restart without sending anything to the production feed. Production rollout and restore approval are separate from building or releasing the application. See [commands](commands.md), [security model](security-model.md), and [releases](releases.md).

## Rename compatibility

The executable, module, configuration environment variable, and source repository use `threat-bot`. Existing SQLite publication receipts retain their original `ti-bot-draft-publication-v1` comment marker so both this version and the previous deployed version can recover them. It is a persisted compatibility identifier, not an application setting; do not rewrite it in a database. Restores and image rollbacks still require the schema and configuration checks described above.

Durable structured-request keys also retain their established `ti-bot-json-v2` namespace. Batch recovery recognizes both the old and current job display-name prefixes. These compatibility identifiers prevent completed or uncertain paid work from being submitted again during the rename; they are not branding or configuration choices. Inspect state with `efficiency`; use its explicit recovery flags only after reviewing the retained job reference.

## Durable source reviews

Use `sources review list`, `sources review show --out NEW_PRIVATE_DIR REVIEW_ID`, and the default preview of `sources review resolve REVIEW_ID` to inspect an exhausted technical assessment. The list is paged without an age limit; a coverage alert still follows its configured news window and source-count rules. Its silence is not proof that the operator queue is empty or that an article was published. Exported candidate/source/checker material is private and is not validated evidence merely because it was retained.

Resolve only the exact assessment after human review, with the displayed SHA256, operator, reason and a new private receipt directory. Files and directory entries are synced before any database write. The database decision is append-only, and the original source assessment cannot be rewritten or deleted. A later source revision creates a different assessment and cannot erase an open one. No quarantine mirror or seven-day replay copy owns this evidence. Existing source/merge editorial holds are unchanged and are not converted automatically.

A completed negative source revision follows ordinary seen-state semantics. A changed delivered source/input/evidence revision can progress separately; unchanged input is not periodically refetched for external-only changes or retried on a release/model change. Deliberate reassessment remains an explicit operator replay, which can incur model cost. Do not replay merely to clear the coverage alert, treat invalid checker metadata as a factual rejection, or bypass accepted-grounding and normal draft review/publication gates.

For `discovery_context_incomplete`, identical acquired evidence and changes only to the discovery search query reuse the original assessment without another paid call, including after an operator closes it. Proven query reuse keeps the original observation time and open-review visibility in coverage monitoring. Ordinary completion of a different revision cannot inherit that review. New delivered observations that acquire complete context or changed source content follow normal assessment; unchanged incomplete observations remain available in the paged review list. This does not schedule another source fetch or assert a factual rejection.
