# Commands and effects

Use `threat-bot [global flags] <command>`. Global flags are `-config PATH` and `-log debug|info|warn|error`; they must precede the command. Subcommand flags normally precede positional IDs. `help`/`-h` lists commands, and `version` reports build metadata.

An apparently read-only database command can open/create SQLite or apply schema initialization. Keep an operational backup and use a copy when investigating an unfamiliar version.

| Command | Effect |
| --- | --- |
| `config validate [--command SCOPE]` | Offline configuration validation; no DB or network. |
| `check-llm` | Real provider/model smoke request; may incur inference cost. |
| `efficiency [--since 24h]` | Reports local processing counts and durable batch references; no inference or remote lookup. |
| `run` | Polls sources, enrichment, and models; writes state; publishes when configured and enabled. |
| `drafts list [--status pending|approved|rejected]` | Lists local drafts; defaults to pending. |
| `drafts show ID` | Shows local draft and validation metadata. |
| `drafts find --slug SLUG` | Finds approved local drafts by exact public slug. |
| `drafts approve [--publish] ID` | Approves locally; `--publish` also publishes remotely. |
| `drafts approve --all-above-score N [--publish]` | Bulk approval; review the affected set first. |
| `drafts reject ID [--reason TEXT]` | Updates local rejection status. |
| `drafts import --file PATH [--apply ...]` | Imports a reviewed brief as a new pending draft; preview by default, never publishes (see Reviewed corrections). |
| `drafts correct-pending --id ID --file PATH [--apply ...]` | Previews an audited correction of one existing pending draft during offline maintenance; never approves or publishes. |
| `drafts republish [--id ID]` | Publishes approved drafts immediately; no preview default. |
| `drafts republish --since RFC3339 [--exclude-id ID]` | Publishes approved drafts in a time range. |
| `drafts notify-update --id ID --summary TEXT [--send [--force]]` | Previews the update notification an approved, published draft would send, with its published type, severity and filter fields, and when the last one went out; `--send` posts it to the configured notifier, which delivers it to every subscription whose filter matches and that opted into updates. Refuses drafts that fail the publication contract; refuses disputed or retracted claims and sends within the notification cooldown unless `--force` is given. Use it to re-send an update whose automatic dispatch was lost. |
| `digests generate [--hours N] [--publish]` | Renders local approved-brief digest, default 24 hours; optional remote publication. |
| `sources replay [--dry-run] [--kept-copy] SOURCE_ITEM_ID...` | Refetches live source items and queues replay unless dry-run; later processing can incur model cost. A source item that is quarantined, whose brief is not published by itself, or whose fact check ends as an open technical review is kept for seven days as its source delivered it. The copy is removed earlier when another revision of the item is processed, or when the item is processed again and ends otherwise, as after a replay that went through. When a polled source answers without an item that has a copy, the command says that a copy is kept, and `--kept-copy` replays it. The source may also have withdrawn or changed the item, which is why this command replays the copy only when asked. No copy is used for a source that is not enabled or could not be asked, or for one that fetches items by ID (NVD), whose answer is final. An item, fetched or kept, that was published before the lookback (`pipeline.initial_lookback`) or less than two hours inside it is not replayed: it must still be inside the lookback when the service picks the replay up. Items that ended this way before the release that began to keep them have no copy. A copy is made of the most recently queued revision of the item. If none is queued, a copy from an earlier quarantine stays as it is. The copy is of another revision than the held one when the held one was never queued (the intake queue was full) or when its source went back to an earlier revision that was still queued. A queued replay clears the item's seen state, saved checkpoint, grounding attempt count and quarantine record, and prints the reason of a quarantine it clears. A replay the service has not picked up within a day is dropped. Flags go before the IDs; an ID that starts with `-` is refused. Use `-` to read IDs from stdin. An earlier release stated that a kept copy is never replayed unasked. The unbriefed-CVE check of the service now replays, by itself, the kept copy of an item that another build gave up; it never replays a record that waits for a person, a record of an earlier release or what the running build gave up itself (see [configuration](configuration.md)). |
| `sources reseed [--days N] [--source-id ID] SOURCE` | Clears applicable seen-state and rewinds polling; default 14 days. It mutates state immediately. |
| `sources unbriefed-cves` | Read-only. Lists every CVE that now meets the `monitoring.unbriefed_cve` conditions (reported by enough sources, stuck, no approved brief), one line each with the alert's fields, ignoring the activation baseline and the re-alert interval. Works when the check is disabled. Opens an existing database read-only without migration; a missing database is an error. `checkpoint_statuses` gives finite recorded dispositions for checkpointed items among the displayed IDs; `checkpoint_statuses_partial` says whether details omit other checkpointed items. These are stored-record diagnostics, not current compatibility, factual verdicts or proof of a pending provider job (see [configuration](configuration.md)). |
| `sources review list [--limit N] [--after REVIEW_ID]` | Read-only, deterministic keyset page of open technical source reviews, including records older than the news-monitor window. Default limit 25, maximum 100. JSON `next_after` is the cursor for the next page; an empty cursor ends the listing. |
| `sources review show [--out NEW_PRIVATE_DIR] REVIEW_ID` | Read-only database inspection of one exact immutable assessment. Prints finite identity/disposition metadata; optional export creates private `review.json` containing retained source, extraction, candidate and checker diagnostics. It makes no source or model calls. |
| `sources review resolve [--apply --expect-sha256 HEX --operator NAME --reason TEXT --receipt-dir NEW_PRIVATE_DIR] REVIEW_ID` | Previews by default. Apply records the human decision `source_not_actionable` for this assessment only. It syncs private original/decision receipts before opening the write path, then compares the expected payload and open disposition and atomically appends the decision audit and closes the review. It does not reject a CVE, replay input, create/approve a draft or publish. Flags precede the exact review ID. |
| `canonicalize-products --content-dir DIR [--apply]` | Previews local Markdown taxonomy changes; `--apply` writes files. |

## Reviewed corrections

`efficiency --keys KEY1,KEY2 --expected-ref REF --reconcile-job JOB` reconciles explicitly selected durable batch requests with a Vertex job after checking remote ownership. It requires Vertex provider/model/project/location and the batch bucket; it contacts Google and updates SQLite. Use the exact keys and observed reference from the report. `--abandon` replaces `--reconcile-job` to retain an unknown-work tombstone locally; it does not authorize another paid inference, and the item waiting for that work is recorded in `pipeline_quarantine` and dropped on its next visit. Invalid recovery flags fail before the database opens. Keep a backup before either recovery operation.

Preview an amendment to an approved draft:

```sh
./threat-bot -config config.yaml drafts amend --id DRAFT_ID --file revised.yaml
```

Applying requires `--apply`, the preview's `--expect-sha256` and `--expect-proposed-sha256`, `--backup-dir`, `--operator`, and `--reason`. If the revised YAML omits `lastmod`, apply stamps it with the current UTC time; the proposed hash continues to cover the reviewed input YAML. The original YAML is backed up; remote publication must succeed before the local snapshot is updated. The alternative `--set-brief-id ID --set-slug SLUG` changes identity and requires careful collision review. `--resolve-unpublished-identity-collision` is only for a draft whose original identity never published.

Correct an existing pending candidate during **offline maintenance with every other database writer quiesced**. Stop the service and other jobs/CLI writers, verify this maintenance process is the sole writer to the database/PVC, and retain an operational database backup. The command's publication lock and selected-row snapshot do not fence every producer or detect a change that is later restored to identical state. Do not use it as an online edit command.

```sh
./threat-bot -config config.yaml drafts correct-pending --id DRAFT_ID --file reviewed.yaml
./threat-bot -config config.yaml drafts correct-pending --id DRAFT_ID --file reviewed.yaml \
  --apply --expect-sha256 OLD_HASH --expect-proposed-sha256 NEW_HASH \
  --expect-snapshot-sha256 SNAPSHOT_HASH --backup-dir /private/draft-backups \
  --operator NAME --reason 'Reviewed correction'
```

Preview JSON identifies the exact selected draft, source owner, subject CVEs, both raw YAML hashes and its row snapshot hash. Apply requires those three hashes and stores the exact validated file bytes. Identity, declared subject CVE set, YAML source, lastmod, revision/history and update metadata must remain unchanged; existing SQL/YAML update metadata must already agree. Validation checks the complete single YAML document, publication consistency, every Sigma rule and the deterministic public projection. It performs no provider/model call or remote append-only check; later publication still runs its normal gates.

Active ordinary rebuild or merge checkpoints targeting the selected draft also block preview and transactional apply, including decoded YAML aliases and escaped identities. Terminal source `ReviewHold` work remains an explicit operator boundary rather than a runnable owner. Selected publication intents, selected outbox payloads/completion receipts, an unresolved feed publication attempt or a busy publication lock require separate recovery before correction. The command does not recover or remove that work. A private synced original-YAML backup precedes the transaction; the pending edit, correlation-cache invalidation and append-only correction audit commit together. Audit status is `pending`; historical approved-amend audits retain status `approved`. Approval/review fields, source ownership/index, seen state, terminal ReviewHold/checkpoints and quarantine remain unchanged. A replay requires a fresh preview and never appends a second audit for unchanged bytes. On failure after backup creation the private backup can remain as evidence.

Verify `drafts show DRAFT_ID` contains the exact reviewed payload and remains pending. When an automatic current-evidence correction intent exists, the header also reports its state, attempts, evidence key, retry deadline and safe reason class; the YAML framing and legacy no-intent output remain unchanged. Correction does not resolve a terminal hold or approve the candidate. A separately reviewed `drafts approve --publish DRAFT_ID` runs normal publication gates; verify the actual accepted payload/status as well as command output because per-item approval failures can be logged without a nonzero process exit.

`drafts import --file PATH [--source NAME] [--source-id ID]` creates a new pending draft from an operator-reviewed brief YAML (use `/dev/stdin` to read from a pipe) when the pipeline cannot produce one. It needs no publish config and never publishes. The default is a preview showing the brief identity, CVEs and file SHA256. Preview and apply both run the publication contract and editorial-consistency checks and refuse a brief ID or slug already used by a pending or approved draft, and a CVE the content index maps to a pending or approved draft. Applying adds `--apply --expect-sha256 HEX --operator NAME --reason TEXT`; it stores the draft and its duplicate-detection index rows in one transaction. Review it with `drafts show DRAFT_ID`, then publish with `drafts approve --publish DRAFT_ID`.

`drafts retire-duplicates --canonical-id ID --duplicate-id ID` previews duplicate consolidation; repeat `--duplicate-id` as needed. Applying adds `--apply --operator NAME --reason TEXT` and changes remote artifacts and local duplicate status.

## Bundle maintenance

These commands require publisher configuration and may access the remote repository even when a preview does not write.

| Subcommand after `bundle` | Effect |
| --- | --- |
| `drift` | Compares bundle/Markdown; exit 2 means drift detected. |
| `migrate` | Writes the legacy-to-segmented migration. |
| `repair-manifest` | Writes rebuilt manifest data. |
| `backfill-markdown [--slug a,b]` | Writes public Markdown, all matching historical briefs by default. |
| `publish-stix` | Writes a validated STIX projection. |
| `enrich-vendors [--slug a,b] [--dry-run]` | Uses model enrichment; writes unless dry-run. A dry-run can still incur inference cost. |
| `retire-briefs --survivor-id ID --retire ID=SLUG [--apply]` | Previews removal; `--apply` publishes it. Repeat `--retire` for multiple entries. |

`go run ./cmd/feed-identity-repair --help` describes the separate local feed-checkout repair utility. It previews by default and writes with `--apply`; it does not perform a production deployment. Treat its public-key flag as the same compatibility value described in [feed protocol](feed-protocol.md).

For evaluation CLI flags, see [evaluation](evaluation.md). For backup/retry/rollback procedures, see [operations](operations.md).

## Durable notification review

`drafts notifications held [--limit N] [--after EVENT_ID]` inspects permanent receiver holds read-only across authority epochs, without source/request bodies or delivery. `drafts notifications export --out FILE` exports a consistent private read-only backlog snapshot without provider/model/receiver calls. Briefs remain unresolved for review. `drafts notifications digest --manifest FILE` computes the canonical reviewed digest/authority offline. `drafts notifications adopt --manifest FILE` verifies the explicit GCS target, immutable public baseline, exact retained rows and original qualification, then captures local owed intents without publication or dispatch. See [durable notifications](durable-notifications.md) for the manifest evidence and separate activation requirements.

### Source review decisions

A review ID identifies one retained source assessment, not a CVE or every revision of a source. Several assessments of one source can remain open independently. `source_review_ids` on a qualifying coverage alert or `sources unbriefed-cves` line names displayed open technical reviews. Use `sources review list` for the complete paged operator queue; it has no age filter. List/show/preview require an existing migrated database and never initialize providers or migrate it.

A grounding evidence-contract failure means checker metadata was unusable; it does not prove that the candidate brief is wrong. Review the private export before deciding. If the candidate can be supported after human review, a standalone brief can use the existing `drafts import` preview and contract/duplicate gates; it remains pending for ordinary review. For an existing target draft, use its existing correction workflow. Resolving a source review does not modify that target. The original evidence and append-only decision audit remain retained after resolution, later source revisions, replay-cache cleanup, or an explicit source replay.

A completed unsupported discovery claim with complete acquired context is a negative assessment of that source candidate only. It is not a blanket CVE rejection. Incomplete acquired context creates an open technical review with reason `discovery_context_incomplete`; inspect the retained source before deciding. Identical evidence or changes only to the discovery search query reuse that assessment without reopening an operator decision or repeating paid work. Proven query reuse preserves its original monitor membership and open-review visibility. Ordinary completion applies to the exact delivered revision; a genuinely revised delivered input/evidence revision can be assessed separately. Byte-identical completed input does not receive periodic external refresh or a new assessment just because the release or model changes. An operator who deliberately wants another assessment must use the existing explicit replay workflow and its cost/retention safeguards.
