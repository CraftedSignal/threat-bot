# Durable GCS notifications

This is a source contract, not an activation record. GCS notification delivery is capture-only by default. A publication backend, URL, token, or successful feed commit alone never grants notification authority.

## Modes and ownership

`notifier.authority` accepts:

| Mode | Behavior |
| --- | --- |
| `legacy-git` | Default for Git. Existing automatic L3 dispatch and the public Site Deploy NEW workflow retain their existing behavior. Invalid with the GCS backend. |
| `capture-only` | Default for GCS. Capture immutable source candidates; seal and bind actual publications; send nothing. |
| `disabled` | Pause dispatch while retaining all notice/history rows. GCS capture remains available for audit. |
| `gcs-durable` | Drain only after explicit target identity and complete reviewed bootstrap checks pass. Never falls back to the legacy sender. |

Before a reviewed transfer, Git publishing and the existing NEW workflow remain the legacy authority. The pinned public source at `e78ae8f01ffe08b8182d2add37be5fb6607a4680` uses `.github/workflows/site.yml`, job `notify-subscribers`, with payload construction in `.github/scripts/build-dispatch-payload.py`. That NEW path requires a previous successful production deployment and verified ancestry, then selects added public Markdown paths. Missing or incomparable history skips backfill. It does not impose a severity, age, or type prefilter.

The operational transfer must stop old Git-mode producers and disable or guard that workflow's notification job before GCS gains authority. Receiver installation, baseline review, source adoption, and the authority transfer are separate operator work. This source change performs none of them.

## Immutable publication and delivery

A qualifying editorial handoff records a NEW candidate inside the source transaction. Qualified L3 events are recorded with their original revision, summary, and source in the normal and conditional KEV update transactions. Existing classification, source allowlist, cooldown, stale-KEV and listing-window rules, publication quality, and inactive-claim rules still apply. Historical update logs are never replayed to infer qualification.

Every event has a stable 64-character lowercase SHA-256 identity. Its source YAML and revision are immutable. Superseded unbound revisions remain terminal audit rows. Raw `Publish` calls carry an explicit GCS maintenance purpose: republish, amend, consolidation, and maintenance record public history without manufacturing NEW mail. Live handoffs use `PublishEditorial` or `PublishDraft`; first manual approval commits approval and its publication handoff together.

The publisher reads the final staged public Markdown, including preserved public identity, to freeze the exact dispatch JSON and full public-input ref (SHA-256 and size). NEW fields/defaults match the added-file workflow, and NEW omits `is_update`. L3 preserves the original public description and includes `is_update` and the originating update summary. First publication suppresses any covered UPDATE.

Notice candidates are part of the existing sealed publication plan and digest. After a confirmed remote commit, committed notice binding is the first completion step, before callbacks and exact outbox deletion. A local receipt or binding failure retains the unresolved attempt. Recovery binds the same event IDs, bytes, refs, and operation receipt without rerendering. A proven noncommit can restage the original logical intent in a new attempt; a committed or HTTP-attempted event is never rebound.

Before every request, the model-free gate checks approved source ownership and exact revision, current eligible public content, a fresh unauthenticated DEFAULT-origin `/_feed/publication` acknowledgment, current Web selection and its immutable source, and the exact owed Markdown ref in both current Feed and acknowledged source. Ancestry alone is insufficient. Newer identical content may qualify; superseded, withdrawn, deleted, retracted, or rejected content cannot send stale mail. Missing/corrupt proof, stale Web selection, configuration mismatch, and lagging Web deployment defer delivery. Source/Feed selection is checked again after the acknowledgment. This is point-in-time proof, not a promise against a future deliberate rollback.

## Reviewed bootstrap and retained backlog

`SeedNoticeHistory` is an explicit, transactional, write-once storage API. It records historical identities and paths, baseline source/root/sequence, complete-coverage declaration, authority, transfer epoch, reviewed manifest digest, and the exact retained-outbox classification. Seeding creates zero notice events. Replaying a seed with changed history or bootstrap data fails.

Every retained row must match its exact ID, kind, sequence, and payload SHA-256. Supported classifications are `already-public`, `owed-first-publication`, `owed-l3`, `digest`, and `unresolved`. A digest cannot create a notice. The known retained backlog of 213 rows (212 briefs and one digest) must be classified explicitly; it is neither automatically NEW nor automatically historical.

A complete, comparable pinned public baseline is required to finalize NEW. Missing initial GCS head, missing current path, a pending/approved draft, or an outbox row is insufficient. Missing/incomparable baseline records history without subscriber backfill. Historical identities and tombstones remain after source retention cleanup.

Activation rejects unresolved rows and owed rows without their exact reviewed adoption record. Explicit adoption retains original source bytes and a deterministic logical event, but does not publish or send. It never rewrites the retained outbox row. A source change, missing/extra row, changed sequence/kind/hash, incomplete baseline, or invalid qualification fails closed; installation and all captures roll back together on failure. HTTP-attempted or accepted source revisions cannot acquire replacement IDs across owners or authority epochs. Equivalent parsed source and attempted public revisions are checked as well as exact YAML hashes; a NEW identity with any attempted public notice remains held. Distinct qualified later L3 revisions remain eligible.

The operator path uses the existing CLI:

```sh
threat-bot -config private.capture.yaml drafts notifications export --out private-backlog-review.json
threat-bot -config private.capture.yaml drafts notifications digest --manifest reviewed-manifest.json
threat-bot -config private.capture.yaml drafts notifications adopt --manifest reviewed-manifest.json
```

Export opens SQLite read-only and uses one WAL snapshot under the publication lock to capture exact raw publication rows, their matching current source owners, and known history. It does not copy DB/WAL files, contact a provider/model/receiver, or infer brief eligibility. The output is a newly created mode-0600 file; it never overwrites an existing review file. Digest rows are marked as digests, and every brief remains unresolved in `ManifestTemplate`.

An operator must review and complete that template in a separate private manifest: trusted baseline source/root/sequence, complete historical identities/paths including tombstones, original evidence anchors/hashes, and exact row classifications. Owed NEW requires original first-publication handoff evidence and an identity/path absent from the trusted baseline history. Owed L3 retains original before/after source snapshots, source, summary, qualification time, cooldown/previous acceptance, publication validation, and applicable KEV catalog dates/window. The original L3 transition is rechecked through the existing classifier, allowlist, lifecycle and listing-window policy at its original time; current flags or a pruned log alone are insufficient.

The digest command is offline and does not open/create SQLite. It prints the canonical manifest digest and target authority fingerprint. The digest excludes the derived authority fingerprint and the digest field itself to avoid a cycle. Fill those values into the manifest and matching private capture-only config, retaining the reviewed epoch. The adopt command strictly decodes that file, checks exact configured target identity, reads the immutable Feed baseline under the publication lock, and atomically installs history plus owed local captures. It never restores/flushed publications, runs paid work, enables delivery, or calls the receiver.

Baseline verification walks actual public Markdown entries and requires every identity/path in the reviewed history. An `already-public` row must mechanically project to its exact actual baseline Markdown, with matching source/preserved identity and path; unrelated history, missing pages/tombstones, ambiguous aliases, or an unpublished revision remain unresolved. Historical comparison adds no new editorial quality gate. Previously public identities/paths cannot be relabeled NEW by freeform provenance. Completeness across earlier Git history remains an operator-reviewed requirement, including deleted identities absent from the imported snapshot. Missing/incomparable history is not permission to backfill. Do not relabel owed rows as already public merely to satisfy activation. Actual production classification and transfer remain separate work.

## Active configuration

`gcs-durable` requires the GCS bucket, SQLite journal and site configuration; URL/token; `notifier.receiver_contract: durable-event-v1`; nonempty `notifier.epoch`; and exact 64-character lowercase `notifier.manifest_digest` and `notifier.authority_fingerprint` values. Offline config validation checks shape and required settings. Delivery additionally checks the stored complete bootstrap and actual fingerprint.

`Publisher.NotificationFingerprint` binds the GCS publication fingerprint (backend, bucket, public key, site), receiver URL, receiver contract, reviewed manifest digest, and epoch. Configure this target tuple before capture and baseline seeding. An endpoint/origin/contract change creates a different authority; it never silently retargets queued events. A rollback pauses GCS notices and preserves their rows; it does not replay them through Git.

`pipeline.auto_publish: false` retains the model-free GCS notice verifier/drainer while disabling automatic publisher construction, digest catch-up, idle feed flushes, and automatic EPSS publication.

The serial drainer runs at startup before paid smoke work and before/after each service poll cycle, including idle, closed-admission, and processing-error cycles. It reconciles existing publication operations without paid work. Each pass handles at most ten events within thirty seconds, one event per request, under a separate same-volume OS lock shared across database handles/processes. No SQLite transaction spans HTTP. Long paid batches may delay the next pass.

The receiver contract is HTTP 200 with exactly integer fields `briefs: 1`, `queued >= 0`, and `overflow_flushed >= 0`, proving durable matching acceptance. The request has one event and at most 1 MiB. Empty/malformed acceptance and arbitrary other 2xx responses do not prove acceptance. A 503 partial result, disconnect, timeout, or uncertain local acceptance write retries the same persisted ID/body with persisted exponential backoff. HTTP 409 and 413 retain a permanent conflict and emit an actionable service warning containing event ID and HTTP status. Inspect persisted holds with `drafts notifications held [--limit N] [--after EVENT_ID]`: it opens SQLite read-only, includes previous authority epochs, returns at most 100 events and an event-ID cursor, and omits source/request bodies. A full page may require one final empty-page request. The held event also quarantines later events for the same draft; unrelated drafts continue. Neither response splits the payload nor invents another ID.

Acceptance and `drafts.last_l3_dispatch` update in one SQLite transaction. No earlier stage stamps cooldown. A retry of the same uncertain event is not suppressed by its own receipt. Later distinct L3 events inside the accepted event's cooldown are dropped, preserving the existing policy; they are not silently deferred to a future digest. Terminal accepted, skipped, and conflicted rows remain auditable.

`drafts notify-update` preview stays local. In GCS mode, `--send` fails closed; `--force` cannot bypass the durable queue, immutable identity, lifecycle, or served gate. Git keeps its established manual behavior.
