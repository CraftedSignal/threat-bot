# Configuration

Start from [config.example.yaml](../config.example.yaml). The CLI selects the file in this order: `-config PATH`, then `THREAT_BOT_CONFIG`, then `config.yaml`. Put global flags before the command. YAML keys are strict: unknown keys and duplicate fields are errors; environment substitution is not a general template feature.

```sh
./threat-bot -config config.yaml config validate
./threat-bot -config config.yaml config validate --command drafts
```

Validation is offline: it checks configuration and applicable credential presence, without creating a database or contacting services. It cannot prove API permissions, model availability, directory writability, or source health. Supported validation scopes are `run`, `check-llm`, `drafts`, `sources`, `publish`, `bundle`, `digests`, and `efficiency`.

## Core settings

| Setting | Meaning |
| --- | --- |
| `db.path` | Writable SQLite path; sample `./data/threat-bot.db`. Relative paths are relative to the process working directory. |
| `llm.provider` | Explicit `ollama` or `vertexai`. |
| `llm.endpoint`, `llm.model` | Ollama endpoint and installed model; sample `http://localhost:11434`, `qwen3:8b`. |
| `llm.project`, `llm.location`, `llm.model` | Vertex project, region, and model. |
| `llm.fast_model` | Optional separate model for cheaper quality screening; otherwise uses the primary model. |
| `llm.repair_model` | Optional targeted grounding repair model; otherwise uses the primary model. Readiness checks include a distinct repair model. |
| `llm.grounding_review_model` | Optional distinct model for one independent full check of a completed disputed grounding result. Readiness checks include it. Its successful responses are cached; unresolved primary requests retain their original ownership. |
| `pipeline.auto_publish` | False in the example. Enabling it permits remote writes for qualifying drafts. |
| `pipeline.quality_threshold` | Quality score threshold on the 1–5 scoring scale; sample 3.5. Zero is accepted; it is not a percentage. |
| `pipeline.initial_lookback` | Initial source lookback, sample `24h`. |
| `pipeline.max_grounding_attempts` | Maximum repair/grounding attempts; zero selects the default of 5. |
| `pipeline.retry_backoff` | Delay between failed processing-candidate retries; zero selects the default of `15m`. |
| `pipeline.source_confidence` | Optional per-source confidence multipliers. |
| `pipeline.source_signal_thresholds` | Optional per-source deterministic evidence floor before model scoring. |
| `pipeline.adaptive_polling` | Optional per-source maximum interval for quiet-source backoff. |
| `pipeline.roundup_consolidation`, `pipeline.campaign_consolidation` | Optional grouping behavior; evaluate identity and coverage effects before enabling. |
| `watchlist.vendors`, `watchlist.products`, `watchlist.keywords` | Optional prioritization context. |

The example enables only `sources.cisa_kev`. Other source entries are opt-in. Most use `enabled` and `poll_interval`; social discovery, bridges, and authenticated APIs have extra settings. The complete accepted key list is defined in [internal/config/config.go](../internal/config/config.go), and source wiring in [cmd/threat-bot/scrapers.go](../cmd/threat-bot/scrapers.go). Keys are not always the same as the runtime source ID shown in logs; use the runtime ID for replay and reseed.

## Publishing and optional services

`publish.repo_slug` uses `owner/repository`; `publish.site_url` sets the installation's public website origin. `publish.feed_public_key` must contain 64 hexadecimal characters (32 bytes). It is a **public compatibility value**, not a confidentiality key. Defaults for a configured publisher are branch `main`, author name `threat-bot`, and author email `threat-bot@users.noreply.github.com`; override them for your installation. See [examples/config.github.yaml](../examples/config.github.yaml) and [feed protocol](feed-protocol.md).

`publish.cache_dir` optionally enables the service's raw Git blob cache in a dedicated writable directory. It retains at most 384 MiB to keep the current feed working set between passes; provide a dedicated volume of at least 512 MiB. It verifies blob SHA and size and keeps current Git metadata and publication conflict checks authoritative. Empty disables it; cache filesystem failures fall back to remote reads. Keep this directory separate from SQLite state.

`publish.object_bucket` optionally moves encrypted bundles, monthly segments and digests, plus public STIX payloads, into private GCS storage. `publish.object_prefix` defaults to `objects/sha256`. Application Default Credentials need object creation and read permissions; overwrites and deletion are unnecessary unless `publish.object_retention` is set. Each payload is uploaded under its SHA-256 with a generation-zero precondition and read back for integrity verification before the atomic Git release can reference it. Git contains a small versioned `craftedsignal.feed-object` reference; manifest checksums still cover the target bytes. The small public STIX index stays inline; its rolling, monthly and immutable release payloads are references resolved by the site builder. Readers need GCS read permission and must verify the reference size and checksum before decoding. Public release builders should materialize the encrypted JSON files for consumers without GCS credentials. Existing inline files remain readable, and an empty bucket setting preserves inline writes.

`publish.object_retention` (a Go duration such as `168h`) enables pruning of superseded objects and is off by default; unset or `0` leaves the bucket untouched. Every publication uploads new immutable objects and moves the Git references, so the old ones accumulate. It requires `publish.object_bucket`, the Git backend (not `gcs`) and at least `24h`.

Only the long-running service prunes. Command-line commands (`drafts ...`, `bundle` and the like) never do, even with the setting present. After a successful Git publication, at most once per 10 minutes and bounded to 2 minutes and 200 deletions, the service reads the published branch head, collects every reference to `publish.object_prefix` from the `.json` files in its tree, lists the prefix, and may delete only objects named `<prefix>/<sha256>.json`.

What is guaranteed:

- An object is never deleted while a pointer in the branch head references it at the time of the pass.
- An object is deleted only when it was created at least the retention ago, was first seen unreferenced at least the retention ago, and has not been seen referenced since. The first-seen times live in `<db.path>.feed-object-prune-v1.json`. They restart when that file is lost, and after 24 hours without a completed pass, because an object could have been referenced and unreferenced again unseen.
- The pass deletes the exact listed generation. It does nothing when the tree, a pointer, the listing or the state cannot be read, when no references are found, when the GitHub rate limit is low, or when the branch moved during the pass. Each skip is one `feed object pruning skipped` warning with a `reason`. A pointer in the published tree that names a missing or wrong-sized object is logged once as an error instead.
- A pass never changes a publication and never touches paid-publication admission. It runs after the publication it follows, on the goroutine that publishes, so the next publication waits while a pass runs: at most 2 minutes, at most once per 10 minutes.

The Application Default Credentials need `storage.objects.list` on the bucket and `storage.objects.delete` on the prefix, which `roles/storage.objectAdmin` provides; `objectCreator` plus `objectViewer` is not enough. A deleted object can be restored only while the bucket's soft-delete window lasts. Choose a retention longer than the slowest consumer of the feed (site builds, mirrors, lagging readers).

Residual risk: a command-line publication that re-references byte-identical old content at the same moment the service prunes it. Run Git publications from the service only while pruning is on.

`github.app_id`, `github.installation_id`, and `github.private_key_path` must be configured together. A configured App takes precedence; otherwise `GITHUB_TOKEN` can supply authentication. Local draft inspection does not require a publisher or model.

New `llm.batch` submissions are opt-in and require Vertex AI plus `bucket`. Timing defaults are `poll_interval: 30s` and `max_wait: 15m`; they also apply to explicit recovery when new submissions are disabled. The service checks a durably associated job once per processing pass and yields pending work to later passes, including on transient state-read errors. It keeps the paid association through restart. `min_prompts` defaults to `5` when batching is enabled. Bucket retention and access controls are external responsibilities.

`epss.refresh_interval` defaults to `24h`, and `epss.min_score_delta` to `0.01`. `monitoring.public_feed_url` is empty/disabled by default; when configured, freshness defaults are a `45m` publication grace and `15m` check interval. `monitoring.unbriefed_cve` (on by default) logs one error per CVE that at least `min_sources` (`3`) distinct sources named as the subject of an item (title, feed metadata, or the body only for authoritative advisories) within `window` (`72h`), that no approved brief lists (a roundup counts), and that is stuck: an item naming it has been queued, saved mid-way or quarantined for at least `min_age` (`6h`), or a pending draft listing it is that old. `held_drafts` names up to three pending drafts that list it, the newest first, whatever their age. Rejected drafts and finished items are editorial decisions and never count as stuck. A `sources replay` removes the item's quarantine record: the item counts as queued until it is finished or held again, and then by what happened to it. The first successful check stores an activation time in `digest_state` (`unbriefed-cve:activated`) and never reports a CVE whose evidence is older, so enabling the check does not report the backlog. Before it reports a CVE, the service replays the CVE's given-up items from the copies kept with their quarantine. A given-up item is one the pipeline could not make a publishable brief of: it stayed ungrounded, or the brief stayed invalid after repair. The service replays it only if another build gave it up: after a release, and also after a rollback. It does not ask the source first, also not a source that fetches by ID (NVD). The running build never replays what it gave up itself; another build replays it again. Each check replays at most 10 items. A CVE whose replays this bound cut off, and every CVE after it, is reported in a later check at the earliest. The service logs `widely reported CVE has no brief: replaying its given-up item` with the CVE, item, build and quarantine reason. A replay can incur model cost. The time of an item's first replay is stored once and never moved. The alert is held back while the earliest such time among the items that count for the CVE is less than `min_age` ago. A replay that ends without a brief and without a new give-up, because the pipeline skips the item as a duplicate, not relevant or too thin, leaves nothing stuck, so the CVE is not reported again, the same as after `sources replay`. Backlog is not replayed. A failure to replay one item does not stop the other replays or the reports. The service never replays a record that waits for a person (a merged brief or a draft rebuild held for editorial review, an item whose paid batch work an operator abandoned) or a record written by an earlier release, which does not say which build gave the item up. It also does not replay an item without a kept copy or with a copy older than seven days; a copy published less than two hours inside `pipeline.initial_lookback`, or before it, because the item must still be inside the lookback when the replay is picked up; an item of a source that is not enabled; an item with a newer unfinished revision; an item with work saved mid-way; an item whose source item does not itself name every CVE its record counts for (title, feed metadata, or the body of an authoritative advisory), because once queued it would no longer count for that CVE and the check would lose sight of it; or an item that names a CVE a pending draft lists. These stay yours. An earlier release stated that a kept copy is never replayed unasked. That now holds for `sources replay`, which needs `--kept-copy`, and for every record the service does not replay; the service replays, by itself, the copy of an item another build gave up. `sources unbriefed-cves` replays nothing and writes nothing. At most 5 CVEs are reported per check, most sources first; each repeats at most every `realert_interval` (`12h`), also across restarts. `enabled: false` disables it. When it fires: run `threat-bot sources unbriefed-cves` for the same lines without the baseline or re-alert limits; look at the drafts named in `held_drafts` with `drafts show ID` (and `drafts list` for others on the CVE); then review any actual held draft before approving or amending it. The recorded checkpoint diagnostics below are not an instruction to replay an item or clear a quality gate; `source_item_ids` also includes work with no draft. The log line above names each item the service replayed itself. Git notification defaults to `notifier.authority: legacy-git`; URL/token configure its optional L3 path, with default `6h` cooldown. GCS defaults to `capture-only` and requires an explicit reviewed `gcs-durable` transfer for delivery; see [durable notifications](durable-notifications.md). Optional `watchlist.platform_sync` requires an operator-controlled endpoint and credentials.


`checkpointed` means work is saved; it does not guarantee queued progress or a timed wait. `checkpoint_statuses` is compact JSON for checkpointed items among the at most five displayed `source_item_ids`, in that same order. Each entry has `source_id`, `recorded_state`, finite `reasons`, and an optional `retry_at`. `checkpoint_statuses_partial: true` means other checkpointed items are outside those displayed details; `item_states` retains the complete counts. The alert and `sources unbriefed-cves` use the same fields. Reading these diagnostics makes no provider or source calls and does not change saved work.

These are **recorded checkpoint dispositions**, not current policy/evidence compatibility or factual verdicts. `recorded_hold` reasons include `grounding_evidence_contract`, `discovery_claim_unsupported`, and `editorial_review`; an unknown saved grounding kind is `grounding_hold_unknown`. A grounding checker evidence-contract failure, including malformed corrected evidence, is not a proven defect in the brief. Unchanged-context evidence and claim holds can remain indefinitely; ordinary rotation can revisit them without resolving them. A recorded hold does not imply a pending draft exists. `retry_scheduled` and `retry_due` describe only the saved retry timestamp. `saved_unscheduled` does not prove a pending provider job. `recorded_unknown` gives a finite reason for unreadable, missing, oversized or mismatched saved data; it does not suppress the alert. Stored detail text, request keys and evidence digests are not included. Reviewing an existing draft, investigating a checkpoint hold and explicitly replaying an item remain separate operations with their existing safety gates.

## Secret inputs

| Input | Source |
| --- | --- |
| GitHub token | `GITHUB_TOKEN` |
| GitHub App key | File at `github.private_key_path` |
| Vertex credentials | Google Application Default Credentials outside this repository |
| Notifier token | `notifier.dispatch_token`, otherwise `NOTIFIER_DISPATCH_TOKEN` |
| Brave key | Environment named by `sources.public_web_social_search.api_key_env`; default `BRAVE_SEARCH_API_KEY` for Brave |
| abuse.ch key | Environment named by `sources.abuse_ch.api_key_env`; default `ABUSECH_AUTH_KEY` |
| Bridge URL / platform sync key | Private runtime YAML fields; never commit them |

Use `1m`, `24h`, and other Go duration strings for durations. Keep runtime YAML private, restrict filesystem permissions, and avoid shell tracing when loading secrets. See [integrations](integrations.md) for network/cost behavior and [operations](operations.md) for storage.
