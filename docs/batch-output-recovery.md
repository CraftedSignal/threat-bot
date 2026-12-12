# Recovering a reviewed terminal batch with expired output

An existing `review:terminal_output_unavailable:…` reference blocks duplicate inference. A succeeded provider job with no live, versioned or soft-deleted output cannot be recovered by reattaching it. Do not delete the reference, use `efficiency --abandon` to authorize a retry, inject a cached answer, or clear a quarantine.

`batch-recovery` supports one explicitly approved replacement intent per exact request key, with a maximum of three keys per plan. It is an operator procedure, never an automatic retry. The caller needs the existing database access and normal Vertex/GCS batch permissions. Approval identity is explicitly supplied by the approving operator; ambient cloud identity does not assert human approval.

1. Capture and verify an online SQLite backup with the signed read-only utility. Inspect the retained input, original review reference, provider terminal metadata and original output prefix. Preserve an immutable evidence file covering all three GCS listing modes. Never put the database, raw model output or private source payload in a public pull request.
2. Make a private selection JSON array containing `source_id`, exact retained `revision`, original `request_key`, `expected_reference`, and `job` fields (`name`, `model`, `state`, `output_uri`, `checked_at`). No wildcard, all-items selector or automatic source refetch is supported. Provider names use their canonical project number, while configuration may use the project ID.
3. Generate and check the plan with a configuration pointing at the verified backup. These commands open SQLite `mode=ro` with `query_only`, do not migrate it, and do not initialize cloud credentials or call models:

   ```sh
   umask 077
   threat-bot -config recovery-config.yaml batch-recovery prepare \
     --selection recovery-selection.json --evidence lost-output-evidence.json > recovery-plan.json
   shasum -a 256 recovery-plan.json
   threat-bot -config recovery-config.yaml batch-recovery check \
     --plan recovery-plan.json --expect-sha256 "$REVIEWED_PLAN_SHA256" \
     --evidence lost-output-evidence.json
   ```

   Preparation reconstructs the normal extraction request from the retained bytes. The plan binds payload/revision and the delivery-clock-independent evidence key, prompt/model/cache-policy request key, schema, exact review reference, original provider job/output and evidence hash. Changed keys cannot silently become new paid work. Existing accepted cache, checkpoint, source/CVE draft/index, publication intent, outbox, replay, handled revision or handled evidence refuses the plan. Historical quarantine evidence is preserved.
4. Independently review the concrete plan, exact hash, current-input proof, backup and immutable loss evidence. Obtain explicit approval of these exact items and the one-attempt limit. Plans and their provider evidence expire within 24 hours; stale evidence must be investigated again. Approval of a design or a binary does not approve any concrete recovery execution.
5. On the writer, use the reviewed released executable, unchanged runtime configuration and the exact private plan/evidence files. Keep only the existing writer active. First run `check` against the current database, then execute only the separately approved plan:

   ```sh
   threat-bot -config /app/config/config.yaml batch-recovery execute --apply \
     --plan recovery-plan.json --expect-sha256 "$REVIEWED_PLAN_SHA256" \
     --evidence lost-output-evidence.json \
     --operator "$APPROVING_OPERATOR" --approval "$APPROVAL_REFERENCE"
   ```

Execution queries the original job through the configured project ID and requires its exact canonical resource, succeeded state, model and output directory. It verifies authenticated, complete empty GCS listings for live, all versions and soft-deleted objects. Unavailable, malformed, oversized, redirected or paginated proof refuses submission. A recoverable object must be recovered instead.

One immediate SQLite transaction rechecks the retained payload, exact evidence key (including completion under another revision), and all duplicate-outcome guards, then appends the exact plan/approval/original references and reserves the replacement creation identity **before the paid POST**. The audit is append-only, unique by request key and never age-pruned. A repeated execute returns `already_attempted`, even after normal completion consumes the live association. It cannot authorize another replacement.

A confirmed rejected POST or cancellation before POST leaves a review tombstone. An uncertain POST outcome leaves the exact `creating:` reference; normal display-name recovery may attach the already-created job but never submits another. Preserve these holds if recovery fails. This command does not collect, forge or cache results. The normal service must decode and validate the replacement before caching it and must still satisfy grounding, deduplication, checkpoint and publication gates. An unusable typed replacement is held for review rather than buying an additional online fallback under this one-attempt approval.

Verify the audit, exact remote association, typed cache/checkpoint and final processing outcome before declaring recovery complete. A failed grounding verdict remains a quality hold. A new review or a missing original output is not permission to override a gate or replay an unknown request.
