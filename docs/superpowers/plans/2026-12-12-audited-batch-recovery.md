# Audited paid batch recovery implementation

Goal: provide a supported, bounded and idempotent replacement for reviewed terminal paid requests with lost output.

Architecture: pure plan contracts; read-only storage inspection; atomic append-only recovery audit and intent claim; existing Vertex creation/normal service result processing; explicit plan and execute CLI.

Tech stack: Go, SQLite, existing authenticated Vertex/GCS HTTP clients.

Spec: `docs/superpowers/specs/2026-12-12-audited-batch-recovery-design.md`.

Constraints: maximum three exact items; no inferred approval, arbitrary SQL mutation, output fabrication, normal hold weakening, or automatic re-inference. Do not execute against production before independent review of code and concrete plan.

Review focus: races with normal service and another executor; input/schema/model drift; an accepted outcome appearing after planning; POST outcome ambiguity; repeated execution after a successful result is consumed; original audit preservation; authentication/endpoint scope; bounded and complete provider responses.

- [x] Task 1: pure bounded plan validation and exact request identity. Add RED tests for invalid/duplicate/oversized plans, evidence/ref mismatch and prompt/schema drift; implement and run focused tests. Expected: rejected unsafe plans, stable normal request keys.
- [x] Task 2: read-only plan inspection and atomic audited reservation. Add RED tests for changed input/ref, all accepted outcome paths, concurrent/idempotent claims and append-only audit. Implement transaction and migration; run storage tests. Expected: one immutable intent per original request and no partial mutations.
- [x] Task 3: reuse Vertex submission without collection; verify terminal job and absence of live/versioned/soft-deleted outputs. Add RED tests for output reappearance, metadata mismatch, unknown POST outcomes, closed failures and repeated execution; implement and run llm tests. Expected: intent persists before POST, no answer/cache bypass and no second submission.
- [x] Task 4: CLI plan/execute, runbook, exact private three-item dry-run evidence. Test hash/config/expiry guards and default no-write behavior; run full suite, race, vet, lint; provide separate PR for independent review. Expected: complete reviewable dry run, zero live paid calls or recovery DB writes.

Each task records its observed RED/GREEN evidence in the implementation ledger. Parent reviews the full branch before merge or live recovery.

Implementation and local verification complete. Independent whole-branch review and approval of the concrete plan remain separate gates before merge or live recovery. No production recovery has been executed.
