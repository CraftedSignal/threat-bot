# Feed Store Core Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the tested storage transaction foundation that replaces Git as a complete immutable feed/web snapshot authority.

**Architecture:** A public Go package owns bounded snapshot/shard wire formats, content-addressed object validation and generation-CAS publication. A real HTTP GCS adapter is tested against a deterministic local GCS protocol server; it neither initializes live credentials nor contacts production in tests. Existing production behavior stays unchanged in this foundation phase.

**Tech Stack:** Existing Go1.27.5 module; standard library plus already-pinned Google authentication dependencies only.

**Spec:** `docs/superpowers/specs/2026-12-12-storage-publication.md`

## Global Constraints

- Worktree `/Users/niels/Source/craftedsignal/.worktrees/threat-bot-storage-publish-20261212`; base62740f2e3057bcc26a522668c2cb218c4737e671.
- Own only `pkg/feedstore/**` and existing `go.mod/go.sum` only if an already-pinned direct dependency must be made explicit. Do not edit publisher/DB/config/server/infra yet.
- Keep Go1.27.5 and current dependency/security floors; no unreviewed new dependencies or broad upgrades.
- Separate `public-catalog/feed/` and `public-catalog/web/`; one exact mutable `head/current.json` each; immutable object/root paths as the spec.
- Complete snapshots;256 path-hash shards;4MiB max shard;1MiB max head/root;50MiB max artifact.
- Use generation-pinned reads, create-only immutable writes, observed-generation CAS; reconcile412/unknown outcomes before allowing a new logical attempt. Same-base/same-generation or absent-bootstrap observations remain unknown while a provider CAS may still be in flight; only exact sealed-candidate Resume against its original generation may retry safely.
- No production mutations, credentials, pushes, releases, provider calls, history rewrites or source-gate changes in this task.
- Write a failing behavioral test and capture RED before each implementation family. No implementation-mirroring or source-text tests.
- You are not alone in the workspace; preserve other agents' changes and do not spawn agents.

## Review Focus

- Head advances before complete immutable data exists: a client must continue observing old complete tree on any partial failure.
- Lost successful CAS response followed by a newer writer: reconcile operation through verified ancestry without duplicate sequence/publication.
- Same operation identity with different payload: reject rather than reuse a receipt.
- Malformed metadata, escaped/duplicate/wrong-shard path or oversized body: fail closed before publishing or returning data.
- Mutable object races during metadata/media reads: pin data to the observed generation, not a second latest read.

### Task 1: Bounded wire format and transactional object store

**Files:** Create `pkg/feedstore/{types.go,validate.go,store.go,gcs.go}` and focused `*_test.go`/`testdata` files in that package. Keep each file focused; add a separate `reconcile.go` if the outcome state machine needs its own responsibility.

**Interfaces:** Produces exported immutable reference, head, root, entry, operation, change and commit-outcome types; pinned read/resolve/walk, exact-shard metadata-only Lookup, staged complete-tree Commit, read-only Reconcile and exact-fenced-candidate Resume APIs for both namespaces. At the start, write a concise `pkg/feedstore/FORMAT.md` defining exact JSON fields, artifact-kind whitelist, canonical bytes/hashing, API signatures and hand-checked fixture; send root that path before implementing consumers. The controller freezes that API for later publisher, reader and renderer tasks.

- [x] **Step 1:** Write malformed-format and complete-tree tests with literal fixtures: valid known hash; bad hash/size/schema/kind; duplicate JSON/path; escaped/absolute/backslash/NUL path; wrong path-hash shard; metadata/artifact bounds. Run focused tests and retain expected failing output.
- [x] **Step 2:** Implement strict bounded types/encoding/decoding, path/reference validation and shard selection. No Google API work yet. Run focused tests.
- [x] **Step 3:** Write real transaction tests using a deterministic local HTTP GCS endpoint, including missing head bootstrap, generation-pinned reads, immutable idempotent write verification and actual staged Put/Delete over a complete historical tree. Capture expected RED.
- [x] **Step 4:** Implement the HTTP transport and snapshot transaction with injected test endpoint/token provider; production defaults fixed Google endpoints/ADC and no redirects. Existing objects are verified by exact bytes/hash/size, never assumed solely from412. Keep full prior mappings on change/delete and upload/verify every referenced metadata object before observed-generation head CAS. Run tests.
- [x] **Step 5:** Write failure tests for partial writes, checksum mismatch, CAS conflict, lost CAS response, a held provider-side CAS that may still commit after client error, remote-success/local-ack retry, newer writer before reconciliation, repeated identical op and conflicting payload, bounded unknown ancestry. Same-base/same-generation and missing-bootstrap head must remain unknown until exact-candidate Resume or generation-fencing proof; test both bootstrap and existing-head cases. Assert final reachable complete snapshots/sequence, no duplicate commit, safe conflict/unknown outcomes and metadata Lookup touching one shard with no artifact download. Capture RED, then implement reconciliation with an explicit bounded state machine.
- [x] **Step 6:** Run `GOTOOLCHAIN=go1.27.5 go test -race -count=1 ./pkg/feedstore`, `go vet ./pkg/feedstore`, and the repository suite once with controlled parallelism `go test -race -p2 -parallel2 ./...`; report every baseline/new failure without relaxing tests. Run `git diff --check` and module verification if module files changed. Self-review all write/read/auth/size/error paths.
- [x] **Step 7:** Commit only the owned package/module changes. Write full report with RED/GREEN commands/log paths, exported API, exact commit and concerns to the task report path. Return short status; root performs independent task review before publisher integration.
