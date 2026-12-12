# Storage producer Task 1 — fix round 1

Status: DONE_WITH_CONCERNS. Findings 1–3 are fixed and final verification passed; finding 4 remains the controller-approved mandatory Task 2/cutover gate. Review input: `task-1-review.md`, Important findings 1–3. Round BASE: `6eab39e777eab1a926fed29f59a6f69de0bb04a6`; source ancestry BASE remains `ca8d76f743d9bf3fe466b5aad9701f41d7c72b11`. No core/reader cleanup merge or cherry-pick was performed. Production GCS remains disabled.

Source commit: `0e0e737` (`fix(publisher): close GCS projection and startup auth gaps`). Report bookkeeping is a separate commit. No subagents, paid calls, live credentials, cloud mutations, pushes, releases or deployments were used. Tests use synthetic token/key material and local HTTP providers.

## Findings and changes

1. `enrich_vendor_product.go` now returns required Markdown and nested STIX errors to the outer transaction for GCS. A late STIX alias failure therefore aborts even after immutable artifacts and index have been staged. No head change or successful enrichment completion is exposed. Callback-only preparation is audited aborted without acknowledgment and explicit maintenance can retry. Git retains its existing warning/commit compatibility policy; a real local Git API regression tests both failure phases.
2. `Config.ValidateFor` skips obsolete GitHub App publication validation when backend is GCS. Other GCS requirements continue to validate; default/Git retains strict App validation. Regressions cover missing App settings, App-ID-only, installation-ID-only and complete obsolete settings, including actual `validateCommandConfig` preflight and the real offline CLI subprocess, rather than calling only publisher construction. Offline preflight creates no database.
3. Service startup now selects separate source and publisher token closures through `serviceGitHubTokenFns`. GCS publication retains its credential-independent closure. Optional source auth prefers a supplied static token without opening obsolete App files, otherwise can initialize a usable App. Configured incomplete, unreadable or invalid App credentials and token-refresh failure produce a generic warning and anonymous polling, without blocking GCS publication. No configured auth is ordinary anonymous mode. Default/Git keeps its previous shared strict App/static selection.

Controller ruling applied: “static token takes precedence for optional source auth without reading obsolete App files; otherwise complete usable App may supply pollers. Incomplete/unreadable optional App must not block GCS publication, but emit a clear secret-free warning when configured auth cannot initialize rather than silently dropping it. No token/configuredApp is normal anonymous mode. Keep Git publication validation unchanged.”

Owned changed files:

- `internal/publisher/enrich_vendor_product.go`, new `enrich_storage_test.go`.
- `internal/config/validation.go`, `publication_backend_test.go`.
- `cmd/threat-bot/publication_settings.go`, `service.go`, `config_cli_test.go`, new `service_auth_test.go`.

No journal, transaction/recovery, reader/core, Dockerfile, infrastructure, notification-delivery or physical-part source was changed in this round.

## Observed RED → GREEN evidence

All Go commands used `GOWORK=off GOTOOLCHAIN=go1.27.5` in the isolated checkout. Logs are retained locally under `.superpowers/sdd/2026-12-12-storage-producer/logs/`. Every RED below is an observed behavioral failure, with compiling tests.

- `go test ./internal/publisher -run TestGCSVendorsEnrichmentAbortsRequiredProjectionFailure -count=1` → `fix1-enrichment-red.log`: both Markdown object-upload failure and late STIX alias failure reported successful enrichment, changed head/generation and logged `enrich complete`; retry exposed an extra commit. The late failure occurs only after immutable STIX uploads and index staging. The seed models a missing Markdown projection so the test reaches the intended HTTP upload boundary rather than a separate append-only editorial validation error. Earlier fixture diagnostics are retained in `fix1-markdown-fixture.log` but are not claimed as the final targeted RED.
- `go test ./internal/config ./cmd/threat-bot -run 'TestGCSValidationIgnores|TestGCSRealCLIConfig' -count=1` → `fix1-config-red.log`: App-ID-only and installation-ID-only GCS config failed ValidateFor, actual run/bundle/draft/digest command preflight and real CLI config validation. The subprocess exited status 2 with the complete-App requirement.
- Service auth selection was first extracted without changing behavior; existing publisher-wiring tests passed (`fix1-service-seam-refactor.log`). Then `go test ./cmd/threat-bot -run 'TestGCSServiceSourceAuthentication|TestGitServiceKeepsStrict' -count=1` → `fix1-service-auth-red.log`: actual service-selected closure dropped static and usable App auth, registered GHSA poller sent anonymous requests, App exchange never happened, and configured unusable App settings emitted no warning. Anonymous mode and strict Git validation were controls.
- Matching GREEN runs: `fix1-enrichment-config-green.log`, `fix1-service-auth-green.log` and `fix1-regressions-green.log`. The final combined targeted command was `go test ./internal/publisher ./internal/config ./cmd/threat-bot -run 'TestGCSVendorsEnrichment|TestGitVendorEnrichment|TestGCSValidationIgnores|TestGCSRealCLIConfig|TestGCSServiceSourceAuthentication|TestGitServiceKeepsStrict' -count=1`: publisher/config/command all PASS.

Enrichment tests use real local HTTP feedstore and real SQLite journal, compare head and generation after failure, verify absence of completion logging and unresolved attempts after a proven aborted preparation, and retry the same maintenance to obtain exactly one later commit with the inferred product retained. Legacy Git tests use the actual local fake Git API and assert its prior warning/commit policy is preserved.

Service-auth tests use the actual startup-selected closures and `registerScrapers`/`Runner.PollAll` with real SQLite and local GHSA/App HTTP. They exercise static-over-obsolete-App, usable synthetic App, incomplete App, unreadable App, invalid key, token-refresh failure and normal anonymous modes. They assert the authentication received by the registered source, cached App exchange count, secret-free warnings and that the GCS publisher attempts no Git HTTP. The publisher's storage flush is intentionally stopped by an explicitly missing ADC fixture before any external request; this test does not claim successful live GCS publication. Existing local HTTP producer tests continue to cover successful GCS commits without Git HTTP.

## Final verification

- `go test -race -p 2 -parallel 2 ./internal/publisher ./internal/storage ./internal/config ./cmd/threat-bot` → `fix1-focused-race.log`: PASS, publisher 34.713s, storage cached, config 1.224s, command 13.674s.
- `go vet ./internal/publisher ./internal/storage ./internal/config ./cmd/threat-bot` → `fix1-vet.log`: PASS, empty output.
- `/Users/niels/Source/go/bin/golangci-lint run --config .github/.golangci.yml ./internal/publisher/... ./internal/storage/... ./internal/config/... ./cmd/threat-bot/...` → `fix1-focused-lint.log`: PASS, `0 issues.`
- `go test -race -p 2 -parallel 2 ./...` → `fix1-full-race.log`: PASS, exit 0; all 26 listed packages completed (including cached packages and two without tests). No baseline failures observed. One full run for this fix wave is justified by changed service startup/auth selection and reachable maintenance transaction behavior.
- `git diff --check` and `git diff --cached --check`: PASS at final source and before source commit.

## Self-review and remaining gates

Self-reviewed outer/nested transaction error propagation, absent completion/CAS on required projection failure, unchanged Git compatibility, actual config-preflight call paths, source/publisher closure routing, optional static precedence, generic warnings without raw provider errors/key paths/tokens, and strict Git validation. Findings 1–3 are implemented and covered; independent narrow re-review is required before Task 1 acceptance.

Finding 4 is explicitly **not fixed or waived**: operation-wide staged body retention remains a mandatory Task 2/cutover gate. Physical splitting alone does not bound total retained bytes. Before production GCS enablement, replace operation-wide byte clones with bounded disk-backed storage/cache or staged-reference resolution and demonstrate bounded peak memory under production-shaped many-part refresh/migration and STIX alias workloads while preserving exact sealed references/recovery. The disabled Task 1 foundation cannot be treated as production-ready on the basis of sizing alone.

Other existing required gates remain: physical parts, EPSS/public-projection parity, notification delivery, reader/release selection validation, migration inventory/materialization and cutover/rollback verification. No production config changed.
