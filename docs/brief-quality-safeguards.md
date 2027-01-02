# Brief safeguards and efficiency

The mandatory offline gate combines the original twelve-sentence extraction
replay with twelve fictional publication-contract cases. The latter exercise
manual publication, public rendering/backfill, durable outbox/restart, updates,
and repair omissions. They cover missing operational guidance, marketplace
product labels, blocking QA, missing provenance and detection coverage, and
revision history. Missing required inputs fail CI.

The [fixture notice](../internal/eval/testdata/brief_quality/NOTICE) and
[provenance manifest](../internal/eval/testdata/provenance.json) identify the
original synthetic inputs. Captured production drafts and third-party incident
records were removed during public-source preparation. The tests enforce
publication contracts; they do not measure live model accuracy, source-grounding
accuracy, or production cost savings. See [evaluation](evaluation.md) for the
separate live-experiment workflow.

## Publication and evidence

An optional `llm.grounding_review_model` gives a disputed whole-brief grounding
check one independent assessment. The correction comes first, because it costs a
fraction of a review and settles most disputes. The review is asked where the
correction settled nothing: the corrected brief is still disputed, the
correction kept a disputed claim, or there was no usable correction. In the last
two cases only the review can accept the brief; the first model is not asked
again, and the brief is held if no review model is configured any more. A
correction model that is out of reach is tried again within the attempt budget
before the review is asked. A correction changes what the check disputed and
keeps the rest of the brief. The review is also asked when the first model's answer breaks the evidence
contract, which leaves nothing to correct. It names errors that the first model
did not see, but only in the briefs it is asked about. The review receives the
identical full source, brief, schema and factual/completeness instructions. The
configured
review model's validated result determines the finding; its blockers and invalid
evidence still hold the candidate. A transport failure or pending primary job
does not authorize a competing review. Legacy deferred requests keep their
original paid sequence. Reviews stay online, cached and separately attributed
as `grounding_review`; this setting does not invalidate every held candidate's
processing policy or bypass final editorial and publication checks.

All publication routes apply the same final semantic contract to the normalized
snapshot. Summary-only bodies, empty operational guidance, marketplace product
slogans, invalid detection coverage and blocking QA findings require review.
Canonical product names remain separate from affected-version qualifiers.
The deterministic narrative and action-plan checks live in `pkg/publicfeed` so
pipeline decisions and public-feed validation use the same readiness contract.
Concrete descriptive mitigations count as guidance too, for example "disabling
the affected feature prevents exploitation". Negated or speculative statements,
inventory changes and attacker actions do not qualify through this rule.

The writer hears of an objection it can settle before the brief is finished: a
missing recommendation, or an impact section that only repeats a score, goes
into the correction that follows the first fact check, also when that check found
nothing. The request asks for what the source states and forbids inventing a
fix. There is one such correction, and the corrected brief is checked again. If
the fact check had accepted the brief before and the correction fails, the
accepted brief goes on. It also does when the correction only added text and the
second check refuses nothing but that text. It does not when the refused claim may
be one of the accepted brief in other words, when that brief says or leaves out
the same, or when the evidence has changed since: then the finding is corrected
like any other. A CVE record that does not answer is not changed evidence.

A new brief these checks still object to is stored as a pending draft with an
`editorial review: ...` note. Each processing cycle reads the held drafts of the
last week again and publishes those the current checks no longer object to,
oldest first and at most one flush batch per cycle; the note becomes
`editorial review cleared: ...`. A corrected check or a later source merge
therefore releases its drafts without a manual approval. An older draft, a draft
an operator corrected with `drafts correct-pending`, a draft that was approved
before, a draft with a source whose later revision the pipeline has not finished,
and a draft whose CVE another brief already carries (an approved one, or a
pending one that is public or about to be) stay with the operator; of two drafts
about one CVE that are only held, the older is released.

A held draft that was never public does not protect its text. When its own source
comes again, because it changed or is replayed, the draft is rejected and the
source is processed as new; a source that was downgraded or withdrawn meanwhile
ends there without a report. What another source wanted to change in the draft
is processed as new, too. The draft stays, and a changed source is kept for an
editor, when the brief is public or its publication is queued, when an operator
corrected or decided the draft, while a correction of it is under way, and when
the vulnerability was published more than seven days ago: a report would reach
subscribers as news. A revision of the record's metadata alone leaves it, too.

Each build also starts recent reports again by itself that ended without being
published: held drafts as above, items whose fact check gave up, and items whose
fact check could not be completed. Their sources have not changed, so a build
does this once per source item, the latest first and at most five every five
minutes. NVD answers by ID and is asked for the record, because it also says
whether the record still stands. Items of other sources, and those whose fact
check gave up, come from the copy the bot keeps of them for seven days. Either
starts again only if the vulnerability was published within seven days. An older
one is noted as such and never looked up again. The limit
of five counts the reports that take a request to their source or start again. A
report whose draft an operator rejected is never started again, and with
`auto_publish` off none is. `report set aside starts again` logs each, and
`reports set aside in the last seven days` counts them once a day.

These lists hold only the endings that the bot records as such. Every six hours
it therefore also asks NVD for all records with a high score of the last seven
days and compares them with the briefs. A vulnerability starts again in the same
way, whatever ended its first report, if no brief lists it, published or
waiting, if it was published more than six hours ago
(`monitoring.unbriefed_cve.min_age`), if the pipeline is not working on it and
if it is not in the lists above. A source version that is held for an editor does
not count as work, here and for the reports above. Left out are vulnerabilities
whose draft an operator rejected and the classes that are skipped on purpose. The
daily count gives their number as `missing` and names up to twenty of them in
`missing_ids`. One that is still there a day after its restart points to a way of
losing reports that nobody knows yet.

A separate bounded correction path can revisit an untouched, never-published
CVE draft of any age whose sole editorial hold is missing substantive
operational guidance. It first acquires complete current primary and scoped
advisory/vendor evidence, then runs the existing quality, extraction, assembly,
factual and publication gates. A generic confirmation sentence cannot replace
stale remediation facts. At most one new intent is admitted per processing
cycle, with two full attempts per draft and semantic evidence key across
restarts and releases. Qualified widely reported cases receive priority, with
a durable one-in-four admission fallback for older holds; this read-only
qualification does not require alert notifications to be enabled.

Several supported version ranges of one canonical product remain one evidence
owner; different or ambiguous product identities and explicitly foreign CVE
corrective links stay excluded. If optional correction ownership cannot be read,
correction stays closed and emits a paced `held_correction_unavailable` warning;
unrelated ordinary ingestion continues. Cancellation and global paid admission
still stop work normally.

Manual corrections, reviewed/updated/published drafts, other editorial holds,
source ReviewHolds, active ordinary rebuild/merge owners and unresolved
publication work remain excluded. Each intent owns its checkpoint, paid round,
lease and completed-call journal without changing original source state. An
ambiguous dispatched call or unusable evidence contract stays in technical
review; lease expiry cannot authorize another inference. A successful correction
replaces only the exact held snapshot and enters the normal publication outbox.
`drafts show ID` reports its latest state, attempt count, evidence key, retry and
safe reason class without exposing retained requests or provider responses.

A brief that names TTPs must offer a rule or a hunt lead to look for them. The
lead is written by a model and fact-checked when the brief is assembled. A lead
the check refuses is written once more, by a request that names the findings of
the check and the statements it refused, and the second lead has to pass the
same check against the same text. There is no third request. A second lead that
states again something the check refused is not checked again, so that a plain
repeat gets no second verdict. A refused statement is what the check quoted
of one thing the first lead states: its lead, its evidence, or an entry of the
data it needs. The check quotes the YAML it was shown, so a quote is read line
by line, without the list marker and the key that may stand before the words,
and the line of a label (priority, confidence, disposition) or of the technique
is left out. A label states nothing: the lead writer answers without a schema,
so a label it gives is kept only as a word of the list the brief schema names
for it. A statement is found again by its letters and digits, as whole words
inside one value of the second lead, whatever the case, punctuation and line
breaks. This guard stops the plain repeat and is no second fact check. The same
thing said in other words is for the check to judge, and so is a statement the
check refused without quoting it or quoted in another form, such as several
lines joined into one or with words of its own. A quote without letters or
digits names nothing, and `.NET` is found as `net`. The request names at most
eight findings and eight statements and says how many more there are. A brief
left without a grounded lead is held for that finding. For a draft held for
nothing else, each cycle asks again: once per build of the bot, newest first and
at most one flush batch per cycle, after the checks that precede paid work. The
source
item is gone by then, so the lead is written from the facts of the brief, as the
fact checker accepted them, and checked against the same text. A lead that
passes is stored on the draft with the note `hunt lead generated to cover
source-supported TTPs`, and the release above publishes the draft in the next
cycle. A request that got no usable answer, because paid work is deferred, the
run is stopping, the provider failed or the answer does not decode, does not
count as the attempt of its build. The draft is asked about again two hours
later at the earliest, after the drafts not asked about yet, and six such
requests in a row end the attempt. Three of them end the pass of a cycle. An
answer the provider cut off or blocked counts at once, and so does a lead the
check refused twice, a second answer without a usable lead, and a second lead
that repeats a refused statement. A second request or check that got no usable
answer does not count, and neither does a refusal whose second request has to
wait because paid work is deferred: each is one of the six requests in a row
that end the attempt. A draft the release would leave with the operator is not
asked about, and neither is a draft that was updated since it was created.

A queued first publication follows its draft: when an update that queues nothing
itself changes a pending draft before the queue accepted it, the publication is
aimed at the current content, which passes the publication gate or is held with
its reason.

Source-derived version scopes require product-specific attribution. Ambiguous
branches and dependency ranges are not copied to another product. Repair-rejected
scope cannot be reintroduced by later deterministic/CPE enrichment. Severity
records whether its basis is a source rating, an operational policy, or model
judgment; a source that omits a rating does not trigger an endless repair loop.
The writer, checker and repair receive the same literal interpretation of complete
CNA affected ranges. Grounding findings still block publication, including when a
vendor correction contradicts a raw CNA bound. Cached pipeline coverage notes are
reconciled only when their
exact old wording conflicts with a remedy the current complete record derives.
Conflicting authentication statements and CVSS prerequisites are attributed to
their respective source parts instead of being silently substituted during repair.

Complete CNA records can state several disjoint numeric semver intervals with an
explicit unaffected release at each exclusive endpoint. Multiple affected entries
are supported when every entry is safely interpreted and has a distinct canonical
bare Go package URL. Range and fix guidance retains each package identity; differing
package scopes are never flattened into one public product-wide range. Incomplete
records, unidentified packages and contradictory endpoints remain held for review.

A deduplication match consumes a report only when its target accepts every declared
subject CVE, including at the URL, title and post-extraction matching boundaries.
Partial coverage follows normal new-item processing so uncovered vulnerabilities
are not lost in a single-CVE merge. An item declares the CVEs in its title or feed
metadata. Any other CVE in its text, such as another flaw of the same vendor
advisory, is a cross-reference and matches no brief. Source revisions continue to
belong to their canonical draft's editorial review.

NVD intake and replay read CVSS 3.0, 3.1 and 4.0 assessments from every metric
source. Any valid score of at least 7.0 qualifies; lower or rejected records
retain correction-only handling. Evidence names each assessor and, when multiple
generations are present, each version. Enrichment retains its existing 3.1 then
3.0 precedence and falls back to 4.0, preserving the score and vector used by
priority. Unchanged 3.1-only evidence retains its existing bytes so this extension
does not reset those source revisions.

Where a source states a rating (NVD/GHSA advisory data, the CERT-Bund title
rating, the agreed CVSS band of an exploit tracker's primary CVE records, or the
CVSS score a report writes next to each CVE it is about, as in "CVE-2026-1234
(CVSS score: 9.3)") the pipeline sets it after every assembly and repair, so the
model cannot override it. The grounding checker judges a brief without the
labels the pipeline derives, except the CERT-Bund rating: it reads that rating
in the advisory title and reported a brief without it as omitting the source's
rating. A material omission on `severity` whose cited passage states the title's
rating is dropped when the brief carries it; such a finding is identified by its
field and cited evidence, never by the wording of its reason. Only known
news, research and social sources take a
score from their text, and only for a CVE their title or feed metadata names:
authoritative advisories, KEV entries, detection rules and sources the authority
table does not list keep their own handling. The score of a CVE the source only
cross-references is not used, and
the label stays with the model when subjects' stated scores fall in different
bands or a parenthesis cannot be read as one score (a list of scores, two
scores, or only a CVSS version such as "CVSS 4.0"). The pure denial-of-service
cap matches "crash", "hang" and "freeze" as whole words only. Affected products a primary CVE record lists are added with their ranges
before grounding, up to 25 entries; the remainder is named in a source gap.

The grounding checker's contract is enforced in code: a material omission that
demands versions its cited source passage does not state, or a release range the
brief already records as unmappable, is dropped and logged. An omission whose
quote is not in the source, also after the checker was asked once to correct it,
does not block either. The review model, if configured, then reads the brief, and
its verdict counts; what it cannot show in the source itself goes to the writer
as a hint, to be used only if the source states it. A repair that keeps
a flagged claim verbatim is quarantined without paying for the recheck.

Incoming merge claims are grounded against their own source, with deterministic
CVE/IOC/source-URL identity checks in addition to the semantic verdict. Only the
claims a merge writes are grounded; context the merge discards (summary,
platforms, tactics, techniques, a negative exploitation flag) cannot hold it.
Previously accepted claims are not grounded against an unrelated later article.
Missing or failed merge decisions retain the source rather than falling through
to a union.

`exploitation_evidence.status` follows the CISA KEV definition of exploitation:
`confirmed_active` covers attempted as well as successful exploitation of real
systems, including attempts recorded by honeypots or sensors and any KEV listing.
Scanning, lab research, predictions and a public exploit or proof of concept are
not exploitation, and an exploit-code listing (for example sploitus or Exploit-DB)
does not evidence it: a state citing only a listing is withdrawn, unless the
brief's own text states exploitation, in which case it is kept and flagged for
review. An hourly reconciliation marks approved briefs whose CVEs CISA
lists in KEV as exploited, with the catalog as evidence, and withdraws a state
whose only evidence is an exploit-code listing, unless the brief's own text states
exploitation: that brief is held for review instead. Exploitation wording is read
per clause, so negated, hedged or conditional statements and detection guidance
are not claims. Only listings from the last week send update notifications; a
catalog-backed exploitation correction whose update fails unrelated narrative
quality checks is left unchanged and reported for review. The narrow withdrawal
of a listing-only exploitation claim can still publish when the brief text does
not claim observed exploitation; schema, source-reference and rendering checks
remain in force.
Rumour promotion requires pipeline-issued provenance; model JSON cannot mint it.
Unverifiable publisher ownership or independence requires review.

Every CVE is checked in deterministic order, with CVE Program fallback when NVD
is missing. `cve_verification` records verified, unavailable, not_found, reserved
or rejected and the authority checked. Lookup absence is not proof that an ID is
invalid. Rejected/reserved identities block publication; source-listed IDs survive
propagation outages without invented CVSS/vector metadata.

Full-brief grounding also checks material source facts that change applicability
or the defender response, such as affected ranges, fixed releases, prerequisites
and impact limits. A blocking omission must quote the supplied source and match
the brief's product or CVE. Repair can restore that supported fact within the
existing bounded check/repair/recheck budget; it cannot invent an unspecified
fix or transfer another product's remediation. Minor background omissions remain
advisory. Partial merge claims and added hunt leads use a claims-only check, so
they do not acquire full-brief completeness requirements.

Assembly, grounding and repair share one remediation rule. An exclusive upper
release bound ("before X", "< X", NVD versionEndExcluding, a CVE record range
with lessThan X) makes X the product's fixed release for that range, so "upgrade
to X or later" is supported; a list of bounds gives one fixed release per
branch. Inclusive bounds ("through X", "<= X"), Git commit or
original_commit_for_fix bounds, and sources that say no fix exists establish no
fixed release. The verified CVE evidence states each fixed release derived from
an exclusive record bound; that machine-derived line is never accepted as a
quoted source fact.

Verified source-listed CVEs can carry supplementary CVE Program evidence into
grounding. The optional lookup has a three-second deadline, shares in-flight
requests, and retains at most 80 facts and 12,000 encoded bytes per record.
Product and CVE attribution stay attached to each fact, and primary fields
precede long article text. Missing, truncated or unavailable evidence remains an
explicit uncertainty; an ordinary supplemental outage preserves a verified NVD
identity. An explicit rejected/reserved primary identity requires review.

## Detection rules

Rules are written in a step of their own, after the brief, by
`llm.rules_model`. The step reads the source the brief was written from, up to
40,000 characters of it. It is skipped for a short notice about a vulnerability
that is neither reported as exploited, nor in the CISA KEV catalog, nor has a
public exploit: such a notice says which versions are affected, not what an
attack looks like in a log. Reports about attacks, sources of 6,000 characters
or more, and the detection rules of other projects get the step. It may return
no rule.

Every rule comes with events that it must match and events that it must not
match; one that lacks either kind is left out, and the others stay. Code runs the
rule against its events. A rule that is not valid Sigma, or that fails one of its
tests, goes back to the model with what went wrong, at most twice. A rule that
then still fails its tests is dropped. The tests are written by the same model,
so a pass shows that a rule does what its writer meant, not that it finds the
attack.

The fact check reads the title, description, log source and detection of a rule.
A rule it disputes is removed in code, and the rest of the brief goes on. A rule
stays when only its condition is disputed: a condition combines the selections
of the rule and states nothing about the source. Three failed requests end the
step, and the brief goes out without rules.

## Sigma predicate grouping

Generated and repaired rules preserve the conjunction between separate field
predicates. Values within one predicate remain alternatives. Repeating the same
field and modifier therefore creates separate selectors joined with `and`; it
must not merge their values into an OR list. The original condition is parsed
before helper selectors are added, preserving negation and wildcard selection
sets. Ambiguous threshold or aggregation conditions require explicit Boolean
groups through the bounded rule-repair path and fail closed until corrected.
This follows the [Sigma list/map and condition semantics](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#lists).

For example, the [pinned Splunk IsInRole source](https://github.com/splunk/security_content/blob/619baa86/detections/endpoint/powershell_execution_using_isinrole_method.yml)
requires event 4104, the role-check predicate, and one assembly-loading predicate.
Neither the role check nor an assembly-loading operation alone is equivalent.
Normal source grounding and publication checks still apply after conversion.

## Durable processing

Stable source IDs and evidence revisions are separate. Synthetic publication
clocks do not change a revision; real upstream modification dates can trigger a
refresh. RSS/Atom updated dates and NVD's modified-record feed include older
corrections, downgraded records and withdrawals. A successful poll advances the
source cursor and queues unprocessed items in the same transaction, so held work
never holds the cursor back. An NVD backlog larger than the page budget is read
oldest first in windows that fit. Such low/rejected NVD records can update
existing coverage but do not create new low-value briefs.

Validated candidates, extraction provenance and the canonical rebuild target
survive restart. An item whose brief or rules are being written keeps the
evidence its writer was given, so that waiting for a batch buys nothing twice.
Model IDs, prompts, schemas, quality configuration and policy
versions invalidate incompatible work. Built-in source confidence defaults are
not part of that policy: adding a source or retuning its default applies to new
items without discarding pending candidates. Configured confidence overrides,
signal thresholds and the quality threshold still re-evaluate pending work.
Fetched articles, vendor advisories and
social context are pinned to the source input they were fetched for once a
refresh completes: retries and editorial holds reuse that evidence instead of
re-fetching pages whose chrome, counters or availability change between polls.
A changed source input, policy or incomplete earlier refresh fetches again.
Fetch failures retain the prior candidate and budget. A timestamp-only change
reuses unchanged evidence; completed evidence consumes no extra model call.

A recent critical disclosure from an authoritative source that scores below the
quality threshold is retained for up to 72 hours. It is re-scored behind a
durable deadline that starts at the retry backoff and doubles up to 12 hours,
rather than on every intake cycle.

Grounding attempts, including provider errors, consume a persistent bounded
budget. The default is five passes with 15 minutes between failed passes. Retry
resumes the candidate and known failed verdict rather than repeating assembly.
The candidate records the findings every repair was asked to fix. A retained
finding among them has survived its repair and is quarantined when the retry
comes due, without another model call. A finding the re-check raised for the
first time gets one repair and one re-check on the retained brief, and no second
rule repair. A retained candidate keeps the earlier outcome, quarantine when the
retry comes due, if its checkpoint has no such record, if it waits for a fresh
check after an evidence correction, or if its repair left a CVE brief without an
affected product. A check interrupted by a restart runs again and can repair a
finding a second time.
Successful processing clears the live counter while retaining 90 days of history.
A revision of a source that already backs a canonical brief never replaces its
narrative automatically. A revision that keeps the title and text the brief
indexed from that source, such as an NVD status or reference update, completes
without work. Any other revision is held for editorial review with its evidence
and the canonical draft reference before any model call, unless the draft was
set aside before publication and its source starts over (see above); repeating an
unchanged editorial hold makes no model calls. A richer source from elsewhere still
rebuilds a thin brief through full assembly and grounding before updating its
canonical narrative.

A completed negative merge-claims verdict also creates an editorial hold, retaining
the selected extraction and target identity without marking the source seen or
changing the canonical draft, indexes or publication state. An unchanged hold
does not repeat model calls or warning logs after restart. Evidence, processing
policy or meaningful target identity/narrative/accepted-claim/status changes allow
reassessment. Polling timestamps, publication bookkeeping and YAML formatting do
not. Assessment failures keep their error, saved extraction and durable backoff;
the configured attempt limit moves exhausted work to review. Recovery is automatic
when those semantic inputs change. Quarantine visibility and held history commit
together. A resumed held checkpoint can repair an earlier storage failure without
repeating the assessment or consuming another attempt.

Checkpoint storage looks up the current candidate by source ID and returns its
stored input key. The pipeline owns policy and evidence compatibility: a delivery
timestamp change can rekey unchanged work while preserving its retry deadline or
editorial hold; changed evidence or policy invalidates that work.

Terminal completion commits the seen revision, evidence key and checkpoint
removal in one transaction. A cleanup failure rolls back completion so the source
remains retryable. Creating a candidate's draft also commits its dedup associations
and any publication intent in that transaction; failure leaves the candidate
available without a partial draft or queued publication. Draft completion requires
the saved input key to still match, so a stale caller cannot consume newer work
or recreate a completed result. External enqueueing follows the commit. Processing
history, grounding counters and pending model jobs are independent of checkpoint
removal.

Draft changes and publication intent commit atomically, including initial
roundups/campaigns and correlation updates. Exact-payload acknowledgements prevent
stale queue results from clearing newer work. Idle polls recover intents. A
snapshot that fails the current editorial gate moves to review without blocking
unrelated publications. Transient enqueue failures retain their durable intent.

## Model work and operations

Successful quality/extraction JSON uses persistent batch/live cache keys containing
model, schema, full prompts and cache policy. Typed validation rejects malformed,
partial or out-of-domain cached values. Grounding verdicts remain live. Cache
retention is 30 days and 50,000 rows, pruned at startup and daily. Unresolved remote
jobs and candidate checkpoints are not age-pruned.

Remote jobs are associated with exact request keys. Atomic creation claims prevent
overlapping service instances from submitting the same work. Restart recovers
existing jobs and partial results. Pending quality/extraction never falls through
to duplicate live inference. An ambiguous creation becomes explicit review after
one hour; it does not authorize resubmission. Verified reconciliation checks the
remote display name and uses compare-and-swap. Abandonment keeps a tombstone.

A terminal job with a missing or unusable output directory, missing output
objects, or no usable matching answer retains the unanswered request keys as
`review:terminal_output_unavailable:<original-job>`. Returned answers remain
available; only unanswered keys enter review. The hold survives restart and
stops automatic provider lookups for those keys. It never authorizes another
paid inference. An invalid persisted JSON artifact does not prove that the
associated job completed. Live retry of a malformed returned answer requires
completion in the current batch result and a successful durable-state check
that excludes review, abandonment, and unknown creation.

Read-only reporting:

```sh
threat-bot -config /path/config.yaml efficiency --since 168h
```

The report separates changed inputs from repeat passes and lists pending batch
references/states. Processing history begins with this version; it cannot recreate
older token accounting. Source/stage/attempt/model usage logs include provider
usage metadata, cache outcomes and stable usage-event IDs. Deduplicate batch usage
by `usage_event_id` when recovering the same output. Missing usage metadata is
explicit; a zero must not be treated as a billed-token measurement. Match billing
exports and current provider/model prices to compute actual spend.

Explicit operator recovery (after inspecting the listed reference and remote job):

```sh
threat-bot -config /path/config.yaml efficiency --keys KEY1,KEY2 --expected-ref REF --reconcile-job projects/PROJECT/locations/REGION/batchPredictionJobs/JOB
threat-bot -config /path/config.yaml efficiency --keys KEY1,KEY2 --expected-ref REF --abandon
```

Both actions reject stale references. Abandonment does not allow another inference
for unknown paid work: it gives the item up. On its next visit the item is
recorded in `pipeline_quarantine` and consumed, so it is no longer revisited.
Use it when the retained output is gone for good, for example a terminal-output
hold on a job older than the batch bucket's object retention. Only the item
whose own request was abandoned is given up; items that wait for a running job
in the same round stay deferred. A hold is logged as an error when it is created
and once per process on the first blocked visit; later visits log at info, and
abandoned work never logs as an error.
Reconciliation of a terminal-output hold can only attach
the original GET-verified job; it does not restore deleted output or establish
that the output is usable. Inspect the retained output before reconciling, or
the next recovery will record the same hold again. Editorial publication failures are retained in
`pipeline_quarantine` and pending draft review; canonical published corrections
continue through the existing `drafts amend` preview/compare-and-swap workflow.

Optional routing is configured with `llm.repair_model`; only grounding repair uses
it. The default model is unchanged. `pipeline.retry_backoff` and
`pipeline.max_grounding_attempts` control the bounded retry policy. Compare cost
per accepted grounded brief before changing model defaults; no paid benchmark or
billed-savings claim is implied by deterministic regression tests.

Each successfully completed initial grounding check emits a `grounding initial
assessment` event, with allowlisted finding kinds and fields, counts and a
bounded category list. It excludes prompts, source text, model reasons, subjects
and quotes. Source ID and the original source revision are each SHA-256 digests;
calculate the digest of a known identifier locally to correlate with other
records. The attempt ID is a validated UUID or `unknown`. A resumed saved
finding or recheck does not emit this event; a check that fails before returning
also emits none. This is one event per completed check, not a durable exactly-once
audit: retries or restarts can produce another event. Categories indicate what
the checker reported, not whether the checker was correct or whether any
particular repair was avoidable. Do not use identifiers as metric labels.
