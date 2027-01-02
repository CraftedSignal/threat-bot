package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

const heldCorrectionResponseFinding = "CVE brief requires a substantive recommendation or evidence-backed action plan beyond inventory or verifying usage; include remediation or a concrete step to confirm it"
const heldCorrectionLease = 10 * time.Minute
const heldCorrectionHeartbeat = time.Minute
const heldCorrectionProbePause = 2 * time.Hour
const heldCorrectionUnavailableClass = "held_correction_unavailable"
const heldCorrectionEditorialUnresolved = "editorial_target_unresolved"

type heldCorrectionEvidenceSource struct{ SourceID, URL, Revision, RawSHA256, Text string }
type heldCorrectionEvidence struct {
	Version    int
	Subjects   []string
	Item       scraper.RawItem
	Primary    map[string]*CVEMeta
	Provenance []heldCorrectionEvidenceSource
}

// The payload already owns the immutable candidate in BeforeYAML. Persist
// only the finding here; build the complete revision input at request time.
type heldCorrectionFeedback struct{ Finding string }

type heldCorrectionPayload struct {
	Version                 int
	BeforeYAML, BeforeNotes string
	Evidence                heldCorrectionEvidence
	Feedback                *heldCorrectionFeedback `json:",omitempty"`
}
type heldEvidenceProvider func(context.Context, *storage.Draft) (*heldCorrectionEvidence, error)

// Payload versions pin behavior at admission. Existing v1 intents retain their
// exact assembly request and paid-call identities; a new release never upgrades
// an already admitted attempt or renews its evidence-bound budget.
func (payload heldCorrectionPayload) editorialFeedback() (*editorialCorrectionFeedback, error) {
	if payload.Version == 1 {
		return nil, nil
	}
	if payload.Version != 2 || payload.Feedback == nil {
		return nil, fmt.Errorf("invalid held editorial feedback")
	}
	feedback := &editorialCorrectionFeedback{Finding: payload.Feedback.Finding, PreviousCandidate: payload.BeforeYAML}
	if err := feedback.validate(); err != nil {
		return nil, err
	}
	notes, _, ok := splitDraftNotes(payload.BeforeNotes)
	if !ok {
		return nil, fmt.Errorf("invalid held editorial notes")
	}
	holds := 0
	for _, note := range notes {
		if strings.HasPrefix(note, storage.EditorialHoldNotePrefix) {
			if note != storage.EditorialHoldNotePrefix+payload.Feedback.Finding {
				return nil, fmt.Errorf("mismatched held editorial finding")
			}
			holds++
		}
	}
	if holds != 1 {
		return nil, fmt.Errorf("missing exact held editorial finding")
	}
	return feedback, nil
}

func (p *Pipeline) heldCorrectionEligible(d *storage.Draft, owners map[string]storage.DraftCandidateOwnership) (bool, error) {
	if owner := owners[d.ID]; owner.Active || owner.Review {
		return false, nil
	}
	if !p.autoPublish || p.publisher == nil || d.ReviewedAt != nil || d.Lastmod != nil || d.UpdateCount != 0 || d.LastL3Dispatch != nil {
		return false, nil
	}
	notes, _, ok := splitDraftNotes(d.ValidationNotes)
	if !ok {
		return false, nil
	}
	holds := 0
	for _, note := range notes {
		if strings.HasPrefix(note, storage.EditorialHoldNotePrefix) {
			if note != storage.EditorialHoldNotePrefix+heldCorrectionResponseFinding {
				return false, nil
			}
			holds++
		}
	}
	if holds != 1 {
		return false, nil
	}
	issues := p.editorialIssues(d.BriefYAML)
	if len(issues) != 1 || issues[0] != heldCorrectionResponseFinding {
		return false, nil
	}
	// The first complete vertical slice is a single-CVE, primary NVD product
	// brief. A whole-advisory candidate is neither its owner nor its evidence.
	subjects := briefCVEIDs(parseBriefFrontmatter(d.BriefYAML))
	if len(subjects) != 1 || d.Source != "nvd" {
		return false, nil
	}
	if stays, err := p.staysWithOperator(d); err != nil || stays {
		return false, err
	}
	var ids []string
	if json.Unmarshal([]byte(d.SourceIDs), &ids) != nil || len(ids) != 1 {
		return false, nil
	}
	for cve := range subjects {
		if ids[0] != "nvd:"+cve {
			return false, nil
		}
	}

	return true, nil
}

func (e *heldCorrectionEvidence) validate(subjects []string) error {
	if e == nil || e.Version != 1 || !slices.Equal(e.Subjects, subjects) || len(subjects) != 1 || e.Item.SourceID != "nvd:"+subjects[0] || e.Item.Source != "nvd" || strings.TrimSpace(e.Item.Content) == "" || len(e.Item.Content) > maxSourceLen-maxCNAEvidenceBytes-1024 || len(e.Item.Content) > 12000 || len(e.Provenance) == 0 {
		return fmt.Errorf("incomplete or mismatched held correction evidence")
	}
	for _, id := range subjects {
		m := e.Primary[id]
		if m == nil || !m.Exists || m.Verification.Status != "verified" || !m.CNAChecked || m.CNAUnavailable || m.CNAAffectedIncomplete {
			return fmt.Errorf("held correction primary evidence unavailable for %s", id)
		}
	}
	return nil
}
func (e *heldCorrectionEvidence) semanticDigest() string {
	// Only complete model-visible factual input participates. Raw HTTP hashes,
	// delivery clocks, verifier bookkeeping and EPSS do not renew a paid budget.
	type primary struct {
		Description string
		Facts       []cnaSourceFact
		Gap         string
	}
	facts := map[string]primary{}
	for id, m := range e.Primary {
		facts[id] = primary{m.Description, m.CNAFacts, m.CNAGap}
	}
	type source struct{ SourceID, URL, Text string }
	sources := make([]source, 0, len(e.Provenance))
	for _, s := range e.Provenance {
		sources = append(sources, source{s.SourceID, s.URL, s.Text})
	}
	slices.SortFunc(sources, func(a, b source) int { return strings.Compare(a.SourceID+"\x00"+a.URL, b.SourceID+"\x00"+b.URL) })
	raw, _ := json.Marshal([]any{"held-evidence-v1", e.Subjects, e.Item.Title, e.Item.ModelContent(), facts, sources})
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

// One normal Process admits at most one fully acquired intent and services one
// due lease. The caller passes its existing publication counter, never starts a
// second Process, and all old source rows remain owned by ordinary processing.
func (p *Pipeline) processHeldCorrections(ctx context.Context, published *int) error {
	if !p.autoPublish || p.publisher == nil || (p.heldMonitor == nil && p.heldEvidenceProvider == nil) {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := p.checkPaidAdmission(); err != nil {
		return err
	}
	owners, err := p.db.DraftCandidateOwners()
	if err != nil {
		return err
	}
	ctx, priorities := p.heldCorrectionCoverage(ctx)
	drafts, err := p.db.HeldCorrectionDrafts(time.Now(), priorities...)
	if err != nil {
		return err
	}
	for _, d := range drafts {
		eligible, err := p.heldCorrectionEligible(d, owners)
		if err != nil {
			return err
		}
		if !eligible {
			if err := p.db.PaceHeldCorrectionProbe(d.ID, time.Now().Add(heldCorrectionProbePause)); err != nil {
				return err
			}
			continue
		}
		doc := parseBriefFrontmatter(d.BriefYAML)
		briefID := publicationString(doc["id"])
		_, snapshot, err := p.db.PendingCorrectionDraft(d.ID, briefID)
		if err != nil {
			continue
		}
		// Probe pacing persists independently of releases; it buys no paid attempt.
		if err := p.db.PaceHeldCorrectionProbe(d.ID, time.Now().Add(heldCorrectionProbePause)); err != nil {
			return err
		}
		provider := p.heldEvidenceProvider
		if provider == nil {
			provider = p.resolveHeldCorrectionEvidence
		}
		evidence, err := provider(ctx, d)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			p.logger.Debug("held correction current evidence unavailable", "draft_id", d.ID, "error", err)
			break
		}
		subjects := []string{}
		for id := range briefCVEIDs(doc) {
			subjects = append(subjects, id)
		}
		slices.Sort(subjects)
		if err := evidence.validate(subjects); err != nil {
			p.logger.Debug("held correction current evidence incomplete", "draft_id", d.ID, "error", err)
			break
		}
		payload, _ := json.Marshal(heldCorrectionPayload{Version: 2, BeforeYAML: d.BriefYAML, BeforeNotes: d.ValidationNotes, Evidence: *evidence, Feedback: &heldCorrectionFeedback{Finding: heldCorrectionResponseFinding}})
		_, err = p.db.AdmitHeldCorrection(storage.HeldCorrectionProposal{DraftID: d.ID, BriefID: briefID, SnapshotSHA256: snapshot, EvidenceSHA256: evidence.semanticDigest(), SourceID: evidence.Item.SourceID, Subjects: subjects, Payload: string(payload)}, time.Now())
		if err != nil {
			p.logger.Debug("held correction admission fenced", "draft_id", d.ID, "error", err)
		}
		break
	}
	claim, err := p.db.ClaimHeldCorrection(time.Now(), heldCorrectionLease)
	if err != nil || claim == nil {
		return err
	}
	owner := &heldCandidateOwner{parent: p, claim: claim, published: published, retryAt: claim.RetryAt}
	if err := p.db.CheckHeldCorrectionCurrent(claim); err != nil {
		return p.db.YieldHeldCorrection(claim, "superseded", time.Time{}, err.Error(), time.Now())
	}
	var payload heldCorrectionPayload
	if json.Unmarshal([]byte(claim.Payload), &payload) != nil || (payload.Version != 1 && payload.Version != 2) || payload.Evidence.semanticDigest() != claim.EvidenceSHA256 || payload.Evidence.validate(claim.Subjects) != nil {
		return owner.terminal("malformed frozen correction evidence", false)
	}
	if _, err := payload.editorialFeedback(); err != nil {
		return owner.terminal("malformed frozen editorial feedback", false)
	}
	owner.payload = payload
	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		timer := time.NewTicker(heldCorrectionHeartbeat)
		defer timer.Stop()
		for {
			select {
			case <-stop:
				return
			case <-workCtx.Done():
				return
			case <-timer.C:
				if err := p.db.RenewHeldCorrection(claim, time.Now(), heldCorrectionLease); err != nil {
					cancel()
					return
				}
			}
		}
	}()
	defer func() { close(stop); <-done }()
	q := p.heldCandidatePipeline(owner)
	var structured *llm.StructuredBatch
	if p.hasPrefetcher() {
		workCtx, structured = llm.WithStructuredBatch(workCtx)
	}
	err = q.runHeldCandidate(workCtx, owner)
	for wave := 0; wave < maxStructuredBatchWaves && !owner.finished; wave++ {
		var pending *llm.PendingBatchError
		if structured == nil || !errors.As(err, &pending) {
			break
		}
		flushCtx := llm.WithDispatchAuthorization(workCtx, func(context.Context) error {
			if err := p.db.CheckHeldCorrectionCurrent(claim); err != nil {
				return err
			}
			if claim.DispatchOwner != claim.Owner {
				return storage.ErrHeldCorrectionAmbiguous
			}
			return nil
		})
		if !structured.Flush(flushCtx, func(req llm.Request) bool {
			return req.Metadata.SourceID == claim.SourceID && req.Metadata.AttemptID == fmt.Sprintf("held:%s:%d", claim.ID, claim.Attempts) && strings.HasPrefix(req.Scope, fmt.Sprintf("held-correction:%s:%d/", claim.ID, claim.Attempts))
		}) {
			break
		}
		err = q.runHeldCandidate(workCtx, owner)
	}

	if owner.finished {
		return err
	}
	if err != nil {
		if errors.Is(err, storage.ErrDraftChanged) {
			return p.db.YieldHeldCorrection(claim, "superseded", time.Time{}, err.Error(), time.Now())
		}
		if _, owned := llm.BatchReviewWork(err); owned {
			return owner.terminal(err.Error(), false)
		}
		if errors.Is(err, storage.ErrHeldCorrectionLease) {
			return nil
		}
		if ctx.Err() != nil { // Keep checkpoint and dispatch exactly; a later lease may only recover it.
			_ = p.db.YieldHeldCorrection(claim, "waiting", time.Now(), "canceled; retained exact dispatch", time.Now())
			return ctx.Err()
		}
		var pending *llm.PendingBatchError
		if errors.As(err, &pending) || errors.Is(err, paidadmission.ErrDeferred) {
			return p.db.YieldHeldCorrection(claim, "waiting", time.Now(), "retained pending paid work", time.Now())
		}
		if claim.DispatchKey != "" {
			return owner.terminal("ambiguous or unusable dispatched request: "+err.Error(), false)
		}
		var held durableGroundingHoldError
		if errors.As(err, &held) {
			return owner.terminal(err.Error(), false)
		}
		return p.db.FailHeldCorrection(claim, err.Error(), time.Now(), p.retryBackoff)
	}
	return p.db.YieldHeldCorrection(claim, "waiting", correctionRetryAt(owner.retryAt), "checkpoint retained", time.Now())
}

func (p *Pipeline) runHeldCandidate(ctx context.Context, o *heldCandidateOwner) error {
	state := processingCandidate{owner: o, Item: o.payload.Evidence.Item, AttemptID: fmt.Sprintf("held:%s:%d", o.claim.ID, o.claim.Attempts), PreCVEs: o.claim.Subjects, Confidence: o.parent.getSourceConfidence(o.payload.Evidence.Item.Source)}
	key := p.processingInputKey(state.Item)
	if o.claim.Checkpoint != "" {
		if err := yaml.Unmarshal([]byte(o.claim.Checkpoint), &state); err != nil {
			return o.terminal("malformed correction checkpoint", false)
		}
		state.owner = o
		if o.claim.InputKey != key || !p.currentCandidateEvidence(state) {
			return o.terminal("frozen correction policy or evidence changed", false)
		}
	}
	ctx = llm.WithBatchScope(llm.WithCallMetadata(ctx, llm.CallMetadata{SourceID: state.Item.SourceID, AttemptID: state.AttemptID}), fmt.Sprintf("held-correction:%s:%d", o.claim.ID, o.claim.Attempts))
	if state.Stage == "" {
		state.Stage = "quality"
		if err := p.saveCandidate(key, state, time.Time{}); err != nil {
			return err
		}
	}
	if state.Stage == "quality" {
		score, passed, err := p.quality.Evaluate(llm.WithCallMetadata(ctx, llm.CallMetadata{Stage: "quality"}), state.Item)
		if err != nil {
			return err
		}
		if !passed {
			return o.terminal("refreshed source did not pass quality", true)
		}
		score = adjustedQualityScore(score, state.Confidence)
		if score < p.quality.threshold {
			return o.terminal("refreshed source confidence did not pass quality", true)
		}
		state.Score = score
		state.Stage = "extraction"
		if err := p.saveCandidate(key, state, time.Time{}); err != nil {
			return err
		}
	}
	if state.Stage == "extraction" {
		extraction, err := p.extractor.Extract(llm.WithCallMetadata(ctx, llm.CallMetadata{Stage: "extraction"}), state.Item)
		if err != nil {
			return err
		}
		if extraction == nil || !slices.Equal(normalizedCorrectionCVEs(extraction.CVEs), o.claim.Subjects) {
			return o.terminal("refreshed extraction changed held subject scope", true)
		}
		state.Extraction = extraction
		applyVendorProductFallback(ctx, p.llmClient, p.logger, state.Item, state.Extraction)
		state.Stage = "assembly"
		if err := p.saveCandidate(key, state, time.Time{}); err != nil {
			return err
		}
	}
	if state.Stage == "assembly" {
		feedback, err := o.payload.editorialFeedback()
		if err != nil {
			return o.terminal("malformed frozen editorial feedback", false)
		}
		if err := p.writeBrief(ctx, &state, feedback); err != nil {
			return err
		}
		state.Stage = "grounding"
		if err := p.saveCandidate(key, state, time.Time{}); err != nil {
			return err
		}
	}
	if state.Stage != "grounding" {
		return o.terminal("unrecognized correction candidate stage", false)
	}
	// Fresh v2 attempts must fix their precise editorial target before buying
	// independent grounding. v1 checkpoints and paid identities retain their
	// original path, including the original later publication gate.
	if o.payload.Version == 2 && slices.Contains(p.editorialIssues(state.BriefYAML), o.payload.Feedback.Finding) {
		if err := o.event("editorial", heldCorrectionEditorialUnresolved); err != nil {
			return err
		}
		return o.terminal(heldCorrectionEditorialUnresolved+": "+o.payload.Feedback.Finding, true)
	}
	return p.processCandidate(ctx, key, state)
}
func normalizedCorrectionCVEs(ids []string) []string {
	out := append([]string(nil), ids...)
	for i := range out {
		out[i] = normalizeCVEID(out[i])
	}
	slices.Sort(out)
	return slices.Compact(out)
}

type heldCandidateOwner struct {
	parent    *Pipeline
	claim     *storage.HeldCorrection
	payload   heldCorrectionPayload
	published *int
	retryAt   time.Time
	finished  bool
}

func (o *heldCandidateOwner) checkpoint() (*storage.ProcessingCheckpoint, error) {
	if err := o.parent.db.CheckHeldCorrectionLease(o.claim, time.Now()); err != nil {
		return nil, err
	}
	if o.claim.Checkpoint == "" {
		return nil, nil
	}
	return &storage.ProcessingCheckpoint{SourceID: o.claim.SourceID, InputKey: o.claim.InputKey, Payload: o.claim.Checkpoint, RetryAt: o.retryAt}, nil
}
func (o *heldCandidateOwner) save(cp storage.ProcessingCheckpoint) error {
	if err := o.parent.db.SaveHeldCorrectionCheckpoint(o.claim, cp, time.Now()); err != nil {
		return err
	}
	o.retryAt = cp.RetryAt
	return nil
}
func (o *heldCandidateOwner) clearGrounding() error {
	return o.parent.db.ClearHeldCorrectionGrounding(o.claim, time.Now())
}
func (o *heldCandidateOwner) reserveGrounding(limit int) (int, bool, error) {
	if limit <= 0 {
		// The ordinary unbounded reservation records max+1 so the shared
		// candidate gate observes exhaustion before dispatching another check.
		limit = o.parent.maxGroundingAttempts + 1
	}
	return o.parent.db.ReserveHeldCorrectionGrounding(o.claim, limit, time.Now())
}
func (o *heldCandidateOwner) groundingToken(n int) (string, error) {
	return o.parent.db.HeldCorrectionGroundingToken(o.claim, n, time.Now())
}
func (o *heldCandidateOwner) event(stage, outcome string) error {
	return o.parent.db.RecordHeldCorrectionEvent(o.claim, stage, outcome, time.Now())
}
func (o *heldCandidateOwner) terminal(reason string, known bool) error {
	var err error
	if known {
		err = o.parent.db.FailHeldCorrection(o.claim, reason, time.Now(), o.parent.retryBackoff)
	} else {
		err = o.parent.db.YieldHeldCorrection(o.claim, "review", time.Time{}, reason, time.Now())
	}
	if err == nil {
		o.finished = true
	}
	return err
}
func (o *heldCandidateOwner) complete(ctx context.Context, body string, notes []string) error {
	oldDoc, newDoc := parseBriefFrontmatter(o.payload.BeforeYAML), parseBriefFrontmatter(body)
	if !reflect.DeepEqual(briefCVEIDs(oldDoc), briefCVEIDs(newDoc)) {
		return o.terminal("corrected candidate changed held CVE scope", true)
	}
	// The fully checked candidate receives only immutable canonical metadata;
	// never union stale narrative, ranges or other factual lists into it.
	for _, field := range []string{"id", "slug", "event_id", "published_at", "source", "lastmod", "updates", "update_count"} {
		if value, ok := oldDoc[field]; ok {
			newDoc[field] = value
		} else {
			delete(newDoc, field)
		}
	}
	revised, err := yaml.Marshal(newDoc)
	if err != nil {
		return err
	}
	if issues := o.parent.editorialIssues(string(revised)); len(issues) > 0 {
		return o.terminal(fmt.Sprint(issues), true)
	}
	if err := ValidateBriefContract(string(revised)); err != nil {
		return o.terminal(err.Error(), true)
	}
	cleared, _ := clearEditorialHolds(o.payload.BeforeNotes)
	for _, note := range notes {
		if next, ok := addDraftNote(cleared, note); ok {
			cleared = next
		}
	}
	if err := o.parent.db.CompleteHeldCorrection(o.claim, string(revised), cleared, true, time.Now()); err != nil {
		return err
	}
	o.finished = true
	*o.published++
	if err := o.parent.enqueuePublicationIntent(storage.PublicationIntent{DraftID: o.claim.DraftID, BriefYAML: string(revised), CompleteDraft: true}); err != nil {
		o.parent.logPublicationFailure(publicationRecovery, "corrected held draft publication deferred", err)
	}
	o.parent.logger.Info("held draft corrected from current scoped evidence", "draft_id", o.claim.DraftID, "intent_id", o.claim.ID)
	return ctx.Err()
}

// Clients are copied per candidate; neither Pipeline nor its shared stage
// clients receive a mutable current owner. Frozen primary facts are local too.
func (p *Pipeline) heldCandidatePipeline(o *heldCandidateOwner) *Pipeline {
	wrap := func(client llm.Client, role string) llm.Client {
		if client == nil {
			return nil
		}
		return &heldOwnedClient{inner: client, owner: o, role: role}
	}
	verifier := NewCVEVerifier(p.cveVerifier.epssCache, p.cveVerifier.kev)
	verifier.client = &http.Client{Transport: heldNoNetwork{}}
	for id, meta := range o.payload.Evidence.Primary {
		m := *meta
		m.CachedAt = time.Now()
		verifier.cache[id] = &m
	}
	quality := *p.quality
	quality.client = wrap(quality.client, "quality")
	quality.fallbackClient = wrap(quality.fallbackClient, "quality-fallback")
	reportWriter, rulesWriter := *p.reportWriter, *p.rulesWriter
	reportWriter.client, rulesWriter.client = wrap(reportWriter.client, "report"), wrap(rulesWriter.client, "rules")
	grounding := *p.grounding
	grounding.llm = wrap(grounding.llm, "grounding")
	grounding.repairLLM = wrap(grounding.repairLLM, "repair")
	grounding.reviewLLM = wrap(grounding.reviewLLM, "review")
	return &Pipeline{admission: p.admission, build: p.build, failures: p.failures, db: p.db, dedup: p.dedup, quality: &quality, extractor: NewThreatExtractor(wrap(p.extractor.client, "extraction")), llmClient: wrap(p.llmClient, "main"), assembler: NewBriefAssembler(wrap(p.assembler.client, "assembly")), reportWriter: &reportWriter, rulesWriter: &rulesWriter, deepThinking: p.deepThinking, validator: p.validator, iocVerifier: p.iocVerifier, cveVerifier: verifier, kev: p.kev, cveEnricher: NewCVEEnricher(verifier), grounding: &grounding, maxGroundingAttempts: p.maxGroundingAttempts, processingPolicy: p.processingPolicy, retryBackoff: p.retryBackoff, enricher: p.enricher, watchlist: p.getWatchlist(), publisher: p.publisher, sigmaIdx: p.sigmaIdx, logger: p.logger, sourceConfidence: p.sourceConfidence, sourceSignalThresholds: p.sourceSignalThresholds, autoPublish: p.autoPublish, now: p.now}
}

type heldNoNetwork struct{}

func (heldNoNetwork) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("correction evidence is frozen; unexpected primary refresh refused")
}

type heldOwnedClient struct {
	inner llm.Client
	owner *heldCandidateOwner
	role  string
}

func (c *heldOwnedClient) begin(ctx context.Context, kind llm.CallKind, prompt, system string, schema *llm.Schema, out any) (context.Context, string, string, error) {
	canonical, err := llm.CanonicalCallIdentity(ctx, c.inner, kind, prompt, system, schema, out)
	if err != nil {
		return ctx, "", "", err
	}
	raw, _ := json.Marshal([]any{c.owner.claim.ID, c.owner.claim.Attempts, c.owner.claim.EvidenceSHA256, c.owner.parent.processingPolicyKey(), c.role, canonical})
	key := fmt.Sprintf("%x", sha256.Sum256(raw))
	cached, hit, err := c.owner.parent.db.HeldCorrectionCompletedCall(c.owner.claim, key, time.Now())
	if err != nil {
		return ctx, "", "", err
	}
	if hit {
		return ctx, key, cached, nil
	}
	recoverOnly, err := c.owner.parent.db.BeginHeldCorrectionDispatch(c.owner.claim, key, time.Now())
	if err != nil {
		return ctx, "", "", err
	}
	return llm.WithDispatchAuthorization(ctx, func(context.Context) error {
		if err := c.owner.parent.db.CheckHeldCorrectionCurrent(c.owner.claim); err != nil {
			return err
		}
		if recoverOnly {
			return storage.ErrHeldCorrectionAmbiguous
		}
		return nil
	}), key, "", nil
}
func (c *heldOwnedClient) complete(key string, out any) error {
	raw, err := json.Marshal(out)
	if err != nil {
		return err
	}
	return c.owner.parent.db.CompleteHeldCorrectionCall(c.owner.claim, key, string(raw), time.Now())
}
func (c *heldOwnedClient) Generate(ctx context.Context, prompt, system string) (string, error) {
	ctx, key, cached, err := c.begin(ctx, llm.CallText, prompt, system, nil, nil)
	if err != nil {
		return "", err
	}
	if cached != "" {
		var value string
		err := json.Unmarshal([]byte(cached), &value)
		return value, err
	}
	value, err := c.inner.Generate(ctx, prompt, system)
	if err != nil {
		return "", err
	}
	return value, c.complete(key, value)
}
func (c *heldOwnedClient) GenerateJSON(ctx context.Context, prompt, system string, out any) error {
	ctx, key, cached, err := c.begin(ctx, llm.CallJSON, prompt, system, nil, out)
	if err != nil {
		return err
	}
	if cached != "" {
		return llm.DecodeStructured(cached, out)
	}
	if err := c.inner.GenerateJSON(ctx, prompt, system, out); err != nil {
		return err
	}
	return c.complete(key, out)
}
func (c *heldOwnedClient) GenerateStructured(ctx context.Context, prompt, system string, schema *llm.Schema, out any) error {
	ctx, key, cached, err := c.begin(ctx, llm.CallStructured, prompt, system, schema, out)
	if err != nil {
		return err
	}
	if cached != "" {
		return llm.DecodeStructured(cached, out)
	}
	if err := c.inner.GenerateStructured(ctx, prompt, system, schema, out); err != nil {
		return err
	}
	return c.complete(key, out)
}

// EnableHeldCorrections shares the service's read-only coverage owner. Ordinary
// standalone Pipeline callers keep their existing nil-owner behavior.
func (p *Pipeline) EnableHeldCorrections(monitor *UnbriefedCVEMonitor) { p.heldMonitor = monitor }
