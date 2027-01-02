package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// Bound both retained article text and model answers. Assembly and dedup still
// run sequentially; only the independent quality and extraction calls batch.
const prefetchChunkSize = llm.MaxBatchRequests

type sourceRefreshMemoKey struct{}
type sourceRefreshResult struct {
	item, articleBase scraper.RawItem
	// input is the evidence revision of the unrefreshed source item.
	input string
	err   error
}

func (p *Pipeline) retainedBatchItems(items []scraper.RawItem) ([]scraper.RawItem, error) {
	var retained []scraper.RawItem
	for _, item := range items {
		ok, err := p.db.HasIngestionCandidate(item.SourceID, item.ContentRevision())
		if err != nil {
			return nil, err
		}
		if ok {
			retained = append(retained, item)
		}
	}
	return retained, nil
}

type sourceRefreshMemo map[string]sourceRefreshResult

func (p *Pipeline) hasPrefetcher() bool {
	_, quality := p.quality.client.(llm.Prefetcher)
	_, extraction := p.extractor.client.(llm.Prefetcher)
	return quality || extraction
}

// Reuse the existing intake queue, without changing any source watermark. Raw
// payloads survive provider waits, process restarts and disappearing feed items.
func (p *Pipeline) retainBatchItems(items []scraper.RawItem) error {
	var candidates []storage.IngestionCandidate
	for _, item := range items {
		item.Revision = item.ContentRevision()
		retained, err := p.db.HasIngestionCandidate(item.SourceID, item.Revision)
		if err != nil {
			return err
		}
		if retained {
			continue
		}
		payload, err := json.Marshal(item)
		if err != nil {
			return err
		}
		candidates = append(candidates, storage.IngestionCandidate{SourceID: item.SourceID, Source: item.Source, Revision: item.Revision, Payload: string(payload)})
	}
	if len(candidates) == 0 {
		return nil
	}
	return p.db.CommitIngestion("", time.Time{}, candidates)
}

// Readiness only reads source evidence, checkpoints and typed generation cache.
// A miss must never enter processItem: it could buy live inference, clear an
// attempt budget or mutate dedup state. Saved candidates still run grounding.
func (p *Pipeline) batchItemReady(ctx context.Context, item scraper.RawItem) (ready, terminal bool, extraction *ExtractionResult) {
	item.Revision = item.ContentRevision()
	if seen, err := p.db.HasSeenRevision(item.SourceID, item.Revision); err != nil || seen {
		return err == nil, true, nil
	}
	cp, err := p.db.GetProcessingCheckpoint(item.SourceID)
	if err != nil {
		return false, false, nil
	}
	state, readable := savedWork(cp, item)
	if cp != nil && !readable {
		return false, false, nil
	}
	if cp != nil && !p.startsOver(ctx, *cp, state, item) {
		if state.PolicyKey != p.processingPolicyKey() {
			return false, false, nil
		}
		if state.sourceRefreshDeferred(p.processingInputKey(item)) {
			return true, true, state.Extraction
		}
		if state.MergeDraftID == "" && cp.InputKey == p.processingInputKey(item) && time.Now().Before(cp.RetryAt) {
			return true, true, state.Extraction
		}
		refreshed, err := p.refreshSourceEvidence(ctx, item)
		if err != nil || p.processingKey(refreshed) != state.EvidenceKey {
			return false, false, nil
		}
		if state.MergeDraftID != "" {
			key, err := p.mergeTargetKey(state.MergeDraftID)
			if err != nil || key != state.MergeTargetKey {
				return false, false, nil
			}
		}
		return true, false, state.Extraction
	}
	if _, ok, err := p.sourceRevisionTargetChecked(item); err != nil || ok {
		return true, true, nil
	}
	reviewBinding, err := p.currentDiscoveryReview(item)
	if err != nil {
		return false, false, nil
	}
	var refreshErr error
	item, refreshErr = p.refreshSourceEvidence(ctx, item)
	if ctx.Err() != nil {
		return false, false, nil
	}
	if _, reusable, err := canonicalDiscoveryReviewEvidence(item, reviewBinding, refreshErr == nil); err != nil || reusable {
		return err == nil, err == nil, nil
	}
	decision, _, _ := p.dedup.checkPreExtraction(item, false)
	if decision == DedupSkip || decision == DedupNew && item.CorroborationOnly {
		return true, true, nil
	}
	if decision != DedupMerge {
		if len(strings.TrimSpace(item.Content)) < 100 && item.SigmaRule == nil && !isExploitTracker(item.Source) {
			return true, true, nil
		}
		if decision == DedupNew && (isLowValueItem(item) != "" || isInformationalItem(item) != "") {
			return true, true, nil
		}
		if _, pass := meetsSourceSignalThreshold(item, p.sourceSignalThresholds); !pass {
			return true, true, nil
		}
		if !bypassQuality(item) {
			quality, ok := p.quality.client.(llm.Prefetcher)
			var score QualityScore
			if !ok || !quality.Cached(qualityBatchRequest(item), &score) {
				return false, false, nil
			}
			raw, pass, _ := p.quality.evaluateScore(score)
			if !pass || raw*(0.5+p.getSourceConfidence(item.Source)*0.5) < p.quality.threshold {
				return true, true, nil
			}
		}
		if item.SigmaRule != nil {
			return true, false, nil
		}
	}
	extractor, ok := p.extractor.client.(llm.Prefetcher)
	var result ExtractionResult
	if !ok || !extractor.Cached(extractionBatchRequest(item), &result) {
		return false, false, nil
	}
	return true, false, &result
}

// startsOver reports whether processItem will put the saved work of an item
// aside and begin again with quality and extraction. Such an item is planned
// like a new one: outside the batch both steps cost twice as much, and items
// wait for each other.
//
// Only money depends on the answer. An item that is missed here is processed
// all the same, and one that is planned in vain costs two requests.
func (p *Pipeline) startsOver(ctx context.Context, cp storage.ProcessingCheckpoint, state processingCandidate, item scraper.RawItem) bool {
	if ended, err := p.holdEnded(state); ended || err != nil {
		return ended && err == nil
	}
	rumour := state.Stage != "" || state.ClaimAssessment != nil
	if rumour && state.ReviewHold {
		return false
	}
	if state.PolicyKey != p.processingPolicyKey() {
		return true
	}
	key := p.processingInputKey(item)
	waits := cp.InputKey == key && time.Now().Before(cp.RetryAt)
	if state.QualityRetry {
		return !waits
	}
	// A rumour, a merge and a failed fact check look at the evidence while they wait.
	waits = waits && state.MergeDraftID == "" && state.GroundingFailure == nil
	if !rumour && (waits || state.sourceRefreshDeferred(key)) {
		return false
	}
	refreshed, err := p.refreshSourceEvidence(ctx, item)
	if rumour && sameDiscoveryEvidenceExceptSearch(state.Item, refreshed) {
		refreshed = restoreDiscoverySearch(refreshed, state.Item)
	}
	return err == nil && p.processingKey(refreshed) != state.EvidenceKey
}

// savedWork reads the saved work of an item. It is not readable when it is
// damaged or belongs to another item; processItem reports that.
func savedWork(cp *storage.ProcessingCheckpoint, item scraper.RawItem) (state processingCandidate, readable bool) {
	if cp == nil || yaml.Unmarshal([]byte(cp.Payload), &state) != nil {
		return processingCandidate{}, false
	}
	return state, state.Item.SourceID == item.SourceID
}

// batchIdentity holds what an item has in common with other items about the same
// incident. An item waits while an earlier one that it could join is unfinished.
type batchIdentity struct {
	holds    map[string]bool // keys this item blocks while it is unfinished
	waitsFor map[string]bool // keys that make this item wait while they are blocked
}

// Preserve known source precedence. Unknown extraction can later reveal a
// relationship, exactly as with today's typed pending path; normal current
// dedup/merge runs again when that item is eventually consumed.
func newBatchIdentity(item scraper.RawItem, extraction *ExtractionResult) batchIdentity {
	keys := map[string]bool{"source:" + item.SourceID: true}
	if key := NormalizeTitleHash(item.Title); key != "" {
		keys["title:"+key] = true
	}
	if key := NormalizeContentHash(item.Title, item.Content); key != "" {
		keys["content:"+key] = true
	}
	for _, key := range sourceURLHashesForRawItem(item) {
		keys["url:"+key] = true
	}
	for _, cve := range subjectCVEs(item) {
		keys[cve] = true
	}
	if extraction == nil {
		return batchIdentity{holds: keys, waitsFor: keys}
	}
	for _, cve := range extraction.CVEs {
		keys[cve] = true
	}
	for _, chain := range extraction.ChainedCVEs {
		for _, cve := range chain {
			keys[cve] = true
		}
	}
	if key := ClaimKey(extraction); key != "" {
		keys["claim:"+key] = true
	}
	identity := batchIdentity{holds: keys, waitsFor: maps.Clone(keys)}
	if key := ProductFingerprint(extraction.AffectedVendors, extraction.AffectedProducts); key != "" {
		// Reports about different CVEs of one product never join
		// (cve_identity.go). Only a report that names no CVE could join any of
		// them. A browser or kernel release brings dozens of CVEs, and while
		// each of them waited for the one before, some took more than a week.
		identity.waitsFor["product:"+key] = true
		if len(reportCVEs(item, extraction)) > 0 {
			identity.holds["product-cve:"+key] = true
		} else {
			identity.holds["product:"+key] = true
			identity.waitsFor["product-cve:"+key] = true
		}
	}
	return identity
}

func (i batchIdentity) blockedBy(blocked map[string]bool) bool {
	for key := range i.waitsFor {
		if blocked[key] {
			return true
		}
	}
	return false
}

func (i batchIdentity) block(blocked map[string]bool) { maps.Copy(blocked, i.holds) }

func (p *Pipeline) readyBatchItems(ctx context.Context, items []scraper.RawItem) (ready, waiting []scraper.RawItem) {
	blocked := map[string]bool{}
	for _, item := range items {
		if ctx.Err() != nil {
			return ready, waiting
		}
		item.Revision = item.ContentRevision()
		available, terminal, extraction := p.batchItemReady(ctx, item)
		if available && terminal {
			ready = append(ready, item)
			continue
		}
		// Include any known extraction even when quality is still pending.
		if extraction == nil {
			if client, ok := p.extractor.client.(llm.Prefetcher); ok {
				refreshed, _ := p.refreshSourceEvidence(ctx, item)
				var result ExtractionResult
				if client.Cached(extractionBatchRequest(refreshed), &result) {
					extraction = &result
				}
			}
		}
		refreshed, _ := p.refreshSourceEvidence(ctx, item)
		identity := newBatchIdentity(refreshed, extraction)
		if !terminal && identity.blockedBy(blocked) {
			available = false
		}
		if available {
			ready = append(ready, item)
			continue
		}
		waiting = append(waiting, item)
		identity.block(blocked)
	}
	return ready, waiting
}

func (p *Pipeline) releasePrefetch() {
	quality, _ := p.quality.client.(llm.Prefetcher)
	extraction, _ := p.extractor.client.(llm.Prefetcher)
	if quality != nil {
		quality.Release()
	}
	if extraction != nil && extraction != quality {
		extraction.Release()
	}
}

type prefetchCandidate struct {
	quality, extraction llm.Request
	bypass              bool
	confidenceFactor    float64
}

// The worker receives immutable requests and scalar eligibility snapshots,
// never RawItems, the source memo, or mutable pipeline/dedup state.
type batchPrefetchPlan struct {
	quality, extraction                 llm.Prefetcher
	gate                                QualityGate
	qualityRequests, extractionRequests []llm.Request
	candidates                          []prefetchCandidate
}

func (p *Pipeline) prefetchItems(ctx context.Context, items []scraper.RawItem) {
	p.planPrefetch(ctx, items).run(ctx)
}

// Planning never marks items seen or changes dedup state. It happens before
// parent processing starts; current dedup runs again at actual consumption.
func (p *Pipeline) planPrefetch(ctx context.Context, items []scraper.RawItem) batchPrefetchPlan {
	if _, ok := ctx.Value(sourceRefreshMemoKey{}).(sourceRefreshMemo); !ok {
		ctx = context.WithValue(ctx, sourceRefreshMemoKey{}, sourceRefreshMemo{})
	}
	quality, _ := p.quality.client.(llm.Prefetcher)
	extraction, _ := p.extractor.client.(llm.Prefetcher)
	plan := batchPrefetchPlan{quality: quality, extraction: extraction, gate: QualityGate{threshold: p.quality.threshold}}
	if quality == nil && extraction == nil {
		return plan
	}
	for i := range items {
		if ctx.Err() != nil {
			return plan
		}
		item := &items[i]
		item.Revision = item.ContentRevision()
		seen, err := p.db.HasSeenRevision(item.SourceID, item.Revision)
		if err != nil || seen {
			continue
		}
		checkpoint, err := p.db.GetProcessingCheckpoint(item.SourceID)
		if err != nil {
			p.logger.Warn("reading processing checkpoint before prefetch", "source_id", item.SourceID)
			continue
		}
		if checkpoint != nil {
			if state, readable := savedWork(checkpoint, *item); !readable || !p.startsOver(ctx, *checkpoint, state, *item) {
				continue
			}
		}
		// Revisions of an existing brief's source complete or are held
		// without model work.
		if _, ok, err := p.sourceRevisionTargetChecked(*item); err != nil || ok {
			continue
		}
		reviewBinding, err := p.currentDiscoveryReview(*item)
		if err != nil {
			p.logger.Warn("checking completed discovery assessment before prefetch", "source_id", item.SourceID)
			continue
		}
		refreshed, refreshErr := p.refreshSourceEvidence(ctx, *item)
		if result, ok := ctx.Value(sourceRefreshMemoKey{}).(sourceRefreshMemo)[item.SourceID+"\x00"+item.ContentRevision()]; ok {
			// Waiting consumption reconstructs social context from the original
			// payload plus reusable article text, never an earlier social prefix.
			*item = result.articleBase
		}
		item = &refreshed
		if ctx.Err() != nil {
			return plan
		}
		if _, reusable, err := canonicalDiscoveryReviewEvidence(*item, reviewBinding, refreshErr == nil); err != nil || reusable {
			continue
		}
		// Match processItem's existing unchanged-evidence gate before
		// spending on batch inference for a delivery-clock-only revision.
		// A failed refresh is not proof of equivalence.
		if refreshErr == nil {
			unchanged, err := p.db.SeenEvidenceMatches(item.SourceID, item.EvidenceRevision())
			if err != nil {
				p.logger.Warn("checking unchanged evidence before prefetch", "source_id", item.SourceID, "error", err)
				continue
			}
			if unchanged {
				continue
			}
		}
		decision, _, _ := p.dedup.checkPreExtraction(*item, false)
		if decision == DedupNew && item.CorroborationOnly {
			continue
		}
		if decision == DedupSkip {
			continue
		}
		// Merging thin drafts does extraction without going through the quality gate.
		if decision == DedupMerge {
			if extraction != nil {
				plan.extractionRequests = append(plan.extractionRequests, extractionBatchRequest(*item))
			}
			continue
		}
		if len(strings.TrimSpace(item.Content)) < 100 && item.SigmaRule == nil && !isExploitTracker(item.Source) {
			continue
		}
		if decision == DedupNew && (isLowValueItem(*item) != "" || isInformationalItem(*item) != "") {
			continue
		}
		if _, pass := meetsSourceSignalThreshold(*item, p.sourceSignalThresholds); !pass {
			continue
		}
		if item.SigmaRule == nil {
			plan.candidates = append(plan.candidates, prefetchCandidate{quality: qualityBatchRequest(*item), extraction: extractionBatchRequest(*item), bypass: bypassQuality(*item), confidenceFactor: 0.5 + p.getSourceConfidence(item.Source)*0.5})
		}
		if quality != nil && !bypassQuality(*item) {
			plan.qualityRequests = append(plan.qualityRequests, qualityBatchRequest(*item))
		}
	}
	return plan
}

func (plan batchPrefetchPlan) run(ctx context.Context) {
	var scores map[llm.Request]QualityScore
	if plan.quality != nil && len(plan.qualityRequests) > 0 {
		plan.quality.Prefetch(ctx, plan.qualityRequests)
		scores = keepPrefetched[QualityScore](plan.quality, plan.qualityRequests)
	}
	if ctx.Err() != nil {
		return
	}
	if plan.extraction == nil {
		return
	}
	for _, candidate := range plan.candidates {
		raw, pass := 5.0, candidate.bypass
		if !pass {
			score, ok := scores[candidate.quality]
			if !ok {
				continue
			}
			raw, pass, _ = plan.gate.evaluateScore(score)
		}
		if pass && raw*candidate.confidenceFactor >= plan.gate.threshold {
			plan.extractionRequests = append(plan.extractionRequests, candidate.extraction)
		}
	}
	if len(plan.extractionRequests) > 0 {
		plan.extraction.Prefetch(ctx, plan.extractionRequests)
		keepPrefetched[ExtractionResult](plan.extraction, plan.extractionRequests)
	}
}

// keepPrefetched claims every answer of the round as soon as it has arrived,
// which stores each valid one in the durable cache and ends its dependence on
// the provider's output. Until an answer is claimed, the provider's output is
// its only copy, and the provider's bucket deletes that output after a week. A
// round can leave an item unprocessed for longer: the item waits behind
// another one that shares an identity, the round stops for a shutdown, or paid
// admission closes. An answer that is not a valid T stays where it is, for the
// item's own step to see and replace. The valid answers are returned by
// request.
func keepPrefetched[T any](client llm.Prefetcher, reqs []llm.Request) map[llm.Request]T {
	kept := make(map[llm.Request]T, len(reqs))
	for _, req := range reqs {
		var answer T
		if client.Cached(req, &answer) {
			kept[req] = answer
		}
	}
	return kept
}

var qualityCacheSchema = llm.MustSchemaOf[QualityScore]()
var extractionCacheSchema = llm.MustSchemaOf[ExtractionResult]()

func qualityBatchRequest(item scraper.RawItem) llm.Request {
	r := qualityRequest(item)
	r.Schema = qualityCacheSchema
	r.Metadata = llm.CallMetadata{SourceID: item.SourceID, Stage: "quality"}
	return r
}
func extractionBatchRequest(item scraper.RawItem) llm.Request {
	r := extractionRequest(item)
	r.Schema = extractionCacheSchema
	r.Metadata = llm.CallMetadata{SourceID: item.SourceID, Stage: "extraction"}
	return r
}

// ExtractionRecoveryRequest constructs the exact normal extraction request for
// a retained ingestion payload. It performs no model calls or storage writes.
func ExtractionRecoveryRequest(item scraper.RawItem) llm.Request { return extractionBatchRequest(item) }

var extractedTechniqueID = regexp.MustCompile(`^T[0-9]{4}(?:\.[0-9]{3})?$`)

// ValidateLLMResponse rejects unusable typed artifacts before either online or
// batch cache persists them. Factual relevance still belongs to source grounding.
//
// Indicators are optional evidence with a closed type vocabulary. An entry the
// pipeline cannot use (unsupported type or empty value) is dropped rather than
// failing the whole extraction: the model repeats it for the same source, so
// rejecting would leave that source unprocessable on every retry.
func (r *ExtractionResult) ValidateLLMResponse() error {
	usable := r.IOCs[:0:0]
	for _, ioc := range r.IOCs {
		if supportedExtractedIOCType(ioc.Type) && strings.TrimSpace(ioc.Value) != "" {
			usable = append(usable, ioc)
		}
	}
	r.IOCs = usable
	if strings.TrimSpace(r.Summary) == "" && len(r.CVEs) == 0 && len(r.ChainedCVEs) == 0 && len(r.Techniques) == 0 && len(r.Tactics) == 0 && len(r.IOCs) == 0 && len(r.AffectedVendors) == 0 && len(r.AffectedProducts) == 0 && len(r.AffectedOS) == 0 && r.ClaimAssessment == nil && strings.TrimSpace(r.ThreatActor) == "" {
		return fmt.Errorf("empty extraction has no assessment")
	}
	for _, id := range r.CVEs {
		if cveRegex.FindString(id) != id {
			return fmt.Errorf("invalid extracted CVE identifier")
		}
	}
	for _, chain := range r.ChainedCVEs {
		for _, id := range chain {
			if cveRegex.FindString(id) != id {
				return fmt.Errorf("invalid extracted chained CVE identifier")
			}
		}
	}
	for _, id := range r.Techniques {
		if !extractedTechniqueID.MatchString(strings.ToUpper(id)) {
			return fmt.Errorf("invalid extracted technique identifier")
		}
	}
	return nil
}

// supportedExtractedIOCType is the indicator vocabulary the extraction prompt
// defines and downstream verification understands.
func supportedExtractedIOCType(kind string) bool {
	switch kind {
	case "ip", "domain", "url", "hash_sha256", "hash_md5", "email":
		return true
	}
	return false
}
