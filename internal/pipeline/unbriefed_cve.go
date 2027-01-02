package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

const (
	// UnbriefedCVEMessagePrefix starts the error's message; the CVE id follows.
	UnbriefedCVEMessagePrefix = "widely reported CVE has no published brief: "
	// UnbriefedCVEErrorClass is the error_class of that error.
	UnbriefedCVEErrorClass = "unbriefed_cve"

	unbriefedCVECheckInterval = 5 * time.Minute
	unbriefedCVEMaxSources    = 6
	unbriefedCVEMaxItemIDs    = 5
	unbriefedCVEMaxHeldDrafts = 3
	// unbriefedCVEMaxPerCheck bounds one check's errors; the rest wait for
	// the next check, unmarked.
	unbriefedCVEMaxPerCheck = 5
	// unbriefedCVEStatePrefix keys the per-CVE last-alert time in digest_state,
	// which already holds the bot's small durable timestamps.
	unbriefedCVEStatePrefix = "unbriefed-cve:"
	// unbriefedCVEActivatedKey holds the time of the first successful check,
	// written once and never reset: evidence older than it is backlog.
	unbriefedCVEActivatedKey               = "unbriefed-cve:activated"
	unbriefedCVEStatePeriod                = "alerted"
	manualPublicationStatePrefix           = "manual-publication:"
	ManualPublicationOutstandingErrorClass = "manual_publication_outstanding"
)

// UnbriefedCVEMonitor logs an error when several sources report one CVE for
// hours and the feed still has no brief for it, so an operator learns of a
// stuck pipeline before a reader does. It makes no model calls and its reads
// are bounded to the configured window.
type UnbriefedCVEMonitor struct {
	db      *storage.DB
	cfg     config.UnbriefedCVEConfig
	logger  *slog.Logger
	nextRun time.Time
	running atomic.Bool
	failing atomic.Bool
	// runner, build and pickup are set by EnableReplay; without a runner or
	// a build nothing is replayed.
	runner *scraper.Runner
	build  string
	pickup time.Duration
	// restarts is set by EnableRestarts.
	restarts bool
	// nextCount is when the reports set aside are counted in the log again.
	nextCount time.Time
	// unreported are the records of the last list of NVD that had no brief when
	// last looked at, nextList is when the list is read again.
	unreported []scraper.RawItem
	nextList   time.Time
}

func NewUnbriefedCVEMonitor(db *storage.DB, cfg config.UnbriefedCVEConfig, logger *slog.Logger) *UnbriefedCVEMonitor {
	return &UnbriefedCVEMonitor{db: db, cfg: cfg.WithDefaults(), logger: logger}
}

// Run starts a check in the background when one is due and none is running,
// so the pipeline loop never waits for it, and then starts reports again that
// were set aside, which can take a minute of waiting for their sources. A
// failure is logged once at WARN until a run succeeds again.
func (m *UnbriefedCVEMonitor) Run(ctx context.Context, now time.Time) {
	if m == nil || !m.cfg.On() || now.Before(m.nextRun) || !m.running.CompareAndSwap(false, true) {
		return
	}
	m.nextRun = now.Add(unbriefedCVECheckInterval)
	go func() {
		defer m.running.Store(false)
		if err := errors.Join(m.Check(ctx, now), m.restartShelved(ctx, now)); err != nil {
			if ctx.Err() == nil && m.failing.CompareAndSwap(false, true) {
				m.logger.Warn("unbriefed CVE check failed", "error", err)
			}
			return
		}
		m.failing.Store(false)
	}()
}

// UnbriefedCVE is one CVE that meets the source, stuck and no-brief
// conditions. Its fields are what the error line and the operator command
// both show.
type UnbriefedCVE struct {
	cve           string
	sources       []string
	items         int
	first         time.Time
	age           time.Duration
	states        string
	itemIDs       []string
	publicExploit bool
	heldDrafts    []string
	// Diagnostics cover only checkpointed items among the displayed IDs.
	// The complete coarse count remains in states; no payload is retained.
	sourceReviewIDs    []string
	checkpointCount    int
	checkpointIDs      []checkpointIdentity
	checkpointStatuses []recordedCheckpointStatus
	// ids are all the case's items, quarantined the quarantined ones among
	// them, both in the order of itemIDs, which names only the first few.
	ids         []string
	quarantined []quarantinedItem
}

// quarantinedItem is a quarantined item of a case and the CVEs it names.
type quarantinedItem struct {
	id   string
	cves []string
}

// listingDrafts is what the drafts that list one CVE say about it.
type listingDrafts struct {
	waiting  []storage.IndexedDraft
	approved bool
}

// draftCache holds the listingDrafts read during one check.
type draftCache map[string]listingDrafts

func (c UnbriefedCVE) CVE() string { return c.cve }

// Message is the error's constant prefix followed by the CVE id.
func (c UnbriefedCVE) Message() string { return UnbriefedCVEMessagePrefix + c.cve }

// Fields are the structured log attributes, in display order.
func (c UnbriefedCVE) Fields() []any {
	sources := c.sources
	if len(sources) > unbriefedCVEMaxSources {
		sources = sources[:unbriefedCVEMaxSources]
	}
	fields := []any{
		"source", strings.Join(sources, ","),
		"error_class", UnbriefedCVEErrorClass,
		"cve", c.cve,
		"distinct_sources", len(c.sources),
		"items", c.items,
		"first_seen", c.first.UTC().Format(time.RFC3339),
		"age_hours", int(c.age.Round(time.Hour).Hours()),
		"item_states", c.states,
		"source_item_ids", strings.Join(c.itemIDs, ","),
		"public_exploit", c.publicExploit,
	}
	if len(c.sourceReviewIDs) > 0 {
		fields = append(fields, "source_review_ids", strings.Join(c.sourceReviewIDs, ","))
	}
	if c.checkpointCount > 0 {
		statuses := c.checkpointStatuses
		if statuses == nil {
			statuses = []recordedCheckpointStatus{}
		}
		// This concrete string-only shape cannot fail JSON marshaling.
		encoded, _ := json.Marshal(statuses)
		fields = append(fields, "checkpoint_statuses", string(encoded),
			"checkpoint_statuses_partial", c.checkpointCount > len(statuses))
	}
	if len(c.heldDrafts) > 0 {
		fields = append(fields, "held_drafts", strings.Join(c.heldDrafts, ","))
	}
	return fields
}

// String renders the message and fields as one line of key=value pairs.
func (c UnbriefedCVE) String() string {
	var b strings.Builder
	b.WriteString(c.Message())
	fields := c.Fields()
	for i := 0; i < len(fields); i += 2 {
		fmt.Fprintf(&b, " %v=%v", fields[i], fields[i+1])
	}
	return b.String()
}

// evidenceItem is what the check keeps of one source item: never its text.
type evidenceItem struct {
	source, state  string
	stateAt, first time.Time
	cves           []string
	sourceReviewID string
}

func (it *evidenceItem) observe(row storage.EvidenceRow, cves []string) {
	for _, cve := range cves {
		it.cves = appendUniqueString(it.cves, cve)
	}
	if row.At.Before(it.first) {
		it.first = row.At
	}
	if rank(row.State) > rank(it.state) || (row.State == it.state && row.At.Before(it.stateAt)) {
		it.state, it.stateAt = row.State, row.At
	}
}

func rank(state string) int {
	switch state {
	case storage.EvidenceQueued:
		return 1
	case storage.EvidenceCheckpointed:
		return 2
	case storage.EvidenceQuarantined:
		return 3
	}
	return 0
}

// rowCVEs returns the CVEs the stored item itself names as its subject. A
// row that cannot be read names none and never fails the check.
func rowCVEs(row storage.EvidenceRow) []string {
	switch row.State {
	case storage.EvidenceQueued, storage.EvidenceCheckpointed:
		var item scraper.RawItem
		if json.Unmarshal([]byte(row.Body), &item) != nil {
			return nil
		}
		return subjectCVEs(item)
	case storage.EvidenceQuarantined:
		cves := ExtractCVEsFromText(row.Title, "")
		for cve := range briefCVEIDs(parseBriefFrontmatter(row.Body)) {
			cves = appendUniqueString(cves, cve)
		}
		return cves
	}
	return ExtractCVEsFromText(row.Title, "")
}

// Qualifying lists every CVE that currently meets the conditions, most
// distinct sources first, ignoring the activation baseline, the re-alert
// interval and the enabled flag. It writes nothing.
func (m *UnbriefedCVEMonitor) Qualifying(ctx context.Context, now time.Time) ([]UnbriefedCVE, error) {
	cases, err := m.qualifying(ctx, now, draftCache{})
	if err != nil {
		return nil, err
	}
	cache := checkpointStatusCache{}
	for i := range cases {
		m.checkpointDiagnostics(&cases[i], cache, now)
	}
	return cases, nil
}

func (m *UnbriefedCVEMonitor) qualifying(ctx context.Context, now time.Time, drafts draftCache) ([]UnbriefedCVE, error) {
	cfg := m.cfg
	items := map[string]*evidenceItem{}
	err := m.db.StreamCVEEvidence(now.Add(-cfg.Window), func(row storage.EvidenceRow) error {
		cves := rowCVEs(row)
		it := items[row.SourceID]
		if it == nil {
			it = &evidenceItem{source: row.Source, state: row.State, stateAt: row.At, first: row.At}
			items[row.SourceID] = it
		}
		it.observe(row, cves)
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	err = m.db.StreamSourceReviewEvidence(now.Add(-cfg.Window), func(r storage.SourceReview, body storage.SourceReviewPayload) error {
		it := items[r.SourceID]
		if it == nil || it.source != r.Source || (it.state != storage.EvidenceSeen && it.sourceReviewID == "") {
			return ctx.Err()
		}
		item, err := sourceReviewEvidenceItem(r, body)
		if err != nil {
			return err
		}
		for _, cve := range subjectCVEs(item) {
			// Regexp matches can share the archived body; retain only the ID.
			it.cves = appendUniqueString(it.cves, strings.Clone(cve))
		}
		if r.ObservedAt.Before(it.first) {
			it.first = r.ObservedAt
		}
		if r.Disposition == storage.SourceReviewOpen {
			if it.sourceReviewID == "" {
				it.state, it.stateAt, it.sourceReviewID = storage.EvidenceQuarantined, r.ObservedAt, r.ID
			} else if r.ObservedAt.Before(it.stateAt) {
				it.stateAt = r.ObservedAt
			}
		}
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	type group struct {
		ids     []string
		sources map[string]bool
	}
	byCVE := map[string]*group{}
	for id, it := range items {
		for _, cve := range it.cves {
			g := byCVE[cve]
			if g == nil {
				g = &group{sources: map[string]bool{}}
				byCVE[cve] = g
			}
			g.ids = append(g.ids, id)
			g.sources[it.source] = true
		}
	}
	var out []UnbriefedCVE
	for cve, g := range byCVE {
		if len(g.sources) < cfg.MinSources {
			continue
		}
		c, ok, err := m.assess(cve, g.ids, items, now, drafts)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i].sources) != len(out[j].sources) {
			return len(out[i].sources) > len(out[j].sources)
		}
		return out[i].cve < out[j].cve
	})
	return out, nil
}

// listing reads which drafts list the CVE and wait, and whether an approved one
// lists it.
func (m *UnbriefedCVEMonitor) listing(cve string, cache draftCache) (listingDrafts, error) {
	if l, ok := cache[cve]; ok {
		return l, nil
	}
	drafts, err := m.db.NonRejectedDraftsIndexedForCVE(cve)
	if err != nil {
		return listingDrafts{}, err
	}
	var l listingDrafts
	for _, d := range drafts {
		switch {
		case !briefListsCVE(d.BriefYAML, cve):
		case d.Status == storage.StatusApproved:
			l.approved = true
		default:
			l.waiting = append(l.waiting, d)
		}
	}
	cache[cve] = l
	return l, nil
}

// assess applies the no-brief and stuck conditions to one CVE that enough
// sources report.
func (m *UnbriefedCVEMonitor) assess(cve string, ids []string, items map[string]*evidenceItem, now time.Time, cache draftCache) (UnbriefedCVE, bool, error) {
	drafts, err := m.listing(cve, cache)
	if err != nil || drafts.approved {
		return UnbriefedCVE{}, false, err
	}
	// Every draft that waits is named, because it is what the operator acts
	// on. Only one that has waited MinAge makes the CVE stuck by itself.
	held := slices.Clone(drafts.waiting)
	stuck := slices.ContainsFunc(held, func(d storage.IndexedDraft) bool { return now.Sub(d.CreatedAt) >= m.cfg.MinAge })
	c := UnbriefedCVE{cve: cve}
	counts := map[string]int{}
	seenSource := map[string]bool{}
	for i, id := range ids {
		it := items[id]
		if !seenSource[it.source] {
			seenSource[it.source] = true
			c.sources = append(c.sources, it.source)
		}
		if i == 0 || it.first.Before(c.first) {
			c.first = it.first
		}
		counts[it.state]++
		c.publicExploit = c.publicExploit || isExploitTracker(it.source)
		stuck = stuck || (it.state != storage.EvidenceSeen && now.Sub(it.stateAt) >= m.cfg.MinAge)
	}
	if !stuck {
		return UnbriefedCVE{}, false, nil
	}
	sort.Strings(c.sources)
	c.items, c.age = len(ids), now.Sub(c.first)
	c.states = stateCounts(counts)
	c.ids = pickItemIDs(ids, items, len(ids))
	c.itemIDs = c.ids[:min(len(c.ids), unbriefedCVEMaxItemIDs)]
	for _, id := range c.itemIDs {
		if reviewID := items[id].sourceReviewID; reviewID != "" {
			c.sourceReviewIDs = append(c.sourceReviewIDs, reviewID)
		}
	}
	c.checkpointCount = counts[storage.EvidenceCheckpointed]
	for _, id := range c.itemIDs {
		if items[id].state == storage.EvidenceCheckpointed {
			c.checkpointIDs = append(c.checkpointIDs, checkpointIdentity{id: id, source: items[id].source})
		}
	}
	for _, id := range c.ids {
		if items[id].state == storage.EvidenceQuarantined {
			c.quarantined = append(c.quarantined, quarantinedItem{id: id, cves: items[id].cves})
		}
	}
	// The newest first: a line names a few, and the draft a replay just made
	// is the one the operator is looking for.
	sort.Slice(held, func(i, j int) bool {
		if !held[i].CreatedAt.Equal(held[j].CreatedAt) {
			return held[i].CreatedAt.After(held[j].CreatedAt)
		}
		return held[i].ID < held[j].ID
	})
	for _, d := range held {
		if len(c.heldDrafts) < unbriefedCVEMaxHeldDrafts {
			c.heldDrafts = append(c.heldDrafts, d.ID)
		}
	}
	return c, true, nil
}

// Check first replays the given-up items of each qualifying CVE that is newer
// than the activation baseline, if EnableReplay was called. It then logs one
// error for each such CVE that has no replay under way and was not reported
// within the re-alert interval, at most unbriefedCVEMaxPerCheck per call. A CVE
// whose replays were cut off, and those after it, wait for the next check.
func (m *UnbriefedCVEMonitor) Check(ctx context.Context, now time.Time) error {
	if m == nil || !m.cfg.On() {
		return nil
	}
	if err := m.checkManualPublicationObligations(ctx, now); err != nil {
		return err
	}
	drafts := draftCache{}
	cases, err := m.qualifying(ctx, now, drafts)
	if err != nil {
		return err
	}
	activated, err := m.activation(now)
	if err != nil {
		return err
	}
	cases = slices.DeleteFunc(cases, func(c UnbriefedCVE) bool { return c.first.Before(activated) })
	// Every replay comes before any report: a CVE that shares an item with a
	// later one must not be reported in the check that replays the item.
	// A failed replay step is returned after the reports: the alert must not
	// depend on it.
	reportable, replayErr := m.replayGivenUp(ctx, cases, now, drafts)
	reported := 0
	checkpointCache := checkpointStatusCache{}
	for _, c := range cases[:reportable] {
		if reported == unbriefedCVEMaxPerCheck {
			break
		}
		waiting, err := m.replayUnderWay(c, now)
		if err != nil {
			return err
		}
		if waiting {
			continue
		}
		key := unbriefedCVEStatePrefix + c.cve
		last, err := m.db.GetDigestState(key)
		if err != nil {
			return fmt.Errorf("reading alert state of %s: %w", c.cve, err)
		}
		if last != nil && now.Sub(last.LastPublished) < m.cfg.RealertInterval {
			continue
		}
		// Stored before logged: a store that fails ends in one WARN from Run,
		// never in the same error every check.
		if err := m.db.SaveDigestState(key, now, unbriefedCVEStatePeriod); err != nil {
			return fmt.Errorf("saving alert state of %s: %w", c.cve, err)
		}
		// Five reports with five displayed IDs bound this to 25 reads,
		// fewer when cases share an item. Failures remain finite diagnostics.
		m.checkpointDiagnostics(&c, checkpointCache, now)
		m.logger.Error(c.Message(), c.Fields()...)
		reported++
	}
	return replayErr
}

// activation returns the stored activation time, storing now on the first
// successful check.
func (m *UnbriefedCVEMonitor) activation(now time.Time) (time.Time, error) {
	state, err := m.db.GetDigestState(unbriefedCVEActivatedKey)
	if err != nil {
		return time.Time{}, fmt.Errorf("reading activation time: %w", err)
	}
	if state != nil {
		return state.LastPublished, nil
	}
	if err := m.db.SaveDigestState(unbriefedCVEActivatedKey, now, "activated"); err != nil {
		return time.Time{}, fmt.Errorf("saving activation time: %w", err)
	}
	return now, nil
}

// stateCounts renders "queued=2 checkpointed=1 quarantined=2 seen=1",
// omitting empty states.
func stateCounts(counts map[string]int) string {
	var parts []string
	for _, state := range []string{storage.EvidenceQueued, storage.EvidenceCheckpointed, storage.EvidenceQuarantined, storage.EvidenceSeen} {
		if counts[state] > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", state, counts[state]))
		}
	}
	return strings.Join(parts, " ")
}

// pickItemIDs returns up to limit source item ids, unfinished ones first and
// the oldest first within each group.
func pickItemIDs(ids []string, items map[string]*evidenceItem, limit int) []string {
	sorted := append([]string(nil), ids...)
	sort.Slice(sorted, func(i, j int) bool {
		a, b := items[sorted[i]], items[sorted[j]]
		if (a.state == storage.EvidenceSeen) != (b.state == storage.EvidenceSeen) {
			return b.state == storage.EvidenceSeen
		}
		if !a.stateAt.Equal(b.stateAt) {
			return a.stateAt.Before(b.stateAt)
		}
		return sorted[i] < sorted[j]
	})
	if len(sorted) > limit {
		sorted = sorted[:limit]
	}
	return sorted
}

// PublicationObligations is the separate publication signal. SQL approved
// coverage remains editorial coverage; no absent historical row proves delivery.
func (m *UnbriefedCVEMonitor) PublicationObligations(ctx context.Context) ([]storage.ManualPublicationObligation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	facts, err := m.db.InspectManualPublications()
	if err != nil {
		return nil, fmt.Errorf("reading manual publication obligations: %w", err)
	}
	return facts.Obligations, nil
}
func (m *UnbriefedCVEMonitor) checkManualPublicationObligations(ctx context.Context, now time.Time) error {
	obligations, err := m.PublicationObligations(ctx)
	if err != nil {
		return err
	}
	for _, o := range obligations {
		if err = ctx.Err(); err != nil {
			return err
		}
		identity := o.AcceptanceID
		if identity == "" {
			identity = storage.ManualHash([]byte(o.DraftID + "\x00" + o.BriefID + "\x00" + o.IntentSHA256))
		}
		key := manualPublicationStatePrefix + identity
		last, err := m.db.GetDigestState(key)
		if err != nil {
			return err
		}
		if last != nil && now.Sub(last.LastPublished) < m.cfg.RealertInterval {
			continue
		}
		if err = m.db.SaveDigestState(key, now, unbriefedCVEStatePeriod); err != nil {
			return err
		}
		m.logger.Error("manual publication obligation remains outstanding", "error_class", ManualPublicationOutstandingErrorClass, "publication_contract", storage.ManualPublicationContract, "draft_id", o.DraftID, "brief_id", o.BriefID, "acceptance_id", o.AcceptanceID, "intent_sha256", o.IntentSHA256, "phase", o.Phase, "candidate_sha256", o.CandidateSHA256, "source_sha256", o.SourceSHA256, "target_commit", o.TargetCommit, "physical_sends", o.PhysicalSends, "git_ref_accepted", o.GitRefAccepted, "site_delivery", "unknown", "obligation_error", o.Error, "outbox_only", o.OutboxOnly)
	}
	return nil
}
