package publisher

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/pipeline"
	"github.com/craftedsignal/threat-bot/internal/scraper"
)

// EPSSRefreshConfig holds parameters for the periodic EPSS refresh job.
type EPSSRefreshConfig struct {
	Interval      time.Duration
	MinScoreDelta float64
}

const acceptedCVERiskConflict = "accepted CVE risk data conflicts across briefs"

// kevMembership is a CVE's standing in the CISA KEV catalog.
type kevMembership int

const (
	kevUnknown   kevMembership = iota // the catalog has not loaded
	kevNotListed                      // the loaded catalog does not list the CVE
	kevListed
)

func lookupKEV(kev *scraper.KEVCatalog, cveID string) kevMembership {
	listed, known := kev.Lookup(cveID)
	switch {
	case !known:
		return kevUnknown
	case listed:
		return kevListed
	}
	return kevNotListed
}

// applyEPSSUpdate checks if a CVE's EPSS score or KEV listing has changed
// enough to warrant an update. While KEV membership is unknown the CVE's KEV
// fields are left as they are.
func applyEPSSUpdate(old BundleCVE, newEPSS, newPct float64, kev kevMembership, minDelta float64) (changed bool, updated BundleCVE) {
	updated = old
	updated.EPSS = newEPSS
	updated.EPSSPercentile = newPct
	kevFlipped := false
	if kev != kevUnknown {
		updated.KEV = kev == kevListed
		updated.KEVStatus = "false"
		if updated.KEV {
			updated.KEVStatus = "true"
		}
		kevFlipped = updated.KEV != old.KEV || old.KEVStatus == "unknown"
	}

	epssDelta := math.Abs(newEPSS - old.EPSS)
	changed = epssDelta >= minDelta || kevFlipped
	return changed, updated
}

// RefreshEPSS runs the daily EPSS refresh job. It downloads fresh EPSS scores
// and scans accepted risk before refreshing the feed one segment at a time.
// Briefs whose CVE scores moved get their priority recomputed, and each changed
// segment blob is staged before the next refresh read. Neither pass retains
// more than one decrypted segment.
// The segments, CVE metadata, changelog, and manifest become visible through
// one branch update. The CVE metadata index is rebuilt from every segment,
// preserving independently accepted canonical risk for conflicting held CVEs.
// kev is the CISA KEV catalog; while it has not loaded, KEV fields are kept.
func (p *Publisher) RefreshEPSS(epssCache *scraper.EPSSCache, kev *scraper.KEVCatalog, cfg EPSSRefreshConfig, logger *slog.Logger) error {
	if err := epssCache.RefreshIfOlderThan(cfg.Interval); err != nil {
		return fmt.Errorf("refreshing EPSS cache: %w", err)
	}
	heldCVEs := make(map[string]bool)
	nested := p.publication != nil
	for {
		err := p.withAtomicPublication("chore: publish EPSS refresh", func() error {
			return p.refreshEPSSRelease(epssCache, kev, cfg, logger, heldCVEs)
		})
		// Only retry an explicitly aborted transaction. In particular, a joined
		// abort failure must not be mistaken for a safe retry.
		hold, ok := err.(*epssEditorialHold)
		if !ok || nested {
			return err
		}
		added := false
		for _, id := range hold.cves {
			if !heldCVEs[id] {
				heldCVEs[id] = true
				added = true
			}
		}
		if !added {
			return fmt.Errorf("EPSS editorial hold made no progress: %w", hold)
		}
		logger.Warn("EPSS CVEs held for editorial review", "brief_id", hold.briefID, "held_cve_count", len(hold.cves), "error", hold.reason)
	}
}

type epssEditorialHold struct {
	briefID string
	cves    []string
	reason  error
}

func (e *epssEditorialHold) Error() string {
	return fmt.Sprintf("EPSS hold %s: %v", e.briefID, e.reason)
}

func epssBriefCVEs(b BundleBrief) []string {
	var ids []string
	for _, cve := range b.CVEs {
		if id := strings.ToUpper(strings.TrimSpace(cve.ID)); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

func (p *Publisher) refreshEPSSRelease(epssCache *scraper.EPSSCache, kev *scraper.KEVCatalog, cfg EPSSRefreshConfig, logger *slog.Logger, heldCVEs map[string]bool) error {
	manifest, manifestSHA, err := p.fetchManifest()
	if err != nil {
		return fmt.Errorf("fetching manifest: %w", err)
	}

	changelog, changelogSHA, err := p.fetchChangelog()
	if err != nil {
		return fmt.Errorf("fetching changelog: %w", err)
	}

	if err := requireCurrentSegments(manifest.Segments); err != nil {
		return err
	}
	conflictingCVEs, err := p.acceptedCVERiskConflicts(manifest.Segments, epssCache, kev, cfg.MinScoreDelta, heldCVEs)
	if err != nil {
		return err
	}
	runTime := p.publicationTime()
	anchors, err := p.heldConflictingRiskAnchors(manifest, heldCVEs, conflictingCVEs, runTime)
	if err != nil {
		return err
	}
	scores := make(map[string]CVEScore)
	var discovered []string
	var firstReview error
	var firstReviewBrief string
	var scoreErr error
	modifiedSegments := 0
	now := runTime.Format(time.RFC3339)
	for _, selected := range slices.Clone(manifest.Segments) {
		seg := &selected
		segContent, segSHA, fetchErr := p.fetchManifestSegment(*seg)
		if fetchErr != nil {
			return fmt.Errorf("fetching manifest segment %s: %w", seg.Path, fetchErr)
		}

		changedBriefs := refreshSegmentEPSSChangesWithConflictsAt(segContent, epssCache, kev, cfg.MinScoreDelta, changelog, runTime, heldCVEs, conflictingCVEs)
		if len(changedBriefs) > 0 {
			key := physicalSegmentKey(seg.Path)
			if err := p.writeSegmentParts(manifest, key, segContent, segSHA, now); err != nil {
				return fmt.Errorf("writing EPSS segment %s: %w", key, err)
			}
			for _, brief := range segContent.Briefs {
				if _, changed := changedBriefs[brief.ID]; !changed {
					continue
				}
				// Only existing approved public documents are refreshed. Suppressed
				// historical records have no public document to mutate.
				existing, _, readErr := p.fetchJSONFile(publicMarkdownPath(brief))
				if readErr != nil {
					return readErr
				}
				if len(existing) > 0 {
					if err := p.publishBriefMarkdown(brief); err != nil {
						var review *publicBriefReviewError
						if errors.As(err, &review) {
							ids := epssBriefCVEs(brief)
							if len(ids) == 0 {
								return fmt.Errorf("required EPSS Markdown %s: %w", brief.ID, err)
							}
							discovered = append(discovered, ids...)
							logger.Warn("EPSS brief needs editorial review", "brief_id", brief.ID, "cves", ids, "error", err)
							if firstReview == nil {
								firstReview, firstReviewBrief = err, brief.ID
							}
							continue
						}
						return fmt.Errorf("required EPSS Markdown %s: %w", brief.ID, err)
					}
				}
			}

			modifiedSegments++
		}
		if err := addCVEScores(scores, segContent.Briefs, anchors); err != nil && scoreErr == nil {
			scoreErr = err
		}
	}

	// An editorial failure invalidates this entire staged attempt. Discover all
	// failures before aborting so one clean retry can hold their CVEs globally.
	// Other CVEs in a shared brief may still be refreshed independently.
	var expanded []string
	seen := make(map[string]bool)
	for _, id := range discovered {
		if !heldCVEs[id] && !seen[id] {
			seen[id] = true
			expanded = append(expanded, id)
		}
	}
	if len(expanded) > 0 {
		slices.Sort(expanded)
		return &epssEditorialHold{briefID: firstReviewBrief, cves: expanded, reason: firstReview}
	}
	if scoreErr != nil {
		return scoreErr
	}

	if modifiedSegments == 0 {
		logger.Info("EPSS refresh: no changes detected")
		return nil
	}

	// Build and upload CVE metadata.
	cveJSON, err := json.Marshal(&CVEMetadata{
		LastRefresh: time.Now().UTC().Format(time.RFC3339),
		Scores:      scores,
	})
	if err != nil {
		return fmt.Errorf("marshalling CVE metadata: %w", err)
	}
	cveManifest, err := encryptRaw(cveJSON, bundleVersion(), now, p.publicKey)
	if err != nil {
		return fmt.Errorf("encrypting CVE metadata: %w", err)
	}
	cveSHA, shaErr := p.getFileSHA(cveMetadataPath)
	if shaErr != nil {
		return fmt.Errorf("checking existing CVE metadata: %w", shaErr)
	}
	cveChecksum, err := p.putFile(cveMetadataPath, cveManifest, cveSHA, "chore: update CVE metadata (EPSS refresh)")
	if err != nil {
		return fmt.Errorf("pushing CVE metadata: %w", err)
	}
	var cveExtensions map[string]json.RawMessage
	if manifest.CVEMeta != nil {
		cveExtensions = manifest.CVEMeta.extra
	}
	manifest.CVEMeta = &CVEMetaEntry{extra: cveExtensions,
		Path:     cveMetadataPath,
		Checksum: cveChecksum,
	}

	// Prune and upload changelog.
	changelog.Prune(7*24*time.Hour, 50)
	if err := p.putJSONFile(changelogPath, changelog, changelogSHA, "chore: update changelog (EPSS refresh)"); err != nil {
		return fmt.Errorf("pushing changelog: %w", err)
	}
	if len(changelog.Entries) > 0 {
		var changelogExtensions map[string]json.RawMessage
		if manifest.ChangelogRef != nil {
			changelogExtensions = manifest.ChangelogRef.extra
		}
		manifest.ChangelogRef = &ChangelogEntry{extra: changelogExtensions,
			Path:  changelogPath,
			Since: changelog.Entries[0].Timestamp,
		}
	}

	// Upload manifest.
	if err := p.putJSONFile(manifestPath, manifest, manifestSHA, "chore: update manifest (EPSS refresh)"); err != nil {
		return fmt.Errorf("pushing manifest: %w", err)
	}

	if err := p.PublishSTIXBundle(); err != nil {
		return fmt.Errorf("required EPSS STIX: %w", err)
	}
	p.afterPublicationCommit(func() {
		logger.Info("EPSS refresh complete", "modified_segments", modifiedSegments)
	})
	return nil
}

// refreshSegmentEPSS applies fresh EPSS scores and KEV status to the briefs of
// one segment, recomputing the priority of every brief whose CVE scores moved,
// and reports whether any brief changed.
func refreshSegmentEPSS(segContent *SegmentContent, epssCache *scraper.EPSSCache, kev *scraper.KEVCatalog, minScoreDelta float64, changelog *Changelog) bool {
	return len(refreshSegmentEPSSChangesAt(segContent, epssCache, kev, minScoreDelta, changelog, time.Now())) > 0
}

func refreshSegmentEPSSChangesAt(segContent *SegmentContent, epssCache *scraper.EPSSCache, kev *scraper.KEVCatalog, minScoreDelta float64, changelog *Changelog, refreshedAt time.Time) map[string]struct{} {
	return refreshSegmentEPSSChangesWithHolds(segContent, epssCache, kev, minScoreDelta, changelog, refreshedAt, nil)
}

func refreshSegmentEPSSChangesWithHolds(segContent *SegmentContent, epssCache *scraper.EPSSCache, kev *scraper.KEVCatalog, minScoreDelta float64, changelog *Changelog, refreshedAt time.Time, heldCVEs map[string]bool) map[string]struct{} {
	return refreshSegmentEPSSChangesWithConflictsAt(segContent, epssCache, kev, minScoreDelta, changelog, refreshedAt, heldCVEs, nil)
}

func refreshSegmentEPSSChangesWithConflictsAt(segContent *SegmentContent, epssCache *scraper.EPSSCache, kev *scraper.KEVCatalog, minScoreDelta float64, changelog *Changelog, refreshedAt time.Time, heldCVEs map[string]bool, conflictingCVEs map[string]struct{}) map[string]struct{} {
	changedBriefs := make(map[string]struct{})
	for i, brief := range segContent.Briefs {
		segContent.Briefs[i].CVEs = slices.Clone(brief.CVEs)
		briefChanged := false
		for j, cve := range brief.CVEs {
			if heldCVEs[strings.ToUpper(strings.TrimSpace(cve.ID))] {
				continue
			}
			epssScore, found := epssCache.Lookup(cve.ID)
			if !found {
				continue
			}
			changed, updated := applyEPSSUpdate(cve, epssScore.EPSS, epssScore.Percentile, lookupKEV(kev, cve.ID), minScoreDelta)
			// Reconcile the group without creating a revision for an
			// occurrence that already has the authoritative risk values.
			if _, conflicting := conflictingCVEs[cve.ID]; conflicting && derivedCVERisk(cve) != derivedCVERisk(updated) {
				changed = true
			}
			if changed {
				segContent.Briefs[i].CVEs[j] = updated
				briefChanged = true
			}
		}

		if briefChanged {
			// Preserve non-CVE signals and recompute CVE signals from fresh data.
			cveSignalSet := map[string]bool{
				"epss_high": true, "epss_medium": true, "kev": true,
				"cvss_critical": true, "cvss_high": true,
			}
			signalPoints := map[string]int{
				"high_confidence_source": 2, "medium_confidence_source": 1,
				"corroborated": 2, "watchlist_match": 2,
				"has_rules": 1, "has_iocs": 1, "active_exploitation": 3,
			}
			nonCVEScore := 0
			var nonCVESignals []string
			for _, s := range brief.PrioritySignals {
				if !cveSignalSet[s] {
					nonCVESignals = append(nonCVESignals, s)
					nonCVEScore += signalPoints[s]
				}
			}

			// Compute fresh CVE score.
			var pipelineCVEs []pipeline.BundleCVE
			for _, c := range segContent.Briefs[i].CVEs {
				pipelineCVEs = append(pipelineCVEs, pipeline.BundleCVE{
					ID: c.ID, EPSS: c.EPSS, EPSSPercentile: c.EPSSPercentile,
					CVSS: c.CVSS, KEV: c.KEV,
				})
			}
			cveResult := pipeline.ComputePriority(pipeline.PriorityInput{CVEs: pipelineCVEs})

			// Merge non-CVE + fresh CVE signals.
			totalScore := nonCVEScore + cveResult.Score
			allSignals := append(nonCVESignals, cveResult.Signals...)

			tier := "low"
			if totalScore >= 7 {
				tier = "critical"
			} else if totalScore >= 4 {
				tier = "high"
			} else if totalScore >= 2 {
				tier = "medium"
			}

			segContent.Briefs[i].Priority = tier
			segContent.Briefs[i].PriorityScore = totalScore
			segContent.Briefs[i].PrioritySignals = allSignals

			current := NormalizePublicationMetadata(segContent.Briefs[i])
			previous := NormalizePublicationMetadata(brief)
			current.Revision = previous.Revision + 1
			current.RevisionHistory = slices.Clone(previous.RevisionHistory)
			state, _ := publicationStateJSON(current)
			revisionAt := refreshedAt.UTC().Truncate(time.Second)
			floor, _ := time.Parse(time.RFC3339Nano, previous.PublishedAt)
			if n := len(previous.RevisionHistory); n > 0 {
				last, _ := time.Parse(time.RFC3339Nano, previous.RevisionHistory[n-1].At)
				if last.After(floor) {
					floor = last
				}
			}
			if !revisionAt.After(floor) {
				revisionAt = floor.UTC().Truncate(time.Second).Add(time.Second)
			}
			current.RevisionHistory = append(current.RevisionHistory, BundleRevision{Revision: current.Revision, At: revisionAt.Format(time.RFC3339), Checksum: "sha256:" + ComputeChecksum(state), Summary: "Refreshed derived CVE risk data", ChangedFields: []string{"cves", "priority", "priority_score", "priority_signals"}, Maintenance: true})
			segContent.Briefs[i] = current
			changelog.RecordUpdate(brief.ID, []string{"cves.epss", "priority"})
			changedBriefs[brief.ID] = struct{}{}
		}
	}
	return changedBriefs
}

type cveDerivedRisk struct {
	epss       float64
	percentile float64
	kev        bool
}

func derivedCVERisk(cve BundleCVE) cveDerivedRisk {
	return cveDerivedRisk{epss: cve.EPSS, percentile: cve.EPSSPercentile, kev: cve.KEV}
}

// acceptedCVERiskConflicts scans the same transaction-pinned accepted segments
// before any refresh writes. Only derived risk tuples are retained, so both
// passes hold one decrypted segment at a time. Reconcile groups whose accepted
// values disagree or whose ordinary updates would leave them inconsistent.
// Held CVEs retain their accepted tuples without any prospective update.
func (p *Publisher) acceptedCVERiskConflicts(segments []SegmentEntry, epssCache *scraper.EPSSCache, kev *scraper.KEVCatalog, minScoreDelta float64, heldCVEs map[string]bool) (map[string]struct{}, error) {
	type riskTransition struct {
		accepted, refreshed cveDerivedRisk
	}
	accepted := make(map[string]riskTransition)
	conflicting := make(map[string]struct{})
	for _, entry := range segments {
		content, _, err := p.fetchManifestSegment(entry)
		if err != nil {
			return nil, fmt.Errorf("reading accepted CVE risk from %s: %w", entry.Path, err)
		}
		for _, brief := range content.Briefs {
			for _, cve := range brief.CVEs {
				risk := riskTransition{accepted: derivedCVERisk(cve), refreshed: derivedCVERisk(cve)}
				if !heldCVEs[strings.ToUpper(strings.TrimSpace(cve.ID))] {
					if score, found := epssCache.Lookup(cve.ID); found {
						if changed, updated := applyEPSSUpdate(cve, score.EPSS, score.Percentile, lookupKEV(kev, cve.ID), minScoreDelta); changed {
							risk.refreshed = derivedCVERisk(updated)
						}
					}
				}
				if previous, exists := accepted[cve.ID]; exists && previous != risk {
					conflicting[cve.ID] = struct{}{}
				}
				accepted[cve.ID] = risk
			}
		}
	}
	return conflicting, nil
}

// heldConflictingRiskAnchors reads the same transaction-pinned canonical index
// only when historical held snapshots disagree. It cannot infer authority from
// brief order or dates, and does not apply today's source data to held work.
func (p *Publisher) heldConflictingRiskAnchors(manifest *SegmentManifest, heldCVEs map[string]bool, conflictingCVEs map[string]struct{}, runTime time.Time) (map[string]CVEScore, error) {
	var ids []string
	for id := range conflictingCVEs {
		if heldCVEs[strings.ToUpper(strings.TrimSpace(id))] {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	slices.Sort(ids)
	anchors, err := p.acceptedRiskAnchors(manifest, ids, runTime)
	if err != nil {
		return nil, fmt.Errorf("%s: %s: %w", acceptedCVERiskConflict, strings.Join(ids, ", "), err)
	}
	return anchors, nil
}

func (p *Publisher) acceptedRiskAnchors(manifest *SegmentManifest, ids []string, runTime time.Time) (map[string]CVEScore, error) {
	if manifest.CVEMeta == nil || manifest.CVEMeta.Path != cveMetadataPath || manifest.CVEMeta.Checksum == "" {
		return nil, errors.New("canonical CVE metadata reference is missing or invalid")
	}
	raw, _, err := p.fetchJSONFile(manifest.CVEMeta.Path)
	if err != nil {
		return nil, fmt.Errorf("reading canonical CVE metadata: %w", err)
	}
	if raw == nil || ComputeChecksum(raw) != strings.TrimPrefix(manifest.CVEMeta.Checksum, "sha256:") {
		return nil, errors.New("canonical CVE metadata manifest checksum mismatch")
	}
	var envelope BundleManifest
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, fmt.Errorf("parsing canonical CVE metadata envelope: %w", err)
	}
	plaintext, err := openManifest(&envelope, p.publicKey)
	if err != nil {
		return nil, fmt.Errorf("opening canonical CVE metadata: %w", err)
	}
	if ComputeChecksum(plaintext) != strings.TrimPrefix(envelope.Checksum, "sha256:") {
		return nil, errors.New("canonical CVE metadata plaintext checksum mismatch")
	}
	var metadata struct {
		LastRefresh string                     `json:"last_refresh"`
		Scores      map[string]json.RawMessage `json:"scores"`
	}
	if err := json.Unmarshal(plaintext, &metadata); err != nil {
		return nil, fmt.Errorf("parsing canonical CVE metadata: %w", err)
	}
	acceptedAt, err := time.Parse(time.RFC3339Nano, metadata.LastRefresh)
	if err != nil || acceptedAt.IsZero() || acceptedAt.After(runTime) {
		return nil, errors.New("canonical CVE metadata refresh scope is missing or invalid")
	}
	anchors := make(map[string]CVEScore, len(ids))
	for _, id := range ids {
		var score CVEScore
		var fields map[string]json.RawMessage
		rawScore := metadata.Scores[id]
		if err := json.Unmarshal(rawScore, &fields); err != nil {
			return nil, fmt.Errorf("canonical risk for %s is missing or invalid", id)
		}
		for _, field := range []string{"epss", "epss_percentile", "cvss"} {
			if value, found := fields[field]; !found || strings.TrimSpace(string(value)) == "null" {
				return nil, fmt.Errorf("canonical risk for %s has no %s", id, field)
			}
		}
		if strings.TrimSpace(string(fields["kev"])) == "null" || json.Unmarshal(rawScore, &score) != nil ||
			math.IsNaN(score.EPSS) || math.IsInf(score.EPSS, 0) || score.EPSS < 0 || score.EPSS > 1 ||
			math.IsNaN(score.EPSSPercentile) || math.IsInf(score.EPSSPercentile, 0) || score.EPSSPercentile < 0 || score.EPSSPercentile > 1 ||
			math.IsNaN(score.CVSS) || math.IsInf(score.CVSS, 0) || score.CVSS < 0 || score.CVSS > 10 {
			return nil, fmt.Errorf("canonical risk for %s is invalid", id)
		}
		anchors[id] = score
	}
	return anchors, nil
}

// addCVEScores records the scores of every CVE the briefs carry. A CVE that
// appears in several briefs must have the same accepted refreshed risk data,
// unless its held historical snapshots use a validated canonical anchor.
func addCVEScores(scores map[string]CVEScore, briefs []BundleBrief, anchors map[string]CVEScore) error {
	for _, brief := range briefs {
		// An anchor reconciles distinct historical snapshots, never conflicting
		// rows inside one snapshot. Keep the existing no-anchor equality gate.
		for _, cve := range brief.CVEs {
			if _, anchored := anchors[cve.ID]; anchored {
				if err := addCVEScores(make(map[string]CVEScore), []BundleBrief{brief}, nil); err != nil {
					return err
				}
				break
			}
		}
		for _, cve := range brief.CVEs {
			if anchor, ok := anchors[cve.ID]; ok {
				scores[cve.ID] = anchor
				continue
			}
			if previous, ok := scores[cve.ID]; ok && (cveDerivedRisk{epss: previous.EPSS, percentile: previous.EPSSPercentile, kev: previous.KEV}) != derivedCVERisk(cve) {
				return fmt.Errorf("%s: %s", acceptedCVERiskConflict, cve.ID)
			}
			scores[cve.ID] = CVEScore{
				EPSS:           cve.EPSS,
				EPSSPercentile: cve.EPSSPercentile,
				CVSS:           cve.CVSS,
				KEV:            cve.KEV,
			}
		}
	}
	return nil
}
