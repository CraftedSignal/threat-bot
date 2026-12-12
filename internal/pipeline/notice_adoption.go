package pipeline

import (
	"errors"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// ValidateNoticeAdoptionQualification evaluates retained original evidence at
// its original time. It does not infer a past event from current source/logs.
func ValidateNoticeAdoptionQualification(a storage.NoticeAdoption) error {
	if a.Kind == "new" {
		if !a.FirstPublication || a.OriginalHandoff == "" {
			return errors.New("original first-publication handoff missing")
		}
		return nil
	}
	q := a.L3
	if a.Kind != "l3" || q == nil || q.BeforeYAML == "" || q.QualifiedAt.IsZero() || q.Summary == "" || !q.PublicationValidated {
		return errors.New("original L3 qualification missing")
	}
	if _, ok := l3SourceAllowlist[strings.ToLower(strings.TrimSpace(q.Source))]; !ok {
		return errors.New("original L3 source not allowed")
	}
	if q.Route != "merge" && q.Route != "kev-reconcile" {
		return errors.New("unknown original L3 route")
	}
	cooldown := q.Cooldown
	if cooldown == 0 {
		cooldown = 6 * time.Hour
	}
	if cooldown < 0 || q.LastAcceptedAt != nil && q.QualifiedAt.Sub(*q.LastAcceptedAt) < cooldown {
		return errors.New("original L3 was within cooldown")
	}
	var pre, post map[string]any
	if yaml.Unmarshal([]byte(q.BeforeYAML), &pre) != nil || yaml.Unmarshal([]byte(a.SourceYAML), &post) != nil || pre == nil || post == nil {
		return errors.New("original L3 snapshots invalid")
	}
	state, _ := post["claim_state"].(string)
	if state == "disputed" || state == "retracted" {
		return errors.New("original L3 lifecycle inactive")
	}
	before, after := snapshotBriefSignals(pre), snapshotBriefSignals(post)
	level, _ := classifyUpdate(before, after, false, false, false, false, false, false)
	if level != "L3" {
		return errors.New("retained snapshots do not prove an original L3 transition")
	}
	window := q.NotifyWithin
	if window == 0 {
		window = KEVNotifyWithin
	}
	if window < 0 {
		return errors.New("invalid original KEV notification window")
	}
	var added, listed []string
	for cve := range after.kevSet {
		listed = append(listed, cve)
		if !before.kevSet[cve] {
			added = append(added, cve)
		}
	}
	if q.Route == "kev-reconcile" {
		if q.Source != "cisa-kev" || !kevListedWithin(listed, q.KEVListings, q.QualifiedAt, window) {
			return errors.New("original KEV reconciliation was outside listing window")
		}
		return nil
	}
	independent := (after.severity == "critical" && before.severity != "critical") || (after.exploited && !before.exploited && len(after.kevSet) == 0)
	if !independent && len(added) > 0 && !kevListedWithin(added, q.KEVListings, q.QualifiedAt, window) {
		return errors.New("original merge contained only stale KEV news")
	}
	return nil
}
