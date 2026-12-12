package publisher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
	"gopkg.in/yaml.v3"
)

type noticeProjection struct {
	Path, BriefID string
	Content       []byte
	Entry         feedstore.Entry
}
type noticeBrief struct {
	EventID       string   `json:"event_id"`
	Slug          string   `json:"slug"`
	Title         string   `json:"title"`
	Description   string   `json:"description"`
	URL           string   `json:"url"`
	Type          string   `json:"type"`
	Severity      string   `json:"severity"`
	Actors        []string `json:"actors,omitempty"`
	Vendors       []string `json:"vendors,omitempty"`
	Products      []string `json:"products,omitempty"`
	Tags          []string `json:"tags,omitempty"`
	Exploited     bool     `json:"exploited,omitempty"`
	HasPOC        bool     `json:"has_poc,omitempty"`
	IsUpdate      bool     `json:"is_update,omitempty"`
	UpdateSummary string   `json:"update_summary,omitempty"`
}

func (p *Publisher) IsGCS() bool { return p != nil && p.backend == "gcs" }

// NotificationFingerprint binds explicit authority to the publication target,
// receiver contract, reviewed baseline manifest, and transfer epoch.
func (p *Publisher) NotificationFingerprint(receiver, contract, manifest, epoch string) string {
	raw, _ := json.Marshal([]string{"durable-notice-authority-v1", p.storageFingerprint(), receiver, contract, manifest, epoch})
	return ComputeChecksum(raw)
}
func (p *Publisher) ConfigureNotificationCapture(authority string) {
	if p.IsGCS() && p.journal != nil {
		p.journal.ConfigureNoticeCapture(authority)
	}
}
func (p *Publisher) captureNoticeProjection(id, path string, content []byte) error {
	if p.storageTx == nil || p.journal.NoticeCaptureAuthority() == "" {
		return nil
	}
	entry, err := p.storageLookup(path)
	if err != nil {
		return err
	}
	if p.storageTx.notices == nil {
		p.storageTx.notices = map[string]noticeProjection{}
	}
	frontmatter, ok := renderedFrontmatter(content)
	if !ok {
		return errors.New("notice staged Markdown has no frontmatter")
	}
	var identity struct {
		BriefID string `yaml:"brief_id"`
	}
	if err := yaml.Unmarshal(frontmatter, &identity); err != nil {
		return err
	}
	if identity.BriefID == "" {
		return errors.New("notice staged Markdown has no public identity")
	}
	p.storageTx.notices[id] = noticeProjection{Path: path, BriefID: identity.BriefID, Content: append([]byte(nil), content...), Entry: entry}
	return nil
}
func noticePayload(n storage.NoticeIntent, projection noticeProjection, site string) ([]byte, error) {
	raw, ok := renderedFrontmatter(projection.Content)
	if !ok {
		return nil, errors.New("notice public artifact has no frontmatter")
	}
	var f struct {
		Slug, Title, Description, Summary, Type, Severity, ClaimState string
		Severities, Actors, Vendors, Products, Tags                   []string
		Exploited                                                     bool
		HasPOC                                                        bool `yaml:"has_poc"`
	}
	if err := yaml.Unmarshal(raw, &f); err != nil {
		return nil, err
	}
	if strings.TrimSpace(f.Slug) == "" {
		return nil, errors.New("notice public artifact has no slug")
	}
	severity := "medium"
	if f.Severity != "" {
		severity = f.Severity
	}
	if len(f.Severities) > 0 {
		severity = f.Severities[0]
	}
	kind := f.Type
	if kind == "" {
		kind = "coverage"
	}
	description := f.Description
	if description == "" {
		description = f.Summary
	}
	b := noticeBrief{EventID: n.EventID, Slug: f.Slug, Title: f.Title, Description: description, URL: strings.TrimRight(site, "/") + "/briefs/" + f.Slug + "/", Type: kind, Severity: severity, Actors: f.Actors, Vendors: f.Vendors, Products: f.Products, Tags: f.Tags, Exploited: f.Exploited, HasPOC: f.HasPOC, IsUpdate: n.Kind == "l3", UpdateSummary: n.Summary}
	raw, err := json.Marshal(struct {
		Briefs []noticeBrief `json:"briefs"`
	}{[]noticeBrief{b}})
	if err != nil {
		return nil, err
	}
	if len(raw) > 1<<20 {
		return nil, errors.New("notice dispatch exceeds receiver bound")
	}
	return raw, nil
}
func (p *Publisher) noticeBaselineComparable(ctx context.Context, b *storage.NoticeBootstrap) bool {
	if b == nil || !b.Complete || p.storageTx.base == nil {
		return false
	}
	ref, sequence := p.storageTx.base.Root, p.storageTx.base.Sequence
	for step := 0; step < 10000 && sequence >= b.Baseline.Sequence; step++ {
		root, err := p.feedStore.ReadRoot(ctx, feedstore.Feed, ref)
		if err != nil || root.Sequence != sequence {
			return false
		}
		if sequence == b.Baseline.Sequence {
			return ref == b.Baseline.Root
		}
		if root.Previous == nil {
			return false
		}
		ref = *root.Previous
		sequence--
	}
	return false
}
func (p *Publisher) sealStorageNotices(a *storage.PublicationAttempt, plan *storagePlan) error {
	authority := p.journal.NoticeCaptureAuthority()
	if authority == "" {
		return nil
	}
	plan.NoticeAuthority = authority
	bootstrap, err := p.journal.NoticeBootstrap(authority)
	if err != nil {
		return err
	}
	comparable := p.noticeBaselineComparable(context.Background(), bootstrap)
	for _, row := range a.Rows {
		if row.Kind != storage.OutboxKindBrief {
			continue
		}
		projection, ok := p.storageTx.notices[row.ID]
		if !ok {
			continue
		}
		actual, err := p.storageLookup(projection.Path)
		if err != nil {
			return err
		}
		if actual != projection.Entry {
			return errors.New("notice public projection was overwritten in final candidate")
		}
		content, _, err := p.storageRead(projection.Path)
		if err != nil {
			return err
		}
		if ComputeChecksum(content) != actual.Ref.SHA256 || int64(len(content)) != actual.Ref.Size {
			return errors.New("notice final public bytes/ref mismatch")
		}
		projection.Content = content
		payload, err := decodeDraftOutboxPayload(row.Payload)
		if err != nil {
			return err
		}
		var intents []storage.NoticeIntent
		switch payload.Purpose {
		case "editorial":
			intents, err = p.journal.NoticeIntentsForPayload(payload.BriefYAML)
		case "":
			intents, err = p.journal.AdoptedNoticeIntentsForOutbox(row)
		}
		if err != nil {
			return err
		}
		historical, err := p.journal.NoticeHistoryContains(authority, projection.BriefID, projection.Path)
		if err != nil {
			return err
		}
		exists := false
		if p.storageTx.base != nil {
			_, err := p.feedStore.Lookup(context.Background(), feedstore.Feed, p.storageTx.base.Root, projection.Path)
			if err != nil && !errors.Is(err, feedstore.ErrNotFound) {
				return err
			}
			exists = err == nil
		}
		first := comparable && !historical && !exists
		newSelected := false
		for _, n := range intents {
			b := storage.NoticeBinding{Intent: n, BriefID: projection.BriefID, PublicPath: projection.Path, Ref: projection.Entry.Ref, AttemptID: a.ID, PublicationFingerprint: a.Fingerprint}
			adopted, err := p.journal.NoticeAdoptionForEvent(n.EventID)
			if err != nil {
				return err
			}
			if adopted != nil && (adopted.PublicPath != projection.Path || adopted.BriefID != projection.BriefID) {
				return errors.New("adopted event differs from staged public identity")
			}
			switch n.Kind {
			case "new":
				switch {
				case !comparable:
					b.Decision = "missing or incomparable complete public baseline; no backfill"
				case adopted == nil && (historical || exists):
					b.Decision = "already-public identity"
				case newSelected:
					b.Decision = "covered by first-publication event"
				default:
					newSelected = true
				}
			case "l3":
				if first || !exists {
					b.Decision = "covered by first publication; no update alongside NEW"
				}
			default:
				return errors.New("unknown notice kind")
			}
			b.Body, err = noticePayload(n, projection, p.publicationSiteURL())
			if err != nil {
				return err
			}
			if err := p.journal.SealNoticeCandidate(a.ID, b); err != nil {
				return err
			}
			plan.Notices = append(plan.Notices, b)
		}
		plan.NoticeHistory = append(plan.NoticeHistory, storage.NoticeHistory{BriefID: projection.BriefID, PublicPath: projection.Path})
	}
	return nil
}

// VerifyNoticeServed proves current exact content, never ancestry alone. It is
// independent of paid admission and performs no authenticated Git requests.
func (p *Publisher) VerifyNoticeServed(ctx context.Context, b storage.NoticeBinding) error {
	if p.journal == nil || b.Intent.Authority != p.journal.NoticeCaptureAuthority() || b.PublicationFingerprint != p.storageFingerprint() {
		return errors.New("notice authority mismatch")
	}
	ctx, cancel := context.WithTimeout(ctx, paidAckTimeout)
	defer cancel()
	if err := p.initializeStorage(); err != nil {
		return err
	}
	draft, err := p.journal.GetDraft(b.Intent.DraftID)
	if err != nil {
		return err
	}
	if draft.BriefYAML != b.Intent.SourceYAML || storage.NoticeHash(draft.BriefYAML) != b.Intent.Revision || draft.Status == storage.StatusRejected {
		return storage.ErrNoticeSuperseded
	}
	var state struct {
		ClaimState string `yaml:"claim_state"`
	}
	if err := yaml.Unmarshal([]byte(draft.BriefYAML), &state); err != nil {
		return err
	}
	if state.ClaimState == "disputed" || state.ClaimState == "retracted" {
		return storage.ErrNoticeSuperseded
	}
	if draft.Status != storage.StatusApproved {
		return errors.New("notice source is not currently approved")
	}
	if err := p.ValidatePublication(draft.BriefYAML); err != nil {
		return fmt.Errorf("notice source publication eligibility: %w", err)
	}
	current, _, err := p.feedStore.ReadHead(ctx, feedstore.Feed)
	if err != nil {
		return err
	}
	entry, body, err := p.feedStore.Resolve(ctx, feedstore.Feed, current.Root, b.PublicPath)
	if errors.Is(err, feedstore.ErrNotFound) {
		return storage.ErrNoticeSuperseded
	}
	if err != nil {
		return err
	}
	if !noticeEntryMatches(entry, b.Ref) {
		return storage.ErrNoticeSuperseded
	}
	if err := noticePublicLifecycle(body); err != nil {
		return err
	}
	ack, err := p.fetchPaidPublicAck(ctx)
	if err != nil {
		return err
	}
	web, _, err := p.feedStore.ReadHead(ctx, feedstore.Web)
	if err != nil {
		return err
	}
	if web.Root != ack.Web.Root || web.Sequence != ack.Web.Sequence {
		return errors.New("notice acknowledgment is not current Web selection")
	}
	root, err := p.feedStore.ReadRoot(ctx, feedstore.Web, ack.Web.Root)
	if err != nil {
		return err
	}
	if root.Sequence != ack.Web.Sequence || root.Source == nil || *root.Source != ack.Source {
		return errors.New("notice acknowledgment source mismatch")
	}
	entry, body, err = p.feedStore.Resolve(ctx, feedstore.Feed, ack.Source.Root, b.PublicPath)
	if err != nil {
		return err
	}
	if !noticeEntryMatches(entry, b.Ref) {
		return errors.New("notice public Web source has not selected exact owed content")
	}
	if err := noticePublicLifecycle(body); err != nil {
		return err
	}
	owed := []storage.PaidServedReceipt{{AttemptID: b.AttemptID, Digest: b.Digest, Root: b.Root, Sequence: b.Sequence}}
	if err := p.verifyPaidFeedCoverage(ctx, feedstore.Source{Root: current.Root, Sequence: current.Sequence}, owed, paidServedAncestryLimit); err != nil {
		return err
	}
	if err := p.verifyPaidFeedCoverage(ctx, ack.Source, owed, paidServedAncestryLimit); err != nil {
		return err
	}
	// The public acknowledgment may take seconds. Re-read local ownership and
	// the selected Feed after it, before allowing a request to leave the process.
	latest, err := p.journal.GetDraft(b.Intent.DraftID)
	if err != nil {
		return err
	}
	if latest.BriefYAML != b.Intent.SourceYAML || latest.Status == storage.StatusRejected {
		return storage.ErrNoticeSuperseded
	}
	if latest.Status != storage.StatusApproved {
		return errors.New("notice source approval changed during proof")
	}
	final, _, err := p.feedStore.ReadHead(ctx, feedstore.Feed)
	if err != nil {
		return err
	}
	if final.Root != current.Root || final.Sequence != current.Sequence {
		return errors.New("notice Feed selection changed during proof")
	}
	return nil
}
func noticeEntryMatches(e feedstore.Entry, r feedstore.Ref) bool {
	return e.Kind == "public-input" && e.MediaType == "text/markdown; charset=utf-8" && e.Ref == r
}
func noticePublicLifecycle(body []byte) error {
	raw, ok := renderedFrontmatter(body)
	if !ok {
		return errors.New("invalid notice public frontmatter")
	}
	var f struct {
		ClaimState string `yaml:"claim_state"`
		Slug       string `yaml:"slug"`
	}
	if err := yaml.Unmarshal(raw, &f); err != nil {
		return err
	}
	if f.Slug == "" {
		return errors.New("notice public slug missing")
	}
	if f.ClaimState == "disputed" || f.ClaimState == "retracted" {
		return storage.ErrNoticeSuperseded
	}
	return nil
}

// RecoverNoticeBindings reconciles existing operations without replaying a
// publication, invoking a model, or acquiring paid admission.
func (p *Publisher) RecoverNoticeBindings(ctx context.Context) error {
	if !p.IsGCS() || p.journal == nil {
		return errors.New("notice recovery requires GCS journal")
	}
	unlock, err := p.journal.LockPublication()
	if err != nil {
		return err
	}
	defer unlock()
	a, err := p.journal.UnresolvedPublicationAttempt("feed")
	if err != nil || a == nil {
		return err
	}
	if a.Fingerprint != p.storageFingerprint() {
		return errors.New("notice recovery publication authority changed")
	}
	if a.State == "preparing" || a.Digest == "" {
		return nil
	}
	if err := p.initializeStorage(); err != nil {
		return err
	}
	out, err := p.feedStore.Reconcile(ctx, feedstore.Feed, feedstore.Operation{ID: a.ID, PayloadSHA256: a.Digest}, feedstore.Ref{}, 10000)
	if errors.Is(err, feedstore.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if out.Status != "committed" {
		return errors.New("notice publication not proven committed")
	}
	if a.State != "committed" {
		if a.State == "sealed" {
			if err := p.journal.MarkPublicationUnknown(a.ID); err != nil {
				return err
			}
		}
		raw, _ := json.Marshal(out)
		if err := p.journal.ConfirmPublicationAttempt(a.ID, raw); err != nil {
			return err
		}
	}
	return p.journal.BindCommittedNotices(a.ID)
}
