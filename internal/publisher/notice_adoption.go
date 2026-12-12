package publisher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/craftedsignal/threat-bot/internal/pipeline"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
	"gopkg.in/yaml.v3"
)

func (p *Publisher) verifyNoticeBootstrapBaseline(ctx context.Context, b storage.NoticeBootstrap) (map[string]string, error) {
	if !b.Complete || b.BaselineSource == "" || b.Baseline.Sequence == 0 {
		return nil, errors.New("complete trusted public baseline required")
	}
	head, _, err := p.feedStore.ReadHead(ctx, feedstore.Feed)
	if err != nil {
		return nil, err
	}
	ref, sequence := head.Root, head.Sequence
	found := false
	for step := 0; step < 10000 && sequence >= b.Baseline.Sequence; step++ {
		root, err := p.feedStore.ReadRoot(ctx, feedstore.Feed, ref)
		if err != nil {
			return nil, err
		}
		if root.Sequence != sequence {
			return nil, errors.New("noncontiguous public baseline ancestry")
		}
		if sequence == b.Baseline.Sequence {
			found = ref == b.Baseline.Root
			break
		}
		if root.Previous == nil {
			break
		}
		ref = *root.Previous
		sequence--
	}
	if !found {
		return nil, errors.New("public baseline missing or incomparable")
	}
	history := map[string]bool{}
	historicalID := map[string]bool{}
	for _, h := range b.History {
		key := h.BriefID + "\x00" + h.PublicPath
		if h.BriefID == "" || h.PublicPath == "" || history[key] {
			return nil, errors.New("invalid or duplicate reviewed public history")
		}
		history[key] = true
		historicalID[h.BriefID] = true
	}
	entries, err := p.feedStore.Walk(ctx, feedstore.Feed, b.Baseline.Root, 100000)
	if err != nil {
		return nil, err
	}
	actual := map[string]string{}
	for path, entry := range entries {
		if !strings.HasPrefix(path, publicMarkdownDir) || !strings.HasSuffix(path, ".md") {
			continue
		}
		if entry.Kind != "public-input" || entry.MediaType != "text/markdown; charset=utf-8" {
			return nil, errors.New("invalid baseline public Markdown entry")
		}
		_, body, err := p.feedStore.Resolve(ctx, feedstore.Feed, b.Baseline.Root, path)
		if err != nil {
			return nil, err
		}
		fm, ok := renderedFrontmatter(body)
		if !ok {
			return nil, errors.New("baseline public Markdown frontmatter missing")
		}
		var identity struct {
			BriefID string `yaml:"brief_id"`
			Slug    string `yaml:"slug"`
		}
		if yaml.Unmarshal(fm, &identity) != nil || identity.BriefID == "" || identity.Slug == "" {
			return nil, errors.New("baseline public identity missing")
		}
		if !history[identity.BriefID+"\x00"+path] {
			return nil, errors.New("reviewed history omits an actual baseline public identity")
		}
		actual[path] = identity.BriefID
	}
	for _, row := range b.Backlog {
		if row.Classification == "unresolved" {
			return nil, errors.New("unresolved backlog classification blocks adoption")
		}
		if row.Classification == "digest" {
			continue
		}
		if row.Classification == "already-public" {
			if row.Provenance == "" || row.EvidenceSHA256 == "" || !history[row.BriefID+"\x00"+row.PublicPath] {
				return nil, errors.New("already-public classification lacks trusted reviewed public history")
			}
			continue
		}
		a := row.Adoption
		if a == nil {
			return nil, errors.New("owed backlog source evidence missing")
		}
		if row.Classification == "owed-first-publication" {
			if historicalID[row.BriefID] || actual[row.PublicPath] != "" {
				return nil, errors.New("previously public identity cannot be reclassified NEW")
			}
			for _, h := range b.History {
				if h.PublicPath == row.PublicPath {
					return nil, errors.New("historical public path cannot be reclassified NEW")
				}
			}
		}
		if row.Classification == "owed-l3" && actual[row.PublicPath] != row.BriefID {
			return nil, errors.New("owed L3 lacks existing baseline public identity")
		}
	}
	return actual, nil
}

// AdoptNoticeBacklog is explicit local capture, never dispatch or publication.
// Feed reads verify actual trusted history; the publication lock keeps journal
// capture ordered with sealing. SQLite compares all current bytes atomically.
func (p *Publisher) AdoptNoticeBacklog(ctx context.Context, authority, manifestDigest string) error {
	if p.journal == nil {
		return errors.New("GCS adoption journal missing")
	}
	b, err := p.journal.NoticeBootstrap(authority)
	if err != nil {
		return err
	}
	if b == nil || b.ManifestDigest != manifestDigest {
		return errors.New("reviewed bootstrap missing")
	}
	return p.adoptNoticeManifest(ctx, b, false)
}
func (p *Publisher) AdoptNoticeManifest(ctx context.Context, b storage.NoticeBootstrap) error {
	return p.adoptNoticeManifest(ctx, &b, true)
}
func (p *Publisher) adoptNoticeManifest(ctx context.Context, b *storage.NoticeBootstrap, install bool) error {
	authority, manifestDigest := b.Authority, b.ManifestDigest
	if !p.IsGCS() || p.journal == nil || p.journal.NoticeCaptureAuthority() != authority {
		return errors.New("GCS adoption authority mismatch")
	}
	unlock, err := p.journal.LockPublication()
	if err != nil {
		return err
	}
	defer unlock()
	if err := p.initializeStorage(); err != nil {
		return err
	}
	if b.ManifestDigest != manifestDigest || storage.NoticeManifestDigest(*b, b.History) != manifestDigest {
		return errors.New("exact canonical reviewed manifest required")
	}
	rows, err := p.journal.ListPublishOutbox()
	if err != nil {
		return err
	}
	if _, err := p.verifyNoticeBootstrapBaseline(ctx, *b); err != nil {
		return err
	}
	byID := map[string]storage.OutboxRow{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	projections := map[string]storage.NoticePublicRevision{}
	for _, row := range b.Backlog {
		if row.Classification == "already-public" {
			if err := p.verifyAlreadyPublicNoticeRow(ctx, *b, row, byID[row.ID]); err != nil {
				return err
			}
			continue
		}
		if row.Classification != "owed-first-publication" && row.Classification != "owed-l3" {
			continue
		}
		a := row.Adoption
		if a == nil {
			return errors.New("owed source evidence missing")
		}
		r, ok := byID[row.ID]
		if !ok || r.Kind != storage.OutboxKindBrief || r.Seq != row.Seq || storage.NoticeHash(r.Payload) != row.PayloadSHA256 {
			return errors.New("reviewed source row changed")
		}
		payload, err := decodeDraftOutboxPayload(r.Payload)
		if err != nil {
			return err
		}
		if payload.BriefYAML != a.SourceYAML || storage.NoticeHash(a.SourceYAML) != a.Revision {
			return errors.New("reviewed source bytes do not match frozen outbox")
		}
		brief, err := ParseBriefYAML(a.SourceYAML)
		if err != nil {
			return err
		}
		if brief.ID != row.ID || publicMarkdownPath(*brief) != row.PublicPath {
			return errors.New("reviewed public/source identity mismatch")
		}
		if a.Kind == "new" {
			_, _, identity, publish, err := RenderPublicBriefMarkdown(*brief, nil)
			if err != nil {
				return err
			}
			if !publish || identity.ID != row.BriefID {
				return errors.New("NEW adoption does not match actual public identity")
			}
		}
		if err := p.ValidatePublication(a.SourceYAML); err != nil {
			return fmt.Errorf("adopted source publication eligibility: %w", err)
		}
		if err := pipeline.ValidateNoticeAdoptionQualification(*a); err != nil {
			return err
		}
		current, _, err := p.feedStore.ReadHead(ctx, feedstore.Feed)
		if err != nil {
			return err
		}
		entry, existing, err := p.feedStore.Resolve(ctx, feedstore.Feed, current.Root, row.PublicPath)
		if err != nil && !errors.Is(err, feedstore.ErrNotFound) {
			return err
		}
		if row.Classification == "owed-l3" && errors.Is(err, feedstore.ErrNotFound) {
			return errors.New("withdrawn public page cannot adopt an UPDATE")
		}
		if err == nil {
			matches := false
			if a.Kind == "l3" && a.L3 != nil {
				before, err := ParseBriefYAML(a.L3.BeforeYAML)
				if err != nil {
					return err
				}
				_, prior, identity, eligible, renderErr := RenderPublicBriefMarkdown(*before, existing)
				matches = renderErr == nil && eligible && identity.ID == row.BriefID && entry.Ref.SHA256 == ComputeChecksum(prior) && entry.Ref.Size == int64(len(prior))
			}
			if !matches {
				_, md, identity, eligible, renderErr := RenderPublicBriefMarkdown(*brief, existing)
				matches = renderErr == nil && eligible && identity.ID == row.BriefID && entry.Ref.SHA256 == ComputeChecksum(md) && entry.Ref.Size == int64(len(md))
			}
			if !matches {
				return errors.New("current public bytes match neither original owed source nor its retained prior revision")
			}
			if err := noticePublicLifecycle(existing); err != nil {
				return err
			}
		}
		md, identity, err := noticeMechanicalProjection(*brief, existing)
		if err != nil {
			return err
		}
		if identity.ID != row.BriefID {
			return errors.New("adopted public revision has different identity")
		}
		sourceKey, err := canonicalNoticeSource(a.SourceYAML)
		if err != nil {
			return err
		}
		projections[row.ID] = storage.NoticePublicRevision{BriefID: identity.ID, PublicPath: row.PublicPath, Ref: feedstore.Ref{SHA256: ComputeChecksum(md), Size: int64(len(md))}, EquivalentSource: func(prior string) (bool, error) {
			key, err := canonicalNoticeSource(prior)
			return key == sourceKey, err
		}}
	}
	if install {
		return p.journal.InstallNoticeBootstrapAndAdoptLocked(*b, rows, projections)
	}
	return p.journal.AdoptNoticeBacklogLocked(authority, manifestDigest, rows, projections)
}

// A historical classification must be about these exact source bytes. This
// mechanical projection applies no new editorial contract to historical data.
// Missing pages/tombstones or incompatible aliases remain unresolved.
func (p *Publisher) verifyAlreadyPublicNoticeRow(ctx context.Context, b storage.NoticeBootstrap, row storage.NoticeBacklogRow, frozen storage.OutboxRow) error {
	if frozen.ID != row.ID || frozen.Kind != storage.OutboxKindBrief || frozen.Seq != row.Seq || storage.NoticeHash(frozen.Payload) != row.PayloadSHA256 {
		return errors.New("already-public source row changed")
	}
	payload, err := decodeDraftOutboxPayload(frozen.Payload)
	if err != nil {
		return err
	}
	brief, err := ParseBriefYAML(payload.BriefYAML)
	if err != nil {
		return err
	}
	if brief.ID != row.ID || publicMarkdownPath(*brief) != row.PublicPath {
		return errors.New("already-public source identity/path mismatch")
	}
	entry, existing, err := p.feedStore.Resolve(ctx, feedstore.Feed, b.Baseline.Root, row.PublicPath)
	if err != nil {
		return fmt.Errorf("already-public exact baseline page required: %w", err)
	}
	projected, err := preserveExistingPublicIdentity(*brief, existing)
	if err != nil {
		return err
	}
	if projected.ID != row.BriefID || publicMarkdownPath(projected) != row.PublicPath {
		return errors.New("already-public preserved identity mismatch")
	}
	md, _, err := noticeMechanicalProjection(projected, existing)
	if err != nil {
		return err
	}
	if !bytes.Equal(md, existing) || entry.Ref.SHA256 != ComputeChecksum(md) || entry.Ref.Size != int64(len(md)) {
		return errors.New("already-public source projection differs from exact baseline revision")
	}
	return nil
}

// These are pure transformations, with no new editorial contract or I/O.
func noticeMechanicalProjection(brief BundleBrief, existing []byte) ([]byte, BundleBrief, error) {
	projected, err := preserveExistingPublicIdentity(brief, existing)
	if err != nil {
		return nil, projected, err
	}
	projected.CVEs, err = normalizePublicCVERows(projected.CVEs)
	if err != nil {
		return nil, projected, err
	}
	projected.AffectedProducts = pipeline.CleanProductList(projected.AffectedProducts)
	md, err := briefToMarkdown(projected)
	return md, projected, err
}
func canonicalNoticeSource(source string) (string, error) {
	brief, err := ParseBriefYAML(source)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(NormalizePublicationMetadata(*brief))
	return string(raw), err
}

// ExportNoticeBacklog performs no provider calls, publication or delivery.
func (p *Publisher) ExportNoticeBacklog() (*storage.NoticeBacklogSnapshot, error) {
	if p.journal == nil {
		return nil, errors.New("notice backlog export requires SQLite journal")
	}
	return p.journal.SnapshotNoticeBacklog(func(raw string) (string, error) {
		payload, err := decodeDraftOutboxPayload(raw)
		return payload.BriefYAML, err
	})
}
