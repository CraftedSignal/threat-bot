package publisher

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedrelease"
	"github.com/craftedsignal/threat-bot/pkg/feedsegment"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

// WithBackend explicitly selects git (the default) or the source-only gcs
// publisher. Selecting gcs never falls back to Git on errors.
func WithBackend(backend string) PublisherOption { return func(p *Publisher) { p.backend = backend } }
func WithPublicationJournal(db *storage.DB) PublisherOption {
	return func(p *Publisher) { p.journal = db }
}

type storagePlan struct {
	Notices         []storage.NoticeBinding `json:",omitempty"`
	NoticeHistory   []storage.NoticeHistory `json:",omitempty"`
	NoticeAuthority string                  `json:",omitempty"`
	Base            *feedstore.Head
	Generation      int64
	Changes         []feedstore.Change
	Completions     []storage.OutboxRow
}
type storagePublication struct {
	notices    map[string]noticeProjection
	base       *feedstore.Head
	generation int64
	staged     map[string]feedstore.Change
	spoolDir   string
	spool      *publicationSpool
	attempt    *storage.PublicationAttempt
}

func (p *Publisher) storageFingerprint() string {
	raw, _ := json.Marshal(struct{ Backend, Bucket, Key, Site string }{p.backend, p.settings.ObjectBucket, p.publicKey, p.publicationSiteURL()})
	return ComputeChecksum(raw)
}
func (p *Publisher) initializeStorage() error {
	if p.backend != "gcs" {
		return fmt.Errorf("unsupported publication backend %q", p.backend)
	}
	if p.journal == nil {
		return fmt.Errorf("gcs publication requires a durable journal")
	}
	if p.settings.ObjectBucket == "" || p.settings.ObjectPrefix != "" || p.repoSlug != "" {
		return fmt.Errorf("invalid gcs publication configuration")
	}
	key, err := hex.DecodeString(p.publicKey)
	if err != nil || len(key) != 32 {
		return fmt.Errorf("gcs requires a 32-byte feed public key")
	}
	site, err := url.Parse(p.settings.SiteURL)
	if err != nil || site.Hostname() == "" || (site.Scheme != "https" && site.Scheme != "http") || site.User != nil || site.RawQuery != "" || site.Fragment != "" {
		return fmt.Errorf("gcs requires an absolute publication site URL")
	}
	if p.feedStore == nil {
		s, err := feedstore.NewGCS(p.settings.ObjectBucket)
		if err != nil {
			return err
		}
		p.feedStore = s
	}
	return nil
}

// RecoverPublication runs before restoring any outbox inputs. An unresolved GCS
// attempt also blocks legacy rollback; it is never reinterpreted as Git work.
func (p *Publisher) RecoverPublication() (err error) {
	done, err := p.beginPaidPublication()
	if err != nil {
		return err
	}
	defer done(&err)
	if p.journal == nil {
		if p.backend == "gcs" {
			return fmt.Errorf("gcs publication requires a durable journal")
		}
		return nil
	}
	unlock, err := p.journal.LockPublication()
	if err != nil {
		return err
	}
	defer unlock()
	return p.recoverPublicationLocked()
}

// The caller already owns the same DB sidecar lock for a selected manual send.
func (p *Publisher) recoverPublicationLocked() error {
	if err := p.cleanupInactiveSpools(); err != nil {
		return err
	}
	a, err := p.journal.UnresolvedPublicationAttempt("feed")
	if err != nil || a == nil {
		return err
	}
	if p.backend != "gcs" {
		return fmt.Errorf("unresolved GCS publication %s blocks legacy rollback", a.ID)
	}
	if err := p.initializeStorage(); err != nil {
		return err
	}
	return p.recoverStorageAttempt(a)
}
func (p *Publisher) recoverStorageAttempt(a *storage.PublicationAttempt) error {
	if a.Fingerprint != p.storageFingerprint() {
		return fmt.Errorf("unresolved publication configuration mismatch for %s", a.ID)
	}
	if a.State == "committed" {
		return p.finishStorageAttempt(a)
	}
	op := feedstore.Operation{ID: a.ID, PayloadSHA256: a.Digest}
	if op.PayloadSHA256 == "" {
		op.PayloadSHA256 = strings.Repeat("0", 64)
	}
	out, err := p.feedStore.Reconcile(context.Background(), feedstore.Feed, op, feedstore.Ref{}, 10000)
	if errors.Is(err, feedstore.ErrOperation) {
		return err
	}
	if errors.Is(err, feedstore.ErrNotFound) {
		// The exclusive OS lock proves no same-journal caller can still send CAS.
		// Preparing means Commit was never entered and no sealed callback is lost.
		if a.State == "preparing" && len(a.Plan) == 0 {
			return p.journal.AbortPublicationAttempt(a.ID)
		}
		return p.commitStorageAttempt(a)
	}
	if errors.Is(err, feedstore.ErrConflict) && out.Status == "conflict" {
		return p.journal.AbortPublicationAttempt(a.ID)
	}
	if errors.Is(err, feedstore.ErrUnknown) {
		// Only core Resume can retry an in-flight candidate, never the callback.
		if err := p.requirePaidServedAdmission(a.ID); err != nil {
			return err
		}
		out, err = p.feedStore.Resume(context.Background(), feedstore.Feed, op, 10000)
	}
	if errors.Is(err, feedstore.ErrOperation) {
		return err
	}
	if errors.Is(err, feedstore.ErrConflict) && out.Status == "conflict" {
		return p.journal.AbortPublicationAttempt(a.ID)
	}
	if err != nil || out.Status != "committed" {
		return fmt.Errorf("recovering publication %s: %w", a.ID, errors.Join(feedstore.ErrUnknown, err))
	}
	return p.confirmStorageAttempt(a, out)
}
func (p *Publisher) withStoragePublication(message string, publish func() error) error {
	if err := p.initializeStorage(); err != nil {
		return err
	}
	unlock, err := p.journal.LockPublication()
	if err != nil {
		return err
	}
	defer unlock()
	if err := p.cleanupInactiveSpools(); err != nil {
		return err
	}
	unresolved, err := p.journal.UnresolvedPublicationAttempt("feed")
	if err != nil {
		return err
	}
	if unresolved != nil {
		if err = p.recoverStorageAttempt(unresolved); err != nil {
			return err
		}
	}
	rows := []storage.OutboxRow{}
	if p.captureOutbox {
		for id, seq := range p.outboxSnapshot() {
			row, ok := p.outboxRows[id]
			if !ok || row.Seq != seq {
				return fmt.Errorf("missing exact buffered outbox identity: %s", id)
			}
			rows = append(rows, row)
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	}
	a, err := p.journal.BeginPublicationAttempt("feed", uuid.NewString(), p.storageFingerprint(), rows)
	if err != nil {
		return err
	}
	spool, err := p.newPublicationSpool(a.ID)
	if err != nil {
		return err
	}
	defer p.closePublicationSpool(spool)
	tx := &storagePublication{staged: map[string]feedstore.Change{}, spoolDir: spool.path, spool: spool, attempt: a}
	// The attempt identity and frozen input predate even head reads and uploads.
	h, g, err := p.feedStore.ReadHead(context.Background(), feedstore.Feed)
	if err != nil && !errors.Is(err, feedstore.ErrNotFound) {
		return err
	}
	if err == nil {
		tx.base = &h
		tx.generation = g
	}
	p.storageTx = tx
	p.publication = &gitPublication{message: message, staged: map[string]stagedGitFile{}, readPaths: map[string]struct{}{}}
	defer func() { p.storageTx = nil; p.publication = nil }()
	if err = publish(); err == nil && len(tx.staged) == 0 && len(a.Rows) == 0 {
		return p.journal.AbortPublicationAttempt(a.ID)
	}
	if err == nil {
		err = p.validateStorageCandidate()
	}
	if err != nil {
		// No Commit was called; the exclusive lock and local state prove noncommit.
		if abortErr := p.journal.AbortPublicationAttempt(a.ID); abortErr != nil {
			return errors.Join(err, abortErr)
		}
		return err
	}
	plan := storagePlan{Base: tx.base, Generation: tx.generation}
	paths := make([]string, 0, len(tx.staged))
	for key := range tx.staged {
		paths = append(paths, key)
	}
	sort.Strings(paths)
	for _, key := range paths {
		plan.Changes = append(plan.Changes, tx.staged[key])
	}
	for _, row := range a.Rows {
		current, ok := p.outboxRows[row.ID]
		if ok && p.outboxSeq[row.ID] == row.Seq && current.Kind == row.Kind && current.Payload == row.Payload {
			plan.Completions = append(plan.Completions, row)
		}
	}
	if err := p.sealStorageNotices(a, &plan); err != nil {
		return err
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	// Binding includes complete frozen work, render time and configuration, as
	// well as all exact staged references and the observed head generation.
	binding, _ := json.Marshal(struct {
		Plan   []byte
		Rows   []storage.OutboxRow
		Time   time.Time
		Config string
	}{raw, a.Rows, a.RenderTime, a.Fingerprint})
	digest := ComputeChecksum(binding)
	if err = p.journal.SealPublicationAttempt(a.ID, raw, digest); err != nil {
		return err
	}
	a.Plan = raw
	a.Digest = digest
	a.State = "sealed"
	if err = p.commitStorageAttempt(a); err != nil {
		return err
	}
	for _, callback := range p.publication.afterCommit {
		callback()
	}
	return nil
}
func (p *Publisher) commitStorageAttempt(a *storage.PublicationAttempt) error {
	if err := p.requirePaidServedAdmission(a.ID); err != nil {
		return err
	}
	var plan storagePlan
	if err := json.Unmarshal(a.Plan, &plan); err != nil {
		return err
	}
	if a.State == "sealed" {
		if err := p.journal.MarkPublicationUnknown(a.ID); err != nil {
			return err
		}
		a.State = "unknown"
	}
	if a.State != "unknown" {
		return fmt.Errorf("publication %s is not sealed for commit", a.ID)
	}
	out, err := p.feedStore.Commit(context.Background(), feedstore.Feed, plan.Base, plan.Generation, feedstore.Operation{ID: a.ID, PayloadSHA256: a.Digest}, nil, plan.Changes)
	if errors.Is(err, feedstore.ErrOperation) {
		return err
	}
	if errors.Is(err, feedstore.ErrConflict) && out.Status == "conflict" {
		if abortErr := p.journal.AbortPublicationAttempt(a.ID); abortErr != nil {
			return abortErr
		}
		return ErrPublicationConflict
	}
	if err != nil || out.Status != "committed" {
		return fmt.Errorf("publication outcome retained for recovery: %w", errors.Join(feedstore.ErrUnknown, err))
	}
	return p.confirmStorageAttempt(a, out)
}
func (p *Publisher) confirmStorageAttempt(a *storage.PublicationAttempt, out feedstore.CommitOutcome) error {
	receipt, err := json.Marshal(out)
	if err != nil {
		return err
	}
	if err = p.journal.ConfirmPublicationAttempt(a.ID, receipt); err != nil {
		return fmt.Errorf("saving confirmed publication receipt: %w", err)
	}
	a.State = "committed"
	a.Receipt = receipt
	return p.finishStorageAttempt(a)
}
func (p *Publisher) finishStorageAttempt(a *storage.PublicationAttempt) error {
	verified, err := p.verifiedPaidStorageReceipt(a)
	if err != nil {
		return err
	}
	var plan storagePlan
	if err := json.Unmarshal(a.Plan, &plan); err != nil {
		return err
	}
	if err := p.journal.BindCommittedNotices(a.ID); err != nil {
		return fmt.Errorf("binding committed notices: %w", err)
	}
	for _, row := range plan.Completions {
		receiptRow := row
		switch row.Kind {
		case storage.OutboxKindBrief:
			payload, err := decodeDraftOutboxPayload(row.Payload)
			if err != nil {
				return err
			}
			if len(payload.Drafts) > 0 {
				payload.Committed = true
				payload.BriefYAML = ""
				receiptRow.Payload, err = encodeDraftOutboxPayload(payload)
				if err != nil {
					return err
				}
				if _, err = p.journal.ReplacePublishOutboxExact(row, receiptRow.Payload); err != nil {
					return err
				}
				for _, draft := range payload.Drafts {
					if p.draftPublished == nil {
						return fmt.Errorf("draft completion callback is not configured")
					}
					if err = p.draftPublished(draft); err != nil {
						return err
					}
				}
			}
		case storage.OutboxKindRetirement:
			var r retirementOutboxPayload
			if err := json.Unmarshal([]byte(row.Payload), &r); err != nil {
				return err
			}
			if r.DraftID != "" || r.CanonicalDraftID != "" {
				if p.retirementApplied == nil {
					return fmt.Errorf("retirement completion callback is not configured")
				}
				if err := p.retirementApplied(Retirement{BriefID: r.BriefID, Slug: r.Slug, CanonicalBriefID: r.CanonicalID, DraftID: r.DraftID, CanonicalDraftID: r.CanonicalDraftID}); err != nil {
					return err
				}
			}
		}
		if err := p.journal.DeletePublishOutboxExact(receiptRow); err != nil {
			return err
		}
		// Never clear a newer rebuffered in-memory row on an older completion.
		if current, ok := p.outboxRows[row.ID]; ok && current.Seq == row.Seq && current.Kind == row.Kind && current.Payload == row.Payload {
			delete(p.outboxSeq, row.ID)
			delete(p.outboxRows, row.ID)
			delete(p.pendingDrafts, row.ID)
			p.pending = excludeBriefID(p.pending, row.ID)
			for i := len(p.pendingDigests) - 1; i >= 0; i-- {
				if p.pendingDigests[i].ID == row.ID {
					p.pendingDigests = append(p.pendingDigests[:i], p.pendingDigests[i+1:]...)
				}
			}
			if strings.HasPrefix(row.ID, retirementOutboxPrefix) {
				id := strings.TrimPrefix(row.ID, retirementOutboxPrefix)
				delete(p.pendingRetirements, id)
				delete(p.retiredInFavourOf, id)
				delete(p.restoredRetirements, id)
			}
		}
	}
	if err := p.journal.CompletePublicationAttempt(a.ID); err != nil {
		return err
	}
	if verified {
		p.admissionState.proof = true
	}
	return nil
}
func (p *Publisher) storageHead() (*feedstore.Head, error) {
	if p.storageTx != nil {
		return p.storageTx.base, nil
	}
	if err := p.initializeStorage(); err != nil {
		return nil, err
	}
	h, _, err := p.feedStore.ReadHead(context.Background(), feedstore.Feed)
	if errors.Is(err, feedstore.ErrNotFound) {
		return nil, nil
	}
	return &h, err
}
func (p *Publisher) storageLookup(name string) (feedstore.Entry, error) {
	if p.storageTx != nil {
		if c, ok := p.storageTx.staged[name]; ok {
			if c.Delete {
				return feedstore.Entry{}, feedstore.ErrNotFound
			}
			return *c.Entry, nil
		}
	}
	h, err := p.storageHead()
	if err != nil {
		return feedstore.Entry{}, err
	}
	if h == nil {
		return feedstore.Entry{}, feedstore.ErrNotFound
	}
	return p.feedStore.Lookup(context.Background(), feedstore.Feed, h.Root, name)
}
func (p *Publisher) storageRead(name string) ([]byte, string, error) {
	if p.storageTx != nil {
		if c, ok := p.storageTx.staged[name]; ok {
			if c.Delete {
				return nil, "", nil
			}
			body, err := p.storageTx.readSpool(c.Entry.Ref)
			return body, c.Entry.Ref.SHA256, err
		}
	}
	h, err := p.storageHead()
	if err != nil {
		return nil, "", err
	}
	if h == nil {
		return nil, "", nil
	}
	e, b, err := p.feedStore.Resolve(context.Background(), feedstore.Feed, h.Root, name)
	if errors.Is(err, feedstore.ErrNotFound) {
		return nil, "", nil
	}
	return b, e.Ref.SHA256, err
}

// publicationArtifact is the sole path/kind classification. There is no generic
// raw-data fallback. Producers still run their existing projection validators.
func publicationArtifact(name string) (kind, media string, limit int, errorOut error) {
	if len(name) > 4096 || !utf8.ValidString(name) {
		return "", "", 0, fmt.Errorf("invalid publication path")
	}
	for _, r := range name {
		if r < 32 || r == 127 {
			return "", "", 0, fmt.Errorf("invalid publication control byte")
		}
	}
	if name == "" || path.Clean(name) != name || strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\\x00\r\n") {
		return "", "", 0, fmt.Errorf("invalid publication path %q", name)
	}
	if strings.HasPrefix(name, "output/briefs/") {
		if _, err := feedsegment.Parse(strings.TrimPrefix(name, "output/")); err != nil {
			return "", "", 0, err
		}
	}
	media = "application/json"
	limit = feedstore.MaxArtifact
	switch {
	case name == manifestPath:
		kind = "feed-metadata"
		limit = 16 << 20
	case name == changelogPath:
		kind = "feed-metadata"
		limit = 1 << 20
	case name == cveMetadataPath:
		kind = "encrypted-envelope"
	case name == bundlePath || (strings.HasPrefix(name, "output/briefs/") || strings.HasPrefix(name, "output/digests/")) && strings.HasSuffix(name, ".json"):
		kind = "encrypted-envelope"
	case strings.HasPrefix(name, publicMarkdownDir) && strings.HasSuffix(name, ".md"):
		kind = "public-input"
		media = "text/markdown; charset=utf-8"
	case name == "site/static/stix/index.json":
		kind = "feed-metadata"
		limit = 1 << 20
	case name == "site/static/stix.json" || strings.HasPrefix(name, stixReleasesDir+"/") && stixReleaseName.MatchString(strings.TrimPrefix(name, stixReleasesDir+"/")):
		kind = "public-stix"
	case strings.HasPrefix(name, stixDir+"/") && validSTIXMonthName(strings.TrimPrefix(name, stixDir+"/")):
		kind = "public-stix"
	default:
		return "", "", 0, fmt.Errorf("unsupported publication artifact %q", name)
	}
	return
}
func (p *Publisher) stageStorageFile(name string, data []byte) (string, error) {
	if p.storageTx == nil {
		return "", fmt.Errorf("gcs writes require an active journaled publication")
	}
	kind, media, limit, err := publicationArtifact(name)
	if err != nil {
		return "", err
	}
	if len(data) > limit {
		return "", fmt.Errorf("publication artifact %s exceeds %d bytes", name, limit)
	}
	if kind == "encrypted-envelope" {
		var envelope BundleManifest
		if err = json.Unmarshal(data, &envelope); err != nil || envelope.Content == "" || envelope.Checksum == "" {
			return "", fmt.Errorf("encrypted publication artifact requires an envelope")
		}
	}
	hash := ComputeChecksum(data)
	existing, err := p.storageLookup(name)
	if err != nil && !errors.Is(err, feedstore.ErrNotFound) {
		return "", err
	}
	if err == nil && existing.Ref.SHA256 == hash && existing.Ref.Size == int64(len(data)) && existing.Kind == kind && existing.MediaType == media {
		return hash, nil
	}
	if strings.HasPrefix(name, stixReleasesDir+"/") && err == nil {
		return "", fmt.Errorf("historical STIX path is append-only: %s", name)
	}
	entry, err := p.feedStore.Stage(context.Background(), feedstore.Feed, kind, media, bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	p.storageTx.staged[name] = feedstore.Change{Path: name, Entry: &entry}
	if err = p.storageTx.writeSpool(entry.Ref, data); err != nil {
		return "", err
	}
	return entry.Ref.SHA256, nil
}
func (p *Publisher) deleteStorageFile(name string) error {
	if p.storageTx == nil {
		return fmt.Errorf("gcs deletion requires an active journaled publication")
	}
	if _, _, _, err := publicationArtifact(name); err != nil {
		return err
	}
	if strings.HasPrefix(name, stixReleasesDir+"/") {
		return fmt.Errorf("historical STIX path is append-only: %s", name)
	}
	p.storageTx.staged[name] = feedstore.Change{Path: name, Delete: true}
	return nil
}
func (p *Publisher) storageReadDir(dir string) ([]repoDirEntry, error) {
	h, err := p.storageHead()
	if err != nil {
		return nil, err
	}
	entries := map[string]repoDirEntry{}
	prefix := strings.TrimSuffix(dir, "/") + "/"
	add := func(name string, e feedstore.Entry) {
		rest, ok := strings.CutPrefix(name, prefix)
		if !ok {
			return
		}
		first, _, nested := strings.Cut(rest, "/")
		typ := "file"
		if nested {
			typ = "dir"
		}
		entries[first] = repoDirEntry{Name: first, Type: typ, SHA: e.Ref.SHA256}
	}
	if h != nil {
		err = p.feedStore.WalkShards(context.Background(), feedstore.Feed, h.Root, func(_ string, shard map[string]feedstore.Entry) error {
			for name, e := range shard {
				add(name, e)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if p.storageTx != nil {
		for name, c := range p.storageTx.staged {
			if c.Delete {
				rest, ok := strings.CutPrefix(name, prefix)
				if ok && !strings.Contains(rest, "/") {
					delete(entries, rest)
				}
			} else {
				add(name, *c.Entry)
			}
		}
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]repoDirEntry, 0, len(names))
	for _, name := range names {
		out = append(out, entries[name])
	}
	return out, nil
}

func (p *Publisher) stagePendingStorageDigests() error {
	for _, digest := range p.pendingDigests {
		if len(digest.Period) < 7 {
			return fmt.Errorf("invalid digest period")
		}
		kind := "daily"
		if digest.Type == "weekly_digest" {
			kind = "weekly"
		}
		name := fmt.Sprintf("output/digests/%s/%s-%s.json", digest.Period[:7], kind, digest.Period)
		envelope, err := EncryptDigest(&digest, digest.PublishedAt, p.publicKey)
		if err != nil {
			return err
		}
		if _, err = p.putFile(name, envelope, "", ""); err != nil {
			return err
		}
	}
	return nil
}

// Backfills use at most 100 rendered briefs per journaled operation. Each batch
// pins and verifies the source segment again before rendering. If it changed,
// maintenance stops and a later explicit run starts from the new source.
func (p *Publisher) backfillStorageMarkdown(slugs []string) error {
	if err := p.RecoverPublication(); err != nil {
		return err
	}
	selection := newBackfillSelection(slugs)
	manifest, _, err := p.fetchManifest()
	if err != nil {
		return err
	}
	names := make([]string, 0, len(manifest.Segments))
	for _, entry := range manifest.Segments {
		names = append(names, strings.TrimPrefix(entry.Path, "briefs/"))
	}
	var failures []error
	for _, name := range names {
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		source := "output/briefs/" + name
		initial, identity, readErr := p.storageRead(source)
		if readErr != nil {
			failures = append(failures, readErr)
			continue
		}
		segment, readErr := decodeSegment(initial, p.publicKey)
		if readErr != nil {
			failures = append(failures, readErr)
			continue
		}
		for offset := 0; offset < len(segment.Briefs); offset += 100 {
			limit := offset + 100
			if limit > len(segment.Briefs) {
				limit = len(segment.Briefs)
			}
			batchErr := p.withAtomicPublication("chore: backfill public Markdown", func() error {
				data, current, err := p.storageRead(source)
				if err != nil {
					return err
				}
				if current != identity {
					return fmt.Errorf("maintenance source changed: %s", source)
				}
				pinned, err := decodeSegment(data, p.publicKey)
				if err != nil {
					return err
				}
				for _, brief := range pinned.Briefs[offset:limit] {
					if selection.matches(brief) {
						if err = p.publishBriefMarkdown(brief); err != nil {
							return err
						}
					}
				}
				return nil
			})
			if batchErr != nil {
				failures = append(failures, batchErr)
				break
			}
		}
	}
	if missing := selection.missing(); len(missing) > 0 {
		failures = append(failures, fmt.Errorf("requested briefs were not found: %s", strings.Join(missing, ", ")))
	}
	return errors.Join(failures...)
}

func (p *Publisher) publicationTime() time.Time {
	if !p.manualAt.IsZero() {
		return p.manualAt
	}
	if p.storageTx != nil {
		return p.storageTx.attempt.RenderTime
	}
	return time.Now().UTC()
}

func validSTIXMonthName(name string) bool {
	if !strings.HasSuffix(name, ".json") {
		return false
	}
	_, err := time.Parse("2006-01", strings.TrimSuffix(name, ".json"))
	return err == nil
}

// Spool filenames are verified content hashes, never logical publication paths.
// Durable Stage refs, rather than these transient files, supply crash recovery.
func (tx *storagePublication) writeSpool(ref feedstore.Ref, data []byte) error {
	if int64(len(data)) != ref.Size || ComputeChecksum(data) != ref.SHA256 {
		return fmt.Errorf("spool reference mismatch")
	}
	f, err := openSpoolAt(tx.spool.dir, ref.SHA256, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		_, err = tx.readSpool(ref)
		return err
	}
	if err != nil {
		return fmt.Errorf("creating spool: %w", err)
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}
func (tx *storagePublication) readSpool(ref feedstore.Ref) ([]byte, error) {
	if len(ref.SHA256) != 64 || strings.ContainsAny(ref.SHA256, "/\\") || ref.Size <= 0 || ref.Size > feedstore.MaxArtifact {
		return nil, fmt.Errorf("invalid spool reference")
	}
	f, err := openSpoolAt(tx.spool.dir, ref.SHA256, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("opening spool: %w", err)
	}
	defer discardClose(f)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != ref.Size {
		return nil, fmt.Errorf("spool size mismatch")
	}
	body, err := io.ReadAll(io.LimitReader(f, ref.Size+1))
	if err != nil || int64(len(body)) != ref.Size || ComputeChecksum(body) != ref.SHA256 {
		return nil, fmt.Errorf("spool integrity mismatch")
	}
	return body, nil
}

// storageCandidate resolves the exact pinned base with its staged overlay.
// This also verifies untouched selected assets rather than trusting a touched manifest.
type storageCandidate struct{ p *Publisher }

func (r storageCandidate) Lookup(_ context.Context, name string) (feedstore.Entry, error) {
	return r.p.storageLookup(name)
}
func (r storageCandidate) Resolve(_ context.Context, name string) (feedstore.Entry, []byte, error) {
	e, err := r.p.storageLookup(name)
	if err != nil {
		return e, nil, err
	}
	b, _, err := r.p.storageRead(name)
	return e, b, err
}
func (p *Publisher) validateStorageCandidate() error {
	r := storageCandidate{p}
	selection, err := feedrelease.Validate(context.Background(), r)
	if err != nil {
		return fmt.Errorf("invalid release candidate: %w", err)
	}
	for _, asset := range selection.Assets {
		if asset.Path == manifestPath {
			continue
		}
		entry, body, readErr := r.Resolve(context.Background(), asset.Path)
		if readErr != nil {
			return readErr
		}
		if entry != asset.Entry {
			return fmt.Errorf("candidate asset changed")
		}
		if err = feedrelease.ValidateAsset(entry, body); err != nil {
			return fmt.Errorf("invalid candidate asset %s: %w", asset.Path, err)
		}
	}
	// The tag/root string lengths are maximal here; the final real root is fixed width.
	_, err = selection.Latest(p.settings.SiteURL, feedstore.Head{Namespace: feedstore.Feed, Sequence: ^uint64(0), Root: feedstore.Ref{SHA256: strings.Repeat("a", 64), Size: feedstore.MaxMetadata}})
	return err
}
