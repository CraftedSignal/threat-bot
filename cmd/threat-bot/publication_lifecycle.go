package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/pipeline"
	"github.com/craftedsignal/threat-bot/internal/publisher"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// newServicePublisher builds a publisher with durable outbox and idempotent
// completion callbacks. GCS commands share this lifecycle and journal.
func newServicePublisher(cfg *config.Config, ghTokenFn func() string, logger *slog.Logger, llmClient llm.Client, db *storage.DB, opts ...publisher.PublisherOption) *publisher.Publisher {
	pub := publisher.New(cfg.Publish.RepoSlug, cfg.Publish.FeedPublicKey, ghTokenFn, logger, publicationSettings(cfg),
		publisher.WithLLMClient(llmClient), publisher.WithOutbox(db),
		publisher.WithBlobCache(cfg.Publish.CacheDir),
		publisher.WithDraftPublishable(func(draft publisher.DraftPublication) (bool, error) {
			return draftMayPublish(db, draft)
		}),
		publisher.WithDraftPublished(func(draft publisher.DraftPublication) error {
			return finishCommittedDraft(db, draft)
		}),
		publisher.WithRetirementApplied(func(r publisher.Retirement) error {
			return finishRestoredRetirement(db, r)
		}))
	for _, opt := range opts {
		opt(pub)
	}
	if cfg.Publish.Backend == "gcs" {
		pub.ConfigureNotificationCapture(pub.NotificationFingerprint(cfg.Notifier.URL, cfg.Notifier.ReceiverContract, cfg.Notifier.ManifestDigest, cfg.Notifier.Epoch))
	}
	return pub
}

// servicePublisherOptions are the options only the long-running service adds:
// the shared paid-admission gate and feed object pruning. Command-line
// publishers must never get WithObjectPruning, so a second process cannot
// delete feed objects.
func servicePublisherOptions(admission *paidadmission.Gate) []publisher.PublisherOption {
	return []publisher.PublisherOption{publisher.WithPaidAdmission(admission), publisher.WithObjectPruning()}
}

// newServicePublishers grants write authority only when automatic publication
// is enabled. A GCS notice verifier is available independently and has no
// publication methods in the pipeline configuration.
func newServicePublishers(cfg *config.Config, token func() string, logger *slog.Logger, client llm.Client, db *storage.DB, opts ...publisher.PublisherOption) (*publisher.Publisher, pipeline.NoticeServedVerifier) {
	if !publicationConfigured(cfg) || (cfg.Publish.Backend != "gcs" && token == nil) || (!cfg.Pipeline.AutoPublish && cfg.Publish.Backend != "gcs") {
		return nil, nil
	}
	candidate := newServicePublisher(cfg, token, logger, client, db, opts...)
	candidate.UseSegmented = true
	var automatic *publisher.Publisher
	if cfg.Pipeline.AutoPublish {
		automatic = candidate
	}
	if cfg.Publish.Backend == "gcs" {
		return automatic, candidate
	}
	return automatic, nil
}

type draftPublicationStore interface {
	GetDraft(string) (*storage.Draft, error)
	UpdateDraftStatus(string, string, string) error
	MarkRumourCandidatePublished(string) error
}

func draftMayPublish(db draftPublicationStore, draft publisher.DraftPublication) (bool, error) {
	// This pre-flush snapshot never holds a database lock across Git work.
	// Rejection during an active Git transaction remains a cross-system
	// window; post-commit completion still refuses to approve rejected state.
	stored, err := db.GetDraft(draft.DraftID)
	if err != nil {
		return false, fmt.Errorf("checking queued draft: %w", err)
	}
	switch stored.Status {
	case storage.StatusPending, storage.StatusApproved:
		return true, nil
	case storage.StatusRejected:
		return false, nil
	default:
		return false, fmt.Errorf("queued draft %q has unexpected status %q", draft.DraftID, stored.Status)
	}
}

func processPolledItems(ctx context.Context, items []scraper.RawItem, process func(context.Context, []scraper.RawItem) error, flush func() error) error {
	// Idle cycles also recover durable publication intents.
	if err := process(ctx, items); err != nil {
		return err
	}
	if len(items) > 0 {
		return nil
	}
	if flush != nil {
		if err := flush(); err != nil {
			return fmt.Errorf("flushing retained publication on idle poll: %w", err)
		}
	}
	return nil
}

func finishCommittedDraft(db draftPublicationStore, draft publisher.DraftPublication) error {
	stored, err := db.GetDraft(draft.DraftID)
	if err != nil {
		return fmt.Errorf("loading committed draft: %w", err)
	}
	switch stored.Status {
	case storage.StatusPending:
		if err := db.UpdateDraftStatus(draft.DraftID, storage.StatusApproved, ""); err != nil {
			return fmt.Errorf("approving committed draft: %w", err)
		}
	case storage.StatusApproved:
		// A crash or a later claim-state failure can replay this callback.
		// Preserve the original review timestamp while finishing the claim.
	default:
		return fmt.Errorf("committed draft %q has unexpected status %q", draft.DraftID, stored.Status)
	}
	if draft.ClaimKey != "" {
		if err := db.MarkRumourCandidatePublished(draft.ClaimKey); err != nil {
			return fmt.Errorf("completing committed rumour candidate: %w", err)
		}
	}
	return nil
}

// finishPublishedDrafts approves the waiting drafts whose brief is public
// already. Before an update finished the waiting draft it publishes, such
// drafts waited for good: an alert reported their briefs as missing, and no
// later exploitation listing reached them. A draft that was approved before
// and waits again holds a refused update for the operator, so it stays. So
// does one that names a CVE its public brief lacks: that CVE is missing.
func finishPublishedDrafts(db *storage.DB, pub interface {
	PublishedBriefs() (map[string][]string, error)
}, logger *slog.Logger) error {
	type waitingBrief struct {
		id   string
		cves map[string]bool
	}
	// Collect first, write after: updates must not run under an open cursor.
	waiting := map[string]waitingBrief{}
	for draft, err := range db.DraftsWithStatus(storage.StatusPending) {
		if err != nil {
			return err
		}
		if draft.ReviewedAt == nil {
			id, cves := pipeline.BriefIdentity(draft.BriefYAML)
			waiting[draft.ID] = waitingBrief{id, cves}
		}
	}
	if len(waiting) == 0 {
		return nil
	}
	public, err := pub.PublishedBriefs()
	if err != nil {
		return err
	}
	finished := 0
	for draftID, brief := range waiting {
		listed, ok := public[brief.id]
		for _, cve := range listed {
			delete(brief.cves, cve)
		}
		if !ok || len(brief.cves) > 0 {
			continue
		}
		if err := finishCommittedDraft(db, publisher.DraftPublication{DraftID: draftID}); err != nil {
			return err
		}
		finished++
	}
	logger.Info("waiting drafts of public briefs finished", "finished", finished, "still_waiting", len(waiting)-finished)
	return nil
}

// draftConsolidator is the part of storage that finishes a retirement.
type draftConsolidator interface {
	GetDraft(id string) (*storage.Draft, error)
	ConsolidateApprovedDrafts(canonicalID string, duplicateIDs []string, reason string) error
}

// finishRestoredRetirement rejects the duplicate draft of a retirement that a
// restart carried over, after the flush has removed the public duplicate. It
// is idempotent: a duplicate that is no longer approved was already
// consolidated.
func finishRestoredRetirement(db draftConsolidator, r publisher.Retirement) error {
	if r.DraftID == "" || r.CanonicalDraftID == "" {
		return nil
	}
	duplicate, err := db.GetDraft(r.DraftID)
	if err != nil {
		return err
	}
	if duplicate.Status != storage.StatusApproved {
		return nil
	}
	return db.ConsolidateApprovedDrafts(r.CanonicalDraftID, []string{r.DraftID},
		fmt.Sprintf("consolidated into %s after restart", r.CanonicalBriefID))
}

// outboxRestorer is the part of the publisher flushRestored drives.
type outboxRestorer interface {
	RestoreOutbox() (int, error)
	Flush() error
}

// flushRestored restores the outbox and, if anything came back, flushes once
// before the main loop so restored work does not wait for new approvals. Any
// failure is logged; the normal loop retries the flush.
func flushRestored(pub outboxRestorer, logger *slog.Logger) {
	n, err := pub.RestoreOutbox()
	if err != nil {
		logger.Error("restoring publish outbox failed", "error", err)
		return
	}
	if n == 0 {
		return
	}
	if err := pub.Flush(); err != nil {
		logger.Error("flushing restored publish outbox failed; the main loop will retry", "count", n, "error", err)
	}
}

// newCommandPublisher supplies the same durable recovery/completion behavior
// for GCS publishing and maintenance commands as the long-running service.
func newCommandPublisher(cfg *config.Config, logger *slog.Logger, db *storage.DB, client llm.Client) (*publisher.Publisher, error) {
	if cfg.Publish.Backend == "gcs" && db == nil {
		return nil, fmt.Errorf("gcs publishing commands require a durable SQLite journal")
	}
	token, err := publicationTokenFn(cfg, logger)
	if err != nil {
		return nil, err
	}
	if cfg.Publish.Backend == "gcs" {
		pub := newServicePublisher(cfg, token, logger, client, db)
		pub.UseSegmented = true
		if _, err = pub.RestoreOutbox(); err != nil {
			return nil, err
		}
		return pub, nil
	}
	pub := publisher.New(cfg.Publish.RepoSlug, cfg.Publish.FeedPublicKey, token, logger, publicationSettings(cfg), publisher.WithLLMClient(client))
	if db != nil {
		publisher.WithPublicationJournal(db)(pub)
		if err = pub.RecoverPublication(); err != nil {
			return nil, err
		}
	}
	return pub, nil
}

// manualPublicationRecovery constructs a fresh selected publisher with no model,
// paid gate, pruning or global restore. Explicit operator authority is recoverable
// independently of AutoPublish; ordinary writer authority is unchanged.
func manualPublicationRecovery(cfg *config.Config, logger *slog.Logger, db *storage.DB) func(string) error {
	return func(id string) error {
		if !publicationConfigured(cfg) || (cfg.Publish.Backend != "" && cfg.Publish.Backend != "git") {
			return fmt.Errorf("manual publication requires configured native Git backend")
		}
		pub, err := newCommandPublisher(cfg, logger, db, nil)
		if err != nil {
			return err
		}
		pub.UseSegmented = true
		return pub.RecoverManualDraft(id)
	}
}

// A complete pinned existing-identity classification is the only generic
// fallback. Refusal, unknown remote state and an existing obligation stay held.
func publishSelectedManualDraft(pub *publisher.Publisher, id string, approvedOnly bool) (bool, error) {
	_, err := pub.AdmitManualDraft(id, approvedOnly)
	if errors.Is(err, publisher.ErrManualExistingPublication) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	return true, pub.RecoverManualDraft(id)
}
