package scraper

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

// scraperEntry wraps a Scraper with per-source poll interval tracking.
type scraperEntry struct {
	scraper          Scraper
	basePollInterval time.Duration
	pollInterval     time.Duration
	adaptiveMax      time.Duration
	consecutiveEmpty int
	lastPoll         time.Time
}

// runnerStore is the durable state required to acknowledge a source poll.
type runnerStore interface {
	GetScraperState(string) (*storage.ScraperState, error)
	HasSeenRevision(string, string) (bool, error)
	MarkSeenRevision(string, string, string, string, ...string) error
	SaveScraperState(string, time.Time, string) error
	HasIngestionCandidate(string, string) (bool, error)
	IngestionCandidateForRevision(string, string) (*storage.IngestionCandidate, error)
	CommitIngestion(string, time.Time, []storage.IngestionCandidate) error
	CommitPolledIngestion(string, time.Time, string, []storage.IngestionCandidate) error
	NextIngestionCandidatesWithPriority(int, []storage.IngestionIdentity) ([]storage.IngestionCandidate, error)
}

// Runner manages and polls all registered scrapers.
type Runner struct {
	entries         []scraperEntry
	db              runnerStore
	logger          *slog.Logger
	initialLookback time.Duration
	health          map[string]SourceHealth
	healthMu        sync.RWMutex
}

type discoveryAnchorObserver interface {
	ObserveDiscoveryItems([]RawItem)
}

func NewRunner(db *storage.DB, logger *slog.Logger, initialLookback time.Duration) *Runner {
	if initialLookback <= 0 {
		initialLookback = 3 * 24 * time.Hour // default 3 days
	}
	return &Runner{
		db:              db,
		logger:          logger,
		initialLookback: initialLookback,
		health:          make(map[string]SourceHealth),
	}
}

// RegisterWithInterval adds a scraper with a custom poll interval. An unset
// interval falls back to hourly: external feeds must never be polled at
// loop-tick cadence — that hammering got the egress IP bot-blocked.
func (r *Runner) RegisterWithInterval(s Scraper, interval time.Duration) {
	if interval <= 0 {
		interval = time.Hour
	}
	// Stagger first polls: ~50 sources firing in the same second on every
	// boot trips rate limits (Reddit 429'd each cold start). Source i
	// becomes eligible after i*7s, capped at half its interval.
	stagger := time.Duration(len(r.entries)) * 7 * time.Second
	if stagger > interval/2 {
		stagger = interval / 2
	}
	r.entries = append(r.entries, scraperEntry{
		scraper:          s,
		basePollInterval: interval,
		pollInterval:     interval,
		lastPoll:         time.Now().Add(-interval + stagger),
	})
}

// SetAdaptivePolling opts one registered source into interval backoff. Values
// at or below the base interval leave adaptive polling disabled.
func (r *Runner) SetAdaptivePolling(source string, max time.Duration) bool {
	for i := range r.entries {
		entry := &r.entries[i]
		if entry.scraper.Name() != source {
			continue
		}
		entry.adaptiveMax = 0
		entry.consecutiveEmpty = 0
		entry.pollInterval = entry.basePollInterval
		if max > entry.basePollInterval {
			entry.adaptiveMax = max
		}
		return true
	}
	return false
}

func updateAdaptivePolling(entry *scraperEntry, newItemCount int) {
	if entry.adaptiveMax <= entry.basePollInterval {
		return
	}
	if newItemCount > 0 {
		entry.pollInterval = entry.basePollInterval
		entry.consecutiveEmpty = 0
		return
	}
	entry.consecutiveEmpty++
	if entry.consecutiveEmpty < 2 {
		return
	}
	entry.consecutiveEmpty = 0
	next := entry.pollInterval * 2
	if next > entry.adaptiveMax {
		next = entry.adaptiveMax
	}
	entry.pollInterval = next
}

// Lookback returns how far back the runner accepts items. It skips items
// published before then and marks them seen.
func (r *Runner) Lookback() time.Duration { return r.initialLookback }

// Scraper returns the registered scraper with the given name.
func (r *Runner) Scraper(name string) (Scraper, bool) {
	// By index, and reading only the scraper: PollAll writes the rest of an
	// entry while other goroutines look a source up.
	for i := range r.entries {
		if s := r.entries[i].scraper; s.Name() == name {
			return s, true
		}
	}
	return nil, false
}

// PollIntervals returns the effective poll interval per registered source.
func (r *Runner) PollIntervals() map[string]time.Duration {
	intervals := make(map[string]time.Duration, len(r.entries))
	for _, entry := range r.entries {
		intervals[entry.scraper.Name()] = entry.pollInterval
	}
	return intervals
}

// PollAll runs all scrapers concurrently and returns new (unseen) items.
// Scrapers whose poll interval has not elapsed since their last poll are skipped.
func (r *Runner) PollAll(ctx context.Context) ([]RawItem, error) {
	return r.PollAllWithPriority(ctx, nil)
}

// PollAllWithPriority carries exact queued identities through the native merge.
func (r *Runner) PollAllWithPriority(ctx context.Context, priorities []storage.IngestionIdentity) ([]RawItem, error) {
	var mu sync.Mutex
	var allItems []RawItem
	var errs []error
	var durableErrs []error
	var wg sync.WaitGroup

	now := time.Now()

	for i := range r.entries {
		entry := &r.entries[i]
		s := entry.scraper

		// Skip if this source was polled recently (per-source interval).
		if !entry.lastPoll.IsZero() && now.Sub(entry.lastPoll) < entry.pollInterval {
			r.logger.Debug("skipping source (poll interval not elapsed)", "source", s.Name(), "interval", entry.pollInterval, "last_poll", entry.lastPoll)
			continue
		}

		wg.Add(1)
		go func(entry *scraperEntry, s Scraper) {
			defer wg.Done()
			failState := func(operation string, err error) {
				failure := scraperPollError{source: s.Name(), operation: operation, err: err}
				health, _ := r.recordError(s.Name(), failure)
				failure.errorClass = health.LastErrorClass
				failure.consecutiveErrors = health.ConsecutiveErrors
				mu.Lock()
				errs = append(errs, failure)
				durableErrs = append(durableErrs, failure)
				mu.Unlock()
			}

			state, err := r.db.GetScraperState(s.Name())
			if err != nil {
				failState("getting state", err)
				return
			}
			since := time.Now().Add(-r.initialLookback)
			if state != nil {
				if state.LastPoll.After(time.Now()) {
					r.logger.Warn("source checkpoint is ahead of the clock; replaying lookback", "source", s.Name())
				} else {
					since = state.LastPoll
				}
			}

			r.logger.Info("polling source", "source", s.Name(), "since", since)
			var items []RawItem
			var window streamWindow
			var through time.Time
			stream, durable := s.(streamPoller)
			if durable {
				window, err = stream.PollWindow(ctx, since, func(item RawItem) (bool, error) {
					known, err := r.db.HasIngestionCandidate(item.SourceID, item.Revision)
					return !known, err
				})
				items = window.Items
				var queued []storage.IngestionCandidate
				var persistErr error
				for _, item := range items {
					payload, e := json.Marshal(item)
					if e != nil {
						persistErr = e
						break
					}
					queued = append(queued, storage.IngestionCandidate{SourceID: item.SourceID, Source: item.Source, Revision: item.Revision, Payload: string(payload)})
				}
				if persistErr == nil && (len(queued) > 0 || !window.Watermark.IsZero()) {
					persistErr = r.db.CommitIngestion(s.Name(), window.Watermark, queued)
				}
				if persistErr != nil {
					failState("durable handoff", persistErr)
					return
				}
			} else if windowed, ok := s.(windowedPoller); ok {
				items, through, err = windowed.PollThrough(ctx, since)
			} else {
				items, err = s.Poll(ctx, since)
			}

			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
					return
				}
				if errors.Is(err, ErrPollSkipped) {
					// The source asked us to stay away: not a poll, so no
					// health success or failure. Check again next cycle.
					r.logger.Debug("poll skipped; source is backing off", "source", s.Name())
					return
				}
				// Don't advance lastPoll on failure — retry next cycle
				// but use a short backoff (half the poll interval) to avoid
				// hammering a failing source every loop iteration.
				entry.lastPoll = time.Now().Add(-entry.pollInterval / 2)
				health, logFailure := r.recordError(s.Name(), err)
				if logFailure {
					mu.Lock()
					errs = append(errs, scraperPollError{
						source:            s.Name(),
						operation:         scraperPollOperation,
						err:               err,
						expectedUpstream:  health.LastErrorExpectedUpstream,
						errorClass:        health.LastErrorClass,
						consecutiveErrors: health.ConsecutiveErrors,
					})
					mu.Unlock()
				}
				return
			}

			if durable {
				entry.lastPoll = time.Now()
				r.recordSuccess(s.Name(), len(items))
				updateAdaptivePolling(entry, len(items))
				r.logger.Info("poll complete", "source", s.Name(), "total", len(items), "new", len(items), "stream_watermark", window.Watermark)
				return
			}

			pollNow := time.Now()
			cutoff := pollNow.Add(-r.initialLookback)
			var newItems []RawItem
			for index, item := range items {
				// Clamp future dates to now (scheduled/pre-published posts).
				if !item.PublishedAt.IsZero() && item.PublishedAt.After(pollNow) {
					r.logger.Debug("clamping future date to now", "source_id", item.SourceID, "published_at", item.PublishedAt)
					item.PublishedAt = pollNow
					items[index] = item
				}
				freshness := itemFreshness(item)
				item.Revision = item.ContentRevision()
				itemCutoff := cutoff
				if s.Name() == "cisa-kev" && item.Source == "cisa-kev" {
					// KEV dates have day precision; preserve the entire cutoff
					// day even when a configured lookback is shorter than 24h.
					utc := cutoff.UTC()
					itemCutoff = time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC)
				}
				if !freshness.IsZero() && freshness.Before(itemCutoff) {
					// Paid work may outlive the feed lookback. Its durable queue
					// payload must survive until actual processing completes.
					retained, err := r.db.HasIngestionCandidate(item.SourceID, item.Revision)
					if err != nil {
						failState("checking retained ingestion before age filter", err)
						return
					}
					if retained {
						continue
					}
					r.logger.Debug("skipping old item", "source_id", item.SourceID, "published_at", item.PublishedAt, "cutoff", cutoff)
					if err := r.db.MarkSeenRevision(item.SourceID, item.Source, item.Title, item.Revision); err != nil {
						failState("recording old item", err)
						return
					}
					continue
				}
				seen, err := r.db.HasSeenRevision(item.SourceID, item.Revision)
				if err != nil {
					failState("checking seen state", err)
					return
				}
				if !seen {
					// Use the immutable queued payload for a duplicate-marked
					// revision. Old queued requests have no marker and must keep
					// their original keys while their paid batches finish.
					if item.RSSDuplicateBytes > 0 {
						retained, err := r.db.IngestionCandidateForRevision(item.SourceID, item.Revision)
						if err != nil {
							failState("checking retained duplicate RSS input", err)
							return
						}
						if retained != nil {
							var queued RawItem
							if err := json.Unmarshal([]byte(retained.Payload), &queued); err != nil || queued.SourceID != item.SourceID || queued.ContentRevision() != item.Revision {
								failState("decoding retained duplicate RSS input", fmt.Errorf("invalid queued payload for %s", item.SourceID))
								return
							}
							item = queued
						}
					}
					newItems = append(newItems, item)
				}
			}

			// A successful poll acknowledges what it read. Unprocessed items are
			// queued durably in the same transaction, and the queue keeps them
			// until they are processed or superseded. Items held for review can
			// take days; if they pinned the cursor, every poll would re-read an
			// ever-growing window until a page cap failed it outright.
			//
			// A poll that returned zero items (network glitch, transient parse
			// failure, source reformat, etc.) must NOT advance the state for a
			// brand-new source — otherwise the initial-lookback window is burned
			// and the source skips its entire backlog forever. A windowed source
			// instead reports the window it read completely, empty or not.
			if len(items) > 0 || !through.IsZero() {
				boundary, cursor := pollBoundary(items, through, pollNow)
				// Replaying a cached representation cannot move a checkpoint
				// backwards. Repair legacy future state to the current poll.
				if state != nil && !state.LastPoll.After(pollNow) && boundary.Before(state.LastPoll) {
					boundary, cursor = state.LastPoll, state.Cursor
				}
				if len(newItems) == 0 {
					if err := r.db.SaveScraperState(s.Name(), boundary, cursor); err != nil {
						failState("saving checkpoint", err)
						return
					}
				} else {
					candidates, err := ingestionCandidates(newItems)
					if err == nil {
						err = r.db.CommitPolledIngestion(s.Name(), boundary, cursor, candidates)
					}
					if err != nil {
						if !errors.Is(err, storage.ErrIngestionBackpressure) {
							failState("durable handoff", err)
							return
						}
						// A full queue keeps the cursor, so the next poll re-reads
						// these items; they are still processed directly below.
						r.logger.Warn("intake full; retaining source cursor", "source", s.Name(), "new", len(newItems))
					}
				}
			}
			entry.lastPoll = time.Now()

			r.recordSuccess(s.Name(), len(newItems))
			previousInterval := entry.pollInterval
			updateAdaptivePolling(entry, len(newItems))
			if entry.pollInterval != previousInterval {
				r.logger.Info("adapted source poll interval", "source", s.Name(), "previous", previousInterval, "interval", entry.pollInterval, "new", len(newItems))
			}

			r.logger.Info("poll complete", "source", s.Name(), "total", len(items), "new", len(newItems))

			mu.Lock()
			allItems = append(allItems, newItems...)
			mu.Unlock()

		}(entry, s)
	}

	wg.Wait()
	queued, queueErr := r.db.NextIngestionCandidatesWithPriority(200, priorities)
	if queueErr != nil {
		durableErrs = append(durableErrs, fmt.Errorf("loading ingestion queue: %w", queueErr))
	}
	// This cycle's observation is the current state of its source. A queued
	// revision of the same source is either the same input or an older one;
	// processing it too would repeat or overwrite the current candidate. The
	// queue drops it once the current observation is retained.
	observed := make(map[string]bool, len(allItems))
	for _, item := range allItems {
		observed[item.SourceID] = true
	}
	for _, candidate := range queued {
		if observed[candidate.SourceID] {
			continue
		}
		var item RawItem
		if err := json.Unmarshal([]byte(candidate.Payload), &item); err != nil {
			durableErrs = append(durableErrs, fmt.Errorf("decoding queued candidate %s: %w", candidate.SourceID, err))
			continue
		}
		allItems = append(allItems, item)
	}
	if err := ctx.Err(); err != nil {
		return allItems, err
	}
	urgent, ordinary := SplitIngestionPriority(allItems, priorities)
	allItems = append(urgent, ordinary...)
	for i := range r.entries {
		if observer, ok := r.entries[i].scraper.(discoveryAnchorObserver); ok {
			observer.ObserveDiscoveryItems(allItems)
		}
	}

	for _, err := range errs {
		safeErr := boundedScraperError(err)
		args := []any{"error", safeErr}
		var pollErr scraperPollError
		if errors.As(err, &pollErr) {
			args = append(args, "source", pollErr.source, "error_class", pollErr.errorClass, "consecutive_errors", pollErr.consecutiveErrors)
			if pollErr.operation != "" {
				args = append(args, "operation", pollErr.operation)
			}
		}
		// The source is polled again. The service reports one that stays
		// unhealthy, once per outage.
		message := "scraper error"
		if isExpectedUpstreamScraperError(err) {
			message = "scraper upstream unavailable"
		}
		r.logger.Warn(message, args...)
	}

	return allItems, errors.Join(durableErrs...)
}

const scraperPollOperation = "poll"

type scraperPollError struct {
	source            string
	operation         string
	err               error
	expectedUpstream  bool
	errorClass        string
	consecutiveErrors int
}

func (e scraperPollError) Error() string {
	operation := e.operation
	if operation == "" {
		operation = scraperPollOperation
	}
	return fmt.Sprintf("%s: %s: %v", e.source, operation, e.err)
}

func (e scraperPollError) Unwrap() error {
	return e.err
}

func isExpectedUpstreamScraperError(err error) bool {
	if err == nil {
		return false
	}
	if pollErr, ok := err.(scraperPollError); ok {
		return pollErr.expectedUpstream
	}

	if code, ok := upstreamStatus(err); ok {
		return expectedUpstreamStatus(code)
	}
	if scraperErrorClass(err) == "tls_certificate" {
		// Verification still fails closed. A source certificate failure is
		// an upstream availability problem; sustained errors remain unhealthy.
		return true
	}
	// Dropped connections and timeouts are upstream hiccups, not bot faults.
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "parsing feed ") &&
		strings.Contains(msg, "Failed to detect feed type")
}

func scraperErrorClass(err error) string {
	if storage.IsSQLiteBusy(err) {
		return "storage_busy"
	}
	var invalid x509.CertificateInvalidError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	if errors.As(err, &invalid) || errors.As(err, &unknown) || errors.As(err, &hostname) {
		return "tls_certificate"
	}
	if code, ok := upstreamStatus(err); ok {
		return fmt.Sprintf("http_%d", code)
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "network_eof"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "network_timeout"
	}
	if err != nil && strings.Contains(err.Error(), "parsing feed ") && strings.Contains(err.Error(), "Failed to detect feed type") {
		return "feed_format"
	}
	return "unexpected"
}

// Never log arbitrary upstream response text or credential-bearing request
// URLs. Operation/source context is logged separately from these finite states.
func boundedScraperError(err error) string {
	if err == nil {
		return ""
	}
	if storage.IsSQLiteBusy(err) {
		return "SQLite writer busy"
	}
	if scraperErrorClass(err) == "tls_certificate" {
		return "upstream TLS certificate verification failed"
	}
	if code, ok := upstreamStatus(err); ok {
		return fmt.Sprintf("upstream HTTP %d (details redacted)", code)
	}
	if errors.Is(err, context.Canceled) {
		return "operation canceled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "operation timed out"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "upstream timeout"
	}
	return "source operation failed (details redacted)"
}

// pollBoundary is how far a successful poll read its source. A windowed source
// reports it; otherwise it is the newest item's freshness. Neither is later
// than the poll itself.
func pollBoundary(items []RawItem, through, pollNow time.Time) (time.Time, string) {
	var boundary time.Time
	cursor := ""
	for _, item := range items {
		fresh := itemFreshness(item)
		if !through.IsZero() && fresh.After(through) {
			continue
		}
		if cursor == "" || fresh.After(boundary) {
			boundary, cursor = fresh, item.SourceID
		}
	}
	if !through.IsZero() {
		boundary = through
	}
	if boundary.IsZero() || boundary.After(pollNow) {
		boundary = pollNow
	}
	return boundary, cursor
}

// ingestionCandidates serializes polled items for the durable intake queue.
// Every item must be queued before the cursor may pass it.
func ingestionCandidates(items []RawItem) ([]storage.IngestionCandidate, error) {
	candidates := make([]storage.IngestionCandidate, 0, len(items))
	for _, item := range items {
		item.Revision = item.ContentRevision()
		payload, err := json.Marshal(item)
		if err != nil {
			return nil, fmt.Errorf("encoding %s for intake: %w", item.SourceID, err)
		}
		candidates = append(candidates, storage.IngestionCandidate{SourceID: item.SourceID, Source: item.Source, Revision: item.Revision, Payload: string(payload)})
	}
	return candidates, nil
}
