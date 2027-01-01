// Package failures decides when a person hears about work that the bot repeats
// by itself. One failed attempt needs nobody, because the next one may succeed.
// Work that keeps failing does, but once and not at every attempt.
package failures

import (
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

const (
	// A failure persists after persistentFailures attempts that span at least
	// persistentAfter, or after a day whatever their number.
	persistentFailures = 3
	persistentAfter    = time.Hour
	day                = 24 * time.Hour
	// reminder is the least time between two errors about one failure, and
	// between two summaries of one group.
	reminder = day
	// quiet is longer than the queue takes to offer failed work again.
	quiet = 2 * time.Hour
	// forgetAfter ends the record of work that nobody repeats any more.
	forgetAfter = 30 * day
	// A summary names at most maxNamed failures, each with at most maxDetail
	// bytes of its text: it becomes a chat message.
	maxNamed  = 5
	maxDetail = 190
)

// Store keeps the records, so a restart does not report them again.
type Store interface {
	RepeatedFailures() ([]storage.RepeatedFailure, error)
	SaveRepeatedFailure(storage.RepeatedFailure) error
	DeleteRepeatedFailure(operation string) error
	PruneRepeatedFailures(before time.Time) error
}

type Config struct {
	Store  Store  // optional
	Build  string // a new build retries at once what another one failed
	Logger *slog.Logger
	Now    func() time.Time // defaults to time.Now
}

// Ledger records the failures of each operation since its last success. The
// copy in memory decides; the store is best effort, because it can be what
// fails.
type Ledger struct {
	cfg     Config
	mu      sync.Mutex
	records map[string]storage.RepeatedFailure
}

func New(cfg Config) *Ledger {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	l := &Ledger{cfg: cfg, records: map[string]storage.RepeatedFailure{}}
	if cfg.Store == nil {
		return l
	}
	l.stored("pruning", cfg.Store.PruneRepeatedFailures(cfg.Now().Add(-forgetAfter)))
	saved, err := cfg.Store.RepeatedFailures()
	l.stored("reading", err)
	for _, f := range saved {
		l.records[f.Operation] = f
	}
	return l
}

// Attempt describes one failed attempt.
type Attempt struct {
	Input  string // the revision of what was tried; another one starts over
	Source string
	Class  string
	Detail string
	// Shared says that the cause lies outside this work, such as an outage of
	// the model provider. It is not held against the work for the first day.
	Shared bool
	// Rests are the waits after the first, second and later failures. The last
	// one repeats.
	Rests []time.Duration
}

// Failed records a failed attempt and returns the row of failures it belongs to.
func (l *Ledger) Failed(operation string, a Attempt) storage.RepeatedFailure {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.add(operation, a)
	l.save(f)
	return f
}

func (l *Ledger) add(operation string, a Attempt) storage.RepeatedFailure {
	now := l.cfg.Now().UTC()
	f, known := l.records[operation]
	if !known || f.Input != a.Input {
		f = storage.RepeatedFailure{Operation: operation, Input: a.Input, FirstAt: now}
	}
	f.Source, f.Class, f.Detail = a.Source, a.Class, strings.ToValidUTF8(a.Detail[:min(len(a.Detail), maxDetail)], "")
	f.Build, f.LastAt, f.RetryAt = l.cfg.Build, now, time.Time{}
	if a.Shared && now.Sub(f.FirstAt) < day {
		return f
	}
	f.Failures++
	if n := len(a.Rests); n > 0 {
		f.RetryAt = now.Add(a.Rests[min(f.Failures, n)-1])
	}
	return f
}

// Resting says that this build failed this input and should not try it yet. It
// rests at most atMost after an attempt.
func (l *Ledger) Resting(operation, input string, atMost time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, known := l.records[operation]
	now := l.cfg.Now()
	return known && f.Input == input && f.Build == l.cfg.Build && now.Before(f.RetryAt) && now.Before(f.LastAt.Add(atMost))
}

// Succeeded ends the row of failures of operation.
func (l *Ledger) Succeeded(operation string) { l.end(operation, 0) }

// SucceededOrIdle is Succeeded for an operation that also succeeds when it had
// nothing to do. It ends the row only once the failed work has had the time to
// come back.
func (l *Ledger) SucceededOrIdle(operation string) { l.end(operation, quiet) }

func (l *Ledger) end(operation string, after time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if f, known := l.records[operation]; !known || l.cfg.Now().Sub(f.LastAt) < after {
		return
	}
	delete(l.records, operation)
	if l.cfg.Store != nil {
		l.stored("deleting", l.cfg.Store.DeleteRepeatedFailure(operation))
	}
}

// Log records and logs a failed attempt of an operation that runs again by
// itself. It is a warning until the failure persists, then one error a day.
func (l *Ledger) Log(operation, message string, err error, args ...any) {
	l.mu.Lock()
	f := l.add(operation, Attempt{Detail: err.Error()})
	report := persistent(f) && f.LastAt.Sub(f.ReportedAt) >= reminder
	if report {
		f.ReportedAt = f.LastAt
	}
	l.save(f)
	l.mu.Unlock()
	args = append([]any{"error", err, "failures", f.Failures, "failing_since", f.FirstAt}, args...)
	if report {
		l.cfg.Logger.Error(message, args...)
		return
	}
	l.cfg.Logger.Warn(message, args...)
}

// LogPersistent logs one error for all failures that persist, whose operation
// starts with prefix and that were not reported before. It logs at most one a
// day; later ones wait for the next.
func (l *Ledger) LogPersistent(message, prefix string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.cfg.Now().UTC()
	summary := l.records[message]
	if now.Sub(summary.ReportedAt) < reminder {
		return
	}
	var due []storage.RepeatedFailure
	for _, operation := range slices.Sorted(maps.Keys(l.records)) {
		if f := l.records[operation]; strings.HasPrefix(operation, prefix) && persistent(f) && f.ReportedAt.IsZero() {
			due = append(due, f)
		}
	}
	if len(due) == 0 {
		return
	}
	var items, sources, classes, details []string
	for i, f := range due {
		if i < maxNamed {
			items = append(items, strings.TrimPrefix(f.Operation, prefix))
			details = append(details, f.Detail)
		}
		sources, classes = append(sources, f.Source), append(classes, f.Class)
		f.ReportedAt = now
		l.save(f)
	}
	l.save(storage.RepeatedFailure{Operation: message, FirstAt: now, LastAt: now, ReportedAt: now})
	l.cfg.Logger.Error(message, "count", len(due), "items", strings.Join(items, ", "), "source", distinct(sources),
		"error_class", distinct(classes), "error", strings.Join(details, "; "))
}

// distinct lists the first few different values.
func distinct(values []string) string {
	slices.Sort(values)
	values = slices.Compact(values)
	return strings.Join(values[:min(len(values), maxNamed)], ", ")
}

func persistent(f storage.RepeatedFailure) bool {
	age := f.LastAt.Sub(f.FirstAt)
	return f.Failures >= persistentFailures && age >= persistentAfter || age >= day
}

func (l *Ledger) save(f storage.RepeatedFailure) {
	l.records[f.Operation] = f
	if l.cfg.Store != nil {
		l.stored("saving", l.cfg.Store.SaveRepeatedFailure(f))
	}
}

func (l *Ledger) stored(action string, err error) {
	if err != nil {
		l.cfg.Logger.Warn("repeated failures are kept in memory only", "action", action, "error", err)
	}
}
