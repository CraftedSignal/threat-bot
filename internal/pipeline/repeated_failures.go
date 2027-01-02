package pipeline

import (
	"time"

	"github.com/craftedsignal/threat-bot/internal/failures"
	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
)

// Operations whose failures are counted together, whatever part of the bot
// runs them.
const (
	PublicationFlush    = "publication flush"
	publicationRecovery = "publication recovery"
	heldHuntLeads       = "held hunt leads"
	shelvedReports      = "shelved reports"
	correlation         = "correlation"
	ruleWriting         = "rule writing"
	itemPrefix          = "item:"
)

// itemRests are the waits after the failures of one item. The queue offers an
// unfinished item about every hour, so the first failure delays nothing.
var itemRests = []time.Duration{15 * time.Minute, time.Hour, 4 * time.Hour, 12 * time.Hour, 24 * time.Hour}

// urgentRest is the longest wait of an item about a widely reported CVE that
// has no brief.
const urgentRest = 4 * time.Hour

// recordItemFailure logs a failed attempt at an item that stays in the queue.
// A failure of the provider is not held against the item.
func (p *Pipeline) recordItemFailure(message string, item scraper.RawItem, err error) {
	p.decisions.record(outcomeFailed)
	class := llm.ErrorStatus(err)
	attempt := failures.Attempt{
		Input: item.ContentRevision(), Source: item.Source, Class: class, Detail: err.Error(),
		Shared: llm.IsProviderFailure(err), Rests: itemRests,
	}
	if p.retryBackoff == 0 { // delays are off
		attempt.Rests = nil
	}
	f := p.failures.Failed(itemPrefix+item.SourceID, attempt)
	args := []any{"source_id", item.SourceID, "source", item.Source, "error_class", class, "error", err, "failures", f.Failures}
	if !f.RetryAt.IsZero() {
		args = append(args, "rests_until", f.RetryAt)
	}
	p.logger.Warn(message, args...)
}

// finishItem marks an item as done. If that fails, its result is durable and
// the item stays in the queue.
func (p *Pipeline) finishItem(item scraper.RawItem) {
	if err := p.markSeen(item); err != nil {
		p.recordItemFailure("failed to record seen item; source remains retryable", item, err)
	}
}

// withoutResting leaves out the items that failed and rest before their next
// attempt, at most atMost. They stay in the queue, which offers them again.
func (p *Pipeline) withoutResting(items []scraper.RawItem, atMost time.Duration) []scraper.RawItem {
	var due []scraper.RawItem
	for _, item := range items {
		if !p.failures.Resting(itemPrefix+item.SourceID, item.ContentRevision(), atMost) {
			due = append(due, item)
		}
	}
	if resting := len(items) - len(due); resting > 0 {
		p.logger.Info("items rest after repeated failures", "count", resting)
	}
	return due
}

// flush publishes the queued briefs. A failed flush keeps them for the next.
func (p *Pipeline) flush(message string) {
	if err := p.publisher.Flush(); err != nil {
		p.logPublicationFailure(PublicationFlush, message, err)
		return
	}
	p.failures.Succeeded(PublicationFlush)
}
