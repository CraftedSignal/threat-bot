package main

import (
	"errors"
	"fmt"
)

type draftPublicationBatch struct {
	pub         interface{ Flush() error }
	pending     []string
	accepted    map[string]bool
	failedFlush bool
}

func (b *draftPublicationBatch) add(briefID string) error {
	b.pending = append(b.pending, briefID)
	if len(b.pending) >= publishBatchSize {
		return b.flush()
	}
	return nil
}

// flush consumes rejection evidence before a later Flush can reset it. A
// transport/ref failure leaves the external outcome uncertain, so this command
// stops rather than retrying that buffered work in a subsequent batch.
func (b *draftPublicationBatch) flush() error {
	if len(b.pending) == 0 || b.failedFlush {
		return nil
	}
	ids := b.pending
	b.pending = nil
	if err := b.pub.Flush(); err != nil {
		b.failedFlush = true
		return fmt.Errorf("flushing publication: %w", err)
	}
	var failures []error
	for _, id := range ids {
		if err := flushRejection(b.pub, id); err != nil {
			failures = append(failures, err)
			continue
		}
		if b.accepted == nil {
			b.accepted = make(map[string]bool)
		}
		b.accepted[id] = true
	}
	return errors.Join(failures...)
}

func (b *draftPublicationBatch) count() int { return len(b.accepted) }
