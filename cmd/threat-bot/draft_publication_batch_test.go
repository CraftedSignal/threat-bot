package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Native CLI/local Git controls cover the handlers. This isolated control pins
// the flush boundary: a later Flush must not erase a prior rejection.
type draftBatchPublisherFixture struct {
	flushes  int
	rejected []string
	fail     bool
}

func (p *draftBatchPublisherFixture) Flush() error {
	p.flushes++
	p.rejected = nil
	if p.fail {
		return errors.New("ref acknowledgment unknown")
	}
	if p.flushes == 1 {
		p.rejected = []string{"brief-rejected"}
	}
	return nil
}
func (p *draftBatchPublisherFixture) RejectedBriefIDs() []string { return p.rejected }
func TestDraftPublicationBatchRetainsEachFlushResult(t *testing.T) {
	p := &draftBatchPublisherFixture{}
	b := draftPublicationBatch{pub: p}
	if err := b.add("brief-rejected"); err != nil {
		t.Fatal(err)
	}
	var first error
	for i := 1; i < publishBatchSize; i++ {
		if err := b.add(fmt.Sprintf("brief-%d", i)); err != nil {
			first = err
		}
	}
	if first == nil || !strings.Contains(first.Error(), "brief-rejected") || b.count() != publishBatchSize-1 {
		t.Fatalf("first flush: count=%d error=%v", b.count(), first)
	}
	if err := b.add("brief-final"); err != nil {
		t.Fatal(err)
	}
	if err := b.flush(); err != nil {
		t.Fatal(err)
	}
	if p.flushes != 2 || b.count() != publishBatchSize || first == nil {
		t.Fatalf("later flush erased result: flushes=%d count=%d first=%v", p.flushes, b.count(), first)
	}
}
func TestDraftPublicationBatchStopsAfterUnknownFlush(t *testing.T) {
	p := &draftBatchPublisherFixture{fail: true}
	b := draftPublicationBatch{pub: p}
	if err := b.add("brief-one"); err != nil {
		t.Fatal(err)
	}
	if err := b.flush(); err == nil || !b.failedFlush || b.count() != 0 {
		t.Fatalf("unknown flush accepted: %+v error=%v", b, err)
	}
	if err := b.flush(); err != nil {
		t.Fatal(err)
	}
	if p.flushes != 1 {
		t.Fatalf("unknown external work retried %d times", p.flushes)
	}
}
func TestDraftPublicationBatchCountsUniqueBriefs(t *testing.T) {
	p := &draftBatchPublisherFixture{flushes: 1}
	b := draftPublicationBatch{pub: p}
	for range 2 {
		if err := b.add("same-brief"); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.flush(); err != nil {
		t.Fatal(err)
	}
	if b.count() != 1 {
		t.Fatalf("same canonical brief counted %d times", b.count())
	}
	if err := b.add("same-brief"); err != nil {
		t.Fatal(err)
	}
	if err := b.flush(); err != nil {
		t.Fatal(err)
	}
	if b.count() != 1 {
		t.Fatalf("repeat across batches counted %d times", b.count())
	}
}
