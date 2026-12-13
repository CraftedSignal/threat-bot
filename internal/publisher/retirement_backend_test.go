package publisher

import "testing"

func TestExactRetirementRejectsGCSBeforeEnqueue(t *testing.T) {
	p, _, db, _ := storagePublisherFixture(t)
	// The GCS backend installs its journal as the outbox lazily as well.
	// A nil outbox must not let an exact-only request enter an ordinary row.
	p.outbox = nil
	if err := p.RetireExactBriefInFavourOf("duplicate", "duplicate", "canonical"); err == nil {
		t.Fatal("GCS exact retirement accepted without durable exactness fencing")
	}
	if len(retirementRows(t, db)) != 0 || len(p.pendingRetirements) != 0 {
		t.Fatal("rejected exact retirement entered the durable or pending queue")
	}
}

func TestGCSOrdinaryRetirementKeepsCurrentArtifactContract(t *testing.T) {
	p, _, db, _ := storagePublisherFixture(t)
	p.UseSegmented = true
	for _, id := range []string{"canonical", "duplicate"} {
		if err := p.Publish(outboxBriefYAML(id, "Title "+id)); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := p.RetireBriefInFavourOf("duplicate", "2026-02-20-duplicate", "canonical"); err != nil {
		t.Fatal(err)
	}
	if err := p.Flush(); err != nil {
		t.Fatalf("ordinary GCS retirement attempted unsupported redirect artifacts: %v", err)
	}
	for id, want := range map[string]bool{"canonical": true, "duplicate": false} {
		if exists, err := p.PublishedBriefExists(id); err != nil || exists != want {
			t.Fatalf("published %s=%v, want %v: %v", id, exists, want, err)
		}
	}
	if len(retirementRows(t, db)) != 0 {
		t.Fatal("committed retirement retained its outbox row")
	}
}
