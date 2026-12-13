package pipeline

import (
	"context"
	"errors"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// A boundary refusal must resume the same durable round, including after a
// restart; counting each resumption would exhaust the budget without an answer.
func TestDeferredGroundingResumesOneReservationAcrossRestart(t *testing.T) {
	gate := paidadmission.New()
	gate.Release()
	p, f, _ := admissionPipeline(t, gate)
	prior := f.generateJSON
	f.generateJSON = func(ctx context.Context, prompt, system string, out any) error {
		if system == groundingSystem {
			gate.Hold()
			return paidadmission.ErrDeferred
		}
		return prior(ctx, prompt, system, out)
	}
	item := readySigma("deferred-round")
	for cycle := 0; cycle < 4; cycle++ {
		gate.Release()
		if err := p.Process(context.Background(), []scraper.RawItem{item}); !errors.Is(err, paidadmission.ErrDeferred) {
			t.Fatalf("cycle%d: %v", cycle, err)
		}
		if n := admissionGroundingCount(t, p.db, item.SourceID); n != 1 {
			t.Fatalf("cycle%d bought another reservation: %d", cycle, n)
		}
		if seen, _ := p.db.HasSeen(item.SourceID); seen {
			t.Fatal("deferred source consumed")
		}
		if _, found, err := p.db.PipelineQuarantineReason(item.SourceID); err != nil || found {
			t.Fatalf("deferred source quarantined: %v %v", found, err)
		}
		path, err := p.db.PublicationJournalPath()
		if err != nil {
			t.Fatal(err)
		}
		if err = p.db.Close(); err != nil {
			t.Fatal(err)
		}
		reopened, err := storage.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { reopened.Close() })
		p = New(Config{DB: reopened, LLMClient: f, QualityThreshold: 1, MaxGroundingAttempts: 2, Logger: quietLogger(), PaidAdmission: gate, RetryBackoff: -1})
	}
}

func TestDeferredGroundingDoesNotReuseChangedReservation(t *testing.T) {
	for _, change := range []string{"advance", "clear-and-reinsert"} {
		t.Run(change, func(t *testing.T) {
			gate := paidadmission.New()
			gate.Release()
			p, f, _ := admissionPipeline(t, gate)
			prior := f.generateJSON
			calls := 0
			f.generateJSON = func(ctx context.Context, prompt, system string, out any) error {
				if system == groundingSystem {
					calls++
					gate.Hold()
					return paidadmission.ErrDeferred
				}
				return prior(ctx, prompt, system, out)
			}
			item := readySigma("changed-reservation")
			if err := p.Process(context.Background(), []scraper.RawItem{item}); !errors.Is(err, paidadmission.ErrDeferred) {
				t.Fatal(err)
			}
			if change == "clear-and-reinsert" {
				if err := p.db.ClearGroundingAttempts(item.SourceID); err != nil {
					t.Fatal(err)
				}
			}
			want, err := p.db.RecordGroundingAttempt(item.SourceID)
			if err != nil {
				t.Fatal(err)
			}
			gate.Release()
			_ = p.Process(context.Background(), []scraper.RawItem{item})
			if calls != 1 || admissionGroundingCount(t, p.db, item.SourceID) != want {
				t.Fatal("stale deferred round admitted work or changed newer reservation")
			}
			if seen, _ := p.db.HasSeen(item.SourceID); seen {
				t.Fatal("stale reservation consumed source")
			}
		})
	}
}

func TestCompletedGroundingAfterClosureRetainsAcceptedCheckpoint(t *testing.T) {
	gate := paidadmission.New()
	gate.Release()
	p, f, checks := admissionPipeline(t, gate)
	prior := f.generateJSON
	f.generateJSON = func(ctx context.Context, prompt, system string, out any) error {
		err := prior(ctx, prompt, system, out)
		if system == groundingSystem && err == nil {
			gate.Hold()
		}
		return err
	}
	item := readySigma("completed-after-close")
	if err := p.Process(context.Background(), []scraper.RawItem{item}); !errors.Is(err, paidadmission.ErrDeferred) {
		t.Fatal(err)
	}
	if seen, _ := p.db.HasSeen(item.SourceID); seen {
		t.Fatal("source marked seen after closure")
	}
	if n := admissionGroundingCount(t, p.db, item.SourceID); n != 1 {
		t.Fatalf("held completion cleared grounding reservation: %d", n)
	}
	cp, err := p.db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatalf("accepted paid result lost: %v", err)
	}
	var state processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
		t.Fatal(err)
	}
	if state.GroundingAcceptedDigest == "" {
		t.Fatal("completed check not retained")
	}
	gate.Release()
	if err := p.Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatal(err)
	}
	if *checks != 1 {
		t.Fatalf("accepted check bought again: %d", *checks)
	}
	if seen, _ := p.db.HasSeen(item.SourceID); !seen {
		t.Fatal("accepted checkpoint did not resume")
	}
	if n := admissionGroundingCount(t, p.db, item.SourceID); n != 0 {
		t.Fatalf("completed reopened round not cleared: %d", n)
	}
}

func TestGroundingFindingCompletedAfterClosureStaysRetained(t *testing.T) {
	for _, stage := range []string{"grounding", "grounding_recheck"} {
		t.Run(stage, func(t *testing.T) {
			gate := paidadmission.New()
			gate.Release()
			db, err := storage.Open(t.TempDir() + "/finding.db")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			script := &secondRoundScript{t: t, brief: secondRoundBrief, checks: [][]string{{firstCheckFinding}, {recheckFinding}}}
			client := script.client()
			prior := client.generateJSON
			client.generateJSON = func(ctx context.Context, prompt, system string, out any) error {
				err := prior(ctx, prompt, system, out)
				if llm.CallMetadataFromContext(ctx).Stage == stage {
					gate.Hold()
				}
				return err
			}
			p := New(Config{DB: db, LLMClient: client, QualityThreshold: 1, MaxGroundingAttempts: 1, Logger: quietLogger(), PaidAdmission: gate, RetryBackoff: -1})
			item := secondRoundItem("closed-finding-" + stage)
			if err := p.Process(context.Background(), []scraper.RawItem{item}); !errors.Is(err, paidadmission.ErrDeferred) {
				t.Fatalf("held finding: %v", err)
			}
			if seen, _ := db.HasSeen(item.SourceID); seen {
				t.Fatal("completed finding marked source seen while held")
			}
			if _, found, err := db.PipelineQuarantineReason(item.SourceID); err != nil || found {
				t.Fatalf("completed finding quarantined while held: %v %v", found, err)
			}
			if cp, err := db.GetProcessingCheckpoint(item.SourceID); err != nil || cp == nil {
				t.Fatalf("completed finding not checkpointed: %v", err)
			}
			if stage == "grounding" && len(script.repairs) != 0 {
				t.Fatal("repair admitted after first check closed gate")
			}
			if n := admissionGroundingCount(t, db, item.SourceID); n != 1 {
				t.Fatalf("held finding changed attempt budget: %d", n)
			}
		})
	}
}
