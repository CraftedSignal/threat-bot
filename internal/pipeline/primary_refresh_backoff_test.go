package pipeline

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"gopkg.in/yaml.v3"
)

const primaryRefreshCVE = "CVE-2099-4001"
const primaryRefreshPaidJob = "projects/test/locations/eu/batchPredictionJobs/paid-job"

func primaryRefreshMeta() *CVEMeta {
	return verifiedAssemblyMeta(primaryRefreshCVE, "Example Harbor", "Install the vendor's verified security update.")
}

func primaryRefreshPipeline(t *testing.T, f *refreshRetryFixture, outcome string) *Pipeline {
	t.Helper()
	p := New(Config{DB: f.db, Logger: slog.New(slog.NewJSONHandler(&f.logs, nil)), LLMClient: referenceTestLLM{
		respond: func(context.Context, string, string, *llm.Schema, any) error {
			t.Fatal("an unchanged held candidate must not buy model work")
			return nil
		},
	}})
	p.enricher.client = f.pipeline().enricher.client
	if outcome == "available" {
		p.cveVerifier.cache[primaryRefreshCVE] = primaryRefreshMeta()
	}
	p.cveVerifier.client = &http.Client{Transport: enrichRoundTrip(func(req *http.Request) (*http.Response, error) {
		status, body := http.StatusNotFound, `{"error":"CVE_RECORD_DNE"}`
		switch req.URL.Host {
		case "services.nvd.nist.gov":
			status, body = http.StatusOK, `{"vulnerabilities":[]}`
			if outcome == "unavailable" {
				status = http.StatusTooManyRequests
			}
		case "cveawg.mitre.org":
		default:
			t.Fatalf("unexpected primary lookup: %s", req.URL)
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	return p
}

func newPrimaryRefreshFixture(t *testing.T, knownPrimary bool) *refreshRetryFixture {
	t.Helper()
	f := newRefreshRetryFixture(t, false)
	f.fetchErr = nil // Article succeeds; only primary verification is unavailable.
	f.item.Title += " (" + primaryRefreshCVE + ")"
	cp := f.checkpoint(t)
	var state processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
		t.Fatal(err)
	}
	state.BriefYAML = strings.Replace(validWindowsPathBriefYAML, "title: Windows Path Detection", "title: "+f.item.Title, 1)
	state.GroundingFailure = &processingGroundingFailure{Kind: "omission_evidence_contract", RequestDigest: "saved-contract"}
	p := primaryRefreshPipeline(t, f, "available")
	confirmed := f.item
	if errs := p.enricher.Enrich(context.Background(), &confirmed); len(errs) != 0 {
		t.Fatal(errs)
	}
	f.fetches = 0
	state.Item = confirmed
	state.EvidenceKey = p.processingKey(confirmed)
	if !knownPrimary {
		delete(p.cveVerifier.cache, primaryRefreshCVE)
	}
	state.GroundingFailure.EvidenceDigest = p.groundingFailureEvidenceDigest(state)
	state.GroundingFailure.ContextDigest = p.groundingFailureContextDigest(state)
	if err := p.saveCandidate(p.processingInputKey(f.item), state, cp.RetryAt); err != nil {
		t.Fatal(err)
	}
	if err := f.db.PutBatchJob([]string{"saved-paid-request"}, primaryRefreshPaidJob); err != nil {
		t.Fatal(err)
	}
	return f
}

func primaryRefreshState(t *testing.T, f *refreshRetryFixture) processingCandidate {
	t.Helper()
	cp, err := f.db.GetProcessingCheckpoint(f.item.SourceID)
	if err != nil || cp == nil {
		t.Fatalf("saved candidate lost: checkpoint=%v err=%v logs=%s", cp, err, f.logs.String())
	}
	var state processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
		t.Fatal(err)
	}
	return state
}

func expirePrimaryRefreshDeadline(t *testing.T, f *refreshRetryFixture) {
	t.Helper()
	cp := f.checkpoint(t)
	state := primaryRefreshState(t, f)
	state.RefreshRetries[f.pipeline().processingInputKey(f.item)] = time.Now().Add(-time.Second)
	encoded, err := yaml.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	cp.Payload = string(encoded)
	if err := f.db.PutProcessingCheckpoint(*cp); err != nil {
		t.Fatal(err)
	}
}

func assertPrimaryRefreshHold(t *testing.T, f *refreshRetryFixture, original processingCandidate) {
	t.Helper()
	held := primaryRefreshState(t, f)
	if !held.ReviewHold || held.BriefYAML != original.BriefYAML || held.Item.Content != original.Item.Content || held.GroundingFailure == nil || *held.GroundingFailure != *original.GroundingFailure {
		t.Fatal("primary refresh changed saved evidence or its existing grounding hold")
	}
	if ref, ok, err := f.db.GetBatchJob("saved-paid-request"); err != nil || !ok || ref != primaryRefreshPaidJob {
		t.Fatalf("primary refresh changed the paid-job guard: exists=%v err=%v", ok, err)
	}
	if _, ok, err := f.db.GetLLMCache("saved-paid-request"); err != nil || ok {
		t.Fatalf("missing evidence became a cached answer: exists=%v err=%v", ok, err)
	}
	if seen, err := f.db.HasSeen(f.item.SourceID); err != nil || seen {
		t.Fatalf("held source consumed: seen=%v err=%v", seen, err)
	}
}

func TestHeldPrimaryRefreshUsesCappedExponentialBackoff(t *testing.T) {
	f := newPrimaryRefreshFixture(t, true)
	original := primaryRefreshState(t, f)
	key := f.pipeline().processingInputKey(f.item)
	want := []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour, 8 * time.Hour, 12 * time.Hour, 12 * time.Hour}
	for attempt, delay := range want {
		p := primaryRefreshPipeline(t, f, "unavailable") // Fresh verifier, like a restart.
		if err := p.processItem(context.Background(), f.item); err != nil {
			t.Fatal(err)
		}
		saved := primaryRefreshState(t, f)
		if got := saved.RefreshRetryAttempts[key]; got != attempt+1 {
			t.Fatalf("primary-only attempt %d persisted retry count=%d, want %d", attempt+1, got, attempt+1)
		}
		if got := time.Until(saved.RefreshRetries[key]); got < delay-time.Second || got > delay+time.Second {
			t.Fatalf("primary-only attempt %d delay=%s, want %s", attempt+1, got.Round(time.Second), delay)
		}
		assertPrimaryRefreshHold(t, f, original)
		if err := primaryRefreshPipeline(t, f, "unavailable").processItem(context.Background(), f.item); err != nil {
			t.Fatal(err)
		}
		if f.fetches != attempt+1 {
			t.Fatalf("backed-off primary failure re-fetched article: fetches=%d", f.fetches)
		}
		expirePrimaryRefreshDeadline(t, f)
	}
	if attempts, err := f.db.RecordGroundingAttempt(f.item.SourceID); err != nil || attempts != 3 {
		t.Fatalf("primary failure changed grounding budget: attempts=%d err=%v", attempts, err)
	}
}

func TestHeldPrimaryRefreshRecoveryClearsBackoffWithoutReleasingHold(t *testing.T) {
	for _, knownPrimary := range []bool{true, false} {
		name, recovery := "verified_primary", "available"
		if !knownPrimary {
			name, recovery = "record_still_absent", "absent"
		}
		t.Run(name, func(t *testing.T) {
			f := newPrimaryRefreshFixture(t, knownPrimary)
			original := primaryRefreshState(t, f)
			key := f.pipeline().processingInputKey(f.item)
			for range 2 {
				if err := primaryRefreshPipeline(t, f, "unavailable").processItem(context.Background(), f.item); err != nil {
					t.Fatal(err)
				}
				expirePrimaryRefreshDeadline(t, f)
			}
			if err := primaryRefreshPipeline(t, f, recovery).processItem(context.Background(), f.item); err != nil {
				t.Fatal(err)
			}
			saved := primaryRefreshState(t, f)
			if _, ok := saved.RefreshRetries[key]; ok {
				t.Fatal("completed refresh retained its outage deadline")
			}
			if _, ok := saved.RefreshRetryAttempts[key]; ok {
				t.Fatal("completed refresh retained its outage attempt count")
			}
			assertPrimaryRefreshHold(t, f, original)
			if err := primaryRefreshPipeline(t, f, "unavailable").processItem(context.Background(), f.item); err != nil {
				t.Fatal(err)
			}
			if got := primaryRefreshState(t, f).RefreshRetryAttempts[key]; got != 1 {
				t.Fatalf("new primary outage did not start a fresh backoff: attempt=%d", got)
			}
			assertPrimaryRefreshHold(t, f, original)
			if attempts, err := f.db.RecordGroundingAttempt(f.item.SourceID); err != nil || attempts != 3 {
				t.Fatalf("primary recovery changed grounding budget: attempts=%d err=%v", attempts, err)
			}
		})
	}
}
