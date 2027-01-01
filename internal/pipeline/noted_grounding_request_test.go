package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// notedCheckFixture runs the real batch client against a local provider. Each
// pipeline it returns stands for a new process on the same database.
func notedCheckFixture(t *testing.T) (*groundingScopeProvider, *storage.DB, func() *Pipeline) {
	t.Helper()
	provider := &groundingScopeProvider{uploads: map[string]json.RawMessage{}, jobs: map[string]groundingScopeJob{}}
	server := httptest.NewServer(provider)
	t.Cleanup(server.Close)
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	oldTransport := http.DefaultTransport
	http.DefaultTransport = groundingScopeTransport{oldTransport, target}
	t.Cleanup(func() { http.DefaultTransport = oldTransport })
	credentials := filepath.Join(t.TempDir(), "synthetic-adc.json")
	if err := os.WriteFile(credentials, []byte(`{"type":"authorized_user","client_id":"synthetic","client_secret":"synthetic","refresh_token":"synthetic"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credentials)

	db := mustOpenTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	return provider, db, func() *Pipeline {
		batch, err := llm.NewVertexBatch("p", "eu", "gemini-test", "bkt", time.Millisecond, 30*time.Second, quietLogger())
		if err != nil {
			t.Fatal(err)
		}
		batch.WithJobStore(db).WithDeferredPolling()
		client := llm.NewPrefetchClient(noopLLM{}, batch, 100, quietLogger()).WithCache("gemini-test", db)
		return New(Config{DB: db, LLMClient: client, Logger: quietLogger(), RetryBackoff: -1, MaxGroundingAttempts: 2})
	}
}

// noteCheckWithoutSending reserves a round and notes its check, as a pass does
// that ends before its requests go out.
func noteCheckWithoutSending(t *testing.T, p *Pipeline, item scraper.RawItem) {
	t.Helper()
	p.grounding.llm = referenceTestLLM{respond: func(context.Context, string, string, *llm.Schema, any) error {
		return &llm.PendingBatchError{Keys: []string{"noted"}}
	}}
	ctx, _ := llm.WithStructuredBatch(context.Background())
	var pending *llm.PendingBatchError
	if err := p.processItem(ctx, item); !errors.As(err, &pending) {
		t.Fatalf("fixture: the check was not noted: %v", err)
	}
}

// visitNotedCheck is one later pass over the item: it takes up the saved work
// and sends what is noted and still current. The item must go on waiting.
func visitNotedCheck(t *testing.T, provider *groundingScopeProvider, db *storage.DB, p *Pipeline, item scraper.RawItem) {
	t.Helper()
	provider.mu.Lock()
	provider.drives++
	provider.mu.Unlock()
	ctx, session := llm.WithStructuredBatch(context.Background())
	var pending *llm.PendingBatchError
	if err := p.processItem(ctx, item); !errors.As(err, &pending) {
		t.Fatalf("visit ended the wait: %v", err)
	}
	session.Flush(ctx, func(req llm.Request) bool {
		current, err := db.GetProcessingCheckpoint(item.SourceID)
		return err == nil && current != nil && p.structuredBatchEligible(ctx, item, *current, req.Scope)
	})
}

// A pass notes the checks its items need and sends them together. What it does
// not get to send is sent at the item's next visit. An upgrade came in between,
// took every noted check for one that had been sent and paid for, and only
// looked for its answer: more than 50 items waited for answers that nobody had
// asked for, some for eleven days, without an error.
//
// A noted check whose request was never sent must be sent after the upgrade,
// once, in the round that was reserved for it. Checks that may have been paid
// for keep waiting: TestPendingGroundingBatchMetadataRefreshKeepsPaidRequest
// pins those, including a saved request whose job is unknown.
func TestGroundingCheckNotedBeforeUpgradeIsSentOnce(t *testing.T) {
	provider, db, newPipeline := notedCheckFixture(t)

	// The earlier release reserved the round and noted the check. Nothing was sent.
	p := newPipeline()
	item := structuredWaveCandidate(t, p, "noted-before-upgrade", "Harbor")
	noteCheckWithoutSending(t, p, item)
	cp, state, payload := pendingCheckpoint(t, db, item.SourceID)
	reservation := state.GroundingDeferredReservation
	for _, added := range []string{"groundingdeferredinputdigest", "groundingdeferredscopedigest", "groundingdeferredlegacy"} {
		delete(payload, added)
	}
	raw, err := yaml.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	cp.Payload = string(raw)
	if err := db.PutProcessingCheckpoint(*cp); err != nil {
		t.Fatal(err)
	}
	if reservation == "" || provider.initial != 0 {
		t.Fatalf("fixture: reservation=%q sent=%d", reservation, provider.initial)
	}

	visit := func() { visitNotedCheck(t, provider, db, newPipeline(), item) }
	visit()
	if provider.initial != 1 {
		t.Fatalf("the noted check was not sent at the next visit: sent=%d", provider.initial)
	}
	// The answer is used: it leads to one follow-up request, and no second check.
	for range groundingScopeInitialReadyDrive + 2 {
		visit()
	}
	if provider.initial != 1 || provider.evidence != 1 {
		t.Fatalf("checks sent=%d want=1, follow-ups sent=%d want=1", provider.initial, provider.evidence)
	}
	if _, after, _ := pendingCheckpoint(t, db, item.SourceID); after.GroundingDeferredReservation != reservation || after.GroundingAttemptCount != 1 {
		t.Fatalf("the check left its reserved round: reservation kept=%v attempts=%d", after.GroundingDeferredReservation == reservation, after.GroundingAttemptCount)
	}
}

// A check goes out only while the stored copy of its item still is the evidence
// the brief was built from. The text of a feed entry without a description starts
// with line breaks, each save dropped one of them, and the check was left out of
// every batch without a word: an FBI report waited for two weeks.
func TestGroundingCheckOfItemStartingWithLineBreaksIsSent(t *testing.T) {
	for _, tc := range []struct {
		name    string
		damaged bool
	}{{"new item", false}, {"stored copy damaged by an earlier release", true}} {
		t.Run(tc.name, func(t *testing.T) {
			provider, db, newPipeline := notedCheckFixture(t)
			p := newPipeline()
			item := structuredWaveCandidate(t, p, "line-breaks", "Harbor")
			_, state, _ := pendingCheckpoint(t, db, item.SourceID)
			// Without a space at the end, as in the report: YAML then uses block text.
			item.Content = "\n\n\n\n---\n\n" + strings.TrimSpace(item.Content)
			state.Item, state.EvidenceKey = item, ""
			if err := p.saveCandidate(p.processingInputKey(item), state, time.Time{}); err != nil {
				t.Fatal(err)
			}
			if tc.damaged {
				noteCheckWithoutSending(t, p, item)
				cp, state, _ := pendingCheckpoint(t, db, item.SourceID)
				state.Item.Content = strings.TrimLeft(item.Content, "\n")
				state.GroundingDeferredInputDigest = p.groundingInputDigest(state)
				state.GroundingDeferredScopeDigest = p.acceptedGroundingDigest(state)
				state.GroundingDeferredLegacy = true
				raw, err := yaml.Marshal(state)
				if err != nil {
					t.Fatal(err)
				}
				cp.Payload = string(raw)
				if err := db.PutProcessingCheckpoint(*cp); err != nil {
					t.Fatal(err)
				}
			}

			for range groundingScopeInitialReadyDrive + 3 {
				visitNotedCheck(t, provider, db, newPipeline(), item)
			}
			if provider.initial != 1 || provider.evidence != 1 {
				t.Fatalf("checks sent=%d want=1, follow-ups sent=%d want=1", provider.initial, provider.evidence)
			}
			if _, after, _ := pendingCheckpoint(t, db, item.SourceID); after.GroundingAttemptCount != 1 {
				t.Fatalf("the check used %d attempts, want 1", after.GroundingAttemptCount)
			}
		})
	}
}
