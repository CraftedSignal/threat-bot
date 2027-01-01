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
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"gopkg.in/yaml.v3"
)

// A pass notes the checks its items need and sends them together. What it does
// not get to send is sent at the item's next visit. An upgrade came in between,
// took every noted check for one that had been sent and paid for, and only
// looked for its answer: 17 items waited up to eleven days for answers that
// nobody had asked for, without an error.
//
// A noted check whose request was never sent must be sent after the upgrade,
// once, in the round that was reserved for it. Checks that may have been paid
// for keep waiting: TestPendingGroundingBatchMetadataRefreshKeepsPaidRequest
// pins those, including a saved request whose job is unknown.
func TestGroundingCheckNotedBeforeUpgradeIsSentOnce(t *testing.T) {
	provider := &groundingScopeProvider{uploads: map[string]json.RawMessage{}, jobs: map[string]groundingScopeJob{}}
	server := httptest.NewServer(provider)
	defer server.Close()
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	oldTransport := http.DefaultTransport
	http.DefaultTransport = groundingScopeTransport{oldTransport, target}
	defer func() { http.DefaultTransport = oldTransport }()
	credentials := filepath.Join(t.TempDir(), "synthetic-adc.json")
	if err := os.WriteFile(credentials, []byte(`{"type":"authorized_user","client_id":"synthetic","client_secret":"synthetic","refresh_token":"synthetic"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credentials)

	db := mustOpenTestDB(t)
	defer db.Close()
	newPipeline := func() *Pipeline {
		batch, err := llm.NewVertexBatch("p", "eu", "gemini-test", "bkt", time.Millisecond, 30*time.Second, quietLogger())
		if err != nil {
			t.Fatal(err)
		}
		batch.WithJobStore(db).WithDeferredPolling()
		client := llm.NewPrefetchClient(noopLLM{}, batch, 100, quietLogger()).WithCache("gemini-test", db)
		return New(Config{DB: db, LLMClient: client, Logger: quietLogger(), RetryBackoff: -1, MaxGroundingAttempts: 2})
	}

	// The earlier release reserved the round and noted the check. Nothing was sent.
	p := newPipeline()
	item := structuredWaveCandidate(t, p, "noted-before-upgrade", "Harbor")
	p.grounding.llm = referenceTestLLM{respond: func(context.Context, string, string, *llm.Schema, any) error {
		return &llm.PendingBatchError{Keys: []string{"noted"}}
	}}
	ctx, _ := llm.WithStructuredBatch(context.Background())
	var pending *llm.PendingBatchError
	if err := p.processItem(ctx, item); !errors.As(err, &pending) {
		t.Fatalf("fixture: the check was not noted: %v", err)
	}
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

	visit := func() {
		t.Helper()
		provider.mu.Lock()
		provider.drives++
		provider.mu.Unlock()
		p := newPipeline()
		ctx, session := llm.WithStructuredBatch(context.Background())
		if err := p.processItem(ctx, item); !errors.As(err, &pending) {
			t.Fatalf("visit ended the wait: %v", err)
		}
		session.Flush(ctx, func(req llm.Request) bool {
			current, err := db.GetProcessingCheckpoint(item.SourceID)
			return err == nil && current != nil && p.structuredBatchEligible(ctx, item, *current, req.Scope)
		})
	}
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
