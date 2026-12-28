package pipeline

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// Pre-journal native money counterexample: primary success -> crash -> exact
// child must consume primary completion locally; wrong role/model/request may
// not reinterpret it. A response whose lease expired before journal commit is
// ambiguous, not permission for another inference. No provider outside this
// localhost server is used, and physical POST counts are independent oracles.
func TestHeldCorrectionNativeCompletedCallRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "paid.db")
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	draft := &storage.Draft{ID: "held", Source: "nvd", SourceIDs: `["nvd:CVE-2026-160309"]`, Status: storage.StatusPending, BriefYAML: "id: held\ncves: [CVE-2026-160309]\n", ValidationNotes: `["editorial review: response required"]`, CreatedAt: time.Now()}
	if err := db.CreateDraft(draft); err != nil {
		t.Fatal(err)
	}
	_, snapshot, err := db.PendingCorrectionDraft("held", "held")
	if err != nil {
		t.Fatal(err)
	}
	proposal := storage.HeldCorrectionProposal{DraftID: "held", BriefID: "held", SourceID: "nvd:CVE-2026-160309", SnapshotSHA256: snapshot, EvidenceSHA256: strings.Repeat("a", 64), Subjects: []string{"CVE-2026-160309"}, Payload: `{"version":1}`}
	if ok, err := db.AdmitHeldCorrection(proposal, time.Now()); err != nil || !ok {
		t.Fatal(err)
	}
	claim, err := db.ClaimHeldCorrection(time.Now(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		fmt.Fprint(w, `{"response":"{\"value\":\"retained\"}"}`)
	}))
	defer srv.Close()
	parent := New(Config{DB: db, LLMClient: llm.NewOllamaClient(srv.URL, "fixture-model"), Logger: quietLogger()})
	owner := &heldCandidateOwner{parent: parent, claim: claim}
	client := &heldOwnedClient{inner: parent.llmClient, owner: owner, role: "primary"}
	ctx := llm.WithCallMetadata(context.Background(), llm.CallMetadata{SourceID: proposal.SourceID, AttemptID: "same-frozen-full-attempt", Stage: "grounding"})
	var first struct {
		Value string `json:"value"`
	}
	if err := client.GenerateJSON(ctx, "exact primary", "exact system", &first); err != nil || first.Value != "retained" {
		t.Fatalf("primary: %+v %v", first, err)
	}
	// No candidate checkpoint: the first typed report itself must already be
	// durable before an independent review/child is allowed to start.
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	parent.db = db
	claim, err = db.ClaimHeldCorrection(time.Now().Add(2*time.Minute), time.Minute)
	if err != nil || claim == nil {
		t.Fatalf("restart: %+v %v", claim, err)
	}
	owner = &heldCandidateOwner{parent: parent, claim: claim}
	client = &heldOwnedClient{inner: parent.llmClient, owner: owner, role: "primary"}
	var replay struct {
		Value string `json:"value"`
	}
	if err := client.GenerateJSON(ctx, "exact primary", "exact system", &replay); err != nil || replay != first || posts.Load() != 1 {
		t.Fatalf("completed primary paid twice: %+v err=%v posts=%d", replay, err, posts.Load())
	}
	child := &heldOwnedClient{inner: parent.llmClient, owner: owner, role: "independent-review"}
	if err := child.GenerateJSON(ctx, "exact child", "child system", &replay); err != nil || posts.Load() != 2 {
		t.Fatalf("independent child failed or reused primary: %v posts=%d", err, posts.Load())
	}
	wrongModel := &heldOwnedClient{inner: llm.NewOllamaClient(srv.URL, "different-model"), owner: owner, role: "primary"}
	if err := wrongModel.GenerateJSON(ctx, "exact primary", "exact system", &replay); err != nil || posts.Load() != 3 {
		t.Fatalf("model identity not distinct: %v posts=%d", err, posts.Load())
	}
	// Lease loss after dispatch but before successful response settlement must
	// refuse the journal write; the new owner sees an unresolved dispatch.
	next, err := db.ClaimHeldCorrection(time.Now().Add(4*time.Minute), time.Minute)
	if err != nil || next == nil {
		t.Fatal(err)
	}
	if err := db.CompleteHeldCorrectionCall(claim, strings.Repeat("b", 64), `{"value":"forged-expired"}`, time.Now()); err == nil {
		t.Fatal("expired owner journaled success")
	}
	if next.Attempts != 1 {
		t.Fatal("restart bought another full attempt")
	}
}

// Native owned reservations must expose the same max+1 stop sentinel as the
// ordinary candidate owner, and frozen primary facts must retain independent
// current KEV/EPSS catalogs rather than silently dropping deterministic checks.
func TestHeldCorrectionOwnedStageParity(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "owned.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	d := &storage.Draft{ID: "held", Source: "nvd", SourceIDs: `["nvd:CVE-2026-160309"]`, Status: storage.StatusPending, BriefYAML: "id: held\ncves: [CVE-2026-160309]\n", ValidationNotes: `["editorial review: response required"]`, CreatedAt: time.Now()}
	if err := db.CreateDraft(d); err != nil {
		t.Fatal(err)
	}
	_, snapshot, err := db.PendingCorrectionDraft("held", "held")
	if err != nil {
		t.Fatal(err)
	}
	proposal := storage.HeldCorrectionProposal{DraftID: "held", BriefID: "held", SourceID: "nvd:CVE-2026-160309", SnapshotSHA256: snapshot, EvidenceSHA256: strings.Repeat("a", 64), Subjects: []string{"CVE-2026-160309"}, Payload: `{"version":1}`}
	if ok, err := db.AdmitHeldCorrection(proposal, time.Now()); err != nil || !ok {
		t.Fatalf("admit %v %v", ok, err)
	}
	claim, err := db.ClaimHeldCorrection(time.Now(), time.Minute)
	if err != nil || claim == nil {
		t.Fatal(err)
	}
	parent := New(Config{DB: db, LLMClient: shutdownStageLLM{}, MaxGroundingAttempts: 2, Logger: quietLogger()})
	owner := &heldCandidateOwner{parent: parent, claim: claim}
	state := processingCandidate{owner: owner}
	t.Run("stop-sentinel", func(t *testing.T) {
		for want := 1; want <= 3; want++ {
			if got, _, err := parent.candidateReserveGrounding(state, 0); err != nil || got != want {
				t.Fatalf("owned stop sentinel: got %d err %v want %d", got, err, want)
			}
		}
	})
	parent.cveVerifier.epssCache = &scraper.EPSSCache{}
	parent.cveVerifier.kev = &scraper.KEVCatalog{}
	parent.kev = parent.cveVerifier.kev
	frozen := parent.heldCandidatePipeline(owner)
	t.Run("catalogs", func(t *testing.T) {
		if frozen.cveVerifier.epssCache != parent.cveVerifier.epssCache || frozen.cveVerifier.kev != parent.cveVerifier.kev || frozen.kev != parent.kev {
			t.Fatal("frozen primary dropped current deterministic risk catalog owners")
		}
	})
}
