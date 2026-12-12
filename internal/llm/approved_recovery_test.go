package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/batchrecovery"
)

type approvedMemoryStore struct {
	memoryJobs
	memoryCacheStore
	attempted  bool
	intent     string
	cancel     context.CancelFunc
	claimError error
}

func (s *approvedMemoryStore) BatchRetryApproved(string) (bool, error) { return s.attempted, nil }

func (s *approvedMemoryStore) ExistingBatchRecovery(batchrecovery.Plan, string) (bool, error) {
	return s.attempted, nil
}
func (s *approvedMemoryStore) ClaimBatchRecovery(p batchrecovery.Plan, _ string, _ string, _ batchrecovery.Approval, intent string) (bool, error) {
	if s.claimError != nil {
		return false, s.claimError
	}
	if s.attempted {
		return false, nil
	}
	for _, item := range p.Items {
		if s.jobs[item.RequestKey] != item.ExpectedReference {
			return false, fmt.Errorf("changed")
		}
	}
	s.attempted = true
	s.intent = intent
	for _, item := range p.Items {
		s.jobs[item.RequestKey] = intent
	}
	if s.cancel != nil {
		s.cancel()
	}
	return true, nil
}

func TestApprovedRecoveryRejectedAtomicClaimNeverPOSTs(t *testing.T) {
	p, req, store := approvedFixture()
	store.claimError = fmt.Errorf("identical evidence handled after CLI check")
	paidPosts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/upload/"):
			fmt.Fprint(w, `{}`)
		case strings.HasPrefix(r.URL.Path, "/storage/"):
			fmt.Fprint(w, `{"kind":"storage#objects"}`)
		case r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"name": p.Items[0].Job.Name, "model": p.Items[0].Job.Model, "state": jobSucceeded, "outputInfo": map[string]string{"gcsOutputDirectory": p.Items[0].Job.OutputURI}})
		default:
			paidPosts++
			t.Error("paid POST after rejected atomic claim")
		}
	}))
	defer srv.Close()
	b := reviewTestBatch(srv, store)
	raw, _ := batchrecovery.Encode(p)
	if _, err := b.SubmitApprovedRecovery(context.Background(), p, string(raw), batchrecovery.Digest(raw), batchrecovery.Approval{Operator: "operator", Reference: "approval"}, []Request{req}, store); err == nil {
		t.Fatal("claim refusal hidden")
	}
	if paidPosts != 0 || store.attempted || store.jobs[p.Items[0].RequestKey] != p.Items[0].ExpectedReference {
		t.Fatal("rejected atomic guard mutated paid state")
	}
}

func approvedFixture() (batchrecovery.Plan, Request, *approvedMemoryStore) {
	r := Request{Prompt: "retained exact extraction", JSON: true, Schema: MustSchemaOf[boundedScore](), Metadata: CallMetadata{SourceID: "nvd:CVE-2026-1234", Stage: "extraction"}}
	key, schema := RequestIdentity("gemini-test", r)
	now := time.Now().UTC()
	p := batchrecovery.Plan{Version: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour), Project: "p", ProviderProject: "p", Location: "eu", Model: "gemini-test", Bucket: "bkt", EvidenceSHA256: strings.Repeat("a", 64), Items: []batchrecovery.Item{{SourceID: r.Metadata.SourceID, Revision: "r1", PayloadSHA256: strings.Repeat("b", 64), RequestKey: key, EvidenceKey: strings.Repeat("e", 64), SchemaSHA256: schema, ExpectedReference: batchrecovery.ReviewPrefix + "projects/p/locations/eu/batchPredictionJobs/old", Job: batchrecovery.JobProof{Name: "projects/p/locations/eu/batchPredictionJobs/old", Model: "publishers/google/models/gemini-test", State: jobSucceeded, OutputURI: "gs://bkt/output/old/prediction", CheckedAt: now}}}}
	return p, r, &approvedMemoryStore{memoryJobs: memoryJobs{jobs: map[string]string{key: p.Items[0].ExpectedReference}}, memoryCacheStore: memoryCacheStore{values: map[string]string{}}}
}

func TestApprovedRetryOutputUsesTypedAcceptanceWithoutSecondPaidFallback(t *testing.T) {
	for _, valid := range []bool{false, true} {
		t.Run(fmt.Sprint(valid), func(t *testing.T) {
			p, req, store := approvedFixture()
			store.attempted = true
			store.jobs[p.Items[0].RequestKey] = "projects/p/locations/eu/batchPredictionJobs/replacement"
			live := &jsonReplyClient{reply: `{"score":4}`}
			c := newPrefetchClient(live, &fakeRunner{}, 10, quietLogger()).WithCache(p.Model, store)
			text := `{"score":99}`
			if valid {
				text = `{"score":4}`
			}
			c.answers[requestKey(req.vertexRequest())] = prefetchedAnswer{text: text, batchID: 1}
			var result boundedScore
			if cached := c.Cached(req, &result); cached != valid {
				t.Fatalf("typed readiness=%v valid=%v", cached, valid)
			}
			if !valid && BatchJobReferenceState(store.jobs[p.Items[0].RequestKey]) != "review_required" {
				t.Fatal("invalid typed readiness did not preserve visible review")
			}
			err := c.GenerateJSON(context.Background(), req.Prompt, req.System, &result)
			if valid {
				if err != nil || result.Score != 4 {
					t.Fatalf("normal typed acceptance failed: %v", err)
				}
				if _, ok := store.values[p.Items[0].RequestKey]; !ok {
					t.Fatal("accepted result not cached")
				}
				if _, exists := store.jobs[p.Items[0].RequestKey]; exists {
					t.Fatal("accepted result association not consumed")
				}
			} else {
				if err == nil || BatchJobReferenceState(store.jobs[p.Items[0].RequestKey]) != "review_required" {
					t.Fatal("invalid replacement was not held")
				}
				if len(store.values) != 0 {
					t.Fatal("invalid output cached")
				}
			}
			if live.calls != 0 {
				t.Fatal("operator one-attempt limit bought another paid fallback")
			}
		})
	}
}

func TestApprovedRecoveryReservesBeforeSinglePOSTAndNormalCollection(t *testing.T) {
	p, req, store := approvedFixture()
	posts, uploads, gets := 0, 0, 0
	listingModes := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/upload/"):
			uploads++
			fmt.Fprint(w, `{}`)
		case r.URL.Path == "/v1/"+p.Items[0].Job.Name:
			_ = json.NewEncoder(w).Encode(map[string]any{"name": p.Items[0].Job.Name, "model": p.Items[0].Job.Model, "state": jobSucceeded, "outputInfo": map[string]string{"gcsOutputDirectory": p.Items[0].Job.OutputURI}})
		case strings.HasPrefix(r.URL.Path, "/storage/"):
			listingModes[r.URL.RawQuery] = true
			fmt.Fprint(w, `{"kind":"storage#objects"}`)
		case r.Method == http.MethodPost:
			posts++
			if !store.attempted || !strings.HasPrefix(store.jobs[p.Items[0].RequestKey], "creating:") {
				t.Error("POST preceded durable intent")
			}
			fmt.Fprint(w, `{"name":"projects/p/locations/eu/batchPredictionJobs/new"}`)
		default:
			gets++
			http.Error(w, "must leave collection to normal typed service", 500)
		}
	}))
	defer srv.Close()
	b := reviewTestBatch(srv, store)
	raw, _ := batchrecovery.Encode(p)
	sha := batchrecovery.Digest(raw)
	for i := 0; i < 2; i++ {
		result, err := b.SubmitApprovedRecovery(context.Background(), p, string(raw), sha, batchrecovery.Approval{Operator: "operator", Reference: "approval"}, []Request{req}, store)
		if err != nil {
			t.Fatal(err)
		}
		if result.AlreadyAttempted != (i == 1) {
			t.Fatalf("result=%+v", result)
		}
	}
	if posts != 1 || uploads != 1 || gets != 0 || len(listingModes) != 3 {
		t.Fatalf("posts=%d uploads=%d unexpected_gets=%d modes=%v", posts, uploads, gets, listingModes)
	}
	if store.jobs[p.Items[0].RequestKey] != "projects/p/locations/eu/batchPredictionJobs/new" {
		t.Fatal("normal recovery association missing")
	}
}

func TestApprovedRecoveryRejectsRecoverableOutputsAndMetadataDrift(t *testing.T) {
	for _, bad := range []string{"live", "versions", "softDeleted", "pagination", "model", "state", "output", "oversize", "trailing"} {
		t.Run(bad, func(t *testing.T) {
			p, req, store := approvedFixture()
			posts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					posts++
					http.Error(w, "no mutations", 500)
					return
				}
				if strings.HasPrefix(r.URL.Path, "/v1/") {
					model, state, output := p.Items[0].Job.Model, jobSucceeded, p.Items[0].Job.OutputURI
					if bad == "model" {
						model = "other"
					}
					if bad == "state" {
						state = "JOB_STATE_RUNNING"
					}
					if bad == "output" {
						output += "different"
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"name": p.Items[0].Job.Name, "model": model, "state": state, "outputInfo": map[string]string{"gcsOutputDirectory": output}})
					return
				}
				mode := "live"
				if r.URL.Query().Get("versions") == "true" {
					mode = "versions"
				}
				if r.URL.Query().Get("softDeleted") == "true" {
					mode = "softDeleted"
				}
				switch bad {
				case mode:
					fmt.Fprint(w, `{"kind":"storage#objects","items":[{"name":"retained.jsonl"}]}`)
				case "pagination":
					fmt.Fprint(w, `{"kind":"storage#objects","nextPageToken":"more"}`)
				case "oversize":
					fmt.Fprint(w, `{"kind":"storage#objects"}`+strings.Repeat(" ", maxBatchResponse))
				case "trailing":
					fmt.Fprint(w, `{"kind":"storage#objects"}{}`)
				default:
					fmt.Fprint(w, `{"kind":"storage#objects"}`)
				}
			}))
			defer srv.Close()
			b := reviewTestBatch(srv, store)
			raw, _ := batchrecovery.Encode(p)
			if _, err := b.SubmitApprovedRecovery(context.Background(), p, string(raw), batchrecovery.Digest(raw), batchrecovery.Approval{Operator: "operator", Reference: "approval"}, []Request{req}, store); err == nil {
				t.Fatal("unsafe retry accepted")
			}
			if posts != 0 || store.attempted {
				t.Fatal("mutated before proving output loss")
			}
		})
	}
}

func TestApprovedRecoveryFailureNeverReopensPaidWork(t *testing.T) {
	for _, failure := range []string{"rejected", "ambiguous", "cancelled", "redirected", "malformed", "oversized", "foreign_resource"} {
		t.Run(failure, func(t *testing.T) {
			p, req, store := approvedFixture()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if failure == "cancelled" {
				store.cancel = cancel
			}
			posts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/upload/") {
					fmt.Fprint(w, `{}`)
					return
				}
				if strings.HasPrefix(r.URL.Path, "/storage/") {
					fmt.Fprint(w, `{"kind":"storage#objects"}`)
					return
				}
				if r.Method == http.MethodGet {
					_ = json.NewEncoder(w).Encode(map[string]any{"name": p.Items[0].Job.Name, "model": p.Items[0].Job.Model, "state": jobSucceeded, "outputInfo": map[string]string{"gcsOutputDirectory": p.Items[0].Job.OutputURI}})
					return
				}
				posts++
				switch failure {
				case "rejected":
					http.Error(w, "bad request", 400)
				case "redirected":
					w.Header().Set("Location", "/redirected-create")
					w.WriteHeader(http.StatusTemporaryRedirect)
				case "malformed":
					fmt.Fprint(w, `{"name":"projects/p/locations/eu/batchPredictionJobs/new"}{}`)
				case "oversized":
					fmt.Fprint(w, `{"name":"projects/p/locations/eu/batchPredictionJobs/new"}`+strings.Repeat(" ", maxBatchResponse))
				case "foreign_resource":
					fmt.Fprint(w, `{"name":"projects/foreign/locations/eu/batchPredictionJobs/new"}`)
				default:
					http.Error(w, "accepted maybe, response lost", http.StatusServiceUnavailable)
				}
			}))
			defer srv.Close()
			b := reviewTestBatch(srv, store)
			raw, _ := batchrecovery.Encode(p)
			approval := batchrecovery.Approval{Operator: "operator", Reference: "approval"}
			if _, err := b.SubmitApprovedRecovery(ctx, p, string(raw), batchrecovery.Digest(raw), approval, []Request{req}, store); err == nil {
				t.Fatal("failure hidden")
			}
			ref := store.jobs[p.Items[0].RequestKey]
			if ref == "" {
				t.Fatal("paid slot reopened")
			}
			uncertain := failure != "rejected" && failure != "cancelled"
			if uncertain && !strings.HasPrefix(ref, "creating:") {
				t.Fatal("ambiguous identity lost")
			}
			if !uncertain && BatchJobReferenceState(ref) != "review_required" {
				t.Fatalf("unsent/rejected work not held: %s", ref)
			}
			if _, err := b.SubmitApprovedRecovery(context.Background(), p, string(raw), batchrecovery.Digest(raw), approval, []Request{req}, store); err != nil {
				t.Fatal(err)
			}
			want := 1
			if failure == "cancelled" {
				want = 0
			}
			if posts != want {
				t.Fatalf("posts=%d", posts)
			}
		})
	}
}
