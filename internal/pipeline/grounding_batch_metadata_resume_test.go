package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// This fixture runs the real public batch constructor, scoped artifact cache and
// SQLite association store. All HTTP (including fake ADC) is routed exclusively
// to the loopback server; no real token, provider or external source is used.
type groundingScopeTransport struct {
	base   http.RoundTripper
	target *url.URL
}

func (r groundingScopeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	u := *req.URL
	u.Scheme = r.target.Scheme
	u.Host = r.target.Host
	clone.URL = &u
	clone.Host = ""
	return r.base.RoundTrip(clone)
}

type groundingScopeJob struct {
	request json.RawMessage
	output  string
	initial bool
}

const (
	groundingScopeInitialReadyDrive = 3
	groundingScopeMaxStageDrives    = 32
	groundingScopeStageTimeout      = 30 * time.Second
)

type groundingScopeProvider struct {
	mu             sync.Mutex
	uploads        map[string]json.RawMessage
	jobs           map[string]groundingScopeJob
	initial        int
	initialPending bool
	drives         int
	evidence       int
	firstInitial   string
	changedInitial bool
}

func (f *groundingScopeProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.URL.Path == "/token":
		fmt.Fprint(w, `{"access_token":"synthetic-only","token_type":"Bearer","expires_in":3600}`)
	case strings.HasPrefix(r.URL.Path, "/rest/json/cves/"):
		w.WriteHeader(404)
		fmt.Fprint(w, `{}`)
	case strings.HasPrefix(r.URL.Path, "/api/cve/"):
		w.WriteHeader(503)
		fmt.Fprint(w, `{}`)
	case r.Method == "POST" && r.URL.Path == "/upload/storage/v1/b/bkt/o":
		raw, _ := io.ReadAll(r.Body)
		var line struct {
			Request json.RawMessage `json:"request"`
		}
		if json.Unmarshal(raw, &line) != nil {
			w.WriteHeader(400)
			return
		}
		f.uploads[r.URL.Query().Get("name")] = line.Request
		fmt.Fprint(w, `{}`)
	case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/batchPredictionJobs"):
		var body struct {
			Input struct {
				GCS struct {
					URIs []string `json:"uris"`
				} `json:"gcsSource"`
			} `json:"inputConfig"`
			Output struct {
				GCS struct {
					Prefix string `json:"outputUriPrefix"`
				} `json:"gcsDestination"`
			} `json:"outputConfig"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		request := f.uploads[strings.TrimPrefix(body.Input.GCS.URIs[0], "gs://bkt/")]
		initial := strings.Contains(string(request), "You are a fact-checking assistant")
		if initial {
			f.initial++
			var normalized any
			json.Unmarshal(request, &normalized)
			wire, _ := json.Marshal(normalized)
			if f.firstInitial == "" {
				f.firstInitial = string(wire)
			} else if f.firstInitial != string(wire) {
				f.changedInitial = true
			}
		} else {
			f.evidence++
		}
		name := fmt.Sprintf("projects/p/locations/eu/batchPredictionJobs/%d", len(f.jobs)+1)
		f.jobs[name] = groundingScopeJob{request, strings.TrimPrefix(body.Output.GCS.Prefix, "gs://bkt/") + "prediction/output.jsonl", initial}
		json.NewEncoder(w).Encode(map[string]any{"name": name, "state": "JOB_STATE_PENDING"})
	case r.Method == "GET" && strings.Contains(r.URL.Path, "/batchPredictionJobs/"):
		name := strings.TrimPrefix(r.URL.Path, "/v1/")
		job, ok := f.jobs[name]
		if !ok {
			w.WriteHeader(404)
			return
		}
		state := "JOB_STATE_RUNNING"
		if job.initial && !f.initialPending && f.drives >= groundingScopeInitialReadyDrive {
			state = "JOB_STATE_SUCCEEDED"
		}
		json.NewEncoder(w).Encode(map[string]any{"name": name, "state": state, "outputInfo": map[string]any{"gcsOutputDirectory": "gs://bkt/" + strings.TrimSuffix(job.output, "/output.jsonl")}})
	case r.Method == "GET" && r.URL.Path == "/storage/v1/b/bkt/o":
		items := []map[string]string{}
		for _, j := range f.jobs {
			if strings.HasPrefix(j.output, r.URL.Query().Get("prefix")) {
				items = append(items, map[string]string{"name": j.output})
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"items": items})
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/storage/v1/b/bkt/o/"):
		name := strings.TrimPrefix(r.URL.Path, "/storage/v1/b/bkt/o/")
		for _, j := range f.jobs {
			if name == j.output {
				answer := `{"issues":[{"kind":"material_omission","field":"content","subject":"Harbor","source_quote":"not in supplied material","source_evidence_id":"","brief_quote":"","reason":"Missing remediation."}]}`
				json.NewEncoder(w).Encode(map[string]any{"request": j.request, "response": map[string]any{"candidates": []any{map[string]any{"content": map[string]any{"parts": []any{map[string]string{"text": answer}}}, "finishReason": "STOP"}}}})
				return
			}
		}
		w.WriteHeader(404)
	default:
		w.WriteHeader(400)
		fmt.Fprint(w, `{"error":"unexpected synthetic endpoint"}`)
	}
}

func TestPendingGroundingBatchMetadataRefreshKeepsPaidRequest(t *testing.T) {
	for _, kind := range []string{"cache-expiry", "database-restart", "legacy-checkpoint", "legacy-initial-pending", "legacy-orphan-initial", "legacy-missing-association", "corrupt-scope", "changed-checker-view"} {
		t.Run(kind, func(t *testing.T) {
			provider := &groundingScopeProvider{initialPending: kind == "legacy-initial-pending" || kind == "legacy-orphan-initial", uploads: map[string]json.RawMessage{}, jobs: map[string]groundingScopeJob{}}
			server := httptest.NewServer(provider)
			defer server.Close()
			target, _ := url.Parse(server.URL)
			oldTransport := http.DefaultTransport
			http.DefaultTransport = groundingScopeTransport{oldTransport, target}
			defer func() { http.DefaultTransport = oldTransport }()
			credentials := filepath.Join(t.TempDir(), "synthetic-adc.json")
			os.WriteFile(credentials, []byte(`{"type":"authorized_user","client_id":"synthetic","client_secret":"synthetic","refresh_token":"synthetic"}`), 0600)
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credentials)
			path := filepath.Join(t.TempDir(), "scope.db")
			db, e := storage.Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer func() { db.Close() }()
			newPipeline := func() *Pipeline {
				b, e := llm.NewVertexBatch("p", "eu", "gemini-test", "bkt", 5*time.Millisecond, 30*time.Second, quietLogger())
				if e != nil {
					t.Fatal(e)
				}
				// As in production: a visit looks at a job once and does not wait for it.
				b.WithJobStore(db).WithDeferredPolling()
				c := llm.NewPrefetchClient(noopLLM{}, b, 100, quietLogger()).WithCache("gemini-test", db)
				return New(Config{DB: db, LLMClient: c, Logger: quietLogger(), RetryBackoff: -1, MaxGroundingAttempts: 2})
			}
			p := newPipeline()
			item := structuredWaveCandidate(t, p, "grounding-metadata", "Harbor")
			_, state, _ := pendingCheckpoint(t, db, item.SourceID)
			item.Title += " CVE-2026-1234"
			state.Item = item
			state.EvidenceKey = ""
			state.BriefYAML = strings.Replace(state.BriefYAML, "Harbor security notice", "Harbor CVE-2026-1234 security notice", 1)
			if e = p.saveCandidate(p.processingInputKey(item), state, time.Time{}); e != nil {
				t.Fatal(e)
			}
			const id = "CVE-2026-1234"
			p.cveVerifier.cache[id] = &CVEMeta{Verification: CVEVerification{Status: "unavailable", Source: "nvd+cve_program", CheckedAt: time.Now().Add(-time.Hour)}, CachedAt: time.Now()}
			advance := func() {
				provider.mu.Lock()
				provider.drives++
				provider.mu.Unlock()
			}
			drive := func(ctx context.Context, p *Pipeline) {
				t.Helper()
				advance()
				ctx, session := llm.WithStructuredBatch(ctx)
				err := p.processItem(ctx, item)
				var pending *llm.PendingBatchError
				var held durableGroundingHoldError
				if !errors.As(err, &pending) && ((kind != "changed-checker-view" && kind != "legacy-missing-association" && kind != "corrupt-scope") || !errors.As(err, &held)) {
					t.Fatalf("expected pending or bounded changed-input hold: %v", err)
				}
				session.Flush(ctx, func(req llm.Request) bool {
					snapshot, e := db.GetProcessingCheckpoint(item.SourceID)
					return e == nil && snapshot != nil && p.structuredBatchEligible(ctx, item, *snapshot, req.Scope)
				})
			}
			// A completed provider poll need not be consumed in the same pass.
			// Observe the real stage rather than assuming two passes are enough.
			awaitStage := func(phase string, wantEvidence int, step func(context.Context)) {
				t.Helper()
				ctx, cancel := context.WithTimeout(context.Background(), groundingScopeStageTimeout)
				defer cancel()
				for attempt := 1; attempt <= groundingScopeMaxStageDrives; attempt++ {
					if attempt > 1 && ctx.Err() != nil {
						t.Fatalf("%s exhausted its stage deadline: %v", phase, ctx.Err())
					}
					step(ctx) // Every phase, including a held resume, runs at least once.
					provider.mu.Lock()
					initial, evidence, drives := provider.initial, provider.evidence, provider.drives
					provider.mu.Unlock()
					if initial > 1 || evidence > wantEvidence {
						t.Fatalf("%s bought extra work: initial=%d evidence=%d want_evidence=%d", phase, initial, evidence, wantEvidence)
					}
					if ctx.Err() != nil {
						t.Fatalf("%s did not reach its stage within %v: initial=%d evidence=%d want_evidence=%d", phase, groundingScopeStageTimeout, initial, evidence, wantEvidence)
					}
					if initial == 1 && evidence == wantEvidence {
						t.Logf("%s ready after %d normal drives: initial=%d evidence=%d total_drives=%d", phase, attempt, initial, evidence, drives)
						return
					}
				}
				t.Fatalf("%s did not reach its stage within %d normal drives", phase, groundingScopeMaxStageDrives)
			}
			wantEvidence := 1
			if provider.initialPending {
				wantEvidence = 0
			}
			if strings.HasPrefix(kind, "legacy-") {
				// Reserve/prepare with the normal pipeline, then seed genuine old
				// wire/scope associations through the real batch client. This is
				// the pre-upgrade checkpoint, not a new-scope job relabeled old.
				checker := p.grounding.llm
				p.grounding.llm = referenceTestLLM{respond: func(context.Context, string, string, *llm.Schema, any) error {
					return &llm.PendingBatchError{Keys: []string{"legacy-preparation"}}
				}}
				drive(context.Background(), p)
				p.grounding.llm = checker
				_, state, _ = pendingCheckpoint(t, db, item.SourceID)
				scope := "grounding:" + state.GroundingDeferredReservation + ":" + p.acceptedGroundingDigest(state) + "/initial"
				awaitStage("old-scope preparation", wantEvidence, func(ctx context.Context) {
					advance()
					ctx, session := llm.WithStructuredBatch(ctx)
					ctx = llm.WithBatchScope(llm.WithCallMetadata(ctx, llm.CallMetadata{SourceID: item.SourceID, Stage: "grounding"}), scope)
					// The request of the earlier release carries nothing added since.
					earlier := *p.grounding
					earlier.retained = true
					_, err := earlier.Check(ctx, item.Title, p.groundingEvidence(sploitusGroundingItem(item), state.Extraction, state.BriefYAML), p.groundingViewWithDoSSeverity(state.BriefYAML, state))
					var pending *llm.PendingBatchError
					if !errors.As(err, &pending) {
						t.Fatalf("old-scope fixture did not suspend: %v", err)
					}
					session.Flush(ctx, nil)
				})
				if kind == "legacy-missing-association" || kind == "legacy-orphan-initial" {
					refs, err := db.ListBatchJobReferences()
					if err != nil || len(refs) != 1 {
						t.Fatalf("expected one pending old evidence association: %v %v", refs, err)
					}
					if err := db.DeleteBatchJob([]string{refs[0].RequestKey}); err != nil {
						t.Fatal(err)
					}
				}
			} else {
				awaitStage("preparation", wantEvidence, func(ctx context.Context) { drive(ctx, p) })
			}
			if provider.initial != 1 || provider.evidence != wantEvidence {
				t.Fatalf("fixture did not retain the expected old stage: initial=%d evidence=%d want_evidence=%d", provider.initial, provider.evidence, wantEvidence)
			}
			cp, state, _ := pendingCheckpoint(t, db, item.SourceID)
			before := p.acceptedGroundingDigest(state)
			token := state.GroundingDeferredReservation
			if strings.HasPrefix(kind, "legacy-") || kind == "corrupt-scope" {
				var doc map[string]any
				yaml.Unmarshal([]byte(cp.Payload), &doc)
				delete(doc, "groundingdeferredinputdigest")
				delete(doc, "groundingdeferredscopedigest")
				delete(doc, "groundingdeferredlegacy")
				if kind == "corrupt-scope" {
					doc["groundingdeferredinputdigest"] = strings.Repeat("0", 64)
				}
				raw, _ := yaml.Marshal(doc)
				cp.Payload = string(raw)
				if e = db.PutProcessingCheckpoint(*cp); e != nil {
					t.Fatal(e)
				}
			}
			if kind == "changed-checker-view" {
				state.BriefYAML = strings.Replace(state.BriefYAML, "documented security configuration issue", "new material claim", 1)
				if e = p.saveCandidate(cp.InputKey, state, time.Time{}); e != nil {
					t.Fatal(e)
				}
			}
			for cycle := 0; cycle < 3; cycle++ {
				if cycle == 1 && kind == "legacy-initial-pending" {
					provider.mu.Lock()
					provider.initialPending = false
					provider.mu.Unlock()
					wantEvidence = 1
				}
				if kind != "cache-expiry" {
					if e = db.Close(); e != nil {
						t.Fatal(e)
					}
					db, e = storage.Open(path)
					if e != nil {
						t.Fatal(e)
					}
					p = newPipeline()
				} else {
					meta := p.cveVerifier.cache[id]
					meta.CachedAt = time.Now().Add(-6 * time.Minute)
				}
				awaitStage(fmt.Sprintf("resume-%d", cycle+1), wantEvidence, func(ctx context.Context) { drive(ctx, p) })
			}
			_, after, _ := pendingCheckpoint(t, db, item.SourceID)
			if provider.initial != 1 || provider.evidence != wantEvidence {
				t.Fatalf("metadata-only resume bought more initial/evidence jobs: initial=%d evidence=%d same_initial_wire=%v", provider.initial, provider.evidence, !provider.changedInitial)
			}
			if (kind == "cache-expiry" || kind == "database-restart") && p.acceptedGroundingDigest(after) == before {
				t.Fatal("fixture did not change full raw-brief verification metadata")
			}
			if after.GroundingDeferredReservation != token || after.GroundingAttemptCount != 1 {
				t.Fatal("metadata refresh changed reserved round")
			}
			if seen, _ := db.HasSeen(item.SourceID); seen {
				t.Fatal("pending evidence correction authorized publication")
			}
			t.Logf("initial_jobs=%d pending_evidence_jobs=%d reserved_round=%d same_initial_wire=%v", provider.initial, provider.evidence, after.GroundingAttemptCount, !provider.changedInitial)
		})
	}
}
