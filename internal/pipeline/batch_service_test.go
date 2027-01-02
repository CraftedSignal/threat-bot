package pipeline

import (
	"encoding/json"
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
)

// batchService is Vertex batch prediction and its bucket at the HTTP boundary.
type batchService struct {
	mu      sync.Mutex
	answer  func(model, request string) string // no text means that the request failed
	running map[string]bool                    // models and steps whose jobs have not finished yet
	created func(step string)                  // called when a job starts
	uploads map[string][]json.RawMessage
	jobs    []batchServiceJob
}

type batchServiceJob struct {
	model, output string
	requests      []json.RawMessage
}

// stages lists the model and the step of every request ever sent, with "/deep"
// for one that lets the model think longer.
func (s *batchService) stages() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, job := range s.jobs {
		for _, request := range job.requests {
			name := job.model + ":" + writingStage(string(request))
			if strings.Contains(string(request), `"thinkingLevel":"HIGH"`) {
				name += "/deep"
			}
			out = append(out, name)
		}
	}
	return strings.Join(out, " ")
}

func (s *batchService) setRunning(modelOrStep string, running bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.running[modelOrStep] = running
}

func (s *batchService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	const jobs, objects = "/batchPredictionJobs", "/storage/v1/b/bkt/o"
	switch {
	case r.URL.Path == "/token":
		reply(map[string]any{"access_token": "synthetic-only", "token_type": "Bearer", "expires_in": 3600})
	case r.Method == "POST" && r.URL.Path == "/upload"+objects:
		var requests []json.RawMessage
		for lines := json.NewDecoder(r.Body); ; {
			var line struct{ Request json.RawMessage }
			if err := lines.Decode(&line); err == io.EOF {
				break
			} else if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			requests = append(requests, line.Request)
		}
		s.uploads["gs://bkt/"+r.URL.Query().Get("name")] = requests
		reply(map[string]any{})
	case r.Method == "POST" && strings.HasSuffix(r.URL.Path, jobs):
		var body struct {
			Model       string
			InputConfig struct {
				GCSSource struct{ URIs []string }
			}
			OutputConfig struct {
				GCSDestination struct{ OutputURIPrefix string }
			}
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.jobs = append(s.jobs, batchServiceJob{
			model:    body.Model[strings.LastIndex(body.Model, "/")+1:],
			output:   strings.TrimPrefix(body.OutputConfig.GCSDestination.OutputURIPrefix, "gs://bkt/") + "prediction",
			requests: s.uploads[body.InputConfig.GCSSource.URIs[0]],
		})
		if s.created != nil {
			s.created(writingStage(string(s.jobs[len(s.jobs)-1].requests[0])))
		}
		reply(map[string]any{"name": fmt.Sprintf("projects/p/locations/eu/batchPredictionJobs/%d", len(s.jobs)), "state": "JOB_STATE_PENDING"})
	case r.Method == "GET" && strings.Contains(r.URL.Path, jobs+"/"):
		var n int
		_, _ = fmt.Sscan(r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:], &n)
		job, state := s.jobs[n-1], "JOB_STATE_SUCCEEDED"
		if s.running[job.model] || s.running[writingStage(string(job.requests[0]))] {
			state = "JOB_STATE_RUNNING"
		}
		reply(map[string]any{"name": strings.TrimPrefix(r.URL.Path, "/v1/"), "state": state, "outputInfo": map[string]any{"gcsOutputDirectory": "gs://bkt/" + job.output}})
	case r.Method == "GET" && r.URL.Path == objects:
		items := []any{}
		for _, job := range s.jobs {
			if strings.HasPrefix(job.output, r.URL.Query().Get("prefix")) || strings.HasPrefix(r.URL.Query().Get("prefix"), job.output) {
				items = append(items, map[string]any{"name": job.output + "/output.jsonl"})
			}
		}
		reply(map[string]any{"items": items})
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, objects+"/"):
		for _, job := range s.jobs {
			if strings.TrimPrefix(r.URL.Path, objects+"/") == job.output+"/output.jsonl" {
				for _, request := range job.requests {
					text := s.answer(job.model, string(request))
					if text == "" {
						reply(map[string]any{"request": request, "status": `{"code":13,"message":"internal"}`})
						continue
					}
					reply(map[string]any{"request": request, "response": map[string]any{"candidates": []any{map[string]any{"content": map[string]any{"parts": []any{map[string]any{"text": text}}}, "finishReason": "STOP"}}}})
				}
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// useBatchService redirects every request of the test to service.
func useBatchService(t *testing.T, service *batchService) {
	t.Helper()
	service.running, service.uploads = map[string]bool{}, map[string][]json.RawMessage{}
	server := httptest.NewServer(service)
	t.Cleanup(server.Close)
	target, _ := url.Parse(server.URL)
	old := http.DefaultTransport
	http.DefaultTransport = groundingScopeTransport{old, target}
	t.Cleanup(func() { http.DefaultTransport = old })
	credentials := filepath.Join(t.TempDir(), "synthetic-adc.json")
	if err := os.WriteFile(credentials, []byte(`{"type":"authorized_user","client_id":"synthetic","client_secret":"synthetic","refresh_token":"synthetic"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credentials)
}

func batchTestClient(t *testing.T, db *storage.DB, model string, live llm.Client) llm.Client {
	t.Helper()
	batch, err := llm.NewVertexBatch("p", "eu", model, "bkt", 5*time.Millisecond, 30*time.Second, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	batch.WithJobStore(db).WithDeferredPolling()
	return llm.NewPrefetchClient(live, batch, llm.MaxBatchRequests, quietLogger()).WithCache(model, db)
}
