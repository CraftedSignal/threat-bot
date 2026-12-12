package feedstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type memoryObject struct {
	b   []byte
	gen int64
}
type memoryGCS struct {
	mu      sync.Mutex
	objects map[string]memoryObject
	next    int64
}

func (m *memoryGCS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.objects == nil {
		m.objects = map[string]memoryObject{}
	}
	if r.Method == "POST" {
		name := r.URL.Query().Get("name")
		old := m.objects[name]
		want, _ := strconv.ParseInt(r.URL.Query().Get("ifGenerationMatch"), 10, 64)
		if old.gen != want {
			w.WriteHeader(412)
			return
		}
		b, _ := io.ReadAll(r.Body)
		m.next++
		m.objects[name] = memoryObject{b, m.next}
		fmt.Fprintf(w, `{"generation":"%d"}`, m.next)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/storage/v1/b/test/o/")
	o, ok := m.objects[name]
	if !ok {
		w.WriteHeader(404)
		return
	}
	if r.URL.Query().Get("alt") == "media" {
		if r.URL.Query().Get("generation") != strconv.FormatInt(o.gen, 10) {
			w.WriteHeader(404)
			return
		}
		w.Write(o.b)
		return
	}
	fmt.Fprintf(w, `{"generation":"%d"}`, o.gen)
}
func TestCompleteTreeTransactions(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	s, e := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	op := Operation{ID: "one", PayloadSHA256: strings.Repeat("a", 64)}
	o, e := s.Commit(ctx, Feed, nil, 0, op, nil, []Change{{Path: "old", Data: []byte("hello"), MediaType: "text/plain", Kind: "public-input"}})
	if e != nil || o.Sequence != 1 {
		t.Fatalf("first: %+v %v", o, e)
	}
	h, g, e := s.ReadHead(ctx, Feed)
	if e != nil {
		t.Fatal(e)
	}
	o, e = s.Commit(ctx, Feed, &h, g, Operation{ID: "two", PayloadSHA256: strings.Repeat("b", 64)}, nil, []Change{{Path: "new", Data: []byte("world"), MediaType: "text/plain", Kind: "public-input"}})
	if e != nil || o.Sequence != 2 {
		t.Fatalf("second: %+v %v", o, e)
	}
	tree, e := s.Walk(ctx, Feed, o.Root, 100)
	if e != nil || len(tree) != 2 {
		t.Fatalf("tree: %v %v", tree, e)
	}
	_, b, e := s.Resolve(ctx, Feed, o.Root, "old")
	if e != nil || string(b) != "hello" {
		t.Fatalf("resolve: %q %v", b, e)
	}
	h, g, e = s.ReadHead(ctx, Feed)
	if e != nil {
		t.Fatal(e)
	}
	o, e = s.Commit(ctx, Feed, &h, g, Operation{ID: "three", PayloadSHA256: strings.Repeat("c", 64)}, nil, []Change{{Path: "old", Delete: true}})
	if e != nil {
		t.Fatal(e)
	}
	tree, e = s.Walk(ctx, Feed, o.Root, 100)
	if e != nil || len(tree) != 1 {
		t.Fatalf("delete: %v %v", tree, e)
	}
}

type loseResponse struct {
	base http.RoundTripper
	lose bool
}

func (l *loseResponse) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, e := l.base.RoundTrip(r)
	if e == nil && l.lose && r.Method == "POST" && strings.HasSuffix(r.URL.Query().Get("name"), "head/current.json") {
		l.lose = false
		resp.Body.Close()
		return nil, fmt.Errorf("lost response")
	}
	return resp, e
}
func TestReconcileLostResponseThroughNewerWriter(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	rt := &loseResponse{base: http.DefaultTransport, lose: true}
	s, e := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, &http.Client{Transport: rt})
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	op := Operation{ID: "lost", PayloadSHA256: strings.Repeat("d", 64)}
	uncertain, e := s.Commit(ctx, Feed, nil, 0, op, nil, nil)
	if !errors.Is(e, ErrUnknown) {
		t.Fatalf("want unknown: %+v %v", uncertain, e)
	}
	h, g, e := s.ReadHead(ctx, Feed)
	if e != nil {
		t.Fatal(e)
	}
	_, e = s.Commit(ctx, Feed, &h, g, Operation{ID: "later", PayloadSHA256: strings.Repeat("e", 64)}, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	out, e := s.Reconcile(ctx, Feed, op, uncertain.Root, 3)
	if e != nil || out.Sequence != 1 {
		t.Fatalf("reconcile %+v %v", out, e)
	}
	_, e = s.Reconcile(ctx, Feed, Operation{ID: "lost", PayloadSHA256: strings.Repeat("f", 64)}, Ref{}, 3)
	if !errors.Is(e, ErrOperation) {
		t.Fatalf("expected conflicting operation: %v", e)
	}
	_, e = s.Reconcile(ctx, Feed, op, uncertain.Root, 1)
	if !errors.Is(e, ErrUnknown) {
		t.Fatalf("expected bounded unknown: %v", e)
	}
}
func TestStageObjectAndRefChange(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	ctx := context.Background()
	entry, e := s.Stage(ctx, Feed, "public-input", "text/plain", strings.NewReader("hello"))
	if e != nil {
		t.Fatal(e)
	}
	o, e := s.Commit(ctx, Feed, nil, 0, Operation{ID: "stage", PayloadSHA256: strings.Repeat("a", 64)}, nil, []Change{{Path: "x", Entry: &entry}})
	if e != nil {
		t.Fatal(e)
	}
	_, b, e := s.Resolve(ctx, Feed, o.Root, "x")
	if e != nil || string(b) != "hello" {
		t.Fatalf("%q %v", b, e)
	}
}

type failUpload struct {
	base     http.RoundTripper
	contains string
}

func (f failUpload) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == "POST" && strings.Contains(r.URL.Query().Get("name"), f.contains) {
		return nil, fmt.Errorf("injected failure")
	}
	return f.base.RoundTrip(r)
}
func TestPartialUploadLeavesHeadUntouched(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	ctx := context.Background()
	token := func(context.Context) (string, error) { return "test", nil }
	s, _ := NewTestStore("test", srv.URL, token, srv.Client())
	first, e := s.Commit(ctx, Feed, nil, 0, Operation{ID: "one", PayloadSHA256: strings.Repeat("1", 64)}, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	h, g, e := s.ReadHead(ctx, Feed)
	if e != nil {
		t.Fatal(e)
	}
	f, _ := NewTestStore("test", srv.URL, token, &http.Client{Transport: failUpload{base: http.DefaultTransport, contains: "objects/sha256/"}})
	_, e = f.Commit(ctx, Feed, &h, g, Operation{ID: "two", PayloadSHA256: strings.Repeat("2", 64)}, nil, []Change{{Path: "x", Data: []byte("x"), MediaType: "text/plain", Kind: "public-input"}})
	if e == nil {
		t.Fatal("expected upload failure")
	}
	after, _, e := s.ReadHead(ctx, Feed)
	if e != nil || after.Root != first.Root {
		t.Fatalf("head changed: %+v %v", after, e)
	}
}
func TestOperationReuseAndStaleBase(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	ctx := context.Background()
	op := Operation{ID: "id", PayloadSHA256: strings.Repeat("1", 64)}
	first, e := s.Commit(ctx, Feed, nil, 0, op, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	repeat, e := s.Commit(ctx, Feed, nil, 0, op, nil, nil)
	if e != nil || repeat.Root != first.Root || repeat.Sequence != 1 {
		t.Fatalf("repeat %+v %v", repeat, e)
	}
	_, e = s.Commit(ctx, Feed, nil, 0, Operation{ID: "id", PayloadSHA256: strings.Repeat("2", 64)}, nil, nil)
	if !errors.Is(e, ErrOperation) {
		t.Fatalf("conflicting reuse: %v", e)
	}
	_, e = s.Commit(ctx, Feed, nil, 0, Operation{ID: "new", PayloadSHA256: strings.Repeat("3", 64)}, nil, nil)
	if !errors.Is(e, ErrConflict) {
		t.Fatalf("stale base: %v", e)
	}
}

func TestHeadRejectsRootSequenceMismatch(t *testing.T) {
	m := &memoryGCS{}
	srv := httptest.NewServer(m)
	defer srv.Close()
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	ctx := context.Background()
	out, e := s.Commit(ctx, Feed, nil, 0, Operation{ID: "id", PayloadSHA256: strings.Repeat("1", 64)}, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	bad := Head{Schema: "feedstore-head-v1", Namespace: Feed, Sequence: 2, Root: out.Root}
	b, _ := json.Marshal(bad)
	m.mu.Lock()
	key := prefix(Feed) + "head/current.json"
	m.next++
	m.objects[key] = memoryObject{b, m.next}
	m.mu.Unlock()
	if _, _, e = s.ReadHead(ctx, Feed); e == nil {
		t.Fatal("accepted mismatched head sequence")
	}
}

func TestWebSourceMonotonicAndRerender(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	ctx := context.Background()
	op := func(id string) Operation { return Operation{ID: id, PayloadSHA256: strings.Repeat("a", 64)} }
	one, e := s.Commit(ctx, Feed, nil, 0, op("f1"), nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	fh, fg, e := s.ReadHead(ctx, Feed)
	if e != nil {
		t.Fatal(e)
	}
	two, e := s.Commit(ctx, Feed, &fh, fg, op("f2"), nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	source := &Source{Sequence: 2, Root: two.Root}
	_, e = s.Commit(ctx, Web, nil, 0, op("w1"), source, nil)
	if e != nil {
		t.Fatal(e)
	}
	wh, wg, e := s.ReadHead(ctx, Web)
	if e != nil {
		t.Fatal(e)
	}
	_, e = s.Commit(ctx, Web, &wh, wg, op("old"), &Source{Sequence: 1, Root: one.Root}, nil)
	if !errors.Is(e, ErrConflict) {
		t.Fatalf("regression: %v", e)
	}
	again, e := s.Commit(ctx, Web, &wh, wg, op("w2"), source, nil)
	if e != nil || again.Sequence != 2 {
		t.Fatalf("rerender %+v %v", again, e)
	}
}

func TestExistingImmutableIsVerified(t *testing.T) {
	m := &memoryGCS{}
	srv := httptest.NewServer(m)
	defer srv.Close()
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	ctx := context.Background()
	entry, e := s.Stage(ctx, Feed, "public-input", "text/plain", strings.NewReader("hello"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Stage(ctx, Feed, "public-input", "text/plain", strings.NewReader("hello")); e != nil {
		t.Fatalf("identical existing object: %v", e)
	}
	m.mu.Lock()
	key := objectName(Feed, entry.Ref)
	o := m.objects[key]
	o.b = []byte("wrong")
	m.objects[key] = o
	m.mu.Unlock()
	if _, e = s.Stage(ctx, Feed, "public-input", "text/plain", strings.NewReader("hello")); e == nil {
		t.Fatal("accepted corrupt existing object")
	}
}

func TestHeadMissingRootIsNotMissingHead(t *testing.T) {
	m := &memoryGCS{}
	srv := httptest.NewServer(m)
	defer srv.Close()
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	ctx := context.Background()
	o, e := s.Commit(ctx, Feed, nil, 0, Operation{ID: "id", PayloadSHA256: strings.Repeat("1", 64)}, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	m.mu.Lock()
	delete(m.objects, metadataName(Feed, o.Root))
	m.mu.Unlock()
	_, _, e = s.ReadHead(ctx, Feed)
	if e == nil || errors.Is(e, ErrNotFound) {
		t.Fatalf("broken head mistaken for absent head: %v", e)
	}
}

func TestOperationFenceBindsCandidate(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	ctx := context.Background()
	op := Operation{ID: "id", PayloadSHA256: strings.Repeat("1", 64)}
	out, e := s.Commit(ctx, Feed, nil, 0, op, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	f, e := s.readFence(ctx, Feed, op.ID)
	if e != nil || f.Candidate != out.Root || f.BaseGeneration != 0 || f.Sequence != 1 {
		t.Fatalf("fence %+v %v", f, e)
	}
}

func TestConcurrentIdenticalAttemptsShareOneCommit(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	ctx := context.Background()
	op := Operation{ID: "same", PayloadSHA256: strings.Repeat("a", 64)}
	start := make(chan struct{})
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			o, e := s.Commit(ctx, Feed, nil, 0, op, nil, nil)
			if e == nil && o.Sequence != 1 {
				e = fmt.Errorf("unexpected sequence %d", o.Sequence)
			}
			results <- e
		}()
	}
	close(start)
	for i := 0; i < 2; i++ {
		if e := <-results; e != nil {
			t.Fatalf("identical commit: %v", e)
		}
	}
}

type loseFenceResponse struct {
	base http.RoundTripper
	lose bool
}

func (l *loseFenceResponse) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, e := l.base.RoundTrip(r)
	if e == nil && l.lose && r.Method == "POST" && strings.Contains(r.URL.Query().Get("name"), "/operations/") {
		l.lose = false
		resp.Body.Close()
		return nil, fmt.Errorf("lost fence response")
	}
	return resp, e
}
func TestFenceResponseLossAndRestart(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	token := func(context.Context) (string, error) { return "test", nil }
	s, _ := NewTestStore("test", srv.URL, token, &http.Client{Transport: &loseFenceResponse{base: http.DefaultTransport, lose: true}})
	ctx := context.Background()
	op := Operation{ID: "id", PayloadSHA256: strings.Repeat("1", 64)}
	o, e := s.Commit(ctx, Feed, nil, 0, op, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	restarted, _ := NewTestStore("test", srv.URL, token, srv.Client())
	got, e := restarted.Reconcile(ctx, Feed, op, Ref{}, 10)
	if e != nil || got.Root != o.Root {
		t.Fatalf("restart %+v %v", got, e)
	}
}
func TestSealedUncommittedAttemptWithOtherWinner(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	token := func(context.Context) (string, error) { return "test", nil }
	blocked, _ := NewTestStore("test", srv.URL, token, &http.Client{Transport: failUpload{base: http.DefaultTransport, contains: "head/current.json"}})
	s, _ := NewTestStore("test", srv.URL, token, srv.Client())
	ctx := context.Background()
	op := Operation{ID: "uncertain", PayloadSHA256: strings.Repeat("1", 64)}
	pending, e := blocked.Commit(ctx, Feed, nil, 0, op, nil, nil)
	if !errors.Is(e, ErrUnknown) {
		t.Fatalf("want unknown %v", e)
	}
	_, e = s.Commit(ctx, Feed, nil, 0, Operation{ID: "winner", PayloadSHA256: strings.Repeat("2", 64)}, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	out, e := s.Reconcile(ctx, Feed, op, pending.Root, 10)
	if !errors.Is(e, ErrConflict) || out.Status != "conflict" {
		t.Fatalf("reconcile %+v %v", out, e)
	}
}

type countShardUploads struct {
	base  http.RoundTripper
	mu    sync.Mutex
	count int
}

func (c *countShardUploads) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == "POST" && strings.Contains(r.URL.Query().Get("name"), "/snapshots/") {
		c.mu.Lock()
		c.count++
		c.mu.Unlock()
	}
	return c.base.RoundTrip(r)
}
func TestUnchangedShardsReused(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	counter := &countShardUploads{base: http.DefaultTransport}
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, &http.Client{Transport: counter})
	ctx := context.Background()
	_, e := s.Commit(ctx, Feed, nil, 0, Operation{ID: "one", PayloadSHA256: strings.Repeat("1", 64)}, nil, []Change{{Path: "a", Data: []byte("x"), MediaType: "text/plain", Kind: "public-input"}})
	if e != nil {
		t.Fatal(e)
	}
	h, g, e := s.ReadHead(ctx, Feed)
	if e != nil {
		t.Fatal(e)
	}
	counter.mu.Lock()
	counter.count = 0
	counter.mu.Unlock()
	_, e = s.Commit(ctx, Feed, &h, g, Operation{ID: "two", PayloadSHA256: strings.Repeat("2", 64)}, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	counter.mu.Lock()
	defer counter.mu.Unlock()
	if counter.count != 1 {
		t.Fatalf("want only root metadata upload, got %d", counter.count)
	}
}

func TestFenceRejectsMissingBaseRoot(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	ctx := context.Background()
	op := Operation{ID: "bad", PayloadSHA256: strings.Repeat("1", 64)}
	base := Ref{SHA256: strings.Repeat("a", 64), Size: 10}
	candidate, e := s.writeMetadata(ctx, Feed, Root{Schema: "feedstore-root-v1", Namespace: Feed, Sequence: 2, Previous: &base, Operation: op, Shards: map[string]Ref{}}, MaxMetadata)
	if e != nil {
		t.Fatal(e)
	}
	f := operationFence{Schema: "feedstore-operation-v1", Namespace: Feed, Operation: op, Base: &base, BaseGeneration: 1, Candidate: candidate, Sequence: 2}
	b, _ := json.Marshal(f)
	if e = s.put(ctx, fenceName(Feed, op.ID), b, 0); e != nil {
		t.Fatal(e)
	}
	if _, e = s.readFence(ctx, Feed, op.ID); e == nil {
		t.Fatal("accepted missing base root")
	}
}

func TestFenceRejectsMissingWebSource(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	ctx := context.Background()
	op := Operation{ID: "bad", PayloadSHA256: strings.Repeat("1", 64)}
	source := &Source{Sequence: 1, Root: Ref{SHA256: strings.Repeat("a", 64), Size: 10}}
	candidate, e := s.writeMetadata(ctx, Web, Root{Schema: "feedstore-root-v1", Namespace: Web, Sequence: 1, Operation: op, Source: source, Shards: map[string]Ref{}}, MaxMetadata)
	if e != nil {
		t.Fatal(e)
	}
	f := operationFence{Schema: "feedstore-operation-v1", Namespace: Web, Operation: op, Candidate: candidate, Sequence: 1}
	b, _ := json.Marshal(f)
	if e = s.put(ctx, fenceName(Web, op.ID), b, 0); e != nil {
		t.Fatal(e)
	}
	if _, e = s.readFence(ctx, Web, op.ID); e == nil {
		t.Fatal("accepted missing source root")
	}
}

type holdHead struct {
	base    http.RoundTripper
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (h *holdHead) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == "POST" && strings.HasSuffix(r.URL.Query().Get("name"), "head/current.json") {
		h.once.Do(func() { close(h.entered); <-h.release })
	}
	return h.base.RoundTrip(r)
}
func TestCASConflictKeepsWinningSnapshot(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	token := func(context.Context) (string, error) { return "test", nil }
	hold := &holdHead{base: http.DefaultTransport, entered: make(chan struct{}), release: make(chan struct{})}
	slow, _ := NewTestStore("test", srv.URL, token, &http.Client{Transport: hold})
	fast, _ := NewTestStore("test", srv.URL, token, srv.Client())
	ctx := context.Background()
	result := make(chan error, 1)
	go func() {
		_, e := slow.Commit(ctx, Feed, nil, 0, Operation{ID: "slow", PayloadSHA256: strings.Repeat("1", 64)}, nil, nil)
		result <- e
	}()
	<-hold.entered
	winner, e := fast.Commit(ctx, Feed, nil, 0, Operation{ID: "fast", PayloadSHA256: strings.Repeat("2", 64)}, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	close(hold.release)
	if e = <-result; !errors.Is(e, ErrConflict) {
		t.Fatalf("want conflict: %v", e)
	}
	h, _, e := fast.ReadHead(ctx, Feed)
	if e != nil || h.Root != winner.Root {
		t.Fatalf("winner lost: %+v %v", h, e)
	}
}
func TestStageRejectsOversize(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	_, e := s.Stage(context.Background(), Feed, "public-input", "text/plain", io.LimitReader(zeroReader{}, MaxArtifact+1))
	if e == nil {
		t.Fatal("accepted oversized artifact")
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestReconcileRejectsSkippedSequenceAtFenceShortcut(t *testing.T) {
	for _, shortcut := range []string{"candidate", "base"} {
		t.Run(shortcut, func(t *testing.T) {
			srv := httptest.NewServer(&memoryGCS{})
			defer srv.Close()
			token := func(context.Context) (string, error) { return "test", nil }
			s, _ := NewTestStore("test", srv.URL, token, srv.Client())
			ctx := context.Background()
			first, err := s.Commit(ctx, Feed, nil, 0, Operation{ID: "first", PayloadSHA256: strings.Repeat("a", 64)}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			h, g, err := s.ReadHead(ctx, Feed)
			if err != nil {
				t.Fatal(err)
			}
			op := Operation{ID: "first", PayloadSHA256: strings.Repeat("a", 64)}
			target := first.Root
			if shortcut == "base" {
				op = Operation{ID: "pending", PayloadSHA256: strings.Repeat("b", 64)}
				blocked, _ := NewTestStore("test", srv.URL, token, &http.Client{Transport: failUpload{base: http.DefaultTransport, contains: "head/current.json"}})
				if _, err = blocked.Commit(ctx, Feed, &h, g, op, nil, nil); !errors.Is(err, ErrUnknown) {
					t.Fatalf("pending: %v", err)
				}
			}
			malformed := Root{Schema: "feedstore-root-v1", Namespace: Feed, Sequence: 3, Previous: &target, Operation: Operation{ID: "later", PayloadSHA256: strings.Repeat("c", 64)}, Shards: map[string]Ref{}}
			ref, err := s.writeMetadata(ctx, Feed, malformed, MaxMetadata)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(Head{Schema: "feedstore-head-v1", Namespace: Feed, Sequence: 3, Root: ref})
			if err = s.put(ctx, prefix(Feed)+"head/current.json", b, g); err != nil {
				t.Fatal(err)
			}
			got, err := s.Reconcile(ctx, Feed, op, Ref{}, 10)
			if !errors.Is(err, ErrUnknown) || got.Status != "unknown" {
				t.Fatalf("broken ancestry: %+v %v", got, err)
			}
		})
	}
}

type failFenceReadback struct {
	base       http.RoundTripper
	failCreate bool
}

func (f failFenceReadback) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.Contains(r.URL.Path, "/operations/") {
		return nil, fmt.Errorf("readback unavailable")
	}
	if f.failCreate && r.Method == "POST" && strings.Contains(r.URL.Query().Get("name"), "/operations/") {
		return nil, fmt.Errorf("create unavailable")
	}
	return f.base.RoundTrip(r)
}
func TestFenceReadbackFailureReportsCause(t *testing.T) {
	for _, failCreate := range []bool{false, true} {
		t.Run(strconv.FormatBool(failCreate), func(t *testing.T) {
			srv := httptest.NewServer(&memoryGCS{})
			defer srv.Close()
			token := func(context.Context) (string, error) { return "test", nil }
			ctx := context.Background()
			normal, _ := NewTestStore("test", srv.URL, token, srv.Client())
			op := Operation{ID: "diag", PayloadSHA256: strings.Repeat("d", 64)}
			candidate, err := normal.writeMetadata(ctx, Feed, Root{Schema: "feedstore-root-v1", Namespace: Feed, Sequence: 1, Operation: op, Shards: map[string]Ref{}}, MaxMetadata)
			if err != nil {
				t.Fatal(err)
			}
			s, _ := NewTestStore("test", srv.URL, token, &http.Client{Transport: failFenceReadback{base: http.DefaultTransport, failCreate: failCreate}})
			_, err = s.sealFence(ctx, Feed, operationFence{Schema: "feedstore-operation-v1", Namespace: Feed, Operation: op, Candidate: candidate, Sequence: 1})
			if !errors.Is(err, ErrUnknown) || !strings.Contains(err.Error(), "readback unavailable") {
				t.Fatalf("missing readback cause: %v", err)
			}
			if failCreate && !strings.Contains(err.Error(), "create unavailable") {
				t.Fatalf("missing create cause: %v", err)
			}
		})
	}
}

func TestWebOpaqueUnicodeAndPercentPathsRoundTrip(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	ctx := context.Background()
	feed, err := s.Commit(ctx, Feed, nil, 0, Operation{ID: "feed", PayloadSHA256: strings.Repeat("1", 64)}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	paths := []string{"actors/jorge-gonzález-milla/index.html", "cpes/cpe2.3aiubendaall-in-one_compliance_for_gdpr_/_ccpa_cookie_consent_%2b_morewordpress/index.html", "literal/%2e%2e/file.html"}
	changes := make([]Change, 0, len(paths))
	for _, p := range paths {
		changes = append(changes, Change{Path: p, Data: []byte(p), MediaType: "text/html", Kind: "rendered-asset"})
	}
	web, err := s.Commit(ctx, Web, nil, 0, Operation{ID: "web", PayloadSHA256: strings.Repeat("2", 64)}, &Source{Sequence: 1, Root: feed.Root}, changes)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		_, b, err := s.Resolve(ctx, Web, web.Root, p)
		if err != nil || string(b) != p {
			t.Fatalf("resolve %q: %q %v", p, b, err)
		}
	}
	if _, _, err = s.Resolve(ctx, Web, web.Root, "literal/../file.html"); err == nil {
		t.Fatal("accepted dot-component traversal")
	}
}

type heldUncertainRequest struct {
	entered <-chan struct{}
	done    chan error
}

func (u heldUncertainRequest) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != "POST" || !strings.HasSuffix(r.URL.Query().Get("name"), "head/current.json") {
		return http.DefaultTransport.RoundTrip(r)
	}
	go func() {
		resp, err := http.DefaultTransport.RoundTrip(r)
		if resp != nil {
			resp.Body.Close()
		}
		u.done <- err
	}()
	<-u.entered
	return nil, fmt.Errorf("response unavailable while server retains accepted request")
}
func TestReconcileKeepsPendingCASUnknown(t *testing.T) {
	for _, seeded := range []bool{false, true} {
		t.Run(map[bool]string{false: "bootstrap", true: "existing_base"}[seeded], func(t *testing.T) {
			m := &memoryGCS{}
			entered := make(chan struct{})
			release := make(chan struct{})
			block := false
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if block && r.Method == "POST" && strings.HasSuffix(r.URL.Query().Get("name"), "head/current.json") {
					close(entered)
					<-release
				}
				m.ServeHTTP(w, r)
			}))
			defer srv.Close()
			token := func(context.Context) (string, error) { return "test", nil }
			normal, _ := NewTestStore("test", srv.URL, token, srv.Client())
			ctx := context.Background()
			var base *Head
			var generation int64
			if seeded {
				_, err := normal.Commit(ctx, Feed, nil, 0, Operation{ID: "seed", PayloadSHA256: strings.Repeat("a", 64)}, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				h, g, err := normal.ReadHead(ctx, Feed)
				if err != nil {
					t.Fatal(err)
				}
				base = &h
				generation = g
			}
			block = true
			done := make(chan error, 1)
			uncertain, _ := NewTestStore("test", srv.URL, token, &http.Client{Transport: heldUncertainRequest{entered: entered, done: done}})
			op := Operation{ID: "pending", PayloadSHA256: strings.Repeat("b", 64)}
			_, commitErr := uncertain.Commit(ctx, Feed, base, generation, op, nil, nil)
			if !errors.Is(commitErr, ErrUnknown) {
				close(release)
				t.Fatalf("want uncertain commit: %v", commitErr)
			}
			result, err := normal.Reconcile(ctx, Feed, op, Ref{}, 10)
			close(release)
			if remoteErr := <-done; remoteErr != nil {
				t.Fatal(remoteErr)
			}
			final, finalErr := normal.Reconcile(ctx, Feed, op, Ref{}, 10)
			if finalErr != nil || final.Status != "committed" {
				t.Fatalf("final=%+v err=%v", final, finalErr)
			}
			if !errors.Is(err, ErrUnknown) {
				t.Fatalf("after Commit returned ErrUnknown, recovery reported definitive result %+v err=%v before original remote CAS subsequently committed %+v", result, err, final)
			}
		})
	}
}

func TestResumeExactFenceAfterUnsentCAS(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	token := func(context.Context) (string, error) { return "test", nil }
	ctx := context.Background()
	s, _ := NewTestStore("test", srv.URL, token, srv.Client())
	blocked, _ := NewTestStore("test", srv.URL, token, &http.Client{Transport: failUpload{base: http.DefaultTransport, contains: "head/current.json"}})
	op := Operation{ID: "resume", PayloadSHA256: strings.Repeat("d", 64)}
	pending, e := blocked.Commit(ctx, Feed, nil, 0, op, nil, nil)
	if !errors.Is(e, ErrUnknown) {
		t.Fatalf("pending: %v", e)
	}
	if _, e = s.Reconcile(ctx, Feed, op, Ref{}, 10); !errors.Is(e, ErrUnknown) {
		t.Fatalf("unchanged base: %v", e)
	}
	out, e := s.Resume(ctx, Feed, op, 10)
	if e != nil || out.Root != pending.Root || out.Sequence != 1 {
		t.Fatalf("resume %+v %v", out, e)
	}
	out, e = s.Resume(ctx, Feed, op, 10)
	if e != nil || out.Root != pending.Root {
		t.Fatalf("repeat %+v %v", out, e)
	}
}

type recordRequests struct {
	base http.RoundTripper
	mu   sync.Mutex
	urls []string
}

func (r *recordRequests) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	r.urls = append(r.urls, req.URL.String())
	r.mu.Unlock()
	return r.base.RoundTrip(req)
}
func TestLookupSelectedShardOnlyAndPinnedRoot(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	token := func(context.Context) (string, error) { return "test", nil }
	ctx := context.Background()
	s, _ := NewTestStore("test", srv.URL, token, srv.Client())
	op := func(id string) Operation { return Operation{ID: id, PayloadSHA256: strings.Repeat("a", 64)} }
	first, e := s.Commit(ctx, Feed, nil, 0, op("one"), nil, []Change{{Path: "a", Data: []byte("old"), MediaType: "text/plain", Kind: "public-input"}, {Path: "b", Data: []byte("other"), MediaType: "text/plain", Kind: "public-input"}})
	if e != nil {
		t.Fatal(e)
	}
	h, g, e := s.ReadHead(ctx, Feed)
	if e != nil {
		t.Fatal(e)
	}
	_, e = s.Commit(ctx, Feed, &h, g, op("two"), nil, []Change{{Path: "a", Data: []byte("new"), MediaType: "text/plain", Kind: "public-input"}})
	if e != nil {
		t.Fatal(e)
	}
	rec := &recordRequests{base: http.DefaultTransport}
	reader, _ := NewTestStore("test", srv.URL, token, &http.Client{Transport: rec})
	entry, e := reader.Lookup(ctx, Feed, first.Root, "a")
	if e != nil || entry.Ref != refFor([]byte("old")) {
		t.Fatalf("lookup %+v %v", entry, e)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.urls) != 4 {
		t.Fatalf("want root+selected shard metadata/media only, requests %v", rec.urls)
	}
	for _, u := range rec.urls {
		if strings.Contains(u, "objects%2Fsha256") || strings.Contains(u, "objects/sha256") {
			t.Fatalf("artifact fetched: %s", u)
		}
	}
}

func TestResumeConvergesWithHeldOriginal(t *testing.T) {
	for _, seeded := range []bool{false, true} {
		t.Run(strconv.FormatBool(seeded), func(t *testing.T) {
			m := &memoryGCS{}
			entered := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "POST" && strings.HasSuffix(r.URL.Query().Get("name"), "head/current.json") && r.Header.Get("X-Hold") == "yes" {
					once.Do(func() { close(entered); <-release })
				}
				m.ServeHTTP(w, r)
			}))
			defer srv.Close()
			token := func(context.Context) (string, error) { return "test", nil }
			ctx := context.Background()
			normal, _ := NewTestStore("test", srv.URL, token, srv.Client())
			var base *Head
			var generation int64
			if seeded {
				_, e := normal.Commit(ctx, Feed, nil, 0, Operation{ID: "seed", PayloadSHA256: strings.Repeat("a", 64)}, nil, nil)
				if e != nil {
					t.Fatal(e)
				}
				h, g, e := normal.ReadHead(ctx, Feed)
				if e != nil {
					t.Fatal(e)
				}
				base = &h
				generation = g
			}
			done := make(chan error, 1)
			uncertain, _ := NewTestStore("test", srv.URL, token, &http.Client{Transport: heldMarkedRequest{entered: entered, done: done}})
			op := Operation{ID: "held", PayloadSHA256: strings.Repeat("b", 64)}
			pending, e := uncertain.Commit(ctx, Feed, base, generation, op, nil, nil)
			if !errors.Is(e, ErrUnknown) {
				close(release)
				t.Fatalf("commit: %v", e)
			}
			resumed, e := normal.Resume(ctx, Feed, op, 10)
			if e != nil || resumed.Root != pending.Root {
				close(release)
				t.Fatalf("resume %+v %v", resumed, e)
			}
			close(release)
			if e = <-done; e != nil {
				t.Fatal(e)
			}
			out, e := normal.Reconcile(ctx, Feed, op, Ref{}, 10)
			if e != nil || out.Root != pending.Root || out.Sequence != resumed.Sequence {
				t.Fatalf("reconcile %+v %v", out, e)
			}
		})
	}
}

type heldMarkedRequest struct {
	entered <-chan struct{}
	done    chan error
}

func (h heldMarkedRequest) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != "POST" || !strings.HasSuffix(r.URL.Query().Get("name"), "head/current.json") {
		return http.DefaultTransport.RoundTrip(r)
	}
	r.Header.Set("X-Hold", "yes")
	go func() {
		resp, e := http.DefaultTransport.RoundTrip(r)
		if resp != nil {
			resp.Body.Close()
		}
		h.done <- e
	}()
	<-h.entered
	return nil, fmt.Errorf("lost response")
}

func TestReconcileChangedGenerationFencesOldCAS(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	token := func(context.Context) (string, error) { return "test", nil }
	ctx := context.Background()
	s, _ := NewTestStore("test", srv.URL, token, srv.Client())
	_, e := s.Commit(ctx, Feed, nil, 0, Operation{ID: "seed", PayloadSHA256: strings.Repeat("a", 64)}, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	h, g, e := s.ReadHead(ctx, Feed)
	if e != nil {
		t.Fatal(e)
	}
	blocked, _ := NewTestStore("test", srv.URL, token, &http.Client{Transport: failUpload{base: http.DefaultTransport, contains: "head/current.json"}})
	op := Operation{ID: "pending", PayloadSHA256: strings.Repeat("b", 64)}
	_, e = blocked.Commit(ctx, Feed, &h, g, op, nil, nil)
	if !errors.Is(e, ErrUnknown) {
		t.Fatal(e)
	}
	body, _ := json.Marshal(h)
	if e = s.put(ctx, prefix(Feed)+"head/current.json", body, g); e != nil {
		t.Fatal(e)
	}
	_, e = s.Reconcile(ctx, Feed, op, Ref{}, 10)
	if !errors.Is(e, ErrConflict) {
		t.Fatalf("changed generation: %v", e)
	}
	_, e = s.Resume(ctx, Feed, op, 10)
	if !errors.Is(e, ErrConflict) {
		t.Fatalf("resume: %v", e)
	}
}

func TestLookupRejectsInvalidAndWrongShardMetadata(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	ctx := context.Background()
	op := Operation{ID: "id", PayloadSHA256: strings.Repeat("a", 64)}
	out, e := s.Commit(ctx, Feed, nil, 0, op, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Lookup(ctx, Feed, out.Root, "../bad"); e == nil {
		t.Fatal("accepted invalid path")
	}
	if _, e = s.Lookup(ctx, Feed, out.Root, "absent"); !errors.Is(e, ErrNotFound) {
		t.Fatalf("missing: %v", e)
	}
	idx := shardIndex("a")
	sh := Shard{Schema: "feedstore-shard-v1", Namespace: Feed, Index: idx, Entries: map[string]Entry{"b": {Ref: refFor([]byte("x")), MediaType: "text/plain", Kind: "public-input"}}}
	sr, e := s.writeMetadata(ctx, Feed, sh, MaxShard)
	if e != nil {
		t.Fatal(e)
	}
	rr, e := s.writeMetadata(ctx, Feed, Root{Schema: "feedstore-root-v1", Namespace: Feed, Sequence: 1, Operation: op, Shards: map[string]Ref{idx: sr}}, MaxMetadata)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Lookup(ctx, Feed, rr, "a"); e == nil {
		t.Fatal("accepted wrong-shard metadata")
	}
	bad := rr
	bad.SHA256 = strings.Repeat("0", 64)
	if _, e = s.Lookup(ctx, Feed, bad, "a"); e == nil {
		t.Fatal("accepted missing root")
	}
}

func TestResumeBoundedUnknownDoesNotRepublish(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	ctx := context.Background()
	first := Operation{ID: "first", PayloadSHA256: strings.Repeat("1", 64)}
	o, e := s.Commit(ctx, Feed, nil, 0, first, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	h, g, e := s.ReadHead(ctx, Feed)
	if e != nil {
		t.Fatal(e)
	}
	latest, e := s.Commit(ctx, Feed, &h, g, Operation{ID: "later", PayloadSHA256: strings.Repeat("2", 64)}, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	out, e := s.Resume(ctx, Feed, first, 1)
	if !errors.Is(e, ErrUnknown) || out.Status != "unknown" {
		t.Fatalf("bounded %+v %v", out, e)
	}
	head, _, e := s.ReadHead(ctx, Feed)
	if e != nil || head.Root != latest.Root || head.Sequence != 2 {
		t.Fatalf("head %+v %v", head, e)
	}
	out, e = s.Reconcile(ctx, Feed, first, o.Root, 3)
	if e != nil || out.Sequence != 1 {
		t.Fatalf("full ancestry %+v %v", out, e)
	}
}

func TestLookupMissingEntryInsideExistingShardAndMalformedShard(t *testing.T) {
	srv := httptest.NewServer(&memoryGCS{})
	defer srv.Close()
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	ctx := context.Background()
	out, e := s.Commit(ctx, Feed, nil, 0, Operation{ID: "id", PayloadSHA256: strings.Repeat("a", 64)}, nil, []Change{{Path: "a", Data: []byte("x"), MediaType: "text/plain", Kind: "public-input"}})
	if e != nil {
		t.Fatal(e)
	}
	missing := ""
	for i := 0; i < 10000; i++ {
		p := fmt.Sprintf("other-%d", i)
		if shardIndex(p) == shardIndex("a") {
			missing = p
			break
		}
	}
	if missing == "" {
		t.Fatal("no colliding path")
	}
	if _, e = s.Lookup(ctx, Feed, out.Root, missing); !errors.Is(e, ErrNotFound) {
		t.Fatalf("missing entry: %v", e)
	}
	raw := []byte(`{"schema":"feedstore-shard-v1","namespace":"feed","index":"` + shardIndex("a") + `","entries":{},"extra":1}`)
	sr := refFor(raw)
	if e = s.immutable(ctx, metadataName(Feed, sr), raw, MaxShard); e != nil {
		t.Fatal(e)
	}
	root, e := s.writeMetadata(ctx, Feed, Root{Schema: "feedstore-root-v1", Namespace: Feed, Sequence: 1, Operation: Operation{ID: "bad", PayloadSHA256: strings.Repeat("b", 64)}, Shards: map[string]Ref{shardIndex("a"): sr}}, MaxMetadata)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Lookup(ctx, Feed, root, "a"); e == nil {
		t.Fatal("accepted malformed shard")
	}
}
