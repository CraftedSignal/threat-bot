package feedstore

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A public catalog reader must have no path to private recipe bytes.
func TestWebControlDurablePrivateChunks(t *testing.T) {
	m := &memoryGCS{}
	srv := httptest.NewServer(m)
	defer srv.Close()
	newStore := func() *Store {
		s, e := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	s := newStore()
	ctx := context.Background()
	raw := append(bytes.Repeat([]byte("a"), MaxShard), []byte("tail")...)
	ref, e := s.WriteWebControl(ctx, raw)
	if e != nil {
		t.Fatal(e)
	}
	gotRef, got, e := newStore().ReadWebControl(ctx, ref.SHA256)
	if e != nil || gotRef != ref || !bytes.Equal(got, raw) {
		t.Fatalf("restart read: %v", e)
	}
	m.mu.Lock()
	for name := range m.objects {
		if strings.HasPrefix(name, "public-catalog/") {
			t.Errorf("private recipe in public namespace %s", name)
		}
	}
	m.mu.Unlock()
	_, e = s.Lookup(ctx, Web, ref, "private-control/web-publication/recipes/sha256/"+ref.SHA256+".json")
	if e == nil {
		t.Fatal("control record exposed as catalog")
	}
	m.mu.Lock()
	for name, obj := range m.objects {
		if strings.Contains(name, "/chunks/") {
			obj.b = []byte("corrupt")
			m.objects[name] = obj
			break
		}
	}
	m.mu.Unlock()
	if _, _, e = s.ReadWebControl(ctx, ref.SHA256); e == nil {
		t.Fatal("corrupt chunk accepted")
	}
}

func TestWebControlRejectsMalformedManifest(t *testing.T) {
	m := &memoryGCS{}
	srv := httptest.NewServer(m)
	defer srv.Close()
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	ctx := context.Background()
	ref, e := s.WriteWebControl(ctx, []byte("recipe"))
	if e != nil {
		t.Fatal(e)
	}
	name := "private-control/web-publication/recipes/sha256/" + ref.SHA256 + ".json"
	m.mu.Lock()
	original := m.objects[name]
	m.mu.Unlock()
	var manifest map[string]any
	if e = json.Unmarshal(original.b, &manifest); e != nil {
		t.Fatal(e)
	}
	bad := []string{`{"schema":"x","schema":"x"}`, string(original.b) + "{}", strings.Replace(string(original.b), `"size":6`, `"size":7`, 1)}
	for _, raw := range bad {
		m.mu.Lock()
		obj := original
		obj.b = []byte(raw)
		m.objects[name] = obj
		m.mu.Unlock()
		if _, _, e = s.ReadWebControl(ctx, ref.SHA256); e == nil {
			t.Fatal("malformed manifest accepted")
		}
	}
	if _, e = s.WriteWebControl(ctx, nil); e == nil {
		t.Fatal("empty recipe accepted")
	}
	if _, _, e = s.ReadWebControl(ctx, strings.Repeat("a", 63)); e == nil {
		t.Fatal("bad digest accepted")
	}
}

func TestWebControlRejectsChunkManifestBounds(t *testing.T) {
	m := &memoryGCS{}
	srv := httptest.NewServer(m)
	defer srv.Close()
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	ctx := context.Background()
	raw := append(bytes.Repeat([]byte("a"), MaxShard), []byte("last")...)
	ref, e := s.WriteWebControl(ctx, raw)
	if e != nil {
		t.Fatal(e)
	}
	name := "private-control/web-publication/recipes/sha256/" + ref.SHA256 + ".json"
	m.mu.Lock()
	original := m.objects[name]
	m.mu.Unlock()
	var good webControlManifest
	if e = json.Unmarshal(original.b, &good); e != nil {
		t.Fatal(e)
	}
	cases := map[string]func(*webControlManifest){
		"duplicate": func(m *webControlManifest) { m.Chunks[1] = m.Chunks[0] },
		"order":     func(m *webControlManifest) { m.Chunks[0], m.Chunks[1] = m.Chunks[1], m.Chunks[0] },
		"truncated": func(m *webControlManifest) { m.Chunks = m.Chunks[:1] },
		"oversize":  func(m *webControlManifest) { m.Recipe.Size = MaxWebControl + 1 },
		"count": func(m *webControlManifest) {
			for len(m.Chunks) <= 64 {
				m.Chunks = append(m.Chunks, m.Chunks[0])
			}
		},
	}
	for n, edit := range cases {
		t.Run(n, func(t *testing.T) {
			candidate := good
			candidate.Chunks = append([]Ref(nil), good.Chunks...)
			edit(&candidate)
			b, _ := json.Marshal(candidate)
			m.mu.Lock()
			obj := original
			obj.b = b
			m.objects[name] = obj
			m.mu.Unlock()
			if _, _, err := s.ReadWebControl(ctx, ref.SHA256); err == nil {
				t.Fatal("bad chunk manifest accepted")
			}
		})
	}
}

func TestWebOperationBindingWriteOnceAndRestart(t *testing.T) {
	m := &memoryGCS{}
	srv := httptest.NewServer(m)
	defer srv.Close()
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, srv.Client())
	ctx := context.Background()
	ref, e := s.WriteWebControl(ctx, []byte("exact recipe"))
	if e != nil {
		t.Fatal(e)
	}
	authority := strings.Repeat("a", 64)
	if e = s.SealWebOperation(ctx, "opaque / operation", ref, authority); e != nil {
		t.Fatal(e)
	}
	if e = s.SealWebOperation(ctx, "opaque / operation", ref, authority); e != nil {
		t.Fatal(e)
	}
	binding, e := s.ReadWebOperation(ctx, "opaque / operation")
	if e != nil || binding.Recipe != ref || binding.AuthoritySHA256 != authority {
		t.Fatalf("binding %+v %v", binding, e)
	}
	other, e := s.WriteWebControl(ctx, []byte("different recipe"))
	if e != nil {
		t.Fatal(e)
	}
	if e = s.SealWebOperation(ctx, "opaque / operation", other, authority); e == nil {
		t.Fatal("operation retargeted")
	}
	if _, e = s.ReadWebOperation(ctx, "absent"); e != ErrNotFound {
		t.Fatalf("absent: %v", e)
	}
}

type loseWebBindingResponse struct {
	base http.RoundTripper
	lost bool
}

func (l *loseWebBindingResponse) RoundTrip(r *http.Request) (*http.Response, error) {
	response, e := l.base.RoundTrip(r)
	if e == nil && !l.lost && r.Method == "POST" && strings.Contains(r.URL.Query().Get("name"), "private-control/web-publication/operations/") {
		l.lost = true
		_ = response.Body.Close()
		return nil, fmt.Errorf("lost private operation response")
	}
	return response, e
}
func TestWebOperationSealVerifiesLostWriteResponse(t *testing.T) {
	m := &memoryGCS{}
	srv := httptest.NewServer(m)
	defer srv.Close()
	transport := &loseWebBindingResponse{base: http.DefaultTransport}
	s, _ := NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "test", nil }, &http.Client{Transport: transport})
	ctx := context.Background()
	ref, e := s.WriteWebControl(ctx, []byte("exact sealed recipe"))
	if e != nil {
		t.Fatal(e)
	}
	if e = s.SealWebOperation(ctx, "lost", ref, strings.Repeat("d", 64)); e != nil {
		t.Fatalf("verified exact binding should recover ambiguous write: %v", e)
	}
	if !transport.lost {
		t.Fatal("fixture did not lose response")
	}
	binding, e := s.ReadWebOperation(ctx, "lost")
	if e != nil || binding.Recipe != ref {
		t.Fatal("lost response changed binding")
	}
}
