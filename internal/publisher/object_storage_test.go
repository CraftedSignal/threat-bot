package publisher

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type objectTransport func(*http.Request) (*http.Response, error)

func (f objectTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func objectResponse(status int, body []byte) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Header: make(http.Header)}
}

func TestObjectStoragePublishesOnlyImmutableReferenceAndReadsEncryptedBytes(t *testing.T) {
	repo, p := newFakeFeedRepo(t)
	p.settings.ObjectBucket = "test-feed-bundles"
	objects := map[string][]byte{}
	uploads := 0
	p.objectClient = &http.Client{Transport: objectTransport(func(req *http.Request) (*http.Response, error) {
		switch req.Method {
		case http.MethodPost:
			if req.URL.Query().Get("ifGenerationMatch") != "0" || req.URL.Query().Get("uploadType") != "media" {
				t.Fatalf("mutable or invalid upload: %s", req.URL)
			}
			name := req.URL.Query().Get("name")
			data, _ := io.ReadAll(req.Body)
			if !strings.HasPrefix(name, "objects/sha256/") || !strings.HasSuffix(name, ".json") {
				t.Fatalf("object is not content addressed: %q", name)
			}
			uploads++
			if _, ok := objects[name]; ok {
				return objectResponse(http.StatusPreconditionFailed, nil), nil
			}
			objects[name] = data
			return objectResponse(http.StatusOK, []byte(`{}`)), nil
		case http.MethodGet:
			name := strings.TrimPrefix(req.URL.Path, "/test-feed-bundles/")
			data, ok := objects[name]
			if !ok {
				return objectResponse(http.StatusNotFound, nil), nil
			}
			return objectResponse(http.StatusOK, data), nil
		}
		return nil, fmt.Errorf("unexpected object request %s", req.Method)
	})}
	data := &BundleManifest{Version: "1", PublishedAt: "2026-12-12T00:00:00Z", Content: strings.Repeat("a", 4096)}
	var checksum string
	if err := p.withAtomicPublication("test", func() error {
		var err error
		checksum, err = p.putFile("output/briefs/2026-12.json", data, "", "test")
		if err != nil {
			return err
		}
		if _, visible := repo.files["output/briefs/2026-12.json"]; visible {
			t.Fatal("reference visible before atomic commit")
		}
		raw, _, err := p.fetchJSONFile("output/briefs/2026-12.json")
		if err != nil {
			return err
		}
		if !bytes.Contains(raw, []byte(strings.Repeat("a", 4096))) {
			t.Fatal("staged reference was not resolved")
		}
		if ComputeChecksum(raw) != checksum {
			t.Fatal("manifest checksum does not cover target bytes")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	refBytes := repo.files["output/briefs/2026-12.json"]
	var ref map[string]any
	if err := json.Unmarshal(refBytes, &ref); err != nil {
		t.Fatal(err)
	}
	if ref["type"] != "craftedsignal.feed-object" || ref["version"] != float64(1) || ref["sha256"] != checksum || len(refBytes) > 1024 {
		t.Fatalf("Git stores payload rather than a bounded reference: %s", refBytes)
	}
	raw, sha, err := p.fetchJSONFile("output/briefs/2026-12.json")
	if err != nil || len(raw) < 4096 || sha == "" {
		t.Fatalf("resolved read: len=%d sha=%s err=%v", len(raw), sha, err)
	}
	// An identical retry is immutable and reuses the already uploaded object.
	if _, err := p.putFile("output/briefs/2026-12.json", data, sha, "retry"); err != nil {
		t.Fatal(err)
	}
	if uploads != 2 || len(objects) != 1 {
		t.Fatalf("uploads=%d objects=%d", uploads, len(objects))
	}
}

func TestObjectStorageFailureNeverCommitsReferenceOrCompletesOutbox(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusInternalServerError} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			repo, p := newFakeFeedRepo(t)
			p.settings.ObjectBucket = "test-feed-bundles"
			p.objectClient = &http.Client{Transport: objectTransport(func(req *http.Request) (*http.Response, error) {
				return objectResponse(status, []byte(`{"error":"upload failed"}`)), nil
			})}
			completed := false
			err := p.withAtomicPublication("test", func() error {
				p.afterPublicationCommit(func() { completed = true })
				_, err := p.putFile("output/briefs/2026-12.json", &BundleManifest{Content: "AAAA"}, "", "test")
				return err
			})
			if err == nil || completed || repo.refUpdates != 0 || len(repo.files["output/briefs/2026-12.json"]) != 0 {
				t.Fatalf("failed upload committed: err=%v completed=%v refs=%d", err, completed, repo.refUpdates)
			}
		})
	}
}

func TestObjectReferenceRejectsBadIntegrityAndUnsafeLocationsBeforeFetching(t *testing.T) {
	for _, tc := range []struct {
		name, url, hash string
		size            int
		payload         string
		requests        int
	}{
		{"corrupt", "https://storage.googleapis.com/test-feed-bundles/objects/sha256/44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a.json", "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a", 2, "[]", 1},
		{"declared too small", "https://storage.googleapis.com/test-feed-bundles/objects/sha256/44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a.json", "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a", 1, "{}", 1},
		{"declared too large", "https://storage.googleapis.com/test-feed-bundles/objects/sha256/44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a.json", "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a", 3, "{}", 1},
		{"foreign host", "https://attacker.invalid/leak", strings.Repeat("a", 64), 2, "{}", 0},
		{"userinfo", "https://user@storage.googleapis.com/test-feed-bundles/x", strings.Repeat("a", 64), 2, "{}", 0},
		{"bad hash", "https://storage.googleapis.com/test-feed-bundles/x", "not-a-hash", 2, "{}", 0},
		{"oversized", "https://storage.googleapis.com/test-feed-bundles/x", strings.Repeat("a", 64), int(maxFeedFileBytes) + 1, "{}", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo, p := newFakeFeedRepo(t)
			calls := 0
			p.objectClient = &http.Client{Transport: objectTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				return objectResponse(http.StatusOK, []byte(tc.payload)), nil
			})}
			repo.putJSON(t, "output/briefs/2026-12.json", map[string]any{"type": "craftedsignal.feed-object", "version": 1, "url": tc.url, "sha256": tc.hash, "size": tc.size})
			if _, _, err := p.fetchJSONFile("output/briefs/2026-12.json"); err == nil {
				t.Fatal("accepted unsafe/corrupt object reference")
			}
			if calls != tc.requests {
				t.Fatalf("fetches=%d want %d", calls, tc.requests)
			}
		})
	}
}

func TestUnchangedSegmentDoesNotReencryptItsEntireMonth(t *testing.T) {
	repo, p := newFakeFeedRepo(t)
	p.pending = []BundleBrief{{ID: "unchanged", EventID: "unchanged", Slug: "unchanged", Title: "Unchanged", PublishedAt: "2026-12-01T00:00:00Z"}}
	if err := p.FlushSegmented(); err != nil {
		t.Fatal(err)
	}
	before := string(repo.files["output/briefs/2026-12.json"])
	stored := repo.segment(t, "2026-12").Briefs[0]
	p.pending = []BundleBrief{stored}
	if err := p.FlushSegmented(); err != nil {
		t.Fatal(err)
	}
	if string(repo.files["output/briefs/2026-12.json"]) != before {
		t.Fatal("an unchanged brief reencrypted the entire monthly segment")
	}
}

func TestExistingImmutableObjectMustMatchBeforeReferenceCommit(t *testing.T) {
	repo, p := newFakeFeedRepo(t)
	p.settings.ObjectBucket = "test-feed-bundles"
	p.objectClient = &http.Client{Transport: objectTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodPost {
			return objectResponse(http.StatusPreconditionFailed, nil), nil
		}
		return objectResponse(http.StatusOK, []byte(`{"wrong":true}`)), nil
	})}
	err := p.withAtomicPublication("test", func() error {
		_, err := p.putFile("output/briefs/2026-12.json", &BundleManifest{Content: "AAAA"}, "", "test")
		return err
	})
	if err == nil || repo.refUpdates != 0 {
		t.Fatalf("corrupt preexisting object published: %v", err)
	}
}

func TestSTIXPayloadsUseObjectReferencesAndUnchangedExportsNeverRewriteObjects(t *testing.T) {
	repo, p := newFakeFeedRepo(t)
	p.settings.ObjectBucket = "test-feed-bundles"
	objects := map[string][]byte{}
	uploads := 0
	p.objectClient = &http.Client{Transport: objectTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodPost {
			uploads++
			name := req.URL.Query().Get("name")
			if _, ok := objects[name]; ok {
				return objectResponse(http.StatusPreconditionFailed, nil), nil
			}
			objects[name], _ = io.ReadAll(req.Body)
			return objectResponse(http.StatusOK, []byte(`{}`)), nil
		}
		name := strings.TrimPrefix(req.URL.Path, "/test-feed-bundles/")
		data, ok := objects[name]
		if !ok {
			return objectResponse(http.StatusNotFound, nil), nil
		}
		return objectResponse(http.StatusOK, data), nil
	})}
	now := time.Now().UTC().Add(-time.Minute)
	p.pending = []BundleBrief{{ID: "stix-offload", EventID: "stix-offload", Slug: "stix-offload", Title: "STIX offload", PublishedAt: now.Format(time.RFC3339)}}
	if err := p.FlushSegmented(); err != nil {
		t.Fatal(err)
	}
	refs := map[string]string{}
	for path, raw := range repo.files {
		if path != "site/static/stix.json" && !strings.HasPrefix(path, "site/static/stix/") {
			continue
		}
		if path == "site/static/stix/index.json" {
			if bytes.Contains(raw, []byte(`"type":"craftedsignal.feed-object"`)) {
				t.Fatal("STIX index must remain inline")
			}
			continue
		}
		var ref ObjectReference
		if err := json.Unmarshal(raw, &ref); err != nil {
			t.Fatal(err)
		}
		if ref.Type != "craftedsignal.feed-object" || len(raw) > 1024 {
			t.Fatalf("STIX payload remained in Git: %s (%d bytes)", path, len(raw))
		}
		data, _, err := p.fetchJSONFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateSTIX(data, 1); err != nil {
			t.Fatalf("resolved %s: %v", path, err)
		}
		refs[path] = string(raw)
	}
	if len(refs) < 4 {
		t.Fatalf("missing rolling/monthly/immutable STIX paths: %v", refs)
	}
	firstUploads := uploads
	if err := p.PublishSTIXBundle(); err != nil {
		t.Fatal(err)
	}
	if uploads != firstUploads {
		t.Fatalf("unchanged STIX export rewrote GCS objects: before=%d after=%d", firstUploads, uploads)
	}
	for path, before := range refs {
		if string(repo.files[path]) != before {
			t.Fatalf("unchanged STIX pointer changed: %s", path)
		}
	}
}
