package feedreader

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/craftedsignal/threat-bot/pkg/feedrelease"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

type stored struct {
	body []byte
	gen  string
}
type gcsFixture struct {
	mu        sync.Mutex
	objects   map[string]stored
	reads     []string
	forbidden []string
	hook      func(string)
}

func (f *gcsFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	name := strings.TrimPrefix(r.URL.Path, "/storage/v1/b/test/o/")
	if r.Method != "GET" || name == r.URL.Path || name == "" {
		f.forbidden = append(f.forbidden, r.Method+" "+r.URL.String())
		f.mu.Unlock()
		http.Error(w, "forbidden", 400)
		return
	}
	f.reads = append(f.reads, name)
	obj, ok := f.objects[name]
	hook := f.hook
	f.mu.Unlock()
	if hook != nil {
		hook(name)
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.URL.Query().Get("alt") == "media" {
		if r.URL.Query().Get("generation") != obj.gen {
			http.NotFound(w, r)
			return
		}
		w.Write(obj.body)
		return
	}
	fmt.Fprintf(w, `{"generation":%q}`, obj.gen)
}
func sum(b []byte) string        { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func ref(b []byte) feedstore.Ref { return feedstore.Ref{SHA256: sum(b), Size: int64(len(b))} }
func (f *gcsFixture) put(name string, b []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	old := f.objects[name]
	n, _ := strconv.Atoi(old.gen)
	f.objects[name] = stored{bytes.Clone(b), strconv.Itoa(n + 1)}
}
func meta(n feedstore.Namespace, r feedstore.Ref) string {
	return "public-catalog/" + string(n) + "/snapshots/sha256/" + r.SHA256 + ".json"
}
func object(n feedstore.Namespace, r feedstore.Ref) string {
	return "public-catalog/" + string(n) + "/objects/sha256/" + r.SHA256
}
func (f *gcsFixture) snapshot(t *testing.T, n feedstore.Namespace, sequence uint64, entries map[string]feedstore.Entry, bodies map[string][]byte) feedstore.Head {
	t.Helper()
	shards := map[string]map[string]feedstore.Entry{}
	for p, e := range entries {
		h := sha256.Sum256([]byte(p))
		idx := hex.EncodeToString(h[:1])
		if shards[idx] == nil {
			shards[idx] = map[string]feedstore.Entry{}
		}
		shards[idx][p] = e
		f.put(object(n, e.Ref), bodies[p])
	}
	root := feedstore.Root{Schema: "feedstore-root-v1", Namespace: n, Sequence: sequence, Operation: feedstore.Operation{ID: "fixture-" + strconv.FormatUint(sequence, 10), PayloadSHA256: strings.Repeat("a", 64)}, Shards: map[string]feedstore.Ref{}}
	if sequence > 1 {
		prev := feedstore.Ref{SHA256: strings.Repeat("b", 64), Size: 1}
		root.Previous = &prev
	}
	if n == feedstore.Web {
		root.Source = &feedstore.Source{Sequence: 1, Root: feedstore.Ref{SHA256: strings.Repeat("c", 64), Size: 1}}
	}
	for idx, entries := range shards {
		b, _ := json.Marshal(feedstore.Shard{Schema: "feedstore-shard-v1", Namespace: n, Index: idx, Entries: entries})
		r := ref(b)
		root.Shards[idx] = r
		f.put(meta(n, r), b)
	}
	b, _ := json.Marshal(root)
	r := ref(b)
	f.put(meta(n, r), b)
	head := feedstore.Head{Schema: "feedstore-head-v1", Namespace: n, Sequence: sequence, Root: r}
	b, _ = json.Marshal(head)
	f.put("public-catalog/"+string(n)+"/head/current.json", b)
	return head
}
func envelope(content string) []byte {
	return []byte(`{"version":"1","published_at":"2026-12-12T00:00:00Z","checksum":"` + strings.Repeat("a", 64) + `","content":"` + content + `"}`)
}
func releaseBodies() (map[string]feedstore.Entry, map[string][]byte) {
	bodies := map[string][]byte{"output/briefs/2026-01.json": envelope("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="), "output/changelog.json": []byte(`{"entries":[]}`)}
	bodies[feedrelease.ManifestPath] = []byte(fmt.Sprintf(` {"version":"1","segments":[{"path":"briefs/2026-01.json","checksum":%q,"brief_count":11}],"changelog":{"path":"changelog.json"},"ids":["preserved"]} `, sum(bodies["output/briefs/2026-01.json"])))
	entries := map[string]feedstore.Entry{}
	for p, b := range bodies {
		kind := "feed-metadata"
		if strings.Contains(p, "briefs/") {
			kind = "encrypted-envelope"
		}
		entries[p] = feedstore.Entry{Ref: ref(b), Kind: kind, MediaType: "application/json"}
	}
	return entries, bodies
}
func setup(t *testing.T) (*gcsFixture, *Handler, feedstore.Head, map[string]feedstore.Entry, map[string][]byte) {
	t.Helper()
	f := &gcsFixture{objects: map[string]stored{}}
	entries, bodies := releaseBodies()
	head := f.snapshot(t, feedstore.Feed, 1, entries, bodies)
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	store, e := feedstore.NewTestStore("test", srv.URL, func(context.Context) (string, error) { return "fixture-token", nil }, srv.Client())
	if e != nil {
		t.Fatal(e)
	}
	h, e := New(store, "https://feed.example", nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.forbidden) > 0 {
			t.Errorf("forbidden network calls: %v", f.forbidden)
		}
	})
	return f, h, head, entries, bodies
}
func request(h http.Handler, method, target string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	r.Host = "attacker.example"
	r.Header.Set("X-Forwarded-Host", "attacker.example")
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func snapshotURL(head feedstore.Head, p string) string {
	u := url.URL{Path: "/api/v1/snapshots/" + head.Root.SHA256 + "/" + strconv.FormatInt(head.Root.Size, 10) + "/" + p}
	return u.EscapedPath()
}
func TestLatestCompletePinnedContract(t *testing.T) {
	f, h, head, entries, bodies := setup(t)
	w := request(h, "GET", "/api/v1/releases/latest")
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-cache, no-store, must-revalidate" || w.Header().Get("ETag") == "" {
		t.Fatal(w.Header())
	}
	var got struct {
		Tag    string `json:"tag_name"`
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if e := json.Unmarshal(w.Body.Bytes(), &got); e != nil {
		t.Fatal(e)
	}
	if got.Tag != "snapshot-1-"+head.Root.SHA256 || len(got.Assets) != 3 || got.Assets[0].URL != "https://feed.example"+snapshotURL(head, feedrelease.ManifestPath) {
		t.Fatal(w.Body.String())
	}
	f.mu.Lock()
	for _, name := range f.reads {
		for p, e := range entries {
			if p != feedrelease.ManifestPath && name == object(feedstore.Feed, e.Ref) {
				t.Errorf("latest fetched asset body %s", p)
			}
		}
	}
	f.mu.Unlock()
	for _, a := range got.Assets {
		u, _ := url.Parse(a.URL)
		r := request(h, "GET", u.RequestURI())
		if r.Code != 200 || !bytes.Equal(r.Body.Bytes(), bodies["output/"+map[string]string{"manifest.json": "manifest.json", "2026-01.json": "briefs/2026-01.json", "changelog.json": "changelog.json"}[a.Name]]) {
			t.Fatalf("asset %s: %d %q", a.Name, r.Code, r.Body.String())
		}
	}
	old := snapshotURL(head, "output/briefs/2026-01.json")
	bodies["output/briefs/2026-01.json"] = envelope("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ==")
	entries["output/briefs/2026-01.json"] = feedstore.Entry{Ref: ref(bodies["output/briefs/2026-01.json"]), Kind: "encrypted-envelope", MediaType: "application/json"}
	f.snapshot(t, feedstore.Feed, 2, entries, bodies)
	r := request(h, "GET", old)
	if r.Code != 200 || !bytes.Contains(r.Body.Bytes(), []byte("AAAAAAAA")) {
		t.Fatalf("historical download changed: %d %s", r.Code, r.Body.String())
	}
}
func TestFailClosedBeforeConditionalAndPartialResponses(t *testing.T) {
	for _, tc := range []string{"head unreadable", "root corruption", "shard corruption", "asset corruption", "missing asset", "storage reference"} {
		t.Run(tc, func(t *testing.T) {
			f, h, head, entries, _ := setup(t)
			p := snapshotURL(head, "output/briefs/2026-01.json")
			base := request(h, "GET", p)
			latest := request(h, "GET", "/api/v1/releases/latest")
			switch tc {
			case "head unreadable":
				f.put("public-catalog/feed/head/current.json", []byte(`{"broken":true}`))
				p = "/api/v1/releases/latest"
				base = latest
			case "root corruption":
				f.put(meta(feedstore.Feed, head.Root), []byte("corrupt"))
			case "shard corruption":
				f.mu.Lock()
				for name, obj := range f.objects {
					if strings.Contains(name, "snapshots/") && bytes.Contains(obj.body, []byte(`"entries"`)) && bytes.Contains(obj.body, []byte(`output/briefs/`)) {
						obj.body = []byte("corrupt")
						f.objects[name] = obj
					}
				}
				f.mu.Unlock()
			case "asset corruption":
				f.put(object(feedstore.Feed, entries["output/briefs/2026-01.json"].Ref), []byte("corrupt"))
			case "missing asset":
				f.mu.Lock()
				delete(f.objects, object(feedstore.Feed, entries["output/briefs/2026-01.json"].Ref))
				f.mu.Unlock()
			case "storage reference":
				es, bs := releaseBodies()
				bs["output/briefs/2026-01.json"] = []byte(`{"type":"feed-object","url":"https://evil"}`)
				e := es["output/briefs/2026-01.json"]
				e.Ref = ref(bs["output/briefs/2026-01.json"])
				es["output/briefs/2026-01.json"] = e
				head = f.snapshot(t, feedstore.Feed, 2, es, bs)
				p = snapshotURL(head, "output/briefs/2026-01.json")
			}
			for _, method := range []string{"GET", "HEAD"} {
				for _, header := range [][]string{{"If-None-Match", base.Header().Get("ETag")}, {"Range", "bytes=0-4"}} {
					w := request(h, method, p, header...)
					if w.Code != 503 || w.Header().Get("ETag") != "" || w.Header().Get("Content-Range") != "" || w.Header().Get("Content-Encoding") != "" || bytes.Contains(w.Body.Bytes(), []byte("corrupt")) {
						t.Fatalf("exposed failed bytes/headers: %s %d %v %q", method, w.Code, w.Header(), w.Body.String())
					}
					if method == "HEAD" && w.Body.Len() != 0 {
						t.Fatal("HEAD error body")
					}
				}
			}
		})
	}
}
func TestDirectRootAndExplicitAssetAllowlist(t *testing.T) {
	f, h, head, entries, bodies := setup(t)
	f.put("public-catalog/feed/head/current.json", []byte(`invalid`))
	for _, p := range []string{snapshotURL(head, feedrelease.ManifestPath), snapshotURL(head, "output/briefs/2026-01.json")} {
		if w := request(h, "GET", p); w.Code != 200 {
			t.Fatalf("historical requires head: %d", w.Code)
		}
	}
	for _, p := range []string{"/api/v1/snapshots/" + head.Root.SHA256 + "/1/output/manifest.json", "/api/v1/snapshots/" + strings.Repeat("0", 64) + "/123/output/manifest.json"} {
		if w := request(h, "GET", p); w.Code != 503 {
			t.Fatalf("wrong root: %d", w.Code)
		}
	}
	entries["journal.json"] = feedstore.Entry{Ref: ref([]byte("secret")), Kind: "public-input", MediaType: "application/json"}
	bodies["journal.json"] = []byte("secret")
	head = f.snapshot(t, feedstore.Feed, 2, entries, bodies)
	if w := request(h, "GET", snapshotURL(head, "journal.json")); w.Code != 404 {
		t.Fatalf("arbitrary key exposed: %d", w.Code)
	}
}
func TestVerifiedGETHEADRangeGzipAndETags(t *testing.T) {
	_, h, head, _, bodies := setup(t)
	p := snapshotURL(head, "output/briefs/2026-01.json")
	raw := bodies["output/briefs/2026-01.json"]
	plain := request(h, "GET", p)
	gz := request(h, "GET", p, "Accept-Encoding", "gzip")
	if gz.Code != 200 || gz.Header().Get("Content-Encoding") != "gzip" || gz.Header().Get("ETag") == plain.Header().Get("ETag") {
		t.Fatal(gz.Code, gz.Header())
	}
	zr, e := gzip.NewReader(bytes.NewReader(gz.Body.Bytes()))
	if e != nil {
		t.Fatal(e)
	}
	decoded, _ := io.ReadAll(zr)
	zr.Close()
	if !bytes.Equal(decoded, raw) {
		t.Fatal("gzip content")
	}
	for _, tc := range []struct {
		name, accept string
		gzip         bool
	}{{"disabled", "gzip;q=0", false}, {"quality", "br, gzip;q=0.5", true}, {"wildcard exclusion", "gzip;q=0, *;q=1", false}, {"identity preferred", "gzip;q=0.5, identity;q=1", false}} {
		w := request(h, "GET", p, "Accept-Encoding", tc.accept)
		if (w.Header().Get("Content-Encoding") == "gzip") != tc.gzip {
			t.Errorf("%s: %v", tc.name, w.Header())
		}
	}
	rg := request(h, "GET", p, "Accept-Encoding", "gzip", "Range", "bytes=0-4")
	if rg.Code != 206 || rg.Header().Get("Content-Encoding") != "" || rg.Body.String() != string(raw[:5]) {
		t.Fatal(rg.Code, rg.Header(), rg.Body.String())
	}
	for _, method := range []string{"GET", "HEAD"} {
		w := request(h, method, p, "Accept-Encoding", "gzip", "If-None-Match", gz.Header().Get("ETag"))
		if w.Code != 304 || w.Body.Len() != 0 {
			t.Fatal(w.Code, w.Body.String())
		}
		w = request(h, method, p, "Accept-Encoding", "gzip", "If-None-Match", plain.Header().Get("ETag"))
		if w.Code != 200 {
			t.Fatal("cross-representation 304")
		}
		if method == "HEAD" && w.Body.Len() != 0 {
			t.Fatal("HEAD body")
		}
	}
}
func TestCurrentHeadChangeDoesNotMixSelection(t *testing.T) {
	f, h, head, _, _ := setup(t)
	var once sync.Once
	f.mu.Lock()
	f.hook = func(name string) {
		if name == object(feedstore.Feed, ref(mustManifest(t))) {
			once.Do(func() { f.put("public-catalog/feed/head/current.json", []byte(`invalid`)) })
		}
	}
	f.mu.Unlock()
	w := request(h, "GET", "/api/v1/releases/latest")
	if w.Code != 200 || !strings.Contains(w.Body.String(), head.Root.SHA256) {
		t.Fatalf("mixed snapshot: %d %s", w.Code, w.Body.String())
	}
	if w = request(h, "GET", "/api/v1/releases/latest"); w.Code != 503 {
		t.Fatal(w.Code)
	}
}
func mustManifest(t *testing.T) []byte { _, b := releaseBodies(); return b[feedrelease.ManifestPath] }

func webFixture(t *testing.T, f *gcsFixture, source feedstore.Head, sequence uint64, extras ...map[string][]byte) feedstore.Head {
	bodies := map[string][]byte{"index.html": []byte("<html>home</html>"), "actors/jorge-gonzález-milla/index.html": []byte("<html>Jorge</html>"), "cpes/cpe2.3aiubendaall-in-one_compliance_for_gdpr_/_ccpa_cookie_consent_%2b_morewordpress/index.html": []byte("<html>CPE</html>"), "site.css": []byte("body {color: red}"), "journal.json": []byte("private")}
	for _, extra := range extras {
		for p, b := range extra {
			bodies[p] = b
		}
	}
	entries := map[string]feedstore.Entry{}
	for p, b := range bodies {
		m := "text/html; charset=utf-8"
		if strings.HasSuffix(p, ".css") {
			m = "text/css; charset=utf-8"
		}
		if strings.HasSuffix(p, ".xml") {
			m = "application/rss+xml; charset=utf-8"
		}
		if strings.HasSuffix(p, ".json") {
			m = "application/feed+json; charset=utf-8"
		}
		entries[p] = feedstore.Entry{Ref: ref(b), Kind: "rendered-asset", MediaType: m}
	}
	old := f.snapshot(t, feedstore.Web, sequence, entries, bodies)
	f.mu.Lock()
	b := f.objects[meta(feedstore.Web, old.Root)].body
	f.mu.Unlock()
	var root feedstore.Root
	if e := json.Unmarshal(b, &root); e != nil {
		t.Fatal(e)
	}
	root.Source = &feedstore.Source{Sequence: source.Sequence, Root: source.Root}
	b, _ = json.Marshal(root)
	old.Root = ref(b)
	f.put(meta(feedstore.Web, old.Root), b)
	b, _ = json.Marshal(old)
	f.put("public-catalog/web/head/current.json", b)
	return old
}

func TestLegacyAPIDocumentsPreservedAlongsideCanonicalAPI(t *testing.T) {
	f, h, head, _, _ := setup(t)
	webFixture(t, f, head, 1, map[string][]byte{"api/index.html": []byte("<html>API docs</html>"), "api/feed.xml": []byte("<rss>docs</rss>"), "api/feed.json": []byte(`{"title":"API docs"}`), "api/v1/unknown": []byte("must not serve")})
	for _, tc := range []struct{ path, body, media string }{{"/api/", "<html>API docs</html>", "text/html; charset=utf-8"}, {"/api/feed.xml", "<rss>docs</rss>", "application/rss+xml; charset=utf-8"}, {"/api/feed.json", `{"title":"API docs"}`, "application/feed+json; charset=utf-8"}} {
		w := request(h, "GET", tc.path)
		if w.Code != 200 || w.Body.String() != tc.body || w.Header().Get("Content-Type") != tc.media {
			t.Fatalf("legacy API document %s: %d %q %v", tc.path, w.Code, w.Body.String(), w.Header())
		}
		w = request(h, "HEAD", tc.path)
		if w.Code != 200 || w.Body.Len() != 0 || w.Header().Get("Content-Length") != strconv.Itoa(len(tc.body)) {
			t.Fatalf("HEAD %s: %d %v", tc.path, w.Code, w.Header())
		}
	}
	for _, p := range []string{"/api?x=1", "/api/index.html?x=1"} {
		w := request(h, "GET", p)
		if w.Code != 301 || w.Header().Get("Location") != "/api/?x=1" {
			t.Fatalf("legacy API redirect %s: %d %v", p, w.Code, w.Header())
		}
	}
	if w := request(h, "GET", "/api/v1/unknown"); w.Code != 404 {
		t.Fatalf("unknown API must remain reserved: %d", w.Code)
	}
	if w := request(h, "GET", "/api/v1/releases/latest"); w.Code != 200 || strings.Contains(w.Body.String(), "API docs") {
		t.Fatalf("canonical API changed: %d %s", w.Code, w.Body.String())
	}
}
func TestWebRoutesPreserveUnicodePercentMIMEAndRedirectQueries(t *testing.T) {
	f, h, head, _, _ := setup(t)
	webFixture(t, f, head, 1)
	for _, tc := range []struct{ p, body, media string }{{"/", "<html>home</html>", "text/html; charset=utf-8"}, {"/actors/jorge-gonz%C3%A1lez-milla/", "<html>Jorge</html>", "text/html; charset=utf-8"}, {"/cpes/cpe2.3aiubendaall-in-one_compliance_for_gdpr_/_ccpa_cookie_consent_%252b_morewordpress/", "<html>CPE</html>", "text/html; charset=utf-8"}, {"/site.css", "body {color: red}", "text/css; charset=utf-8"}} {
		w := request(h, "GET", tc.p)
		if w.Code != 200 || w.Body.String() != tc.body || w.Header().Get("Content-Type") != tc.media {
			t.Fatalf("%s: %d %v %q", tc.p, w.Code, w.Header(), w.Body.String())
		}
	}
	for _, tc := range []struct{ p, location string }{{"/index.html?x=1", "/?x=1"}, {"/actors/jorge-gonz%C3%A1lez-milla?x=1", "/actors/jorge-gonz%C3%A1lez-milla/?x=1"}, {"/actors/jorge-gonz%C3%A1lez-milla/index.html?x=1", "/actors/jorge-gonz%C3%A1lez-milla/?x=1"}, {"/cpes/cpe2.3aiubendaall-in-one_compliance_for_gdpr_/_ccpa_cookie_consent_%252b_morewordpress?x=%252f", "/cpes/cpe2.3aiubendaall-in-one_compliance_for_gdpr_/_ccpa_cookie_consent_%252b_morewordpress/?x=%252f"}} {
		w := request(h, "GET", tc.p)
		if w.Code != 301 || w.Header().Get("Location") != tc.location {
			t.Fatalf("redirect %s: %d %v", tc.p, w.Code, w.Header())
		}
	}
}
func TestSTIXCurrentAndImmutableHashAliases(t *testing.T) {
	f, h, _, entries, bodies := setup(t)
	b := []byte(`{"type":"bundle","id":"stable"}`)
	p := "site/static/stix/releases/daily-sha256-" + sum(b) + ".json"
	for _, p := range []string{p, "site/static/stix.json", "site/static/stix/latest.json"} {
		bodies[p] = b
		entries[p] = feedstore.Entry{Ref: ref(b), Kind: "public-stix", MediaType: "application/stix+json"}
	}
	f.snapshot(t, feedstore.Feed, 2, entries, bodies)
	for _, target := range []string{"/stix.json", "/stix/latest.json", strings.TrimPrefix(p, "site/static")} {
		w := request(h, "GET", target)
		if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), b) || w.Header().Get("Content-Type") != "application/stix+json" {
			t.Fatal(target, w.Code, w.Body.String())
		}
		immutable := strings.Contains(w.Header().Get("Cache-Control"), "immutable")
		if immutable != strings.Contains(target, "/releases/") {
			t.Fatal(w.Header())
		}
	}
	bad := []byte(`{"type":"bundle","id":"rebound"}`)
	entries[p] = feedstore.Entry{Ref: ref(bad), Kind: "public-stix", MediaType: "application/stix+json"}
	bodies[p] = bad
	f.snapshot(t, feedstore.Feed, 3, entries, bodies)
	w := request(h, "GET", strings.TrimPrefix(p, "site/static"))
	if w.Code != 503 || bytes.Contains(w.Body.Bytes(), bad) || w.Header().Get("ETag") != "" {
		t.Fatal(w.Code, w.Header(), w.Body.String())
	}
}
func TestUnsafeRoutesAndMethodBoundaries(t *testing.T) {
	_, h, _, _, _ := setup(t)
	for _, target := range []string{"/a%2fb", "/a%5cb", "/a/../b", "/a/%2e%2e/b", "/a//b", "/%00", "/%7f", "/%ff", "/a\\b"} {
		w := request(h, "GET", target)
		if w.Code != 400 {
			t.Fatalf("accepted %s: %d", target, w.Code)
		}
	}
	for _, method := range []string{"POST", "PUT", "OPTIONS", "DELETE"} {
		w := request(h, method, "/_health")
		if w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
			t.Fatal(w.Code, w.Header())
		}
	}
	for _, method := range []string{"GET", "HEAD"} {
		w := request(h, method, "/_health")
		if w.Code != 200 || w.Header().Get("Content-Length") != "3" || (method == "GET" && w.Body.String() != "ok\n") || (method == "HEAD" && w.Body.Len() != 0) {
			t.Fatal(w.Code, w.Header(), w.Body.String())
		}
	}
}
func TestWebFailureAndRollbackLeaveAPIUnchanged(t *testing.T) {
	f, h, head, _, _ := setup(t)
	old := webFixture(t, f, head, 1)
	api := request(h, "GET", "/api/v1/releases/latest")
	newer := webFixture(t, f, head, 2)
	if newer.Root == old.Root {
		t.Fatal("fixture did not advance web")
	}
	b, _ := json.Marshal(old)
	f.put("public-catalog/web/head/current.json", b)
	if w := request(h, "GET", "/"); w.Code != 200 {
		t.Fatal(w.Code)
	}
	f.put("public-catalog/web/head/current.json", []byte(`invalid`))
	if w := request(h, "GET", "/", "If-None-Match", `"anything"`); w.Code != 503 {
		t.Fatal(w.Code)
	}
	again := request(h, "GET", "/api/v1/releases/latest")
	if again.Code != 200 || again.Body.String() != api.Body.String() || again.Header().Get("ETag") != api.Header().Get("ETag") {
		t.Fatal("website failure changed API")
	}
}
func TestPublicationAcknowledgmentFreshSourceVerifiedAndNo304(t *testing.T) {
	f, h, head, _, _ := setup(t)
	web := webFixture(t, f, head, 1)
	expected := fmt.Sprintf(`{"schema":"feed-web-ack-v1","web":{"sequence":1,"root":{"sha256":%q,"size":%d}},"source":{"sequence":1,"root":{"sha256":%q,"size":%d}}}`, web.Root.SHA256, web.Root.Size, head.Root.SHA256, head.Root.Size)
	for _, method := range []string{"GET", "HEAD"} {
		w := request(h, method, "/_feed/publication", "If-None-Match", "*")
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("ETag") != "" || (method == "GET" && w.Body.String() != expected) || (method == "HEAD" && w.Body.Len() != 0) {
			t.Fatal(w.Code, w.Header(), w.Body.String(), expected)
		}
	}
	newer := webFixture(t, f, head, 2)
	w := request(h, "GET", "/_feed/publication")
	if w.Code != 200 || !strings.Contains(w.Body.String(), newer.Root.SHA256) {
		t.Fatal(w.Code, w.Body.String())
	}
	b, _ := json.Marshal(web)
	f.put("public-catalog/web/head/current.json", b)
	w = request(h, "GET", "/_feed/publication")
	if w.Code != 200 || w.Body.String() != expected {
		t.Fatal("ack did not follow rollback")
	}
	f.put(meta(feedstore.Feed, head.Root), []byte("corrupt"))
	w = request(h, "GET", "/_feed/publication")
	if w.Code != 503 || w.Header().Get("ETag") != "" {
		t.Fatal(w.Code, w.Header())
	}
}
func TestArtifactCapacityCancellationAndResponsiveHealthAcknowledgment(t *testing.T) {
	f, h, head, _, _ := setup(t)
	webFixture(t, f, head, 1)
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	f.mu.Lock()
	f.hook = func(name string) {
		if strings.Contains(name, "/objects/") && strings.Contains(name, sum(envelope("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="))) {
			entered <- struct{}{}
			<-release
		}
	}
	f.mu.Unlock()
	// Block exactly two artifact requests at their first body metadata GET.
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := request(h, "GET", snapshotURL(head, "output/briefs/2026-01.json"))
			if w.Code != 200 {
				t.Errorf("blocked response: %d", w.Code)
			}
		}()
	}
	for range 2 {
		<-entered
	}
	for _, p := range []string{"/_health", "/_feed/publication"} {
		if w := request(h, "GET", p); w.Code != 200 {
			t.Fatalf("metadata blocked: %s %d", p, w.Code)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest("GET", snapshotURL(head, "output/briefs/2026-01.json"), nil).WithContext(ctx)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 503 {
		t.Fatal(w.Code)
	}
	f.mu.Lock()
	f.hook = nil
	f.mu.Unlock()
	close(release)
	wg.Wait()
	if w = request(h, "GET", snapshotURL(head, "output/briefs/2026-01.json")); w.Code != 200 {
		t.Fatal("capacity leaked", w.Code)
	}
}

func TestLatestConditionalRevalidatesAndChangesWithHead(t *testing.T) {
	f, h, _, entries, bodies := setup(t)
	base := request(h, "GET", "/api/v1/releases/latest")
	w := request(h, "GET", "/api/v1/releases/latest", "If-None-Match", base.Header().Get("ETag"))
	if w.Code != 304 || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-cache, no-store, must-revalidate" {
		t.Fatal(w.Code, w.Header())
	}
	f.snapshot(t, feedstore.Feed, 2, entries, bodies)
	w = request(h, "GET", "/api/v1/releases/latest", "If-None-Match", base.Header().Get("ETag"))
	if w.Code != 200 || w.Header().Get("ETag") == base.Header().Get("ETag") {
		t.Fatal("unchanged freshness after head advance")
	}
	f.put("public-catalog/feed/head/current.json", []byte(`invalid`))
	w = request(h, "GET", "/api/v1/releases/latest", "If-None-Match", w.Header().Get("ETag"))
	if w.Code != 503 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code, w.Header())
	}
}
func TestRangeErrorsNeverCacheAndIfRangeSelectsIdentity(t *testing.T) {
	_, h, head, _, bodies := setup(t)
	p := snapshotURL(head, "output/briefs/2026-01.json")
	identity := request(h, "GET", p)
	gz := request(h, "GET", p, "Accept-Encoding", "gzip")
	for _, method := range []string{"GET", "HEAD"} {
		w := request(h, method, p, "Range", "bytes=999999-", "Accept-Encoding", "gzip")
		if w.Code != 416 || w.Header().Get("Cache-Control") != "no-store" || (method == "HEAD" && w.Body.Len() != 0) {
			t.Fatal(w.Code, w.Header(), w.Body.String())
		}
	}
	for _, tc := range []struct {
		tag  string
		code int
	}{{identity.Header().Get("ETag"), 206}, {gz.Header().Get("ETag"), 200}} {
		w := request(h, "GET", p, "Accept-Encoding", "gzip", "Range", "bytes=0-4", "If-Range", tc.tag)
		if w.Code != tc.code || w.Header().Get("Content-Encoding") != "" {
			t.Fatal(w.Code, w.Header())
		}
		if tc.code == 200 && !bytes.Equal(w.Body.Bytes(), bodies["output/briefs/2026-01.json"]) {
			t.Fatal("If-Range content")
		}
	}
}
func TestArtifactCancelWhileWaitingDoesNotEnterStore(t *testing.T) {
	f, h, head, _, _ := setup(t)
	h.slots <- struct{}{}
	h.slots <- struct{}{}
	f.mu.Lock()
	before := len(f.reads)
	f.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	done := make(chan int, 1)
	go func() {
		r := httptest.NewRequest("GET", snapshotURL(head, feedrelease.ManifestPath), nil).WithContext(ctx)
		w := httptest.NewRecorder()
		close(started)
		h.ServeHTTP(w, r)
		done <- w.Code
	}()
	<-started
	cancel()
	if status := <-done; status != 503 {
		t.Fatal(status)
	}
	f.mu.Lock()
	after := len(f.reads)
	f.mu.Unlock()
	if before != after {
		t.Fatal("cancelled waiter fetched store")
	}
	<-h.slots
	<-h.slots
	if w := request(h, "GET", snapshotURL(head, feedrelease.ManifestPath)); w.Code != 200 {
		t.Fatal("leaked gate", w.Code)
	}
}
func TestAcknowledgmentRejectsSourceSequenceMismatchAndMissingWeb(t *testing.T) {
	f, h, head, _, _ := setup(t)
	if w := request(h, "HEAD", "/_feed/publication"); w.Code != 503 || w.Body.Len() != 0 {
		t.Fatal(w.Code, w.Body.String())
	}
	head.Sequence = 2
	webFixture(t, f, head, 1)
	w := request(h, "GET", "/_feed/publication")
	if w.Code != 503 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code, w.Header())
	}
}
func TestStaticArtifactCorruptionNeverReturnsConditionalSuccess(t *testing.T) {
	for _, route := range []string{"/", "/stix.json"} {
		t.Run(route, func(t *testing.T) {
			f, h, head, entries, bodies := setup(t)
			var key string
			if route == "/" {
				web := webFixture(t, f, head, 1)
				_ = web
				key = object(feedstore.Web, ref([]byte("<html>home</html>")))
			} else {
				b := []byte(`{"type":"bundle"}`)
				bodies["site/static/stix.json"] = b
				entries["site/static/stix.json"] = feedstore.Entry{Ref: ref(b), Kind: "public-stix", MediaType: "application/json"}
				f.snapshot(t, feedstore.Feed, 2, entries, bodies)
				key = object(feedstore.Feed, ref(b))
			}
			base := request(h, "GET", route)
			if base.Code != 200 {
				t.Fatal(base.Code)
			}
			f.put(key, []byte("broken"))
			w := request(h, "GET", route, "If-None-Match", base.Header().Get("ETag"), "Range", "bytes=0-4")
			if w.Code != 503 || w.Header().Get("ETag") != "" || w.Header().Get("Content-Range") != "" {
				t.Fatal(w.Code, w.Header())
			}
		})
	}
}

func TestUnversionedSTIXReleaseIndexRemainsMutable(t *testing.T) {
	f, h, _, entries, bodies := setup(t)
	p := "site/static/stix/releases/index.json"
	b := []byte(`{"releases":[]}`)
	bodies[p] = b
	entries[p] = feedstore.Entry{Ref: ref(b), Kind: "public-stix", MediaType: "application/json"}
	f.snapshot(t, feedstore.Feed, 2, entries, bodies)
	w := request(h, "GET", "/stix/releases/index.json")
	if w.Code != 200 || w.Body.String() != string(b) || strings.Contains(w.Header().Get("Cache-Control"), "immutable") {
		t.Fatal(w.Code, w.Header(), w.Body.String())
	}
}

func TestWebFileTrailingSlashRedirectsFromCatalog(t *testing.T) {
	f, h, head, _, _ := setup(t)
	webFixture(t, f, head, 1)
	w := request(h, "GET", "/site.css/?theme=dark")
	if w.Code != 301 || w.Header().Get("Location") != "/site.css?theme=dark" {
		t.Fatal(w.Code, w.Header())
	}
}

func TestErrorsOmitBodiesAndRepresentationHeaders(t *testing.T) {
	f, h, head, _, _ := setup(t)
	for _, target := range []string{"/bad//path", "/api/unknown"} {
		w := request(h, "GET", target)
		if w.Code < 400 || w.Body.Len() != 0 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	p := snapshotURL(head, "output/briefs/2026-01.json")
	w := request(h, "GET", p, "Range", "bytes=999999-")
	if w.Code != 416 || w.Body.Len() != 0 || w.Header().Get("Content-Encoding") != "" || w.Header().Get("ETag") != "" {
		t.Fatal(w.Code, w.Header(), w.Body.String())
	}
	f.put("public-catalog/feed/head/current.json", []byte("invalid"))
	w = request(h, "GET", "/api/v1/releases/latest")
	if w.Code != 503 || w.Body.Len() != 0 || w.Header().Get("Content-Encoding") != "" || w.Header().Get("ETag") != "" {
		t.Fatal(w.Code, w.Header(), w.Body.String())
	}
}

func TestLegacyManifestHTTPDownloadsCanonicalOptionalAssets(t *testing.T) {
	f, h, _, entries, bodies := setup(t)
	// The audited historical spelling is kept verbatim in the manifest response.
	raw := []byte(` {"version":"e78-compatible","ids":["preserved"],"segments":[{"path":"briefs/2026-01.json","checksum":"8021fdaef9750925b327292d1f82c7441672c82628caebfc845625b20adc423f","brief_count":11}],"cve_meta":{"path":"output/cve-metadata.json","checksum":"8021fdaef9750925b327292d1f82c7441672c82628caebfc845625b20adc423f"},"changelog":{"path":"output/changelog.json"}} `)
	bodies[feedrelease.ManifestPath] = raw
	e := entries[feedrelease.ManifestPath]
	e.Ref = ref(raw)
	entries[feedrelease.ManifestPath] = e
	bodies["output/cve-metadata.json"] = envelope("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==")
	entries["output/cve-metadata.json"] = feedstore.Entry{Ref: ref(bodies["output/cve-metadata.json"]), Kind: "encrypted-envelope", MediaType: "application/json"}
	head := f.snapshot(t, feedstore.Feed, 2, entries, bodies)
	f.mu.Lock()
	f.reads = nil
	f.mu.Unlock()
	w := request(h, "GET", "/api/v1/releases/latest")
	if w.Code != 200 {
		t.Fatalf("legacy release: %d", w.Code)
	}
	var latest struct {
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &latest); err != nil {
		t.Fatal(err)
	}
	if len(latest.Assets) != 4 {
		t.Fatal(w.Body.String())
	}
	f.mu.Lock()
	for _, key := range f.reads {
		for p, e := range entries {
			if p != feedrelease.ManifestPath && key == object(feedstore.Feed, e.Ref) {
				t.Errorf("latest fetched asset body %s", p)
			}
		}
	}
	f.mu.Unlock()
	canonical := map[string]string{"manifest.json": "output/manifest.json", "2026-01.json": "output/briefs/2026-01.json", "cve-metadata.json": "output/cve-metadata.json", "changelog.json": "output/changelog.json"}
	for _, a := range latest.Assets {
		p, ok := canonical[a.Name]
		if !ok {
			t.Fatalf("unexpected asset %s", a.Name)
		}
		want := "https://feed.example" + snapshotURL(head, p)
		if a.URL != want {
			t.Fatalf("URL %q != %q", a.URL, want)
		}
		u, err := url.Parse(a.URL)
		if err != nil {
			t.Fatal(err)
		}
		download := request(h, "GET", u.RequestURI())
		if download.Code != 200 || !bytes.Equal(download.Body.Bytes(), bodies[p]) {
			t.Fatalf("%s: %d %q", p, download.Code, download.Body.String())
		}
	}
	// Canonical historical routes do not need a readable mutable head and never
	// publish aliases for the old manifest's output/ spelling a second time.
	f.put("public-catalog/feed/head/current.json", []byte("invalid"))
	for _, p := range []string{"output/cve-metadata.json", "output/changelog.json"} {
		w = request(h, "GET", snapshotURL(head, p))
		if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), bodies[p]) {
			t.Fatal(p, w.Code)
		}
	}
	if w = request(h, "GET", snapshotURL(head, "output/output/changelog.json")); w.Code != 404 {
		t.Fatal("legacy alias exposed", w.Code)
	}
}

func TestLegacyManifestHTTPRejectsNestedOptionalFallback(t *testing.T) {
	f, h, _, entries, bodies := setup(t)
	raw := bytes.Replace(bodies[feedrelease.ManifestPath], []byte(`"path":"changelog.json"`), []byte(`"path":"output/changelog.json"`), 1)
	bodies[feedrelease.ManifestPath] = raw
	e := entries[feedrelease.ManifestPath]
	e.Ref = ref(raw)
	entries[feedrelease.ManifestPath] = e
	entries["output/output/changelog.json"] = entries["output/changelog.json"]
	bodies["output/output/changelog.json"] = bodies["output/changelog.json"]
	delete(entries, "output/changelog.json")
	delete(bodies, "output/changelog.json")
	f.snapshot(t, feedstore.Feed, 2, entries, bodies)
	w := request(h, "GET", "/api/v1/releases/latest")
	if w.Code != 503 || w.Body.Len() != 0 || w.Header().Get("ETag") != "" {
		t.Fatal(w.Code, w.Header(), w.Body.String())
	}
}

func TestCaseVariantManifestHTTPFailsClosedForConsumer(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(fmt.Sprint("after=", after), func(t *testing.T) {
			f, h, _, entries, bodies := setup(t)
			canonical := strings.TrimSpace(string(bodies[feedrelease.ManifestPath]))
			unknown := `"Segments":[{"path":"other.json","checksum":"8021fdaef9750925b327292d1f82c7441672c82628caebfc845625b20adc423f","brief_count":1}],"CHANGELOG":null`
			raw := "{" + unknown + "," + strings.TrimPrefix(canonical, "{")
			if after {
				raw = strings.TrimSuffix(canonical, "}") + "," + unknown + "}"
			}
			bodies[feedrelease.ManifestPath] = []byte(raw)
			e := entries[feedrelease.ManifestPath]
			e.Ref = ref([]byte(raw))
			entries[feedrelease.ManifestPath] = e
			bodies["output/other.json"] = bodies["output/briefs/2026-01.json"]
			entries["output/other.json"] = entries["output/briefs/2026-01.json"]
			head := f.snapshot(t, feedstore.Feed, 2, entries, bodies)
			w := request(h, "GET", "/api/v1/releases/latest")
			if w.Code != 503 || w.Body.Len() != 0 || w.Header().Get("ETag") != "" {
				t.Fatal(w.Code, w.Header(), w.Body.String())
			}
			for _, p := range []string{feedrelease.ManifestPath, "output/briefs/2026-01.json", "output/changelog.json", "output/other.json"} {
				w = request(h, "GET", snapshotURL(head, p))
				if w.Code != 503 || w.Body.Len() != 0 || w.Header().Get("ETag") != "" {
					t.Fatal(p, w.Code, w.Header())
				}
			}
		})
	}
}

func TestBareSTIXPreservesDirectoryRedirectWithoutWebSnapshot(t *testing.T) {
	f, h, _, entries, bodies := setup(t)
	body := []byte(`{"schema":"stix-release-index-v1"}`)
	logical := "site/static/stix/index.json"
	entries[logical] = feedstore.Entry{Ref: ref(body), Kind: "public-stix", MediaType: "application/json"}
	bodies[logical] = body
	f.snapshot(t, feedstore.Feed, 2, entries, bodies)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		response := request(h, method, "/stix?version=abc&escaped=%252f")
		if response.Code != http.StatusMovedPermanently || response.Header().Get("Location") != "/stix/?version=abc&escaped=%252f" {
			t.Fatalf("%s: %d %v", method, response.Code, response.Header())
		}
		if response.Header().Get("Cache-Control") != mutableCache {
			t.Fatal(response.Header())
		}
		if method == http.MethodHead && response.Body.Len() != 0 {
			t.Fatal("HEAD redirect returned body")
		}
	}
}
