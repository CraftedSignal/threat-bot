package feedrenderer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func termPage(logical, base string) DiscoveryPage {
	return DiscoveryPage{Path: logical, Kind: "term", Term: strings.TrimPrefix(logical, "/cpes/"), Plural: "cpes", Count: 1,
		MembersSHA256: strings.Repeat("a", 64), Outputs: []DiscoveryOutput{{Name: "html", URL: base}, {Name: "rss", URL: base + "feed.xml"}, {Name: "jsonfeed", URL: base + "feed.json"}}}
}

func TestPlanRoutesPreservesSemanticIdentityAndAllFormats(t *testing.T) {
	bad := termPage(`/cpes/cpe:2.3:a:v:p\(x\):*:[?]:{a,b}:*:*:*:*:*`, `/cpes/cpe2.3avp%5Cx%5C/`)
	good := termPage(`/cpes/cpe:2.3:a:v:p(x):*:[?]:{a,b}:*:*:*:*:*`, `/cpes/cpe2.3avpx/`)
	plan, err := PlanRoutes([]DiscoveryPage{bad, good}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte("taxonomy-url-v1\x00" + bad.Path))
	want := "/cpes/term-" + hex.EncodeToString(h[:]) + "/"
	if len(plan.Mappings) != 1 || plan.Mappings[0].Path != bad.Path || plan.Mappings[0].URL != want {
		t.Fatalf("mapping: %+v", plan.Mappings)
	}
	config, err := plan.Config()
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Permalinks []struct {
			Pattern string
			Target  struct{ Kind, Path string }
		}
	}
	if err := json.Unmarshal(config, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Permalinks) != 1 || got.Permalinks[0].Pattern != want || got.Permalinks[0].Target.Kind != "term" || got.Permalinks[0].Target.Path != quoteGlob(bad.Path) {
		t.Fatalf("config: %s", config)
	}
	after := bad
	after.Outputs = []DiscoveryOutput{{Name: "html", URL: want}, {Name: "rss", URL: want + "feed.xml"}, {Name: "jsonfeed", URL: want + "feed.json"}}
	if err := plan.Verify([]DiscoveryPage{good, after}); err != nil {
		t.Fatal(err)
	}
	after.Term = "stripped semantic term"
	if plan.Verify([]DiscoveryPage{after, good}) == nil {
		t.Fatal("semantic mutation accepted")
	}
	for _, change := range []func(*DiscoveryPage){
		func(p *DiscoveryPage) { p.Count++ },
		func(p *DiscoveryPage) { p.MembersSHA256 = strings.Repeat("b", 64) },
		func(p *DiscoveryPage) { p.Outputs = p.Outputs[:2] },
		func(p *DiscoveryPage) { p.Outputs[0].URL = "/different/" },
	} {
		p := bad
		p.Outputs = append([]DiscoveryOutput(nil), bad.Outputs...)
		change(&p)
		if plan.Verify([]DiscoveryPage{p, good}) == nil {
			t.Fatal("structural drift accepted")
		}
	}
	if plan.Verify([]DiscoveryPage{good}) == nil {
		t.Fatal("missing page accepted")
	}
}

func TestPlanRoutesRejectsCollisionsAndUnexpectedUnsafePaths(t *testing.T) {
	bad := termPage(`/cpes/p\x`, `/cpes/p%5Cx/`)
	h := sha256.Sum256([]byte("taxonomy-url-v1\x00" + bad.Path))
	base := "/cpes/term-" + hex.EncodeToString(h[:]) + "/"
	if _, err := PlanRoutes([]DiscoveryPage{bad, termPage("/cpes/target", base)}, nil); err == nil {
		t.Fatal("native target collision accepted")
	}
	if _, err := PlanRoutes([]DiscoveryPage{bad}, []string{strings.TrimPrefix(base, "/") + "index.html"}); err == nil {
		t.Fatal("static target collision accepted")
	}
	if _, err := PlanRoutes([]DiscoveryPage{bad}, []string{strings.Trim(base, "/")}); err == nil {
		t.Fatal("static ancestor-file collision accepted")
	}
	bad.Kind = "page"
	if _, err := PlanRoutes([]DiscoveryPage{bad}, nil); err == nil {
		t.Fatal("unsafe non-term accepted")
	}
	bad.Kind = "term"
	bad.Plural = "tags"
	if _, err := PlanRoutes([]DiscoveryPage{bad}, nil); err == nil {
		t.Fatal("unexpected taxonomy accepted")
	}
	bad = termPage("/cpes/a", "/api/v1/releases/latest/")
	if _, err := PlanRoutes([]DiscoveryPage{bad}, nil); err == nil {
		t.Fatal("reserved API route accepted")
	}
}

func TestNativeURLDecodesExactlyOnce(t *testing.T) {
	for _, tc := range []struct{ url, path string }{{"/products/m%C3%BCnchen-50%25/", "products/münchen-50%/index.html"}, {"/products/literal%252F/feed.json", "products/literal%2F/feed.json"}, {"/", "index.html"}} {
		got, err := outputPath(tc.url, false)
		if err != nil || got != tc.path {
			t.Fatalf("%q: %q, %v", tc.url, got, err)
		}
	}
	for _, u := range []string{"https://evil.example/", "//evil.example/", "/a?x=1", "/a#f", "/a/%2F/b/", "/a/%2e%2e/b/", "/a%00/", "/a%5Cb/", "/a//b/"} {
		if _, err := outputPath(u, false); err == nil {
			t.Errorf("unsafe URL accepted: %s", u)
		}
	}
}

func TestGlobQuotingIsExact(t *testing.T) {
	if got, want := quoteGlob(`/cpes/a\b*?[c]{x,y}`), `/cpes/a\\b\*\?\[c\]\{x,y\}`; got != want {
		t.Fatalf("%q != %q", got, want)
	}
}

func TestCollidingTermsKeepStableNativeOwnerAndMembership(t *testing.T) {
	a, b := termPage("/cpes/a:*", "/cpes/a/"), termPage("/cpes/a:*:*", "/cpes/a/")
	b.Count = 2
	b.MembersSHA256 = strings.Repeat("b", 64)
	plan, err := PlanRoutes([]DiscoveryPage{b, a}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Mappings) != 1 || plan.Mappings[0].Path != b.Path {
		t.Fatalf("wrong collision mapping: %+v", plan.Mappings)
	}
	if len(plan.State.Owners) != 1 || plan.State.Owners[0].Path != a.Path || plan.State.Owners[0].BasePath != "cpes/a/index.html" {
		t.Fatalf("wrong native owner: %+v", plan.State)
	}
	reversed, err := PlanRoutes([]DiscoveryPage{a, b}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(plan.State)
	want, _ := json.Marshal(reversed.State)
	if string(got) != string(want) {
		t.Fatalf("input order changes routing state: %s vs %s", got, want)
	}
	for _, p := range plan.expected {
		if p.Path == a.Path && p.Outputs[0].URL != "/cpes/a/" {
			t.Fatal("old valid URL lost its owner")
		}
		if p.Path == b.Path && (p.Count != 2 || p.MembersSHA256 != b.MembersSHA256) {
			t.Fatal("distinct term membership merged")
		}
	}
	c := termPage("/cpes/0", "/cpes/a/")
	newPlan, err := PlanRoutesWithState([]DiscoveryPage{c, b, a}, nil, plan.State)
	if err != nil {
		t.Fatal(err)
	}
	if len(newPlan.Mappings) != 2 || newPlan.State.Owners[0].Path != a.Path {
		t.Fatal("new lexical minimum stole existing native URL")
	}
	withdrawn, err := PlanRoutesWithState([]DiscoveryPage{c, b}, nil, newPlan.State)
	if err != nil {
		t.Fatal(err)
	}
	if len(withdrawn.Mappings) != 2 || withdrawn.State.Owners[0].Path != a.Path {
		t.Fatal("withdrawn owner was reassigned")
	}
	restored, err := PlanRoutesWithState([]DiscoveryPage{a, b}, nil, withdrawn.State)
	if err != nil {
		t.Fatal(err)
	}
	if len(restored.Mappings) != 1 || len(restored.State.Mappings) != 2 || restored.Mappings[0].URL != plan.Mappings[0].URL {
		t.Fatal("prior routes lost on withdrawal/reappearance")
	}
	corrupt := plan.State
	corrupt.Mappings = append([]RouteMapping(nil), plan.State.Mappings...)
	corrupt.Mappings[0].URL = "/arbitrary/"
	if _, err := PlanRoutesWithState([]DiscoveryPage{a, b}, nil, corrupt); err == nil {
		t.Fatal("noncanonical prior routing accepted")
	}
}

func TestNativeRepeatedSlashKeepsExistingPhysicalRoute(t *testing.T) {
	p := termPage("/products//api/datastorage/data", "/products//api/datastorage/data/")
	p.Plural = "products"
	p.Term = "/api/datastorage/data"
	plan, err := PlanRoutes([]DiscoveryPage{p}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Mappings) != 1 || plan.Mappings[0].URL != "/products/api/datastorage/data/" {
		t.Fatalf("working old filesystem route changed: %+v", plan.Mappings)
	}
	if len(plan.State.Mappings) != 0 {
		t.Fatal("native normalization incorrectly became a permanent hash relocation")
	}
	for _, bad := range []string{"/products/../outside/", "/products/a/./b/", "/products/a%2Fb/"} {
		p.Outputs[0].URL = bad
		if _, err := PlanRoutes([]DiscoveryPage{p}, nil); err == nil {
			t.Fatalf("unexpected unsafe path accepted: %s", bad)
		}
	}
}

func TestExistingAPIDocumentRoutesRemainAvailable(t *testing.T) {
	p := termPage("/api", "/api/")
	p.Kind = "section"
	p.Term = ""
	p.Plural = ""
	p.Count = 0
	p.MembersSHA256 = ""
	if _, err := PlanRoutes([]DiscoveryPage{p}, nil); err != nil {
		t.Fatal(err)
	}
	p.Outputs = []DiscoveryOutput{{Name: "html", URL: "/api/v1/unknown"}}
	if _, err := PlanRoutes([]DiscoveryPage{p}, nil); err == nil {
		t.Fatal("unknown API output accepted")
	}
}

func TestLegacyNativeRoutesPrecedeCollisionAllocationAndKeepTombstones(t *testing.T) {
	sharp, plain := termPage("/products/c#-driver", "/products/c-driver/"), termPage("/products/c-driver", "/products/c-driver/")
	sharp.Plural, plain.Plural = "products", "products"
	prior := RouteState{LegacyMappings: []RouteMapping{{Path: sharp.Path, URL: "/products/c%23-driver/"}}}
	plan, err := PlanRoutesWithState([]DiscoveryPage{sharp, plain}, nil, prior)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.State.Mappings) != 0 || len(plan.State.LegacyMappings) != 1 {
		t.Fatalf("legacy route stole the plain term or became a hash mapping: %+v", plan.State)
	}
	duplicateOwner := plan.State
	duplicateOwner.Owners = append(append([]RouteOwner{}, plan.State.Owners...), plan.State.Owners[0])
	if _, err := PlanRoutesWithState([]DiscoveryPage{sharp, plain}, nil, duplicateOwner); err == nil {
		t.Fatal("duplicate prior legacy owner accepted")
	}
	for _, p := range plan.expected {
		if p.Path == plain.Path && p.Outputs[0].URL != "/products/c-driver/" {
			t.Fatal("legacy term stole plain C bookmark")
		}
		if p.Path == sharp.Path && p.Outputs[0].URL != "/products/c%23-driver/" {
			t.Fatal("legacy C# bookmark was lost")
		}
	}
	intruder := termPage("/products/new", "/products/c%23-driver/")
	intruder.Plural = "products"
	withdrawn, err := PlanRoutesWithState([]DiscoveryPage{plain, intruder}, nil, plan.State)
	if err != nil {
		t.Fatal(err)
	}
	if len(withdrawn.State.LegacyMappings) != 1 || len(withdrawn.Mappings) != 1 || withdrawn.Mappings[0].Path != intruder.Path {
		t.Fatalf("withdrawn legacy URL was reassigned: %+v", withdrawn)
	}
	if _, err := PlanRoutesWithState([]DiscoveryPage{sharp, plain}, []string{"products/c#-driver/index.html"}, prior); err == nil {
		t.Fatal("legacy/static collision admitted")
	}
	physicalOwner := termPage("/products/literal-percent", "/products/c%2523-driver/")
	physicalOwner.Plural = "products"
	if _, err := PlanRoutesWithState([]DiscoveryPage{sharp, plain, physicalOwner}, nil, prior); err == nil {
		t.Fatal("legacy physical source steals another planned native output")
	}
	for _, raw := range []string{"/tags/c%23-driver/", "/products/c#-driver/", "/products/c%2fdriver/", "/products/a/../b/", "/api/legacy/"} {
		prior.LegacyMappings[0].URL = raw
		if _, err := PlanRoutesWithState([]DiscoveryPage{sharp, plain}, nil, prior); err == nil {
			t.Fatalf("unsafe/cross-taxonomy/noncanonical legacy URL accepted: %s", raw)
		}
	}
}
