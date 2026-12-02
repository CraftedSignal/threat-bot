package publisher

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/sigma"
	"gopkg.in/yaml.v3"
)

func TestOrdinarySegmentPublicationPreservesExistingRuleNumbers(t *testing.T) {
	repo, p := newFakeFeedRepo(t)
	now := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	key := SegmentKey(now)
	original := BundleBrief{
		ID: "brief-existing", EventID: "event-existing", Slug: key + "-existing",
		Title: "Existing", PublishedAt: now.Format(time.RFC3339),
		Rules: []BundleRule{{Title: "Rule", Detection: map[string]any{
			"selection": map[string]any{"threshold|gt": json.Number("9007199254740993"), "ordinary": json.Number("7"), "fraction": json.Number("0.125")},
			"condition": "selection",
		}, Tests: &BundleTestSuite{Positive: []BundleTestCase{{Name: "positive", Data: []map[string]interface{}{{"threshold": json.Number("9007199254740995")}}}}}}},
	}
	repo.putSegment(t, key, original)
	repo.putJSON(t, manifestPath, &SegmentManifest{Version: "v1", Segments: []SegmentEntry{{Path: segmentPath(key), BriefCount: 1}}})
	repo.putJSON(t, changelogPath, NewChangelog())
	p.pending = []BundleBrief{{ID: "brief-new", EventID: "event-new", Slug: key + "-new", Title: "New", PublishedAt: now.Format(time.RFC3339)}}
	if err := p.FlushSegmented(); err != nil {
		t.Fatalf("ordinary publication: %v", err)
	}

	var envelope BundleManifest
	if err := json.Unmarshal(repo.files["output/"+segmentPath(key)], &envelope); err != nil {
		t.Fatal(err)
	}
	sealed, err := base64.StdEncoding.DecodeString(envelope.Content)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := openSealed(sealed, testPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var data SegmentContent
	dec := json.NewDecoder(bytes.NewReader(plaintext))
	dec.UseNumber()
	if err := dec.Decode(&data); err != nil {
		t.Fatal(err)
	}
	for _, brief := range data.Briefs {
		if brief.ID != original.ID {
			continue
		}
		selection := brief.Rules[0].Detection["selection"].(map[string]any)
		if got := selection["threshold|gt"]; got != json.Number("9007199254740993") {
			t.Errorf("detection threshold = %v, want exact integer", got)
		}
		if got := brief.Rules[0].Tests.Positive[0].Data[0]["threshold"]; got != json.Number("9007199254740995") {
			t.Errorf("test threshold = %v, want exact integer", got)
		}
		if got := selection["ordinary"]; got != json.Number("7") {
			t.Errorf("ordinary number = %v", got)
		}
		if got := selection["fraction"]; got != json.Number("0.125") {
			t.Errorf("fraction = %v", got)
		}
		return
	}
	t.Fatal("unrelated existing brief was lost")
}

func TestSegmentNumberYAMLAndRevisionCompatibility(t *testing.T) {
	now := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	brief := BundleBrief{ID: "id", EventID: "event", Slug: "slug", Title: "title", PublishedAt: now.Format(time.RFC3339), Rules: []BundleRule{{Title: "rule", Detection: map[string]any{"selection": map[string]any{"large|gt": json.Number("9007199254740993"), "normal": float64(7)}, "condition": "selection"}}}}
	enc, err := EncryptSegment(&SegmentContent{Briefs: []BundleBrief{brief}}, "v1", now.Format(time.RFC3339), testPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecryptSegment(enc, testPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	selection := decoded.Briefs[0].Rules[0].Detection["selection"].(map[string]any)
	if _, ok := selection["normal"].(float64); !ok {
		t.Fatalf("normal number changed type: %T", selection["normal"])
	}
	raw, err := yaml.Marshal(decoded.Briefs[0].Rules[0].Detection)
	if err != nil {
		t.Fatal(err)
	}
	var node yaml.Node
	if err := yaml.Unmarshal(raw, &node); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte("large|gt: 9007199254740993")) || bytes.Contains(raw, []byte(`"9007199254740993"`)) {
		t.Fatalf("number was not rendered as exact YAML numeric scalar: %s", raw)
	}
	if problems, _ := sigma.CheckDetection(decoded.Briefs[0].Rules[0].Detection); len(problems) > 0 {
		t.Fatalf("Sigma detection rejected: %v", problems)
	}
	merged, err := MergeBriefs(decoded.Briefs, []BundleBrief{brief}, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if merged[0].Revision != 1 || len(merged[0].RevisionHistory) != 0 {
		t.Fatalf("identical re-publication caused revision: %#v", merged[0].RevisionHistory)
	}
}

func TestSegmentRejectsNumbersThatCannotBePreservedAndTrailingJSON(t *testing.T) {
	for _, tc := range []struct{ name, num string }{{"integer over uint64", "18446744073709551616"}, {"precise fraction", "1.00000000000000001"}, {"underflow", "1e-400"}} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(`{"briefs":[{"id":"id","rules":[{"detection":{"selection":{"threshold":` + tc.num + `},"condition":"selection"}}]}]}`)
			enc, err := encryptRaw(raw, "v1", "2026-01-01T00:00:00Z", testPublicKey)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecryptSegment(enc, testPublicKey); err == nil {
				t.Fatal("expected unpreservable number to be rejected")
			}
		})
	}
	raw := []byte(`{"briefs":[]} {}`)
	enc, err := encryptRaw(raw, "v1", "2026-01-01T00:00:00Z", testPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptSegment(enc, testPublicKey); err == nil {
		t.Fatal("accepted trailing JSON")
	}
}

func TestSegmentRejectsLossOfUnknownFieldsAndDuplicateKeys(t *testing.T) {
	for _, tc := range []struct{ name, raw string }{
		{"unknown nested string", `{"briefs":[{"id":"id","future":{"evidence":"must retain"}}]}`},
		{"duplicate nested field", `{"briefs":[{"id":"id","summary":"first","summary":"second"}]}`},
		{"typed float precision", `{"briefs":[{"id":"id","cves":[{"id":"CVE-2026-1234","epss":0.1234567890123456789}]}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enc, err := encryptRaw([]byte(tc.raw), "v1", "2026-01-01T00:00:00Z", testPublicKey)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecryptSegment(enc, testPublicKey); err == nil {
				t.Fatal("expected lossy segment to be rejected")
			}
		})
	}
}

func TestSegmentLargeUnsignedNumberStaysNumericInYAML(t *testing.T) {
	now := time.Now().UTC()
	brief := BundleBrief{ID: "id", Rules: []BundleRule{{Detection: map[string]any{"selection": map[string]any{"large|gt": json.Number("18446744073709551615")}, "condition": "selection"}}}}
	enc, err := EncryptSegment(&SegmentContent{Briefs: []BundleBrief{brief}}, "v1", now.Format(time.RFC3339), testPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecryptSegment(enc, testPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	detection := decoded.Briefs[0].Rules[0].Detection
	raw, err := yaml.Marshal(detection)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte("large|gt: 18446744073709551615")) {
		t.Fatalf("unsigned number not preserved as numeric YAML: %s", raw)
	}
	var value struct {
		Selection map[string]any `yaml:"selection"`
	}
	if err := yaml.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	if v, ok := value.Selection["large|gt"].(uint64); !ok || v != ^uint64(0) {
		t.Fatalf("decoded YAML unsigned value=%v (%T)", value.Selection["large|gt"], value.Selection["large|gt"])
	}
	if problems, _ := sigma.CheckDetection(detection); len(problems) > 0 {
		t.Fatalf("Sigma detection rejected: %v", problems)
	}
}

func TestSegmentRejectsNullLossAndInjectedDefaults(t *testing.T) {
	for _, tc := range []struct{ name, raw string }{
		{"unknown null removed", `{"briefs":[{"id":"id","future":null}]}`},
		{"typed null converted", `{"briefs":[{"id":"id","summary":null}]}`},
		{"absent defaults added", `{"briefs":[{"id":"id"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enc, err := encryptRaw([]byte(tc.raw), "v1", "2026-01-01T00:00:00Z", testPublicKey)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecryptSegment(enc, testPublicKey); err == nil {
				t.Fatal("expected segment with lossy null or injected defaults to be rejected")
			}
		})
	}
}

func TestSegmentJSONRejectsInvalidUnicodeWithoutRejectingValidPairs(t *testing.T) {
	for _, tc := range []struct {
		name  string
		raw   []byte
		valid bool
	}{
		{"invalid UTF8", append([]byte(`{"briefs":[],"value":"`), append([]byte{0xff}, []byte(`"}`)...)...), false},
		{"lone high surrogate", []byte(`{"briefs":[],"value":"\ud800"}`), false},
		{"lone low surrogate", []byte(`{"briefs":[],"value":"\udc00"}`), false},
		{"invalid pair", []byte(`{"briefs":[],"value":"\ud800\u0041"}`), false},
		{"valid pair", []byte(`{"briefs":[],"value":"\ud83d\ude00"}`), true},
		{"escaped backslash", []byte(`{"briefs":[],"value":"\\ud800"}`), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateSegmentJSON(tc.raw)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v, error=%v", tc.valid, err)
			}
		})
	}
}

func TestSegmentContentComparisonDistinguishesNullAndMissing(t *testing.T) {
	for _, tc := range []struct {
		name          string
		before, after any
		want          bool
	}{
		{"null retained", map[string]any{"field": nil}, map[string]any{"field": nil}, true},
		{"null removed", map[string]any{"field": nil}, map[string]any{}, false},
		{"null changed to false", map[string]any{"field": nil}, map[string]any{"field": false}, false},
		{"default added", map[string]any{}, map[string]any{"field": false}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, err := json.Marshal(tc.before)
			if err != nil {
				t.Fatal(err)
			}
			after, err := json.Marshal(tc.after)
			if err != nil {
				t.Fatal(err)
			}
			if got := segmentRawContentPreserved(before, after); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSegmentRejectsLossInOtherwiseValidSegment(t *testing.T) {
	base, err := json.Marshal(SegmentContent{Briefs: []BundleBrief{{ID: "id", Summary: "safe", CVEs: []BundleCVE{{ID: "CVE-2026-1234", EPSS: 0.125}}}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"unknown nested", bytes.Replace(base, []byte(`"id":"id"`), []byte(`"id":"id","future":{"evidence":"must retain"}`), 1)},
		{"duplicate field", bytes.Replace(base, []byte(`"summary":"safe"`), []byte(`"summary":"first","summary":"safe"`), 1)},
		{"typed float precision", bytes.Replace(base, []byte(`"epss":0.125`), []byte(`"epss":0.1234567890123456789`), 1)},
		{"unknown null", bytes.Replace(base, []byte(`"id":"id"`), []byte(`"id":"id","future":null`), 1)},
		{"typed null", bytes.Replace(base, []byte(`"summary":"safe"`), []byte(`"summary":null`), 1)},
		{"absent default", bytes.Replace(base, []byte(`,"summary":"safe"`), nil, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if bytes.Equal(tc.raw, base) {
				t.Fatal("fixture did not change")
			}
			enc, err := encryptRaw(tc.raw, "v1", "2026-01-01T00:00:00Z", testPublicKey)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecryptSegment(enc, testPublicKey); err == nil {
				t.Fatal("expected loss to be rejected")
			}
		})
	}
}

func TestSegmentRawContentComparisonHandlesJSONSemantics(t *testing.T) {
	for _, tc := range []struct {
		name, before, after string
		want                bool
	}{
		{"reordered keys and equivalent numeric", `{"a":1e2,"b":[true,null,{"k":"é"}]}`, `{"b":[true,null,{"k":"\u00e9"}],"a":100.0}`, true},
		{"escaped slash in key", `{"a\/b":{"x":1}}`, `{"a/b":{"x":1}}`, true},
		{"different nested number", `{"a":[{"n":9007199254740993}]}`, `{"a":[{"n":9007199254740992}]}`, false},
		{"different nested string", `{"a":["x\\\"y"]}`, `{"a":["x\\\"z"]}`, false},
		{"missing key", `{"a":null}`, `{}`, false},
		{"extra key", `{}`, `{"a":null}`, false},
		{"array order", `[1,2]`, `[2,1]`, false},
		{"array length", `[1]`, `[1,2]`, false},
		{"invalid second document", `{"a":1}`, `{"a":1} {}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := segmentRawContentPreserved([]byte(tc.before), []byte(tc.after)); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

func TestSegmentJSONRejectsExcessiveDepth(t *testing.T) {
	for _, tc := range []struct {
		depth int
		valid bool
	}{{64, true}, {65, false}} {
		raw := []byte(strings.Repeat("[", tc.depth) + "0" + strings.Repeat("]", tc.depth))
		err := validateSegmentJSON(raw)
		if (err == nil) != tc.valid {
			t.Fatalf("depth %d: error=%v", tc.depth, err)
		}
	}
}
