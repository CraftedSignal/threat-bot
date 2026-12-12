package publisher

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestSegmentManifestPreservesUnknownJSONValues(t *testing.T) {
	raw := []byte(`{"version":"1","future":{"count":9007199254740993},"segments":[{"path":"briefs/2026-12.json","checksum":"old","brief_count":1,"future_number":18446744073709551615}]}`)
	var m SegmentManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m.Version = "2"
	m.Segments[0].Checksum = "new"
	got, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{`"count":9007199254740993`, `"future_number":18446744073709551615`} {
		if !bytes.Contains(got, []byte(value)) {
			t.Fatalf("unknown JSON lost/rounded: %s", got)
		}
	}
}
