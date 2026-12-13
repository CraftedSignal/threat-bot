package feedrenderer

import (
	"encoding/json"
	"strings"
	"testing"
)

func discoveryData(pages ...DiscoveryPage) string {
	var out strings.Builder
	for _, p := range pages {
		b, _ := json.Marshal(p)
		out.Write(b)
		out.WriteByte('\n')
	}
	b, _ := json.Marshal(DiscoveryPage{Kind: "complete", Count: len(pages), Outputs: []DiscoveryOutput{}})
	out.Write(b)
	out.WriteByte('\n')
	return out.String()
}

func TestReadDiscoveryStrictAndComplete(t *testing.T) {
	p := termPage("/cpes/ok", "/cpes/ok/")
	b, _ := json.Marshal(p)
	if pages, err := ReadDiscovery(strings.NewReader(discoveryData(p))); err != nil || len(pages) != 1 {
		t.Fatalf("decode: %v", err)
	}
	for _, input := range []string{"", "\n", string(b), discoveryData(p, p), string(b) + " {}", strings.Replace(discoveryData(p), `"path":`, `"extra":1,"path":`, 1), strings.Replace(discoveryData(p), `"path":`, `"path":"/other","path":`, 1), string(b[:len(b)-1]), strings.Repeat(" ", 65537), discoveryData(p) + discoveryData(p)} {
		if _, err := ReadDiscovery(strings.NewReader(input)); err == nil {
			t.Errorf("invalid discovery accepted: %.90q", input)
		}
	}
	p.Outputs = append(p.Outputs, p.Outputs[0])
	b, _ = json.Marshal(p)
	if _, err := ReadDiscovery(strings.NewReader(string(b))); err == nil {
		t.Fatal("duplicate output accepted")
	}
	p = termPage("/cpes/ok", "/cpes/ok/")
	p.MembersSHA256 = ""
	b, _ = json.Marshal(p)
	if _, err := ReadDiscovery(strings.NewReader(string(b))); err == nil {
		t.Fatal("missing membership proof accepted")
	}
}
