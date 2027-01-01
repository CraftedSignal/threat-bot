package scraper

import (
	"reflect"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// A stored item must come back as it was: its evidence revision decides whether
// saved work still belongs to it. The text of a feed entry without a description
// starts with line breaks, and YAML block text loses the first one at each save.
func TestStoredItemKeepsItsEvidence(t *testing.T) {
	for name, content := range map[string]string{
		"feed entry without a description": "\n\n\n\n---\n\nText of the article.\nSecond line.\n",
		"feed entry without any text":      "\n\n",
		"one line break":                   "\nText.",
		"indented text after line breaks":  "\n\n  indented\nnot indented",
		"ordinary text":                    "Text.\n\nMore text.",
		"no text":                          "",
	} {
		t.Run(name, func(t *testing.T) {
			item := RawItem{
				SourceID: "feed:1", Source: "feed", Title: `A "quoted" title: with a colon`, URL: "https://source.example/1",
				Content: content, PublishedAt: time.Date(2026, 12, 17, 22, 0, 0, 0, time.UTC), Revision: "0123",
				Metadata: map[string]string{"cve": "CVE-2099-0001", "score": "9.8"}, NeedsFullArticle: true, Enriched: true,
				Discovery: &DiscoveryContext{Platform: "social", ParentURLs: []string{"https://source.example/parent"}, QuoteURLs: []string{"https://source.example/quote"}, ContextComplete: true},
				SigmaRule: &SigmaRule{
					ID: "rule", Description: "First line.\nSecond line.", Tags: []string{"attack.t1059"}, References: []string{"https://source.example/rule"}, FalsePositives: []string{"Unknown"},
					Detection: map[string]any{"selection": map[string]any{"Image|endswith": `\tool.exe`}, "condition": "selection"},
				},
			}
			stored := item
			for save := 1; save <= 3; save++ {
				raw, err := yaml.Marshal(map[string]any{"item": stored})
				if err != nil {
					t.Fatal(err)
				}
				var loaded struct{ Item RawItem }
				if err := yaml.Unmarshal(raw, &loaded); err != nil {
					t.Fatal(err)
				}
				if loaded.Item.Content != item.Content {
					t.Fatalf("save %d changed the text: got %q, want %q", save, loaded.Item.Content, item.Content)
				}
				if !reflect.DeepEqual(loaded.Item, item) {
					t.Fatalf("save %d changed the item:\n got %+v\nwant %+v", save, loaded.Item, item)
				}
				stored = loaded.Item
			}
		})
	}
}
