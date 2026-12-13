package publisher

import (
	"context"
	"errors"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
	"strings"
	"testing"
)

func TestStorageCandidateRejectsInvalidManifestBeforeCommit(t *testing.T) {
	for _, raw := range []string{`{"segments":[]}`, `{"version":"1","segments":[],"Segments":[]}`, `{"version":"1","segments":[{"path":"briefs/2026-12.json","checksum":"bad","brief_count":1}]}`} {
		t.Run(raw, func(t *testing.T) {
			p, s, db, _ := storagePublisherFixture(t)
			err := p.withAtomicPublication("invalid selection", func() error { _, e := p.stageStorageFile(manifestPath, []byte(raw)); return e })
			if err == nil {
				t.Fatal("invalid selected candidate committed")
			}
			if _, _, e := s.ReadHead(context.Background(), feedstore.Feed); !errors.Is(e, feedstore.ErrNotFound) {
				t.Fatalf("head advanced: %v", e)
			}
			if a, e := db.UnresolvedPublicationAttempt("feed"); e != nil || a != nil {
				t.Fatalf("invalid pre-CAS attempt retained: %+v %v", a, e)
			}
		})
	}
}

func TestStorageCandidateValidatesCompleteOverlayAndUntouchedSelection(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Publisher) error
	}{
		{"missing selected asset", func(p *Publisher) error { return p.deleteStorageFile("output/briefs/2025.json") }},
		{"wrong selected kind", func(p *Publisher) error {
			c := p.storageTx.staged["output/briefs/2025.json"]
			e := *c.Entry
			e.Kind = "public-input"
			c.Entry = &e
			p.storageTx.staged[c.Path] = c
			return nil
		}},
		{"oversized selected metadata", func(p *Publisher) error {
			c := p.storageTx.staged["output/briefs/2025.json"]
			e := *c.Entry
			e.Ref.Size = feedstore.MaxArtifact + 1
			c.Entry = &e
			p.storageTx.staged[c.Path] = c
			return nil
		}},
		{"wrong checksum", func(p *Publisher) error {
			m, sha, e := p.fetchManifest()
			if e != nil {
				return e
			}
			m.Segments[0].Checksum = strings.Repeat("b", 64)
			return p.putJSONFile(manifestPath, m, sha, "")
		}},
		{"duplicate basenames", func(p *Publisher) error {
			m, sha, e := p.fetchManifest()
			if e != nil {
				return e
			}
			m.Segments = append(m.Segments, m.Segments[0])
			return p.putJSONFile(manifestPath, m, sha, "")
		}},
		{"malformed encrypted asset", func(p *Publisher) error {
			_, e := p.stageStorageFile("output/briefs/2025.json", []byte(`{"version":"1","published_at":"invalid","checksum":"checksum","content":"not base64"}`))
			if e != nil {
				return e
			}
			m, sha, e := p.fetchManifest()
			if e != nil {
				return e
			}
			m.Segments[0].Checksum = p.storageTx.staged["output/briefs/2025.json"].Entry.Ref.SHA256
			return p.putJSONFile(manifestPath, m, sha, "")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, s, db, _ := storagePublisherFixture(t)
			err := p.withAtomicPublication("invalid overlay", func() error {
				if e := putFixtureSelection(p, nil); e != nil {
					return e
				}
				return tc.mutate(p)
			})
			if err == nil {
				t.Fatal("invalid candidate committed")
			}
			if _, _, e := s.ReadHead(context.Background(), feedstore.Feed); !errors.Is(e, feedstore.ErrNotFound) {
				t.Fatalf("head advanced %v", e)
			}
			if a, e := db.UnresolvedPublicationAttempt("feed"); e != nil || a != nil {
				t.Fatalf("invalid attempt not aborted %+v %v", a, e)
			}
		})
	}
	// The manifest itself need not be touched for the complete base to be checked.
	p, s, _, _ := storagePublisherFixture(t)
	if err := p.withAtomicPublication("seed", func() error { return putFixtureSelection(p, nil) }); err != nil {
		t.Fatal(err)
	}
	h, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
	if err := p.withAtomicPublication("unrelated change", func() error {
		return p.putJSONFile("site/static/stix/index.json", map[string]string{"schema": "test"}, "", "")
	}); err != nil {
		t.Fatal(err)
	}
	next, _, _ := s.ReadHead(context.Background(), feedstore.Feed)
	if h.Root == next.Root {
		t.Fatal("good complete candidate did not commit")
	}
}
