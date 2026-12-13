package publisher

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
	"strings"
	"testing"
)

func TestReviewRepairManifestPreservesSelectedExtension(t *testing.T) {
	p, _, _, _ := storagePublisherFixture(t)
	if err := p.withAtomicPublication("seed extension", func() error {
		if err := putFixtureSelection(p, nil); err != nil {
			return err
		}
		raw, _, err := p.fetchJSONFile(manifestPath)
		if err != nil {
			return err
		}
		raw = []byte(strings.Replace(string(raw), `"brief_count":0`, `"brief_count":0,"future_number":18446744073709551615`, 1))
		_, err = p.stageStorageFile(manifestPath, raw)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.RepairManifest(); err != nil {
		t.Fatal(err)
	}
	got, _, err := p.fetchJSONFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), `"future_number":18446744073709551615`) {
		t.Fatalf("selected segment extension lost: %s", got)
	}
}

func TestReviewRepairManifestRejectsMissingSelectedAsset(t *testing.T) {
	p, s, db, _ := storagePublisherFixture(t)
	envelope, err := EncryptSegment(&SegmentContent{}, "1", "2026-03-22T00:00:00Z", p.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	// This is a damaged manifest whose missing selected segment must remain a blocking repair error.
	rawEnvelope, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"version":"1","segments":[{"path":"briefs/2025.json","checksum":"` + ComputeChecksum(rawEnvelope) + `","brief_count":0},{"path":"briefs/2026-01.json","checksum":"` + strings.Repeat("a", 64) + `","brief_count":42}]}`)
	_, err = s.Commit(context.Background(), feedstore.Feed, nil, 0, feedstore.Operation{ID: "seed-missing-selected", PayloadSHA256: strings.Repeat("a", 64)}, nil, []feedstore.Change{{Path: "output/briefs/2025.json", Data: rawEnvelope, Kind: "encrypted-envelope", MediaType: "application/json"}, {Path: manifestPath, Data: manifest, Kind: "feed-metadata", MediaType: "application/json"}})
	if err != nil {
		t.Fatal(err)
	}
	before, _, err := s.ReadHead(context.Background(), feedstore.Feed)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Publish(outboxBriefYAML("missing-pending", "Retained pending advisory")); err != nil {
		t.Fatal(err)
	}
	err = p.RepairManifest()
	after, _, headErr := s.ReadHead(context.Background(), feedstore.Feed)
	if err == nil || headErr != nil || before.Root != after.Root {
		got, _, _ := p.fetchJSONFile(manifestPath)
		t.Fatalf("missing selected history silently removed; head_changed=%v manifest=%s repair=%v head=%v", before.Root != after.Root, got, err, headErr)
	}
	rows, err := db.ListPublishOutbox()
	if err != nil || len(rows) != 1 || len(p.pending) != 1 {
		t.Fatalf("repair retired pending work: rows=%d pending=%d err=%v", len(rows), len(p.pending), err)
	}
}

func TestRepairManifestSelectedPhysicalExtensionsAndUnreadable(t *testing.T) {
	for _, unreadable := range []bool{false, true} {
		t.Run(fmt.Sprint(unreadable), func(t *testing.T) {
			p, s, db, _ := storagePublisherFixture(t)
			ctx := context.Background()
			envelope, err := EncryptSegment(&SegmentContent{}, "1", "2026-03-22T00:00:00Z", p.publicKey)
			if err != nil {
				t.Fatal(err)
			}
			wire, _ := json.Marshal(envelope)
			if unreadable {
				wire = []byte(`not an encrypted envelope`)
			}
			name := "briefs/2026-01.part-000001.json"
			raw := []byte(`{"version":"1","segments":[{"path":"` + name + `","checksum":"` + strings.Repeat("a", 64) + `","brief_count":42,"future_number":18446744073709551615,"future_nested":{"values":[9007199254740993,{"unchanged":true}]}}]}`)
			if _, err = s.Commit(ctx, feedstore.Feed, nil, 0, feedstore.Operation{ID: "seed-physical-repair", PayloadSHA256: strings.Repeat("a", 64)}, nil, []feedstore.Change{{Path: "output/" + name, Data: wire, Kind: "encrypted-envelope", MediaType: "application/json"}, {Path: manifestPath, Data: raw, Kind: "feed-metadata", MediaType: "application/json"}}); err != nil {
				t.Fatal(err)
			}
			before, _, _ := s.ReadHead(ctx, feedstore.Feed)
			if err = p.Publish(outboxBriefYAML("repair-pending", "Retained pending advisory")); err != nil {
				t.Fatal(err)
			}
			err = p.RepairManifest()
			after, _, _ := s.ReadHead(ctx, feedstore.Feed)
			if unreadable {
				if err == nil || after.Root != before.Root {
					t.Fatalf("unreadable selected physical history changed head: %v", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				got, _, e := p.fetchJSONFile(manifestPath)
				if e != nil {
					t.Fatal(e)
				}
				for _, value := range []string{`"future_number":18446744073709551615`, `"future_nested":{"values":[9007199254740993,{"unchanged":true}]}`, `"brief_count":0`, `"path":"` + name + `"`, `"checksum":"` + ComputeChecksum(wire) + `"`} {
					if !bytes.Contains(got, []byte(value)) {
						t.Fatalf("repair lost/changed selected extension/identity %s: %s", value, got)
					}
				}
			}
			rows, e := db.ListPublishOutbox()
			if e != nil || len(rows) != 1 || len(p.pending) != 1 {
				t.Fatalf("repair retired pending work: rows=%d pending=%d err=%v", len(rows), len(p.pending), e)
			}
		})
	}
}
