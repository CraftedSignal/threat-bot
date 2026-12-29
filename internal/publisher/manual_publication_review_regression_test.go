package publisher

// Review regressions are real SQLite/native Git boundaries. The failure
// contract was recorded before these repairs; no provider/model is involved.
import (
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

func TestManualPublicationDistinctDraftIdentityOwner(t *testing.T) {
	for _, same := range []bool{true, false} {
		name := "distinct_identity"
		if same {
			name = "same_identity"
		}
		t.Run(name, func(t *testing.T) {
			f := newManualNative(t)
			original, e := f.db.GetDraft("selected")
			if e != nil {
				t.Fatal(e)
			}
			candidate := original.BriefYAML
			if !same {
				candidate = strings.ReplaceAll(candidate, "manual-selected", "manual-second")
			}
			if e = f.db.CreateDraft(&storage.Draft{ID: "second", Status: storage.StatusPending, Source: original.Source, SourceIDs: original.SourceIDs, BriefYAML: candidate, ValidationNotes: original.ValidationNotes, CreatedAt: time.Date(2026, 2, 1, 1, 0, 1, 0, time.UTC)}); e != nil {
				t.Fatal(e)
			}
			protected := f.protected()
			first := f.admit()
			raw := f.intent()
			if f.count("publish_outbox") != "0" {
				t.Fatal("not at intent-only boundary")
			}
			second, e := f.api.AdmitManualDraft("second", false)
			draft, x := f.db.GetDraft("second")
			if x != nil {
				t.Fatal(x)
			}
			if same {
				if e == nil || second != "" || draft.Status != storage.StatusPending || draft.ReviewedAt != nil || f.count("publication_intents") != "1" {
					t.Fatalf("duplicate public identity approved before owner settled: acceptance=%s status=%s error=%v", second, draft.Status, e)
				}
			} else if e != nil || second == "" || draft.Status != storage.StatusApproved || f.count("publication_intents") != "2" {
				t.Fatalf("unrelated identity starved: %v", e)
			}
			resumed, e := f.api.AdmitManualDraft("selected", false)
			if e != nil || resumed != first || f.intent() != raw {
				t.Fatalf("exact acceptance idempotency lost: %v", e)
			}
			f.recoverOK()
			if f.repo.refUpdates != 1 || f.callbacks != 0 || protected != f.protected() {
				t.Fatal("source/paid changed or unexpected publication")
			}
			if same && f.count("publication_intents") != "0" {
				t.Fatal("selected obligation not acknowledged")
			}
		})
	}
}

func TestManualPublicationInspectionPersistedClasses(t *testing.T) {
	for _, column := range []string{"intent_payload", "intent_id", "intent_claim", "intent_created", "outbox_payload", "outbox_id", "outbox_kind", "outbox_seq"} {
		t.Run(column, func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			record, e := f.db.GetManualPublication("selected")
			if e != nil {
				t.Fatal(e)
			}
			if _, e = f.db.EnsureManualPublicationQueue(*record); e != nil {
				t.Fatal(e)
			}
			before, e := f.db.InspectManualPublications()
			if e != nil || len(before.Obligations) != 1 || before.Obligations[0].Error != "" {
				t.Fatalf("invalid positive fixture %v %+v", e, before)
			}
			query := map[string]string{
				"intent_payload": `UPDATE publication_intents SET brief_yaml=CAST(brief_yaml AS BLOB)`,
				"intent_id":      `UPDATE publication_intents SET draft_id=CAST(draft_id AS BLOB)`,
				"intent_claim":   `UPDATE publication_intents SET claim_key=CAST(claim_key AS BLOB)`,
				"intent_created": `UPDATE publication_intents SET created_at=CAST(created_at AS BLOB)`,
				"outbox_payload": `UPDATE publish_outbox SET brief_yaml=CAST(brief_yaml AS BLOB)`,
				"outbox_id":      `UPDATE publish_outbox SET brief_id=CAST(brief_id AS BLOB)`,
				"outbox_kind":    `UPDATE publish_outbox SET kind=CAST(kind AS BLOB)`,
				"outbox_seq":     `UPDATE publish_outbox SET seq=CAST(seq AS BLOB)`,
			}[column]
			f.exec(query)
			protected := f.protected()
			facts, e := f.db.InspectManualPublications()
			if e != nil {
				t.Fatal(e)
			}
			malformed := false
			for _, o := range facts.Obligations {
				malformed = malformed || o.Error != ""
			}
			if facts.ZeroManualState || !malformed || facts.TypedObjectRows != 1 {
				t.Fatalf("persisted %s escaped malformed classification: %+v", column, facts)
			}
			if protected != f.protected() {
				t.Fatal("read-only inspection changed protected state")
			}
		})
	}
}
