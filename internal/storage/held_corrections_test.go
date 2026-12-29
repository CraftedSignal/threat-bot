package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Incident boundaries, frozen before implementation: an unchanged held draft
// must admit at most one owner across concurrent SQLite handles; leases fence
// all writes and cannot become paid idempotency; expiry resumes one attempt;
// future backoff, manual/review/publication/source ownership and exact row CAS
// remain authoritative. Evidence budgets survive restarts, snapshots and builds.
func correctionStorageFixture(t *testing.T) (*DB, string, HeldCorrectionProposal) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "held.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	draft := &Draft{ID: "held", Status: StatusPending, Source: "nvd", SourceIDs: `["nvd:CVE-2026-160309"]`, BriefYAML: "id: held-brief\nslug: held-slug\ncves: [CVE-2026-160309]\n", ValidationNotes: `["editorial review: response required"]`, CreatedAt: time.Now().UTC().Add(-30 * 24 * time.Hour)}
	if err := db.CreateDraft(draft); err != nil {
		t.Fatal(err)
	}
	_, snapshot, err := db.PendingCorrectionDraft(draft.ID, "held-brief")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"version": 1, "before": draft.BriefYAML, "current": "CERT-FR includes CVE-2026-160309 and links corrective bulletin 2.32.2"})
	return db, path, HeldCorrectionProposal{DraftID: draft.ID, BriefID: "held-brief", SnapshotSHA256: snapshot, EvidenceSHA256: strings.Repeat("a", 64), SourceID: "nvd:CVE-2026-160309", Subjects: []string{"CVE-2026-160309"}, Payload: string(raw)}
}

func TestHeldCorrectionSQLiteLeaseFencesConcurrentWorkflow(t *testing.T) {
	db, path, proposal := correctionStorageFixture(t)
	now := time.Now().UTC()
	admitted, err := db.AdmitHeldCorrection(proposal, now)
	if err != nil || !admitted {
		t.Fatalf("admit: %v %v", admitted, err)
	}
	other, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	var wg sync.WaitGroup
	claims := make(chan *HeldCorrection, 2)
	errs := make(chan error, 2)
	for _, handle := range []*DB{db, other} {
		wg.Add(1)
		go func(d *DB) { defer wg.Done(); c, e := d.ClaimHeldCorrection(now, time.Minute); claims <- c; errs <- e }(handle)
	}
	wg.Wait()
	close(claims)
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	var first *HeldCorrection
	n := 0
	for c := range claims {
		if c != nil {
			n++
			first = c
		}
	}
	if n != 1 || first.Attempts != 1 {
		t.Fatalf("concurrent full workflows=%d owner=%+v", n, first)
	}
	cp := ProcessingCheckpoint{SourceID: proposal.SourceID, InputKey: "exact-input", Payload: "stage: grounding\n", RetryAt: now}
	if err := db.SaveHeldCorrectionCheckpoint(first, cp, now); err != nil {
		t.Fatal(err)
	}
	if c, err := other.ClaimHeldCorrection(now.Add(30*time.Second), time.Minute); err != nil || c != nil {
		t.Fatalf("unexpired owner stolen: %+v %v", c, err)
	}
	second, err := other.ClaimHeldCorrection(now.Add(2*time.Minute), time.Minute)
	if err != nil || second == nil {
		t.Fatalf("expired resume: %+v %v", second, err)
	}
	if second.Attempts != 1 || second.Checkpoint != cp.Payload || second.Epoch <= first.Epoch {
		t.Fatalf("restart bought work or lost checkpoint: %+v", second)
	}
	if err := db.SaveHeldCorrectionCheckpoint(first, cp, now.Add(2*time.Minute)); !errors.Is(err, ErrHeldCorrectionLease) {
		t.Fatalf("stale owner write=%v", err)
	}
	if err := db.RenewHeldCorrection(first, now.Add(2*time.Minute), time.Minute); !errors.Is(err, ErrHeldCorrectionLease) {
		t.Fatalf("expired heartbeat revived owner=%v", err)
	}
	if err := other.YieldHeldCorrection(second, "waiting", now.Add(time.Hour), "pending", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if c, err := db.ClaimHeldCorrection(now.Add(3*time.Minute), time.Minute); err != nil || c != nil {
		t.Fatalf("future retry consumed early: %+v %v", c, err)
	}
}

func TestHeldCorrectionSemanticBudgetAndActiveDraftFence(t *testing.T) {
	db, _, proposal := correctionStorageFixture(t)
	now := time.Now().UTC()
	if ok, err := db.AdmitHeldCorrection(proposal, now); err != nil || !ok {
		t.Fatalf("first admission %v %v", ok, err)
	}
	another := proposal
	another.EvidenceSHA256 = strings.Repeat("b", 64)
	if ok, err := db.AdmitHeldCorrection(another, now); err != nil || ok {
		t.Fatalf("second active draft owner %v %v", ok, err)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		c, err := db.ClaimHeldCorrection(now, time.Minute)
		if err != nil || c == nil || c.Attempts != attempt {
			t.Fatalf("attempt %d: %+v %v", attempt, c, err)
		}
		if err := db.FailHeldCorrection(c, "known negative", now, 0); err != nil {
			t.Fatal(err)
		}
	}
	if c, err := db.ClaimHeldCorrection(now.Add(time.Hour), time.Minute); err != nil || c != nil {
		t.Fatalf("third full attempt: %+v %v", c, err)
	}
	if ok, err := db.AdmitHeldCorrection(proposal, now.Add(time.Hour)); err != nil || ok {
		t.Fatalf("same evidence renewed budget: %v %v", ok, err)
	}
	if _, err := db.db.Exec(`UPDATE drafts SET validation_notes=validation_notes||'\nnew harmless provenance' WHERE id='held'`); err != nil {
		t.Fatal(err)
	}
	_, proposal.SnapshotSHA256, _ = db.PendingCorrectionDraft("held", "held-brief")
	if ok, err := db.AdmitHeldCorrection(proposal, now.Add(time.Hour)); err != nil || ok {
		t.Fatalf("snapshot/build renewed semantic budget: %v %v", ok, err)
	}
}

func TestHeldCorrectionAdmissionAndSettlementPreserveExternalOwners(t *testing.T) {
	for _, tc := range []struct{ name, sql string }{
		{"reviewed", `UPDATE drafts SET reviewed_at=CURRENT_TIMESTAMP WHERE id='held'`},
		{"updated", `UPDATE drafts SET update_count=1 WHERE id='held'`},
		{"published", `UPDATE drafts SET status='approved' WHERE id='held'`},
		{"manual", `INSERT INTO draft_editorial_corrections(draft_id,draft_status,brief_id,operator,reason,previous_yaml,revised_yaml,previous_update_count,revised_update_count,backup_path,corrected_at) VALUES('held','pending','held-brief','op','review','old','new',0,0,'/backup',CURRENT_TIMESTAMP)`},
		{"source-review", `INSERT INTO processing_checkpoints(source_id,input_key,payload,retry_at) VALUES('foreign:revision','input','rebuilddraftid: held'||char(10)||'reviewhold: true'||char(10),'')`},
		{"active-rebuild", `INSERT INTO processing_checkpoints(source_id,input_key,payload,retry_at) VALUES('foreign:revision','input','rebuilddraftid: held'||char(10)||'reviewhold: false'||char(10),'')`},
		{"intent", `INSERT INTO publication_intents(draft_id,brief_yaml,claim_key,complete_draft,created_at) VALUES('held','old','',1,'')`},
		{"outbox", `INSERT INTO publish_outbox(brief_id,kind,brief_yaml,seq,enqueued_at) VALUES('held-brief','brief','old',1,'')`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, _, p := correctionStorageFixture(t)
			if _, err := db.db.Exec(tc.sql); err != nil {
				t.Fatal(err)
			}
			if ok, err := db.AdmitHeldCorrection(p, time.Now()); ok || err == nil {
				t.Fatalf("external owner admitted: %v %v", ok, err)
			}
		})
	}
	t.Run("settlement CAS", func(t *testing.T) {
		db, _, p := correctionStorageFixture(t)
		now := time.Now()
		if ok, err := db.AdmitHeldCorrection(p, now); err != nil || !ok {
			t.Fatal(err)
		}
		c, err := db.ClaimHeldCorrection(now, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.db.Exec(`UPDATE drafts SET brief_yaml=brief_yaml||'# concurrent operator' WHERE id='held'`); err != nil {
			t.Fatal(err)
		}
		if err := db.CompleteHeldCorrection(c, "id: held-brief\ncontent: corrected\n", "cleared", true, now); err == nil {
			t.Fatal("stale held snapshot overwritten")
		}
		intents, _ := db.ListPublicationIntents()
		if len(intents) != 0 {
			t.Fatal("failed CAS queued publication")
		}
	})
}

func TestHeldCorrectionDispatchAmbiguityAndGroundingReservation(t *testing.T) {
	db, _, p := correctionStorageFixture(t)
	now := time.Now()
	if ok, err := db.AdmitHeldCorrection(p, now); err != nil || !ok {
		t.Fatal(err)
	}
	c, err := db.ClaimHeldCorrection(now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	count, reserved, err := db.ReserveHeldCorrectionGrounding(c, 2, now)
	if err != nil || !reserved || count != 1 {
		t.Fatalf("reserve %d %v %v", count, reserved, err)
	}
	token, err := db.HeldCorrectionGroundingToken(c, count, now)
	if err != nil || token == "" {
		t.Fatal("missing intent-owned reservation", err)
	}
	key := strings.Repeat("c", 64)
	recovery, err := db.BeginHeldCorrectionDispatch(c, key, now)
	if err != nil || recovery {
		t.Fatalf("new dispatch %v %v", recovery, err)
	}
	next, err := db.ClaimHeldCorrection(now.Add(2*time.Minute), time.Minute)
	if err != nil || next == nil {
		t.Fatal(err)
	}
	recovery, err = db.BeginHeldCorrectionDispatch(next, key, now.Add(2*time.Minute))
	if err != nil || !recovery {
		t.Fatalf("ambiguous restart allowed new inference: %v %v", recovery, err)
	}
	same, err := db.HeldCorrectionGroundingToken(next, count, now.Add(2*time.Minute))
	if err != nil || same != token || next.Attempts != 1 {
		t.Fatalf("paid reservation changed %q %v", same, err)
	}
	if _, err := db.BeginHeldCorrectionDispatch(next, strings.Repeat("d", 64), now.Add(2*time.Minute)); err == nil {
		t.Fatal("ambiguous online stage replaced")
	}
	cp := ProcessingCheckpoint{SourceID: p.SourceID, InputKey: "input", Payload: "stage: grounding\n"}
	if err := db.CompleteHeldCorrectionCall(next, key, `{"cached":"exact"}`, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveHeldCorrectionCheckpoint(next, cp, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if recovery, err := db.BeginHeldCorrectionDispatch(next, strings.Repeat("d", 64), now.Add(2*time.Minute)); err != nil || recovery {
		t.Fatalf("durably consumed cached response failed to advance %v %v", recovery, err)
	}
	var originals int
	for _, table := range []string{"seen_items", "processing_checkpoints", "grounding_attempts", "pipeline_quarantine", "source_reviews"} {
		if err := db.db.QueryRow(fmt.Sprintf("SELECT COUNT(*) FROM %s", table)).Scan(&originals); err != nil || originals != 0 {
			t.Fatalf("original source mutation %s=%d %v", table, originals, err)
		}
	}
}

// Native SQLite admission sequence, before priority wiring: a current
// qualifying target must lead the next normal cycle despite 40 older holds;
// sustained qualifying work must still yield one all-age fallback in four.
func TestHeldCorrectionAllAgePriorityAndFallback(t *testing.T) {
	db, _, _ := correctionStorageFixture(t)
	now := time.Now().UTC()
	for i := 0; i < 40; i++ {
		if err := db.CreateDraft(&Draft{ID: fmt.Sprintf("old:%03d", i), Status: StatusPending, Source: "nvd", SourceIDs: `["nvd:CVE-2099-1111"]`, BriefYAML: "id: old\n", ValidationNotes: `["editorial review: response required"]`, CreatedAt: now.Add(-60 * 24 * time.Hour).Add(time.Duration(i) * time.Second)}); err != nil {
			t.Fatal(err)
		}
	}
	for cycle := 1; cycle <= 4; cycle++ {
		drafts, err := db.HeldCorrectionDrafts(now, "held")
		if err != nil || len(drafts) == 0 {
			t.Fatal(err)
		}
		if cycle < 4 && drafts[0].ID != "held" {
			t.Fatalf("current qualifying target waits behind old holds: cycle%d head=%s", cycle, drafts[0].ID)
		}
		if cycle == 4 && drafts[0].ID != "old:000" {
			t.Fatalf("priority consumed fallback share: head=%s", drafts[0].ID)
		}
	}
}
