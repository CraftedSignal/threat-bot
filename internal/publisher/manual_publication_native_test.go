package publisher

// The failure matrix and these native boundaries were written before product
// implementation. They drive the real SQLite store and Git transport, never a
// replacement storage implementation or a model client.
import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

type manualNativeAPI interface {
	AdmitManualDraft(string, bool) (string, error)
	RecoverManualDraft(string) error
}
type manualNativeFixture struct {
	t         *testing.T
	db        *storage.DB
	sql       *sql.DB
	repo      *fakeFeedRepo
	p         *Publisher
	api       manualNativeAPI
	messages  map[string]string
	callbacks int
	hookMu    sync.RWMutex
	hook      func(http.ResponseWriter, *http.Request) bool
}

func (f *manualNativeFixture) setHook(hook func(http.ResponseWriter, *http.Request) bool) {
	f.hookMu.Lock()
	f.hook = hook
	f.hookMu.Unlock()
}

func newManualNative(t *testing.T) *manualNativeFixture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "native.db")
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	native, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = native.Close() })
	repo, p := newFakeFeedRepo(t)
	f := &manualNativeFixture{t: t, db: db, sql: native, repo: repo, p: p, messages: map[string]string{}}
	WithPublicationJournal(db)(p)
	p.UseSegmented = true
	WithDraftPublished(func(DraftPublication) error { f.callbacks++; return nil })(p)
	raw := outboxBriefYAML("manual-selected", "Selected reviewed candidate")
	if err = db.CreateDraft(&storage.Draft{ID: "selected", Status: storage.StatusPending, Source: "native", SourceIDs: `["s1","s2","s3"]`, BriefYAML: raw, ValidationNotes: `["retained review notes"]`, CreatedAt: time.Date(2026, 2, 1, 1, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	// Deliberately opaque/UNKNOWN source ownership: the manual path may hash
	// these bytes but must neither parse them as paid authority nor complete them.
	for _, id := range []string{"s1", "s2", "s3"} {
		if _, err = native.Exec(`INSERT INTO processing_checkpoints VALUES(?,?,?,?)`, id, "native-key", `{"rebuilddraftid":"selected","reviewhold":true,"owner":"UNKNOWN"}`, "2026-02-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = native.Exec(`INSERT INTO held_corrections(id,draft_id,brief_id,snapshot_sha256,evidence_sha256,source_id,subjects,payload,state,attempts,completed_calls,created_ms,updated_ms) VALUES('fixture-held','selected','manual-selected',?,?,'s1','[]','{}','exhausted',2,'{"assembly":"complete-call-1","grounding":"complete-call-2"}',1,1)`, strings.Repeat("a", 64), strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 2; i++ {
		if _, err = native.Exec(`INSERT INTO llm_cache VALUES(?,?,'2026-02-01T00:00:00Z')`, fmt.Sprintf("fixture-complete-%d", i), fmt.Sprintf(`{"completed_call":%d,"association":"UNKNOWN"}`, i)); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hookMu.RLock()
		hook := f.hook
		f.hookMu.RUnlock()
		if hook != nil && hook(w, r) {
			return
		}
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/git/ref/heads/main") {
			repo.mu.Lock()
			head := repo.head
			_, known := repo.commits[head]
			if known {
				repo.requests = append(repo.requests, "GET git/ref/heads/main")
			}
			repo.mu.Unlock()
			if known {
				_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": head}})
				return
			}
		}
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/git/commits/") {
			id := strings.Split(r.URL.Path, "/git/commits/")[1]
			repo.mu.Lock()
			tree, ok := repo.commits[id]
			parent := repo.commitParents[id]
			msg := f.messages[id]
			repo.requests = append(repo.requests, "GET git/commits/"+id)
			repo.mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			parents := []map[string]string{}
			if parent != "" {
				parents = append(parents, map[string]string{"sha": parent})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": id, "tree": map[string]string{"sha": tree}, "parents": parents, "message": msg})
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/commits") {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			var value struct {
				Message string `json:"message"`
			}
			_ = json.Unmarshal(body, &value)
			rec := httptest.NewRecorder()
			repo.serve(rec, r)
			var result struct {
				SHA string `json:"sha"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &result)
			repo.mu.Lock()
			f.messages[result.SHA] = value.Message
			// GitHub Contents accepts any existing commit ref, including a
			// dangling sealed target which has not updated the branch.
			repo.snapshots[result.SHA] = cloneFakeFiles(repo.trees[repo.commits[result.SHA]])
			repo.mu.Unlock()
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
			return
		}
		repo.serve(w, r)
	}))
	t.Cleanup(srv.Close)
	p.apiURL = srv.URL
	p.client = &http.Client{Transport: &manualNativeHashTransport{base: http.DefaultTransport, aliases: map[string]string{}, reverse: map[string]string{}}}
	var ok bool
	f.api, ok = any(p).(manualNativeAPI)
	if !ok {
		t.Fatal("RED: actual native Publisher lacks reviewed manual-v1 admission/recovery capability")
	}
	return f
}
func (f *manualNativeFixture) admit() string {
	f.t.Helper()
	a, e := f.api.AdmitManualDraft("selected", false)
	if e != nil {
		f.t.Fatal(e)
	}
	return a
}
func (f *manualNativeFixture) scalar(q string, args ...any) string {
	f.t.Helper()
	var s string
	if e := f.sql.QueryRow(q, args...).Scan(&s); e != nil {
		f.t.Fatal(e)
	}
	return s
}
func (f *manualNativeFixture) intent() string {
	return f.scalar(`SELECT brief_yaml FROM publication_intents WHERE draft_id='selected'`)
}
func (f *manualNativeFixture) count(table string) string {
	return f.scalar("SELECT count(*) FROM " + table)
}
func (f *manualNativeFixture) protected() string {
	return f.scalar(`SELECT json_array(
 (SELECT json_group_array(json_array(source_id,input_key,payload,retry_at)) FROM (SELECT * FROM processing_checkpoints ORDER BY source_id)),
 (SELECT json_group_array(json_array(id,draft_id,brief_id,snapshot_sha256,evidence_sha256,source_id,subjects,payload,state,attempts,input_key,checkpoint,retry_ms,serviced_ms,lease_owner,lease_epoch,lease_until_ms,grounding_count,grounding_token,dispatch_key,dispatch_owner,completed_calls,history,revised_yaml,created_ms,updated_ms)) FROM (SELECT * FROM held_corrections ORDER BY id)),
 (SELECT json_group_array(json_array(cache_key,response_json,created_at)) FROM (SELECT * FROM llm_cache ORDER BY cache_key)),
 (SELECT json_group_array(json_array(request_key,job_name,created_at)) FROM (SELECT * FROM llm_batch_jobs ORDER BY request_key)),
 (SELECT json_group_array(json_array(id,source_id,input_key,attempt_id,stage,outcome,created_at)) FROM (SELECT * FROM processing_history ORDER BY id)))`)
}

func (f *manualNativeFixture) recoverError() {
	f.t.Helper()
	if e := f.api.RecoverManualDraft("selected"); e == nil {
		f.t.Fatal("expected retained/refused native recovery")
	}
}
func (f *manualNativeFixture) recoverOK() {
	f.t.Helper()
	if e := f.api.RecoverManualDraft("selected"); e != nil {
		f.t.Fatal(e)
	}
}
func (f *manualNativeFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, e := f.sql.Exec(q, args...); e != nil {
		f.t.Fatal(e)
	}
}
func (f *manualNativeFixture) noPublication() {
	f.t.Helper()
	if f.repo.refUpdates != 0 || f.callbacks != 0 {
		f.t.Fatal("unexpected Git acceptance or generic completion")
	}
}
func (f *manualNativeFixture) loseResponse(accept bool) {
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodPatch {
			return false
		}
		if accept {
			rec := httptest.NewRecorder()
			f.repo.serve(rec, r)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"object":`))
		return true
	})
}
func (f *manualNativeFixture) advance(name string, selected bool) {
	f.repo.mu.Lock()
	defer f.repo.mu.Unlock()
	parent := f.repo.head
	if selected {
		f.repo.files["content/briefs/orphan.md"] = []byte("selected changed")
	}
	f.repo.files["unrelated.txt"] = []byte(name)
	f.repo.head = name
	f.repo.commitParents[name] = parent
	f.repo.commits[name] = "tree-" + name
	f.repo.trees["tree-"+name] = cloneFakeFiles(f.repo.files)
	f.repo.snapshots[name] = cloneFakeFiles(f.repo.files)
}

func TestManualPublicationNative(t *testing.T) {
	cases := map[string]func(*testing.T){
		"A1_pending_atomic": func(t *testing.T) {
			f := newManualNative(t)
			before := f.protected()
			a := f.admit()
			if len(a) != 64 || f.scalar(`SELECT status FROM drafts WHERE id='selected'`) != "approved" || f.scalar(`SELECT complete_draft FROM publication_intents`) != "3" || before != f.protected() {
				t.Fatal("atomic authority/preservation")
			}
			f.noPublication()
		},
		"A2_approved_preserves_review": func(t *testing.T) {
			f := newManualNative(t)
			f.exec(`UPDATE drafts SET status='approved',reviewed_at='2026-02-02T00:00:00Z'`)
			if _, e := f.api.AdmitManualDraft("selected", true); e != nil {
				t.Fatal(e)
			}
			if f.scalar(`SELECT reviewed_at FROM drafts`) != "2026-02-02T00:00:00Z" {
				t.Fatal("review restamped")
			}
		},
		"A3_SQLite_rollback": func(t *testing.T) {
			f := newManualNative(t)
			f.exec(`CREATE TRIGGER refusal BEFORE INSERT ON publication_intents BEGIN SELECT RAISE(ABORT,'native failure');END`)
			if _, e := f.api.AdmitManualDraft("selected", false); e == nil {
				t.Fatal("INSERT failure hidden")
			}
			if f.scalar(`SELECT status FROM drafts`) != "pending" {
				t.Fatal("approval escaped transaction")
			}
			f.noPublication()
		},
		"A4_foreign_authority": func(t *testing.T) {
			for _, mode := range []int{0, 1, 2, 3} {
				t.Run(fmt.Sprint(mode), func(t *testing.T) {
					f := newManualNative(t)
					f.exec(`INSERT INTO publication_intents VALUES('selected','foreign','',?,'2026-02-01T00:00:00Z')`, mode)
					if _, e := f.api.AdmitManualDraft("selected", false); e == nil {
						t.Fatal("adopted foreign authority")
					}
					if f.intent() != "foreign" {
						t.Fatal("foreign work replaced")
					}
					f.noPublication()
				})
			}
		},
		"A5_same_acceptance": func(t *testing.T) {
			f := newManualNative(t)
			a := f.admit()
			raw := f.intent()
			again, e := f.api.AdmitManualDraft("selected", false)
			if e != nil || a != again || f.intent() != raw {
				t.Fatalf("resume changed immutable authority: %v", e)
			}
		},
		"A6_strict_bounded_codec": func(t *testing.T) {
			for _, suffix := range []string{`,"phase":"queued"}`, `,"unknown":true}`} {
				t.Run(suffix, func(t *testing.T) {
					f := newManualNative(t)
					f.admit()
					raw := f.intent()
					f.exec(`UPDATE publication_intents SET brief_yaml=?`, strings.TrimSuffix(raw, "}")+suffix)
					f.recoverError()
					f.noPublication()
				})
			}
		},
		"Q1_generic_writer_guard": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			raw := f.intent()
			d, _ := f.db.GetDraft("selected")
			if e := f.db.UpdateDraftYAMLWithPublication("selected", d.BriefYAML+"\n# newer", true, false); e == nil {
				t.Fatal("generic MAX overwrite allowed")
			}
			if f.intent() != raw {
				t.Fatal("descriptor changed")
			}
			if _, e := f.db.UpsertPublishOutbox("manual-selected", storage.OutboxKindBrief, "stale raw"); e == nil {
				t.Fatal("raw enqueue replaced manual authority")
			}
		},
		"Q2_source_CAS": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			raw := f.intent()
			f.exec(`UPDATE processing_checkpoints SET input_key='new' WHERE source_id='s1'`)
			f.recoverError()
			if f.intent() != raw {
				t.Fatal("source mismatch retargeted")
			}
			f.noPublication()
		},
		"Q3_selected_scope": func(t *testing.T) {
			f := newManualNative(t)
			if _, e := f.db.UpsertPublishOutbox("unrelated", storage.OutboxKindBrief, outboxBriefYAML("unrelated", "Unrelated")); e != nil {
				t.Fatal(e)
			}
			before := f.scalar(`SELECT json_array(kind,seq,brief_yaml) FROM publish_outbox WHERE brief_id='unrelated'`)
			f.admit()
			f.recoverOK()
			if before != f.scalar(`SELECT json_array(kind,seq,brief_yaml) FROM publish_outbox WHERE brief_id='unrelated'`) || f.callbacks != 0 {
				t.Fatal("consumed unrelated/generic work")
			}
		},
		"Q4_exact_row_CAS": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			f.repo.failPut = "output/manifest.json"
			f.recoverError()
			f.exec(`UPDATE publish_outbox SET brief_yaml='replacement' WHERE brief_id='manual-selected'`)
			raw := f.intent()
			f.repo.failPut = ""
			f.recoverError()
			if f.intent() != raw || f.scalar(`SELECT brief_yaml FROM publish_outbox WHERE brief_id='manual-selected'`) != "replacement" {
				t.Fatal("newer row erased")
			}
			f.noPublication()
		},
		"G1_intent_reconstruct": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			if f.count("publish_outbox") != "0" {
				t.Fatal("admission queue not separate")
			}
			f.recoverOK()
			if f.count("publication_intents") != "0" || f.repo.refUpdates != 1 || f.callbacks != 0 {
				t.Fatal("reconstruction failed")
			}
		},
		"G2_staging_failure": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			f.repo.failPut = "output/manifest.json"
			f.recoverError()
			f.noPublication()
			if f.count("publication_intents") != "1" {
				t.Fatal("staging failure lost authority")
			}
		},
		"G3_seal_before_send": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method != http.MethodPatch {
					return false
				}
				if !strings.Contains(f.intent(), `"target_commit"`) || !strings.Contains(f.intent(), `"pending"`) {
					t.Error("physical PATCH before durable seal/send")
				}
				w.WriteHeader(503)
				return true
			})
			f.recoverError()
			f.setHook(nil)
			f.recoverOK()
			if f.repo.refUpdates != 1 || countPublicationRequests(f.repo, "POST git/commits") != 1 {
				t.Fatal("same target not retained")
			}
		},
		"G4_accepted_unknown": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			f.loseResponse(true)
			f.recoverError()
			if f.repo.refUpdates != 1 {
				t.Fatal("unknown acceptance fixture")
			}
			f.setHook(nil)
			f.recoverOK()
			if f.repo.refUpdates != 1 || f.count("publication_intents") != "0" {
				t.Fatal("unknown restart republished")
			}
		},
		"G5_known_ref_local_failure": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			f.exec(`CREATE TRIGGER ack_failure BEFORE DELETE ON publication_intents BEGIN SELECT RAISE(ABORT,'local ack failure');END`)
			f.recoverError()
			if !strings.Contains(f.intent(), `"committed"`) || f.repo.refUpdates != 1 {
				t.Fatal("known external fact lost")
			}
			f.exec(`DROP TRIGGER ack_failure`)
			f.recoverOK()
			if f.repo.refUpdates != 1 {
				t.Fatal("local-only acknowledgment republished")
			}
		},
		"G6_unknown_unrelated_head": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			f.loseResponse(false)
			f.recoverError()
			f.setHook(nil)
			f.advance("unrelated-head", false)
			raw := f.intent()
			f.recoverError()
			if raw != f.intent() {
				t.Fatal("unknown send silently rebased")
			}
			f.noPublication()
		},
		"G7_definite_conflict_recompute": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			once := false
			f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method != http.MethodPatch || once {
					return false
				}
				once = true
				f.advance("unrelated-head", false)
				w.WriteHeader(422)
				_, _ = w.Write([]byte(`{"message":"Update is not a fast forward"}`))
				return true
			})
			_ = f.api.RecoverManualDraft("selected")
			f.setHook(nil)
			if f.count("publication_intents") != "0" {
				f.recoverOK()
			}
			if string(f.repo.files["unrelated.txt"]) != "unrelated-head" || f.repo.refUpdates != 1 {
				t.Fatal("guarded new target lost global state")
			}
		},
		"G8_no_send_head_advance": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			f.advance("unrelated-head", false)
			f.recoverOK()
			if string(f.repo.files["unrelated.txt"]) != "unrelated-head" {
				t.Fatal("fresh base not preserved")
			}
		},
		"G9_selected_or_unknown_ancestry": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			f.repo.mu.Lock()
			f.repo.head = "unknown-parent"
			f.repo.mu.Unlock()
			f.recoverError()
			f.noPublication()
		},
		"G10_target_ancestor": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			f.loseResponse(true)
			f.recoverError()
			f.setHook(nil)
			f.advance("after-accepted", false)
			f.recoverOK()
			if f.repo.refUpdates != 1 {
				t.Fatal("accepted ancestor republished")
			}
		},
		"G11_total_physical_cap": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			sends := 0
			f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method != http.MethodPatch {
					return false
				}
				sends++
				w.WriteHeader(200)
				_, _ = w.Write([]byte(`{"object":`))
				return true
			})
			for i := 0; i < 6; i++ {
				f.recoverError()
			}
			if sends != 3 {
				t.Fatalf("physical sends=%d want3", sends)
			}
			f.noPublication()
		},
		"R1_old_refusal_shape": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			f.repo.failPut = "output/manifest.json"
			f.recoverError()
			row := f.scalar(`SELECT brief_yaml FROM publish_outbox WHERE brief_id='manual-selected'`)
			line, _, ok := strings.Cut(row, "\n")
			if !ok {
				t.Fatal("metadata terminator")
			}
			raw, e := base64.StdEncoding.DecodeString(strings.TrimPrefix(line, draftOutboxPrefix))
			if e != nil {
				t.Fatal(e)
			}
			var old struct {
				Drafts []DraftPublication `json:"drafts"`
			}
			if json.Unmarshal(raw, &old) == nil {
				t.Fatal("actual old wire shape accepted object")
			}
			var legacy bool
			if e = f.sql.QueryRow(`SELECT complete_draft FROM publication_intents`).Scan(&legacy); e == nil {
				t.Fatal("old bool shape accepts3")
			}
			f.noPublication()
		},
		"R2_old_drop_reconstruction": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			f.loseResponse(true)
			f.recoverError()
			raw := f.intent()
			f.exec(`DELETE FROM publish_outbox WHERE brief_id='manual-selected'`)
			f.setHook(nil)
			f.recoverOK()
			if f.repo.refUpdates != 1 || f.count("publication_intents") != "0" || raw == "" {
				t.Fatal("reconstruction replayed")
			}
		},
		"R3_foreign_receipt": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			f.repo.failPut = "output/manifest.json"
			f.recoverError()
			f.exec(`UPDATE publish_outbox SET brief_yaml=?`, draftOutboxPrefix+base64.StdEncoding.EncodeToString([]byte(`{"drafts":{"contract":"held-publication-v1"},"committed":true}`))+"\n")
			f.recoverError()
			f.noPublication()
		},
		"R4_generic_wire": func(t *testing.T) {
			f := newManualNative(t)
			raw, e := encodeDraftOutboxPayload(draftOutboxPayload{BriefYAML: "candidate", Drafts: []DraftPublication{{DraftID: "d"}}})
			if e != nil || raw != draftOutboxPrefix+base64.StdEncoding.EncodeToString([]byte(`{"drafts":[{"draft_id":"d"}]}`))+"\ncandidate" {
				t.Fatal("generic wire changed")
			}
			f.admit()
			if e = f.db.DeletePublicationIntent("selected", f.intent()); e == nil {
				t.Fatal("generic intent deletion consumed manual")
			}
		},
		"R5_writable_floor": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			floor, ok := any(f.db).(interface{ ManualPublicationReaderFloor() (string, error) })
			if !ok {
				t.Fatal("missing current-aware native floor")
			}
			raw, e := floor.ManualPublicationReaderFloor()
			if e != nil || !strings.Contains(raw, `"manual_intents":1`) || !strings.Contains(raw, `"unsupported_writable_allowed":false`) {
				t.Fatalf("floor %s %v", raw, e)
			}
		},
		"V1_outstanding_visibility": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			view, ok := any(f.db).(interface{ ManualPublicationStatus(string) (string, error) })
			if !ok {
				t.Fatal("missing native visibility")
			}
			raw, e := view.ManualPublicationStatus("selected")
			if e != nil || !strings.Contains(raw, `"outstanding":true`) || strings.Contains(raw, "candidate_yaml") {
				t.Fatal("approved suppresses outstanding or body leak")
			}
		},
		"V2_historical_unknown": func(t *testing.T) {
			f := newManualNative(t)
			f.exec(`UPDATE drafts SET status='approved'`)
			view, ok := any(f.db).(interface{ ManualPublicationStatus(string) (string, error) })
			if !ok {
				t.Fatal("missing native visibility")
			}
			raw, e := view.ManualPublicationStatus("selected")
			if e != nil || !strings.Contains(raw, `"delivery":"unknown"`) {
				t.Fatal("absence treated as delivery")
			}
		},
		"P1_unknown_owners_untouched": func(t *testing.T) {
			f := newManualNative(t)
			before := f.protected()
			f.admit()
			f.recoverOK()
			if before != f.protected() || f.callbacks != 0 {
				t.Fatal("UNKNOWN owner completed")
			}
		},
		"P2_source_after_ref": func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method != http.MethodPatch {
					return false
				}
				rec := httptest.NewRecorder()
				f.repo.serve(rec, r)
				f.exec(`UPDATE processing_checkpoints SET input_key='after-ref' WHERE source_id='s1'`)
				for k, v := range rec.Header() {
					w.Header()[k] = v
				}
				w.WriteHeader(rec.Code)
				_, _ = w.Write(rec.Body.Bytes())
				return true
			})
			f.recoverError()
			if !strings.Contains(f.intent(), `"committed"`) || f.repo.refUpdates != 1 || f.count("publication_intents") != "1" {
				t.Fatal("source mismatch erased known Git fact")
			}
			f.setHook(nil)
			f.recoverError()
			if f.repo.refUpdates != 1 {
				t.Fatal("mismatch republished")
			}
		},
	}
	for _, id := range []string{"A1_pending_atomic", "A2_approved_preserves_review", "A3_SQLite_rollback", "A4_foreign_authority", "A5_same_acceptance", "A6_strict_bounded_codec", "Q1_generic_writer_guard", "Q2_source_CAS", "Q3_selected_scope", "Q4_exact_row_CAS", "G1_intent_reconstruct", "G2_staging_failure", "G3_seal_before_send", "G4_accepted_unknown", "G5_known_ref_local_failure", "G6_unknown_unrelated_head", "G7_definite_conflict_recompute", "G8_no_send_head_advance", "G9_selected_or_unknown_ancestry", "G10_target_ancestor", "G11_total_physical_cap", "R1_old_refusal_shape", "R2_old_drop_reconstruction", "R3_foreign_receipt", "R4_generic_wire", "R5_writable_floor", "V1_outstanding_visibility", "V2_historical_unknown", "P1_unknown_owners_untouched", "P2_source_after_ref"} {
		t.Run(id, cases[id])
	}
}

// The shared fake's readable commit/tree labels are translated at its HTTP
// boundary to valid 40-hex identities. Production validation is never relaxed
// for a fixture, and existing generic fixtures remain byte-for-byte unchanged.
type manualNativeHashTransport struct {
	base             http.RoundTripper
	mu               sync.Mutex
	aliases, reverse map[string]string
}

func (x *manualNativeHashTransport) rewrite(v any, outward bool) any {
	switch value := v.(type) {
	case map[string]any:
		for k, child := range value {
			if outward && k == "sha" {
				if s, ok := child.(string); ok && s != "" {
					if b, e := hex.DecodeString(s); e != nil || len(b) != 20 {
						hash := sha256.Sum256([]byte("native-fixture:" + s))
						id := hex.EncodeToString(hash[:20])
						x.aliases[s] = id
						x.reverse[id] = s
						value[k] = id
						continue
					}
				}
			}
			value[k] = x.rewrite(child, outward)
		}
		return value
	case []any:
		for i, child := range value {
			value[i] = x.rewrite(child, outward)
		}
		return value
	case string:
		if !outward {
			if s, ok := x.reverse[value]; ok {
				return s
			}
		}
		return value
	}
	return v
}
func (x *manualNativeHashTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	x.mu.Lock()
	clone := req.Clone(req.Context())
	u := *req.URL
	clone.URL = &u
	parts := strings.Split(u.Path, "/")
	for i, part := range parts {
		if s, ok := x.reverse[part]; ok {
			parts[i] = s
		}
	}
	clone.URL.Path = strings.Join(parts, "/")
	q := clone.URL.Query()
	if s, ok := x.reverse[q.Get("ref")]; ok {
		q.Set("ref", s)
		clone.URL.RawQuery = q.Encode()
	}
	if req.Body != nil {
		body, e := io.ReadAll(req.Body)
		if e != nil {
			x.mu.Unlock()
			return nil, e
		}
		_ = req.Body.Close()
		var v any
		if json.Unmarshal(body, &v) == nil {
			body, _ = json.Marshal(x.rewrite(v, false))
		}
		clone.Body = io.NopCloser(bytes.NewReader(body))
		clone.ContentLength = int64(len(body))
	}
	x.mu.Unlock()
	resp, e := x.base.RoundTrip(clone)
	if e != nil {
		return resp, e
	}
	if strings.Contains(req.URL.Path, "/git/blobs/") && req.Method == http.MethodGet {
		return resp, nil
	}
	body, e := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if e != nil {
		return nil, e
	}
	var v any
	x.mu.Lock()
	if json.Unmarshal(body, &v) == nil {
		body, _ = json.Marshal(x.rewrite(v, true))
	}
	x.mu.Unlock()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Del("Content-Length")
	return resp, nil
}
