package publisher

// Native edge controls extend matrix G11/Q1/Q2/A6/R4 before the corresponding
// implementation repairs. Every case uses real SQLite and the HTTP Git service.
import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/pipeline"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

func TestManualPublicationNativeEdges(t *testing.T) {
	t.Run("physical_redirects_are_not_hidden_sends", func(t *testing.T) {
		f := newManualNative(t)
		f.admit()
		physical := 0
		f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method != http.MethodPatch {
				return false
			}
			physical++
			w.Header().Set("Location", "/repos/CraftedSignal/threat-feed/git/refs/heads/main")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return true
		})
		for i := 0; i < 5; i++ {
			f.recoverError()
		}
		if physical != 3 {
			t.Fatalf("physical PATCHs=%d, durable total must cap at3", physical)
		}
		if countPublicationRequests(f.repo, "POST git/commits") != 1 {
			t.Fatal("redirect uncertainty regenerated target")
		}
	})
	t.Run("definite_conflict_same_base_keeps_same_target", func(t *testing.T) {
		f := newManualNative(t)
		f.admit()
		physical := 0
		f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method != http.MethodPatch {
				return false
			}
			physical++
			w.WriteHeader(422)
			_, _ = w.Write([]byte(`{"message":"Update is not a fast forward"}`))
			return true
		})
		f.recoverError()
		f.recoverError()
		if physical != 3 || countPublicationRequests(f.repo, "POST git/commits") != 1 {
			t.Fatalf("same-base physical=%d commits=%d", physical, countPublicationRequests(f.repo, "POST git/commits"))
		}
	})
	t.Run("two_native_senders_are_excluded", func(t *testing.T) {
		f := newManualNative(t)
		f.admit()
		entered, release := make(chan struct{}), make(chan struct{})
		f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method != http.MethodPatch {
				return false
			}
			close(entered)
			<-release
			return false
		})
		first := make(chan error, 1)
		go func() { first <- f.api.RecoverManualDraft("selected") }()
		select {
		case <-entered:
		case <-time.After(15 * time.Second):
			close(release)
			t.Fatal("first sender never entered native PATCH")
		}
		other := New(f.p.repoSlug, f.p.publicKey, f.p.tokenFn, f.p.logger, WithPublicationJournal(f.db))
		other.apiURL = f.p.apiURL
		other.client = f.p.client
		other.UseSegmented = true
		if e := other.RecoverManualDraft("selected"); e == nil {
			close(release)
			t.Fatal("concurrent sender was admitted")
		}
		close(release)
		if e := <-first; e != nil {
			t.Fatal(e)
		}
		if f.repo.refUpdates != 1 {
			t.Fatal("duplicate native send")
		}
	})
	t.Run("unrelated_source_bookkeeping_is_not_selected_source", func(t *testing.T) {
		f := newManualNative(t)
		before := f.protected()
		f.admit()
		f.exec(`INSERT INTO processing_checkpoints VALUES('foreign','key','{"reviewhold":true}','2026-02-01T00:00:00Z')`)
		f.recoverOK()
		if f.repo.refUpdates != 1 || !strings.Contains(f.protected(), "native-key") || before == "" {
			t.Fatal("unrelated state starved selected publication")
		}
	})
	t.Run("selected_source_rows_all_participate", func(t *testing.T) {
		for name, query := range map[string]string{
			"checkpoint": `UPDATE processing_checkpoints SET retry_at='2026-02-02T00:00:00Z' WHERE source_id='s1'`,
			"ingestion":  `INSERT INTO ingestion_candidates VALUES('s1','rev','native','{}',2,'now','delivered')`,
			"revision":   `INSERT INTO seen_revisions VALUES('s1','new-revision')`,
			"evidence":   `INSERT INTO seen_evidence VALUES('s1','new-evidence')`,
			"replay":     `INSERT INTO replay_items VALUES('s1','native','{}','now')`,
		} {
			t.Run(name, func(t *testing.T) {
				f := newManualNative(t)
				f.admit()
				raw := f.intent()
				f.exec(query)
				f.recoverError()
				if raw != f.intent() {
					t.Fatal("source snapshot was silently retargeted")
				}
				f.noPublication()
			})
		}
	})
	t.Run("source_change_between_stage_and_seal", func(t *testing.T) {
		f := newManualNative(t)
		f.admit()
		f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/commits") {
				f.exec(`UPDATE processing_checkpoints SET input_key='during-stage' WHERE source_id='s1'`)
			}
			return false
		})
		f.recoverError()
		f.noPublication()
	})
	t.Run("canonical_descriptor_and_phase_history", func(t *testing.T) {
		f := newManualNative(t)
		f.admit()
		f.exec(`UPDATE publication_intents SET brief_yaml=' '||brief_yaml`)
		f.recoverError()
		f.noPublication()
	})
	t.Run("bounded_selected_payload_before_approval", func(t *testing.T) {
		f := newManualNative(t)
		f.exec(`UPDATE processing_checkpoints SET payload=? WHERE source_id='s1'`, strings.Repeat("x", storage.ManualSourceBytes+1))
		if _, e := f.api.AdmitManualDraft("selected", false); e == nil {
			t.Fatal("unbounded opaque source admitted")
		}
		if f.scalar(`SELECT status FROM drafts`) != "pending" {
			t.Fatal("size refusal after approval")
		}
		f.noPublication()
	})
	t.Run("generic_array_cannot_carry_manual_authority", func(t *testing.T) {
		f := newManualNative(t)
		meta := `{"drafts":[{"draft_id":"selected"}],"committed":true,"manual_commit":{"acceptance_id":"` + strings.Repeat("a", 64) + `"}}`
		wire := draftOutboxPrefix + base64.StdEncoding.EncodeToString([]byte(meta)) + "\n"
		if _, e := decodeDraftOutboxPayload(wire); e == nil {
			t.Fatal("manual metadata silently accepted as generic completion")
		}
		// The byte-positive control is independently spelled, not generated from
		// the implementation's representation.
		raw, e := encodeDraftOutboxPayload(draftOutboxPayload{BriefYAML: "candidate", Drafts: []DraftPublication{{DraftID: "d", ClaimKey: "c"}}})
		expected := draftOutboxPrefix + base64.StdEncoding.EncodeToString([]byte(`{"drafts":[{"draft_id":"d","claim_key":"c"}]}`)) + "\ncandidate"
		if e != nil || raw != expected {
			t.Fatal("legacy0/1 bytes changed")
		}
		f.noPublication()
	})
	t.Run("native_transition_cannot_reset_physical_history", func(t *testing.T) {
		f := newManualNative(t)
		f.admit()
		f.loseResponse(false)
		f.recoverError()
		r, e := f.db.GetManualPublication("selected")
		if e != nil {
			t.Fatal(e)
		}
		next := cloneManual(r.Intent)
		next.Sends = nil
		if _, e = f.db.AdvanceManualPublication(*r, next); e == nil {
			t.Fatal("native counter reset accepted")
		}
		next = cloneManual(r.Intent)
		next.Epochs[0].TargetCommit = strings.Repeat("a", 40)
		if _, e = f.db.AdvanceManualPublication(*r, next); e == nil {
			t.Fatal("sealed target changed")
		}
		raw, _ := json.Marshal(r.Intent)
		if f.intent() != string(raw) {
			t.Fatal(fmt.Sprintf("refused transition mutated authority %v", e))
		}
	})
	t.Run("selected_source_sql_type_is_revision_identity", func(t *testing.T) {
		f := newManualNative(t)
		f.admit()
		before := f.intent()
		f.exec(`UPDATE processing_checkpoints SET payload=CAST(payload AS BLOB) WHERE source_id='s1'`)
		f.recoverError()
		f.noPublication()
		if f.intent() != before {
			t.Fatal("source type change retargeted authority")
		}
	})
	t.Run("selected_source_metadata_is_bounded_before_approval", func(t *testing.T) {
		f := newManualNative(t)
		f.exec(`UPDATE processing_checkpoints SET input_key=? WHERE source_id='s1'`, strings.Repeat("m", storage.ManualSourceBytes+1))
		if _, e := f.api.AdmitManualDraft("selected", false); e == nil {
			t.Fatal("unbounded selected source metadata admitted")
		}
		if f.scalar(`SELECT status FROM drafts WHERE id='selected'`) != "pending" {
			t.Fatal("source metadata refusal occurred after approval")
		}
		f.noPublication()
	})
	t.Run("ref_response_requires_one_bounded_complete_json", func(t *testing.T) {
		f := newManualNative(t)
		f.admit()
		f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method != http.MethodPatch {
				return false
			}
			m, e := storage.DecodeManualPublication(f.intent())
			if e != nil {
				t.Fatal(e)
			}
			_, _ = w.Write([]byte(`{"object":{"sha":"` + m.Epochs[len(m.Epochs)-1].TargetCommit + `"}} trailing`))
			return true
		})
		f.recoverError()
		m, e := storage.DecodeManualPublication(f.intent())
		if e != nil {
			t.Fatal(e)
		}
		if m.Phase == "committed" || len(m.Sends) != 1 || m.Sends[0].Outcome != "unknown" {
			t.Fatal("trailing response bytes became durable acceptance")
		}
	})
	t.Run("large_legacy_array_metadata_keeps_existing_contract", func(t *testing.T) {
		drafts := make([]DraftPublication, 1000)
		for i := range drafts {
			drafts[i] = DraftPublication{DraftID: fmt.Sprintf("draft-%04d-%s", i, strings.Repeat("d", 64)), ClaimKey: "legacy"}
		}
		raw, e := encodeDraftOutboxPayload(draftOutboxPayload{BriefYAML: "candidate", Drafts: drafts})
		if e != nil {
			t.Fatal(e)
		}
		decoded, e := decodeDraftOutboxPayload(raw)
		if e != nil || len(decoded.Drafts) != len(drafts) {
			t.Fatalf("previously admissible generic array refused: %v", e)
		}
	})
	t.Run("unknown_send_cannot_seal_another_epoch", func(t *testing.T) {
		f := newManualNative(t)
		f.admit()
		f.loseResponse(false)
		f.recoverError()
		r, e := f.db.GetManualPublication("selected")
		if e != nil {
			t.Fatal(e)
		}
		next := cloneManual(r.Intent)
		next.Epochs = append(next.Epochs, storage.ManualGitEpoch{Base: storage.ManualGitBaseline{Commit: strings.Repeat("b", 40), Tree: strings.Repeat("c", 40), SelectedSHA256: next.Core.Baseline.SelectedSHA256}})
		if _, e = f.db.AdvanceManualPublication(*r, next); e == nil {
			t.Fatal("unknown send accepted new epoch")
		}
	})

	t.Run("staging_crash_resumes_without_unsealed_history_loss", func(t *testing.T) {
		for _, advance := range []bool{false, true} {
			t.Run(fmt.Sprint(advance), func(t *testing.T) {
				f := newManualNative(t)
				acceptance := f.admit()
				failed := false
				f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
					if !failed && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/commits") {
						failed = true
						http.Error(w, "fixture staging failure", 400)
						return true
					}
					return false
				})
				f.recoverError()
				f.noPublication()
				if !failed {
					t.Fatal("staging fault not reached")
				}
				if advance {
					f.advance("after-stage-crash", false)
				}
				f.recoverOK()
				if f.repo.refUpdates != 1 || f.count("publication_intents") != "0" || acceptance == "" {
					t.Fatal("no-send staging recovery lost acceptance")
				}
			})
		}
	})

	t.Run("accepted_send_requires_matching_commit_phase", func(t *testing.T) {
		f := newManualNative(t)
		f.admit()
		f.loseResponse(false)
		f.recoverError()
		m, e := storage.DecodeManualPublication(f.intent())
		if e != nil {
			t.Fatal(e)
		}
		m.Sends[len(m.Sends)-1].Outcome = "accepted"
		if _, e = storage.EncodeManualPublication(m); e == nil {
			t.Fatal("accepted physical result lacks required committed proof")
		}
	})

	t.Run("known_existing_identity_retains_revision_contract", func(t *testing.T) {
		f := newManualNative(t)
		f.admit()
		f.recoverOK()
		f.exec(`UPDATE drafts SET status='pending' WHERE id='selected'`)
		_, e := f.api.AdmitManualDraft("selected", false)
		if e == nil || !strings.Contains(e.Error(), "existing_publication_uses_legacy_revision_contract") {
			t.Fatalf("known existing publication was not classified explicitly: %v", e)
		}
		if f.count("publication_intents") != "0" || f.scalar(`SELECT status FROM drafts WHERE id='selected'`) != "pending" || f.repo.refUpdates != 1 {
			t.Fatal("classification created new authority or changed review state")
		}
	})

	t.Run("main_native_process_recovers_selected_when_autopublish_off", func(t *testing.T) {
		for _, hook := range []bool{false, true} {
			t.Run(fmt.Sprint(hook), func(t *testing.T) {
				f := newManualNative(t)
				f.admit()
				before := f.protected()
				f.exec(`INSERT INTO publication_intents(draft_id,brief_yaml,claim_key,complete_draft,created_at) VALUES('unrelated','UNRELATED-GENERIC','',0,'2026-02-01T00:00:00Z')`)
				cfg := pipeline.Config{DB: f.db, Logger: f.p.logger, AutoPublish: false}
				if hook {
					cfg.ManualRecovery = f.api.RecoverManualDraft
				}
				err := pipeline.New(cfg).Process(context.Background(), nil)
				if hook {
					if err != nil {
						t.Fatal(err)
					}
					if f.repo.refUpdates != 1 || f.count("publication_intents") != "1" {
						t.Fatal("selected main recovery lost scope")
					}
				} else {
					if err == nil || f.count("publication_intents") != "2" {
						t.Fatal("missing selected capability silently succeeded")
					}
					f.noPublication()
				}
				if before != f.protected() || f.callbacks != 0 {
					t.Fatal("main selected recovery completed paid/source owners")
				}
			})
		}
	})

	t.Run("known_ref_committed_receipt_ABA_authority", func(t *testing.T) {
		for _, kind := range []string{"different_body", "different_acceptance", "different_commit_receipt", "identical", "new_sequence"} {
			t.Run(kind, func(t *testing.T) {
				f := newManualNative(t)
				f.admit()
				before := f.protected()
				f.exec(`CREATE TRIGGER native_ack_fault BEFORE DELETE ON publish_outbox BEGIN SELECT RAISE(FAIL,'native local ack interruption'); END`)
				f.recoverError()
				f.exec(`DROP TRIGGER native_ack_fault`)
				r, e := f.db.GetManualPublication("selected")
				if e != nil || r == nil || r.Intent.Phase != "committed" || r.Row == nil || f.repo.refUpdates != 1 {
					t.Fatalf("actual known-ref receipt missing %v", e)
				}
				payload := r.Row.Payload
				seq := r.Row.Seq
				switch kind {
				case "different_body":
					payload += "different-body"
				case "different_acceptance", "different_commit_receipt":
					line, body, _ := strings.Cut(payload, "\n")
					raw, e := base64.StdEncoding.DecodeString(strings.TrimPrefix(line, draftOutboxPrefix))
					if e != nil {
						t.Fatal(e)
					}
					var meta map[string]any
					if e = json.Unmarshal(raw, &meta); e != nil {
						t.Fatal(e)
					}
					if kind == "different_acceptance" {
						meta["drafts"].(map[string]any)["acceptance_id"] = strings.Repeat("0", 64)
					} else {
						meta["manual_commit"].(map[string]any)["target_tree"] = strings.Repeat("0", 40)
					}
					raw, e = json.Marshal(meta)
					if e != nil {
						t.Fatal(e)
					}
					payload = draftOutboxPrefix + base64.StdEncoding.EncodeToString(raw) + "\n" + body
				case "new_sequence":
					seq++
				}
				f.exec(`DELETE FROM publish_outbox WHERE brief_id=?`, r.Row.ID)
				f.exec(`INSERT INTO publish_outbox(brief_id,kind,seq,enqueued_at,brief_yaml) VALUES(?,?,?,'2026-02-01T00:00:00Z',?)`, r.Row.ID, r.Row.Kind, seq, payload)
				err := f.db.FinishManualPublication(*r)
				if kind == "identical" {
					if err != nil || f.count("publication_intents") != "0" || f.count("publish_outbox") != "0" {
						t.Fatal("equivalent exact acceptance cannot ack once", err)
					}
					f.recoverOK()
				} else {
					if err == nil || f.count("publication_intents") != "1" || f.scalar(`SELECT brief_yaml FROM publish_outbox WHERE brief_id=?`, r.Row.ID) != payload {
						t.Fatal("replacement authority consumed by stale CAS")
					}
					if kind == "new_sequence" {
						f.recoverOK()
						if f.count("publication_intents") != "0" {
							t.Fatal("fresh exact reread did not reconcile known same acceptance")
						}
					} else {
						f.recoverError()
					}
				}
				if f.repo.refUpdates != 1 || f.callbacks != 0 || before != f.protected() {
					t.Fatal("ABA control republished or completed unrelated ownership")
				}
			})
		}
	})

	t.Run("ordinary_journal_publisher_without_outbox_cannot_adopt_owned_brief", func(t *testing.T) {
		f := newManualNative(t)
		f.admit()
		candidate := f.scalar(`SELECT brief_yaml FROM drafts WHERE id='selected'`)
		err := f.p.Publish(candidate)
		if err == nil {
			err = f.p.Flush()
		}
		if err == nil || f.repo.refUpdates != 0 {
			t.Fatal("ordinary journal-bound no-outbox publisher bypassed active manual owner")
		}
	})

	t.Run("ordinary_journal_no_outbox_unrelated_positive", func(t *testing.T) {
		f := newManualNative(t)
		f.admit()
		before := f.protected()
		if e := f.p.Publish(outboxBriefYAML("unrelated-manual-test", "Independent ordinary candidate")); e != nil {
			t.Fatal(e)
		}
		if e := f.p.Flush(); e != nil {
			t.Fatal(e)
		}
		if f.repo.refUpdates != 1 || f.count("publication_intents") != "1" {
			t.Fatal("manual ownership blocked unrelated ordinary publication")
		}
		f.recoverOK()
		if f.repo.refUpdates != 2 || f.count("publication_intents") != "0" || before != f.protected() {
			t.Fatal("native unrelated Git head prevented safe manual first publication")
		}
	})

}

// HTTP202 means accepted for processing, not a completed native ref mutation.
// Exhaust this small finite status domain instead of sampling "other2xx".
func TestManualRefSuccessStatusDomain(t *testing.T) {
	for status := 200; status < 300; status++ {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			f := newManualNative(t)
			f.admit()
			before := f.protected()
			if status != http.StatusOK {
				f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
					if r.Method != http.MethodPatch {
						return false
					}
					m, e := storage.DecodeManualPublication(f.intent())
					if e != nil {
						t.Fatal(e)
					}
					w.WriteHeader(status)
					_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": m.Epochs[len(m.Epochs)-1].TargetCommit}})
					return true
				})
			}
			e := f.api.RecoverManualDraft("selected")
			if status == http.StatusOK {
				if e != nil || f.count("publication_intents") != "0" || f.repo.refUpdates != 1 {
					t.Fatal("native HTTP200 real ref acknowledgment lost", e)
				}
			} else {
				if e == nil || f.count("publication_intents") != "1" || f.repo.refUpdates != 0 {
					t.Fatalf("HTTP%d echo became false known ref proof: err=%v intents=%s actual_ref_updates=%d", status, e, f.count("publication_intents"), f.repo.refUpdates)
				}
				m, e := storage.DecodeManualPublication(f.intent())
				if e != nil || m.Phase != storage.ManualPhaseDispatching || m.Commit != nil || len(m.Sends) != 1 || m.Sends[0].Outcome != storage.ManualSendUnknown {
					t.Fatal("non200 response lost durable unknown", e)
				}
			}
			if before != f.protected() || f.callbacks != 0 {
				t.Fatal("response classification changed paid/source ownership")
			}
		})
	}
}

type manualRecoveryGenericFlushCounter struct{ calls int }

func (c *manualRecoveryGenericFlushCounter) Publish(string) error                      { return nil }
func (c *manualRecoveryGenericFlushCounter) PublishDraft(string, string, string) error { return nil }
func (c *manualRecoveryGenericFlushCounter) Flush() error                              { c.calls++; return nil }

// Manual-only rows must not activate the ordinary early recovery flush. The
// existing unconditional end-of-Process flush remains one, unchanged.
func TestManualOnlyIntentDoesNotDuplicateOrdinaryMainFlush(t *testing.T) {
	for _, manual := range []bool{false, true} {
		t.Run(fmt.Sprint(manual), func(t *testing.T) {
			f := newManualNative(t)
			if manual {
				f.admit()
			}
			before := f.protected()
			ordinary := &manualRecoveryGenericFlushCounter{}
			p := pipeline.New(pipeline.Config{DB: f.db, Logger: f.p.logger, AutoPublish: true, Publisher: ordinary, ManualRecovery: f.api.RecoverManualDraft})
			if e := p.Process(context.Background(), nil); e != nil {
				t.Fatal(e)
			}
			if ordinary.calls != 1 {
				t.Fatalf("manual-only obligation triggered extra ordinary/global flush: got%d want existingbaseline1", ordinary.calls)
			}
			if before != f.protected() {
				t.Fatal("main flush accounting changed paid/source ownership")
			}
		})
	}
	for mode := 0; mode <= 1; mode++ {
		t.Run(fmt.Sprintf("generic_%d", mode), func(t *testing.T) {
			f := newManualNative(t)
			ordinary := &manualRecoveryGenericFlushCounter{}
			candidate := f.scalar(`SELECT brief_yaml FROM drafts WHERE id='selected'`)
			f.exec(`INSERT INTO publication_intents(draft_id,brief_yaml,claim_key,complete_draft,created_at) VALUES('selected',?,'',?,'2026-02-01T00:00:00Z')`, candidate, mode)
			p := pipeline.New(pipeline.Config{DB: f.db, Logger: f.p.logger, AutoPublish: true, Publisher: ordinary, ManualRecovery: f.api.RecoverManualDraft})
			if e := p.Process(context.Background(), nil); e != nil {
				t.Fatal(e)
			}
			if ordinary.calls != 2 {
				t.Fatalf("generic mode%d early+end flush contract changed: got%d want2", mode, ordinary.calls)
			}
		})
	}

}
