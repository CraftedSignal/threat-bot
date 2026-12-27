package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// A brief that names TTPs must offer a rule or a hunt lead to look for them.
// The lead is written by a model and fact-checked, once, when the brief is
// assembled. A brief whose lead failed that one attempt was held, and nothing
// asked again: the release of cleared holds read the same brief every cycle,
// and a later build that corrected the writer or its check never reached the
// drafts held before it. In seven days 96 fact-checked drafts were held for
// this alone, one of them about a vulnerability listed as exploited.
//
// What can go wrong, each checked in this file:
//
//   - a held draft is never asked about again (the defect);
//   - it is asked about in every cycle, so a draft no lead can be written
//     for costs model calls for good;
//   - a restart of the same build asks again;
//   - a later build does not ask, so a corrected writer or check never
//     reaches the drafts held before it;
//   - the lead is written from, or checked against, something other than the
//     fact-checked brief;
//   - a lead that fails its check is stored;
//   - the pass publishes the draft itself, around the rules of the release
//     of cleared holds;
//   - the stored lead does not clear the hold, or the draft is published
//     twice;
//   - storing the lead loses the note of the hold or a corroboration note,
//     or leaves no note that the lead was generated;
//   - a request that got no usable answer (paid work deferred, run stopping,
//     provider unavailable, an answer that does not decode) is counted, so an
//     outage uses up the one attempt of every draft it meets;
//   - such a request is repeated in every cycle, so a draft whose request
//     fails the same way every time is paid for all week;
//   - it is repeated at once, so that a few short cycles of an outage use up
//     the tries of a draft, or it is never repeated;
//   - an answer the provider cut off or blocked is repeated, though the same
//     request gets the same stop;
//   - during an outage every cycle sends a request for every held draft;
//   - drafts whose request is never answered keep the others waiting: they
//     end the pass of every cycle before the drafts behind them are reached;
//   - a restart forgets what went unanswered, or a later build inherits it;
//   - a draft that changed while the model was asked loses the attempt of
//     its build, or gets a lead written for the brief it no longer holds;
//   - a draft is asked about although it stays held anyway: it has a second
//     finding, it is older than the release window, another brief carries
//     its CVE, or its source has an unfinished revision;
//   - a draft with an update history is revised, and loses that history;
//   - the evidence leaves out a fact the lead needs, carries what the
//     pipeline wrote (scores, assessments, identifiers), or is cut where it
//     matters when the brief is long;
//   - a draft the publication contract refuses once it has a lead is
//     revised, or is asked about again by the same build;
//   - one cycle asks about more drafts than its batch, asks about the oldest
//     first, or never reaches the rest;
//   - the model is asked before paid work is admitted.

const (
	heldLeadItemOnly  = "The sample was first seen on a build server."
	heldLeadBriefOnly = "A loader persists through scheduled tasks."
	heldLeadText      = "Scheduled tasks named Updater"
	// heldLeadSecondText is the lead the writer gives once it is told what
	// the check refused in its first answer.
	heldLeadSecondText = "Task creation events for a task named Updater"
	// heldLeadData is the data both leads need.
	heldLeadData = "Task creation events"
)

// heldLeadModel answers for a pipeline whose assembled brief names a
// technique and brings no hunt lead.
type heldLeadModel struct {
	grounded bool     // the verdict of the hunt lead check
	writeErr error    // what the hunt lead writer fails with, when set
	failFor  []string // when set, writeErr is for the briefs with these titles only
	checkErr error    // what the hunt lead check fails with, when set
	onAsk    func()   // runs when the hunt lead writer is asked
	asked    []string // the first requests given to the hunt lead writer
	checked  []string // the prompts given to the check of a first lead

	firstLead string   // the first lead, heldLeadText when empty
	firstData []string // the data the first lead needs, heldLeadData when empty
	// firstLabel is the disposition of the first lead, when set.
	firstLabel string

	// The second attempt: the writer is told what the check refused in its
	// first answer, and that lead is checked too.
	secondLead     string   // the second lead, heldLeadSecondText when empty
	secondLabel    string   // the disposition of the second lead, when set
	secondGrounded bool     // the verdict of the check on the second lead
	secondWriteErr error    // what the writer fails with when asked again, when set
	secondCheckErr error    // what the check of the second lead fails with, when set
	onCheck        func()   // runs when the check of a first lead is asked
	retold         []string // the second requests given to the hunt lead writer
	rechecked      []string // the prompts given to the check of a second lead
}

func (m *heldLeadModel) client() shutdownStageLLM {
	// The validator drops a technique that names no tactic.
	brief := strings.Replace(ttpsOnlyBriefYAML, "  - technique_id: T1053", "  - tactic_id: TA0003\n    tactic_name: Persistence\n    technique_id: T1053", 1)
	return shutdownStageLLM{
		generate: func(context.Context, string, string) (string, error) { return brief, nil },
		generateJSON: func(_ context.Context, prompt, system string, out any) error {
			if score, ok := out.(*QualityScore); ok {
				*score = QualityScore{Credibility: 5, Actionability: 5, Novelty: 5, Summary: "Persistence through scheduled tasks."}
				return nil
			}
			switch system {
			case groundingSystem:
				out.(*GroundingResult).Grounded = true
				return nil
			case huntLeadRepairSystem:
				if strings.Contains(prompt, huntLeadRefusedHeading) {
					m.retold = append(m.retold, prompt)
					if m.secondWriteErr != nil {
						return m.secondWriteErr
					}
					lead := m.secondLead
					if lead == "" {
						lead = heldLeadSecondText
					}
					out.(*huntLeadRepairResult).HuntLeads = []huntLeadSuggestion{{
						Lead: lead, TechniqueID: "T1053", Disposition: m.secondLabel,
						DataNeeded: []string{heldLeadData}, Evidence: "The loader creates a scheduled task named Updater.",
					}}
					return nil
				}
				m.asked = append(m.asked, prompt)
				if m.onAsk != nil {
					m.onAsk()
				}
				if m.fails(prompt) {
					return m.writeErr
				}
				lead, data := m.firstLead, m.firstData
				if lead == "" {
					lead = heldLeadText
				}
				if data == nil {
					data = []string{heldLeadData}
				}
				out.(*huntLeadRepairResult).HuntLeads = []huntLeadSuggestion{{
					Lead: lead, TechniqueID: "T1053", Disposition: m.firstLabel,
					DataNeeded: data, Evidence: "The loader creates a scheduled task named Updater.",
				}}
				return nil
			case groundingClaimsSystem:
				res := out.(*GroundingResult)
				if _, lead, _ := strings.Cut(prompt, "## Generated Brief (YAML)"); !strings.Contains(lead, heldLeadText) {
					m.rechecked = append(m.rechecked, prompt)
					if m.secondCheckErr != nil {
						return m.secondCheckErr
					}
					if res.Grounded = m.secondGrounded; !res.Grounded {
						res.Issues = []string{"second hunt lead invents telemetry"}
					}
					return nil
				}
				m.checked = append(m.checked, prompt)
				if m.onCheck != nil {
					m.onCheck()
				}
				if m.checkErr != nil {
					return m.checkErr
				}
				if res.Grounded = m.grounded; !res.Grounded {
					res.Issues = []string{"hunt lead invents telemetry"}
				}
				return nil
			}
			return fmt.Errorf("unexpected JSON system: %s", system)
		},
	}
}

// fails reports whether the hunt lead writer fails for this prompt.
func (m *heldLeadModel) fails(prompt string) bool {
	if m.writeErr == nil || len(m.failFor) == 0 {
		return m.writeErr != nil
	}
	for _, title := range m.failFor {
		if strings.Contains(prompt, "## Brief title\n"+title+"\n") {
			return true
		}
	}
	return false
}

// askedAbout counts the hunt lead requests for the brief with this title.
func (m *heldLeadModel) askedAbout(title string) int {
	n := 0
	for _, prompt := range m.asked {
		if strings.Contains(prompt, "## Brief title\n"+title+"\n") {
			n++
		}
	}
	return n
}

func heldLeadItem() scraper.RawItem {
	return scraper.RawItem{
		SourceID: "unit42:loader", Source: "unit42", URL: "https://unit42.example/loader", Title: "Loader abuses scheduled tasks",
		Content: strings.Repeat("The loader creates a scheduled task named Updater for persistence. ", 30) + heldLeadItemOnly,
	}
}

func heldLeadPipeline(db *storage.DB, m *heldLeadModel, pub *gatedPublisher, build string) *Pipeline {
	return New(Config{DB: db, LLMClient: m.client(), Publisher: pub, AutoPublish: true, QualityThreshold: 3, Build: build, Logger: quietLogger()})
}

func mustDraft(t *testing.T, db *storage.DB, id string) *storage.Draft {
	t.Helper()
	draft, err := db.GetDraft(id)
	if err != nil || draft == nil {
		t.Fatalf("draft %s: %v", id, err)
	}
	return draft
}

// heldForCoverage is the brief of a draft as the pipeline holds it when the
// hunt lead of its brief failed the check, and the notes of that hold.
func heldForCoverage(t *testing.T) (briefYAML, notes string) {
	t.Helper()
	db := mustOpenTestDB(t)
	defer db.Close()
	if err := heldLeadPipeline(db, &heldLeadModel{}, &gatedPublisher{}, "").Process(context.Background(), []scraper.RawItem{heldLeadItem()}); err != nil {
		t.Fatal(err)
	}
	for draft, err := range db.DraftsWithStatus(storage.StatusPending) {
		if err != nil {
			t.Fatal(err)
		}
		if issues := ValidatePublicationConsistency(draft.BriefYAML); len(issues) != 1 || issues[0] != missingDetectionCoverageFinding {
			t.Fatalf("the fixture is not held for missing coverage alone: %v", issues)
		}
		encoded, err := json.Marshal([]string{storage.EditorialHoldNotePrefix + missingDetectionCoverageFinding})
		if err != nil {
			t.Fatal(err)
		}
		return draft.BriefYAML, string(encoded)
	}
	t.Fatal("the pipeline stored no held draft")
	return "", ""
}

// heldLeadVariant renames the fixture brief, so that several drafts can be
// told apart by their title.
func heldLeadVariant(t *testing.T, briefYAML, name string) (variant, title string) {
	t.Helper()
	if strings.Count(briefYAML, "-ttps\n") != 2 || strings.Count(briefYAML, "title: Loader abuses scheduled tasks\n") != 1 {
		t.Fatalf("the fixture brief changed shape:\n%s", briefYAML)
	}
	title = "Loader " + name + " abuses scheduled tasks"
	variant = strings.ReplaceAll(briefYAML, "-ttps\n", "-"+name+"\n")
	return strings.Replace(variant, "title: Loader abuses scheduled tasks\n", "title: "+title+"\n", 1), title
}

func TestHeldDraftIsAskedForItsHuntLeadOncePerBuild(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	m, pub := &heldLeadModel{}, &gatedPublisher{}
	cycle := func(p *Pipeline, items ...scraper.RawItem) {
		t.Helper()
		if err := p.Process(context.Background(), items); err != nil {
			t.Fatal(err)
		}
	}
	onlyDraft := func() *storage.Draft {
		t.Helper()
		var drafts []*storage.Draft
		for _, status := range []string{storage.StatusPending, storage.StatusApproved} {
			for draft, err := range db.DraftsWithStatus(status) {
				if err != nil {
					t.Fatal(err)
				}
				drafts = append(drafts, draft)
			}
		}
		if len(drafts) != 1 {
			t.Fatalf("drafts=%d, want one", len(drafts))
		}
		return drafts[0]
	}

	// The brief is assembled. Its hunt lead fails the check, so the draft is held.
	first := heldLeadPipeline(db, m, pub, "build one")
	cycle(first, heldLeadItem())
	held := onlyDraft()
	if len(m.asked) != 1 || !strings.Contains(m.asked[0], heldLeadItemOnly) || !hasEditorialHold(held.ValidationNotes) || len(pub.queued) != 0 {
		t.Fatalf("assembly: asked=%d notes=%s queued=%v; want one request from the item and a held draft", len(m.asked), held.ValidationNotes, pub.queued)
	}
	const corroboration = "Also reported by https://second.example/advisory"
	if err := db.AppendDraftReference(held.ID, corroboration); err != nil {
		t.Fatal(err)
	}
	held = onlyDraft()

	// The next cycle asks again, from the brief. The check refuses again.
	cycle(first)
	if len(m.asked) != 2 || len(m.checked) != 2 {
		t.Fatalf("the held draft was asked about %d times and checked %d times after one more cycle, want 2 and 2", len(m.asked), len(m.checked))
	}
	if ask := m.asked[1]; strings.Contains(ask, heldLeadItemOnly) || !strings.Contains(ask, heldLeadBriefOnly) {
		t.Fatalf("the lead was not written from the brief:\n%s", ask)
	}
	evidence, lead, _ := strings.Cut(m.checked[1], "## Generated Brief (YAML)")
	if strings.Contains(evidence, heldLeadItemOnly) || !strings.Contains(evidence, heldLeadBriefOnly) || !strings.Contains(lead, heldLeadText) {
		t.Fatalf("the lead was not checked against the brief:\n%s", m.checked[1])
	}
	for _, pipelineWritten := range []string{"source_assessment", "priority_signals", "published_at"} {
		if strings.Contains(m.asked[1], pipelineWritten) || strings.Contains(evidence, pipelineWritten) {
			t.Fatalf("the evidence for the lead carries %s, which the pipeline wrote", pipelineWritten)
		}
	}
	if after := onlyDraft(); after.BriefYAML != held.BriefYAML || after.ValidationNotes != held.ValidationNotes {
		t.Fatalf("a hunt lead that failed its check changed the draft:\n%s\n%s", after.BriefYAML, after.ValidationNotes)
	}

	// Neither the same build nor a restart of it asks a third time.
	cycle(first)
	cycle(heldLeadPipeline(db, m, pub, "build one"))
	if len(m.asked) != 2 {
		t.Fatalf("the same build asked %d times, want 2", len(m.asked))
	}

	// A later build asks once more. This time the check accepts the lead.
	m.grounded = true
	second := heldLeadPipeline(db, m, pub, "build two")
	cycle(second)
	revised := onlyDraft()
	if len(m.asked) != 3 || !strings.Contains(revised.BriefYAML, heldLeadText) {
		t.Fatalf("a later build: asked=%d, lead stored=%v; want 3 and a stored lead", len(m.asked), strings.Contains(revised.BriefYAML, heldLeadText))
	}
	if len(pub.queued) != 0 || !hasEditorialHold(revised.ValidationNotes) {
		t.Fatalf("the pass published the draft itself: queued=%v notes=%s", pub.queued, revised.ValidationNotes)
	}
	for _, note := range []string{huntLeadGeneratedNote, storage.EditorialHoldNotePrefix + missingDetectionCoverageFinding, corroboration} {
		if !strings.Contains(revised.ValidationNotes, note) {
			t.Fatalf("the notes of the revised draft lost %q: %s", note, revised.ValidationNotes)
		}
	}

	// The release of cleared holds publishes it in the next cycle, once.
	cycle(second)
	cycle(second)
	released := onlyDraft()
	if len(pub.queued) != 1 || pub.queued[0] != held.ID || len(m.asked) != 3 {
		t.Fatalf("queued=%v asked=%d; want the draft queued once and no further request", pub.queued, len(m.asked))
	}
	for _, note := range []string{huntLeadGeneratedNote, storage.EditorialHoldClearedPrefix + missingDetectionCoverageFinding, corroboration} {
		if !strings.Contains(released.ValidationNotes, note) {
			t.Fatalf("the notes of the released draft lost %q: %s", note, released.ValidationNotes)
		}
	}
	if hasEditorialHold(released.ValidationNotes) || !strings.Contains(released.BriefYAML, heldLeadText) {
		t.Fatalf("the released draft is still held or lost its lead: %s", released.ValidationNotes)
	}
}

func TestHuntLeadIsNotAskedForADraftThatStaysHeld(t *testing.T) {
	base, notes := heldForCoverage(t)
	db := mustOpenTestDB(t)
	defer db.Close()
	m, pub := &heldLeadModel{grounded: true}, &gatedPublisher{refuse: "RefusedWidget"}
	p := heldLeadPipeline(db, m, pub, "build one")
	now := time.Now().UTC()
	titles := map[string]string{}
	add := func(name string, edit func(string) string, age time.Duration) {
		t.Helper()
		briefYAML, title := heldLeadVariant(t, base, name)
		if edit != nil {
			briefYAML = edit(briefYAML)
		}
		titles[name] = title
		if err := db.CreateDraft(&storage.Draft{ID: name, Status: storage.StatusPending, Source: "fixture", SourceIDs: `["fixture:` + name + `"]`, BriefYAML: briefYAML, ValidationNotes: notes, CreatedAt: now.Add(-age)}); err != nil {
			t.Fatal(err)
		}
	}
	onlyCoverage := func(name string) {
		t.Helper()
		if issues := p.editorialIssues(mustDraft(t, db, name).BriefYAML); len(issues) != 1 || issues[0] != missingDetectionCoverageFinding {
			t.Fatalf("fixture %s is not held for missing coverage alone: %v", name, issues)
		}
	}

	add("plain", nil, time.Hour)
	add("aged", nil, 9*24*time.Hour)
	// The publication contract is asked only once the other checks pass.
	add("refused", func(s string) string { return strings.Replace(s, "summary: ", "summary: RefusedWidget. ", 1) }, time.Hour)
	// A CVE of a later year than the brief is a second finding.
	add("second", func(s string) string {
		return strings.Replace(s, "abuses scheduled tasks\n", "abuses scheduled tasks (CVE-2099-0001)\n", 1)
	}, time.Hour)
	titles["second"] += " (CVE-2099-0001)"
	if issues := p.editorialIssues(mustDraft(t, db, "second").BriefYAML); len(issues) < 2 {
		t.Fatalf("fixture second has one finding only: %v", issues)
	}
	// A brief about a CVE needs a recommendation to be held for coverage alone.
	const coveredCVE = "CVE-2026-0002"
	const oneLine = "content: The loader creates a scheduled task named Updater for persistence.\n"
	withCVE := func(s string) string {
		if strings.Count(s, oneLine) != 1 {
			t.Fatalf("the fixture brief changed shape:\n%s", s)
		}
		s = strings.Replace(s, oneLine, "content: |\n  ## Overview\n  The loader creates a scheduled task named Updater for persistence.\n\n  ## Recommendation\n  Remove the scheduled task named Updater from affected hosts until the vendor provides remediation.\n", 1)
		return s + "cves:\n  - id: " + coveredCVE + "\naction_plan:\n  immediate_actions:\n    - action: Remove the scheduled task named Updater from affected hosts.\n      evidence: The loader creates a scheduled task named Updater.\n"
	}
	add("covered", withCVE, time.Hour)
	published, _ := heldLeadVariant(t, base, "published")
	if err := db.CreateDraft(&storage.Draft{ID: "published", Status: storage.StatusApproved, Source: "fixture", SourceIDs: `["fixture:published"]`, BriefYAML: withCVE(published), CreatedAt: now.Add(-30 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"covered", "published"} {
		if err := db.IndexContent(&storage.ContentIndexEntry{CVEID: coveredCVE, DraftID: id, SourceID: "fixture:" + id, Source: "fixture"}); err != nil {
			t.Fatal(err)
		}
	}
	add("revising", nil, time.Hour)
	if err := db.CommitIngestion("", time.Time{}, []storage.IngestionCandidate{{SourceID: "fixture:revising", Source: "fixture", Revision: "second", Payload: "{}"}}); err != nil {
		t.Fatal(err)
	}
	add("updated", nil, time.Hour)
	if err := db.RecordDraftUpdateWithPublication("updated", mustDraft(t, db, "updated").BriefYAML, storage.UpdateEvent{At: now, Level: "L1", Summary: "added a reference"}, "fixture:updated-later", false); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"plain", "aged", "refused", "covered", "revising", "updated"} {
		onlyCoverage(name)
	}

	for cycle := 1; cycle <= 2; cycle++ {
		if err := p.retryHeldHuntLeads(context.Background(), now); err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]int{"plain": 1, "refused": 1, "aged": 0, "second": 0, "covered": 0, "revising": 0, "updated": 0} {
			if got := m.askedAbout(titles[name]); got != want {
				t.Errorf("cycle %d: the model was asked %d times about %s, want %d", cycle, got, name, want)
			}
		}
		if len(m.asked) != 2 {
			t.Fatalf("cycle %d: %d requests, want 2", cycle, len(m.asked))
		}
	}
	for name, want := range map[string]bool{"plain": true, "refused": false, "aged": false, "second": false, "covered": false, "revising": false, "updated": false} {
		if got := strings.Contains(mustDraft(t, db, name).BriefYAML, heldLeadText); got != want {
			t.Errorf("draft %s carries the generated lead=%v, want %v", name, got, want)
		}
	}
	if len(pub.queued) != 0 {
		t.Fatalf("the pass queued %v", pub.queued)
	}
}

func TestHeldHuntLeadsAreAskedForInBatchesNewestFirst(t *testing.T) {
	base, notes := heldForCoverage(t)
	db := mustOpenTestDB(t)
	defer db.Close()
	m := &heldLeadModel{}
	p := heldLeadPipeline(db, m, &gatedPublisher{}, "build one")
	now := time.Now().UTC()
	const extra = 2
	titles := make([]string, heldHuntLeadBatch+extra)
	for i := range titles {
		// The lowest numbers are the oldest drafts.
		name := fmt.Sprintf("n%02d", i)
		briefYAML, title := heldLeadVariant(t, base, name)
		titles[i] = title
		if err := db.CreateDraft(&storage.Draft{ID: name, Status: storage.StatusPending, Source: "fixture", SourceIDs: `["fixture:` + name + `"]`, BriefYAML: briefYAML, ValidationNotes: notes, CreatedAt: now.Add(-time.Duration(len(titles)-i) * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.retryHeldHuntLeads(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	if len(m.asked) != heldHuntLeadBatch {
		t.Fatalf("the first cycle asked about %d drafts, want its batch of %d", len(m.asked), heldHuntLeadBatch)
	}
	for i, title := range titles {
		if got, want := m.askedAbout(title), i >= extra; (got == 1) != want {
			t.Fatalf("draft %d of %d (oldest first) was asked about %d times in the first cycle; the newest %d come first", i, len(titles), got, heldHuntLeadBatch)
		}
	}
	// The following cycles run later. The records of the first must hold.
	for cycle := 1; cycle <= 2; cycle++ {
		if err := p.retryHeldHuntLeads(context.Background(), now.Add(time.Duration(cycle)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	for i, title := range titles {
		if got := m.askedAbout(title); got != 1 {
			t.Fatalf("draft %d was asked about %d times after three cycles, want 1", i, got)
		}
	}
}

// A request that got no usable answer says little about the draft: the
// provider may be down, or the answer did not decode this once. It must not
// use up the attempt of the build, and it must not be repeated without end or
// at the cost of the other drafts either. The build leaves the draft alone
// for a pause, asks again behind the drafts it has not asked about yet, and
// stops after a few such requests in a row.
func TestUnansweredHuntLeadRequestsArePacedAndBounded(t *testing.T) {
	base, notes := heldForCoverage(t)
	now := time.Now().UTC()
	const pause = heldHuntLeadUnansweredPause
	setup := func(t *testing.T, drafts int) (*storage.DB, *heldLeadModel, []string) {
		t.Helper()
		db := mustOpenTestDB(t)
		t.Cleanup(func() { db.Close() })
		titles := make([]string, drafts)
		for i := range titles {
			// The lowest numbers are the oldest drafts.
			name := fmt.Sprintf("n%02d", i)
			briefYAML, title := heldLeadVariant(t, base, name)
			titles[i] = title
			if err := db.CreateDraft(&storage.Draft{ID: name, Status: storage.StatusPending, Source: "fixture", SourceIDs: `["fixture:` + name + `"]`, BriefYAML: briefYAML, ValidationNotes: notes, CreatedAt: now.Add(-time.Duration(drafts-i) * time.Minute)}); err != nil {
				t.Fatal(err)
			}
		}
		return db, &heldLeadModel{grounded: true}, titles
	}
	// Every cycle runs in a new pipeline: what a build knows about its
	// requests has to survive a restart.
	cycle := func(t *testing.T, db *storage.DB, m *heldLeadModel, build string, at time.Time) {
		t.Helper()
		if err := heldLeadPipeline(db, m, &gatedPublisher{}, build).retryHeldHuntLeads(context.Background(), at); err != nil {
			t.Fatal(err)
		}
	}
	hasLead := func(t *testing.T, db *storage.DB, i int) bool {
		t.Helper()
		return strings.Contains(mustDraft(t, db, fmt.Sprintf("n%02d", i)).BriefYAML, heldLeadText)
	}

	t.Run("an outage", func(t *testing.T) {
		const drafts = heldHuntLeadUnansweredLimit + 2
		db, m, titles := setup(t, drafts)
		m.writeErr = &llm.HTTPError{StatusCode: 503}
		cycle(t, db, m, "build one", now)
		if len(m.asked) != heldHuntLeadUnansweredLimit {
			t.Fatalf("a cycle sent %d requests during an outage, want it to end after %d", len(m.asked), heldHuntLeadUnansweredLimit)
		}
		// Short cycles follow. Each draft is tried once and none twice.
		for minutes := 1; minutes <= 3; minutes++ {
			cycle(t, db, m, "build one", now.Add(time.Duration(minutes)*time.Minute))
		}
		for i, title := range titles {
			if got := m.askedAbout(title); got != 1 {
				t.Fatalf("draft %d was asked about %d times in four cycles of an outage, want once", i, got)
			}
		}
		// The provider is back and the pause of every draft is over.
		m.writeErr = nil
		cycle(t, db, m, "build one", now.Add(pause+3*time.Minute))
		for i := range titles {
			if !hasLead(t, db, i) {
				t.Errorf("draft %d has no lead after the outage: its attempt was used up", i)
			}
		}
		if len(m.asked) != 2*drafts {
			t.Fatalf("requests=%d, want one per draft during the outage and one after it", len(m.asked))
		}
	})

	t.Run("a draft that is never answered", func(t *testing.T) {
		db, m, titles := setup(t, 3)
		// The newest draft is asked about first, and the answer for it never
		// decodes.
		m.writeErr, m.failFor = errors.New("parsing LLM JSON response: unexpected end of JSON input"), titles[2:]
		at := now
		cycle(t, db, m, "build one", at)
		if len(m.asked) != 3 || !hasLead(t, db, 0) || !hasLead(t, db, 1) || hasLead(t, db, 2) {
			t.Fatalf("asked=%d; want the one request without an answer not to end the pass for the two drafts behind it", len(m.asked))
		}
		cycle(t, db, m, "build one", at.Add(pause-time.Minute))
		if got := m.askedAbout(titles[2]); got != 1 {
			t.Fatalf("the draft was asked about %d times within the pause, want 1", got)
		}
		for range heldHuntLeadUnansweredTries + 2 {
			at = at.Add(pause)
			cycle(t, db, m, "build one", at)
		}
		if got := m.askedAbout(titles[2]); got != heldHuntLeadUnansweredTries {
			t.Fatalf("a request that fails the same way every time was made %d times by one build, want %d", got, heldHuntLeadUnansweredTries)
		}
		// A later build may have corrected the writer. It asks again, with
		// tries of its own.
		cycle(t, db, m, "build two", at)
		cycle(t, db, m, "build two", at.Add(pause))
		if got := m.askedAbout(titles[2]); got != heldHuntLeadUnansweredTries+2 {
			t.Fatalf("requests=%d, want %d: a later build asks again and has its own tries", got, heldHuntLeadUnansweredTries+2)
		}
		if m.askedAbout(titles[0]) != 1 || m.askedAbout(titles[1]) != 1 {
			t.Fatal("a draft that was answered was asked about again")
		}
	})

	t.Run("drafts that are never answered do not keep the others waiting", func(t *testing.T) {
		db, m, titles := setup(t, 6)
		// The three newest drafts are asked about first, and the provider
		// refuses their requests every time.
		m.writeErr, m.failFor = &llm.HTTPError{StatusCode: 400}, titles[3:]
		cycle(t, db, m, "build one", now)
		if len(m.asked) != heldHuntLeadUnansweredLimit {
			t.Fatalf("the first cycle sent %d requests, want it to end after %d without an answer", len(m.asked), heldHuntLeadUnansweredLimit)
		}
		// The next cycle runs when those three may be asked about again.
		at := now.Add(pause)
		cycle(t, db, m, "build one", at)
		for i := range 3 {
			if !hasLead(t, db, i) {
				t.Fatalf("draft %d was not reached: the drafts that got no answer were asked about first again", i)
			}
		}
		for range heldHuntLeadUnansweredTries + 2 {
			at = at.Add(pause)
			cycle(t, db, m, "build one", at)
		}
		if want := 3 + 3*heldHuntLeadUnansweredTries; len(m.asked) != want {
			t.Fatalf("requests=%d, want %d: one for each draft that was answered and %d for each that never was", len(m.asked), want, heldHuntLeadUnansweredTries)
		}
	})
}

// The evidence for the lead of a held draft is what the model wrote about the
// threat and the fact checker accepted, with the most telling parts first:
// the writer reads a bounded text, and what the pipeline added is no finding.
func TestHuntLeadEvidenceOfAHeldBriefIsItsFactCheckedText(t *testing.T) {
	const brief = `id: brief-2026-12-24-widget
slug: 2026-12-widget
title: WidgetServer flaw exploited
summary: Attackers exploit WidgetServer.
severity: critical
published_at: 2026-12-24T00:00:00Z
content: |
  ## Overview
  The attackers drop a web shell named w.jsp.
tags:
  - widget-tag
references:
  - https://vendor.example/advisory-77
threat_actor: ExampleGroup
affected_vendors:
  - WidgetCorp
affected_products:
  - WidgetServer Enterprise
affected_os:
  - Solaris
cves:
  - id: CVE-2026-0003
    cvss: 9.8
    cvss_vector: CVSS:3.1/AV:N
    epss: 0.9731
    epss_percentile: 0.9987
    kev: true
    kev_status: "true"
iocs:
  - type: ip
    value: 192.0.2.44
ttps:
  - tactic_id: TA0003
    technique_id: T1505
    technique_name: Server Software Component
    evidence: The attackers drop a web shell.
action_plan:
  immediate_actions:
    - action: Remove w.jsp from the web root.
      evidence: The attackers drop a web shell named w.jsp.
priority: P1
priority_score: 91
priority_signals:
  - kev-listed
exploited: true
has_poc: true
exploitation_evidence:
  status: confirmed
source_assessment:
  reliability: established
`
	evidence := briefHuntLeadEvidence(&storage.Draft{ID: "held", BriefYAML: brief})
	if evidence.written != evidence.checked || evidence.url != "" || evidence.title != "WidgetServer flaw exploited" {
		t.Fatalf("the lead is written from one text and checked against another, or carries an item URL: %+v", evidence)
	}
	for _, fact := range []string{"WidgetServer flaw exploited", "Attackers exploit WidgetServer.", "web shell named w.jsp", "ExampleGroup", "WidgetCorp", "WidgetServer Enterprise", "Solaris", "CVE-2026-0003", "192.0.2.44", "T1505", "Remove w.jsp from the web root."} {
		if !strings.Contains(evidence.written, fact) {
			t.Errorf("the evidence lacks %q:\n%s", fact, evidence.written)
		}
	}
	for _, added := range []string{"9.8", "CVSS:3.1", "0.9731", "0.9987", "kev", "critical", "widget-tag", "vendor.example", "P1", "91", "confirmed", "established", "has_poc", "exploited:", "brief-2026-12-24-widget", "2026-12-widget", "published_at"} {
		if strings.Contains(evidence.written, added) {
			t.Errorf("the evidence carries %q, which the pipeline wrote or no lead needs:\n%s", added, evidence.written)
		}
	}
	last := -1
	for _, field := range []string{"title:", "summary:", "ttps:", "content:", "cves:", "iocs:", "action_plan:"} {
		at := strings.Index(evidence.written, "\n"+field)
		if field == "title:" {
			at = strings.Index(evidence.written, field)
		}
		if at <= last {
			t.Fatalf("%s is not where a cut of a long brief spares it:\n%s", field, evidence.written)
		}
		last = at
	}
}

func TestHeldHuntLeadWaitsForPaidWork(t *testing.T) {
	base, notes := heldForCoverage(t)
	now := time.Now().UTC()
	setup := func(t *testing.T) (*storage.DB, *heldLeadModel) {
		t.Helper()
		db := mustOpenTestDB(t)
		t.Cleanup(func() { db.Close() })
		if err := db.CreateDraft(&storage.Draft{ID: "held", Status: storage.StatusPending, Source: "fixture", SourceIDs: `["fixture:held"]`, BriefYAML: base, ValidationNotes: notes, CreatedAt: now.Add(-time.Hour)}); err != nil {
			t.Fatal(err)
		}
		return db, &heldLeadModel{grounded: true}
	}
	config := func(db *storage.DB, m *heldLeadModel) Config {
		return Config{DB: db, LLMClient: m.client(), Publisher: &gatedPublisher{}, AutoPublish: true, QualityThreshold: 3, Build: "build one", Logger: quietLogger()}
	}

	t.Run("paid work is not admitted", func(t *testing.T) {
		db, m := setup(t)
		cfg := config(db, m)
		cfg.PaidAdmission = paidadmission.New()
		p := New(cfg)
		_ = p.Process(context.Background(), nil)
		if err := p.retryHeldHuntLeads(context.Background(), now); err != nil {
			t.Fatal(err)
		}
		if len(m.asked) != 0 {
			t.Fatalf("the model was asked %d times while paid work was not admitted", len(m.asked))
		}
		cfg.PaidAdmission.Release()
		if err := p.Process(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
		if len(m.asked) != 1 {
			t.Fatalf("the model was asked %d times once paid work was admitted, want 1", len(m.asked))
		}
	})

	t.Run("the check before paid work fails", func(t *testing.T) {
		db, m := setup(t)
		cfg := config(db, m)
		refused := errors.New("publication path is not ready")
		cfg.BeforePaidWork = func(context.Context) error { return refused }
		if err := New(cfg).Process(context.Background(), nil); !errors.Is(err, refused) || len(m.asked) != 0 {
			t.Fatalf("err=%v asked=%d; want the refusal and no request", err, len(m.asked))
		}
	})

	for name, unanswered := range map[string]func(*heldLeadModel){
		"a deferred request":                      func(m *heldLeadModel) { m.writeErr = paidadmission.ErrDeferred },
		"a deferred check":                        func(m *heldLeadModel) { m.checkErr = paidadmission.ErrDeferred },
		"a request the provider failed":           func(m *heldLeadModel) { m.writeErr = &llm.HTTPError{StatusCode: 503} },
		"a check that did not reach the provider": func(m *heldLeadModel) { m.checkErr = &llm.RequestError{Err: errors.New("connection refused")} },
		// The writer's client reports an answer that does not decode with an
		// untyped error, the check's client with a typed one.
		"an answer that does not decode": func(m *heldLeadModel) {
			m.writeErr = errors.New("parsing LLM JSON response: invalid character 'T' looking for beginning of value")
		},
		"a verdict that does not decode": func(m *heldLeadModel) { m.checkErr = &llm.OutputError{Err: errors.New("empty answer")} },
		"an empty answer":                func(m *heldLeadModel) { m.writeErr = errors.New("empty response from Vertex AI") },
	} {
		t.Run(name+" is not the attempt of the build", func(t *testing.T) {
			db, m := setup(t)
			p := New(config(db, m))
			unanswered(m)
			for _, at := range []time.Time{now, now.Add(time.Minute)} {
				if err := p.retryHeldHuntLeads(context.Background(), at); err != nil {
					t.Fatal(err)
				}
			}
			if len(m.asked) != 1 {
				t.Fatalf("asked=%d; want the request made once and not again within the pause", len(m.asked))
			}
			m.writeErr, m.checkErr = nil, nil
			if err := p.retryHeldHuntLeads(context.Background(), now.Add(heldHuntLeadUnansweredPause)); err != nil {
				t.Fatal(err)
			}
			if len(m.asked) != 2 || !strings.Contains(mustDraft(t, db, "held").BriefYAML, heldLeadText) {
				t.Fatalf("asked=%d; want the request repeated by the same build after the pause and its lead stored", len(m.asked))
			}
		})
	}

	for name, stopped := range map[string]func(*heldLeadModel){
		"an answer the provider blocked": func(m *heldLeadModel) { m.writeErr = &llm.FinishReasonError{Reason: "SAFETY"} },
		"a verdict the provider cut off": func(m *heldLeadModel) { m.checkErr = &llm.FinishReasonError{Reason: "MAX_TOKENS"} },
	} {
		t.Run(name+" is the attempt of the build", func(t *testing.T) {
			db, m := setup(t)
			p := New(config(db, m))
			stopped(m)
			for _, at := range []time.Time{now, now.Add(heldHuntLeadUnansweredPause), now.Add(2 * heldHuntLeadUnansweredPause)} {
				if err := p.retryHeldHuntLeads(context.Background(), at); err != nil {
					t.Fatal(err)
				}
			}
			if len(m.asked) != 1 {
				t.Fatalf("the same build repeated a request the provider stops every time: asked=%d, want 1", len(m.asked))
			}
		})
	}

	t.Run("a draft that changed while the model was asked is asked again", func(t *testing.T) {
		db, m := setup(t)
		p := New(config(db, m))
		const corroboration = "Also reported by https://second.example/advisory"
		m.onAsk = func() {
			m.onAsk = nil
			if err := db.AppendDraftReference("held", corroboration); err != nil {
				t.Error(err)
			}
		}
		if err := p.retryHeldHuntLeads(context.Background(), now); err != nil {
			t.Fatal(err)
		}
		if after := mustDraft(t, db, "held"); strings.Contains(after.BriefYAML, heldLeadText) || !strings.Contains(after.ValidationNotes, corroboration) {
			t.Fatalf("a lead was written over a draft that changed meanwhile: %s", after.ValidationNotes)
		}
		if err := p.retryHeldHuntLeads(context.Background(), now); err != nil {
			t.Fatal(err)
		}
		after := mustDraft(t, db, "held")
		if len(m.asked) != 2 || !strings.Contains(after.BriefYAML, heldLeadText) || !strings.Contains(after.ValidationNotes, corroboration) || !strings.Contains(after.ValidationNotes, huntLeadGeneratedNote) {
			t.Fatalf("asked=%d notes=%s; want the changed draft asked about again and its lead stored beside the new note", len(m.asked), after.ValidationNotes)
		}
	})

	t.Run("a request cut off by a stopping run is not the attempt of the build", func(t *testing.T) {
		db, m := setup(t)
		p := New(config(db, m))
		stopping, stop := context.WithCancel(context.Background())
		m.onAsk, m.writeErr = stop, context.Canceled
		if err := p.retryHeldHuntLeads(stopping, now); err != nil {
			t.Fatal(err)
		}
		// The run that is stopping asks nothing more.
		later := now.Add(heldHuntLeadUnansweredPause)
		if err := p.retryHeldHuntLeads(stopping, later); err != nil || len(m.asked) != 1 {
			t.Fatalf("err=%v asked=%d; want no request from a run that is stopping", err, len(m.asked))
		}
		m.onAsk, m.writeErr = nil, nil
		if err := p.retryHeldHuntLeads(context.Background(), later); err != nil {
			t.Fatal(err)
		}
		if len(m.asked) != 2 || !strings.Contains(mustDraft(t, db, "held").BriefYAML, heldLeadText) {
			t.Fatalf("asked=%d; want the request repeated by the next run of the same build and its lead stored", len(m.asked))
		}
	})

	t.Run("publication is switched off", func(t *testing.T) {
		db, m := setup(t)
		cfg := config(db, m)
		cfg.AutoPublish = false
		if err := New(cfg).retryHeldHuntLeads(context.Background(), now); err != nil || len(m.asked) != 0 {
			t.Fatalf("err=%v asked=%d; want no request for a draft nothing will release", err, len(m.asked))
		}
	})
}

// A revision of a draft's own source is never applied to the draft: the
// pipeline keeps it for an editor. The release of cleared holds published the
// draft all the same, as news, with the text its source had changed since.
// In seven days 15 of 294 held drafts had such a revision waiting.
//
// What can go wrong: such a draft is published; it stays held after the
// revision is finished; a draft is kept back by a queued row that is its own
// finished revision, or by a revision of another source.
func TestHeldDraftIsNotReleasedWhileItsSourceHasAnUnfinishedRevision(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	p := New(Config{DB: db, Publisher: &gatedPublisher{}, AutoPublish: true, Logger: quietLogger()})
	now := time.Now().UTC()
	held := fmt.Sprintf(`["%sCVE brief requires a substantive recommendation"]`, storage.EditorialHoldNotePrefix)
	for i, id := range []string{"revised", "revised-first", "finished", "unrelated"} {
		briefYAML := strings.NewReplacer("brief-canonical-widget", "brief-"+id, "canonical-widget", id).Replace(recoveryBase) + recoveryNarrative
		if issues := p.editorialIssues(briefYAML); len(issues) != 0 {
			t.Fatalf("fixture meant to pass has findings: %v", issues)
		}
		// Each draft has two sources. The queued revisions are of the second.
		if err := db.CreateDraft(&storage.Draft{ID: id, Status: storage.StatusPending, Source: "fixture", SourceIDs: `["fixture:first-of-` + id + `","fixture:` + id + `"]`, BriefYAML: briefYAML, ValidationNotes: held, CreatedAt: now.Add(time.Duration(i-10) * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	queue := func(sourceID, revision string) storage.IngestionCandidate {
		return storage.IngestionCandidate{SourceID: sourceID, Source: "fixture", Revision: revision, Payload: "{}"}
	}
	// The source of a real draft was seen at the revision the draft was made
	// from. A later revision of it is queued for two of the drafts.
	const title = "WidgetServer security advisory"
	for _, sourceID := range []string{"fixture:revised", "fixture:first-of-revised-first", "fixture:finished"} {
		if err := db.MarkSeenRevision(sourceID, "fixture", title, "first"); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.CommitIngestion("", time.Time{}, []storage.IngestionCandidate{queue("fixture:revised", "second"), queue("fixture:first-of-revised-first", "second"), queue("fixture:finished", "first"), queue("fixture:another-item", "first")}); err != nil {
		t.Fatal(err)
	}
	released := func() string {
		t.Helper()
		if err := p.releaseClearedEditorialHolds(now); err != nil {
			t.Fatal(err)
		}
		intents, err := db.ListPublicationIntents()
		if err != nil {
			t.Fatal(err)
		}
		ids := make([]string, len(intents))
		for i, intent := range intents {
			ids[i] = intent.DraftID
		}
		// This regression checks exactly which drafts are released at each
		// phase, including duplicates; publication queue order is unrelated.
		slices.Sort(ids)
		return strings.Join(ids, ",")
	}
	if got := released(); got != "finished,unrelated" {
		t.Fatalf("released %q, want finished,unrelated: a draft whose source has an unfinished revision stays held, the others do not", got)
	}
	// The operator, or a replay, finishes the revisions.
	for _, sourceID := range []string{"fixture:revised", "fixture:first-of-revised-first"} {
		if err := db.MarkSeenRevision(sourceID, "fixture", title, "second"); err != nil {
			t.Fatal(err)
		}
	}
	if got := released(); got != "finished,revised,revised-first,unrelated" {
		t.Fatalf("released %q, want the drafts released once the revisions of their sources are finished", got)
	}
}
