package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/failures"
	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// writingStage names the step that a request to the simulated service is for.
func writingStage(request string) string {
	for text, stage := range map[string]string{
		"evaluating incoming content": "quality", "Extract structured threat data": "extraction", "writing detection-focused threat briefs": "assembly",
		"You are a senior detection engineer": "rules", "You are a fact-checking assistant": "grounding", "Revise the threat brief to contain only claims": "correction",
		"You fix Sigma detection rules": "repair",
	} {
		if strings.Contains(request, text) {
			return stage
		}
	}
	return "other"
}

const loaderRuleTitle = "Rundll32 Loads a DLL From ProgramData"

// writingAnswers answers every step for a report about a DLL loader.
func writingAnswers() map[string]string {
	encode := func(v any) string { raw, _ := json.Marshal(v); return string(raw) }
	event := func(command string) []any {
		return []any{map[string]any{"field": "Image", "value": `C:\Windows\System32\rundll32.exe`}, map[string]any{"field": "CommandLine", "value": command}}
	}
	return map[string]string{
		"quality":    `{"credibility":5,"actionability":5,"novelty":5,"summary":"ok"}`,
		"extraction": encode(map[string]any{"affected_products": []any{"Harbor"}, "affected_vendors": []any{"Example"}, "summary": "A loader runs through rundll32."}),
		"assembly": encode(map[string]any{
			"id": "brief-2026-12-01-harbor", "slug": "2026-12-harbor", "title": "Harbor servers: a loader runs through rundll32", "severity": "high",
			"summary": "Attackers ran a DLL from ProgramData through rundll32 on Harbor servers.", "content": "## Overview\n\nAttackers ran a DLL from ProgramData through rundll32 on Harbor servers.",
			"affected_products": []any{"Harbor"}, "references": []any{"https://source.example/loader"},
			"action_plan": map[string]any{"immediate_actions": []any{map[string]any{"action": "Look for DLL files in ProgramData on Harbor servers.", "evidence": "The attackers ran a DLL from ProgramData."}}},
		}),
		"rules": encode(map[string]any{"behaviors": []any{}, "rules": []any{map[string]any{
			"title": loaderRuleTitle, "description": "Detects rundll32 loading a DLL from ProgramData.", "source_quote": `The attackers ran rundll32.exe C:\ProgramData\update.dll,Start`,
			"category": "process_creation", "product": "windows", "condition": "selection", "level": "high", "confidence": "high", "falsepositives": []any{"Installers"}, "required_telemetry": []any{},
			"matches": []any{map[string]any{"selection": "selection", "field": "Image", "modifier": "endswith", "values": []any{`\rundll32.exe`}}, map[string]any{"selection": "selection", "field": "CommandLine", "modifier": "contains", "values": []any{`\ProgramData\`}}},
			"tests": []any{
				map[string]any{"name": "loader", "should_match": true, "event": event(`rundll32.exe C:\ProgramData\update.dll,Start`)},
				map[string]any{"name": "control panel", "should_match": false, "event": event(`rundll32.exe shell32.dll,Control_RunDLL`)},
			},
		}}}),
		"grounding": `{"issues":[]}`,
	}
}

const loaderCommand = `rundll32.exe C:\ProgramData\update.dll,Start`

// writingBench runs one report through a pipeline whose models answer in
// batches only, and can restart the pipeline on the same database.
type writingBench struct {
	*testing.T
	service *batchService
	answers map[string]string
	path    string
	db      *storage.DB
	p       *Pipeline
	item    scraper.RawItem
	change  func(*Config) // for a pipeline with other models or settings
	online  func(stage string, out any) error
}

// onlineModel answers the requests that no batch takes.
type onlineModel struct {
	noopLLM
	b *writingBench
}

func (m onlineModel) GenerateStructured(ctx context.Context, _, _ string, _ *llm.Schema, out any) error {
	return m.GenerateJSON(ctx, "", "", out)
}

func (m onlineModel) GenerateJSON(ctx context.Context, _, _ string, out any) error {
	stage := llm.CallMetadataFromContext(ctx).Stage
	if m.b.online != nil {
		return m.b.online(stage, out)
	}
	m.b.Errorf("%s ran online", stage)
	return fmt.Errorf("online")
}

func newWritingBench(t *testing.T, length int) *writingBench {
	t.Helper()
	sentence := "The attackers ran " + loaderCommand + " on Harbor servers after they had signed in. "
	b := &writingBench{T: t, answers: writingAnswers(), path: filepath.Join(t.TempDir(), "writing.db"), item: scraper.RawItem{
		SourceID: "research:loader", Source: "research", URL: "https://source.example/loader", Title: "A loader on Harbor servers", Enriched: true,
		Content: strings.Repeat(sentence, length/len(sentence)+1),
	}}
	b.service = &batchService{answer: func(_, request string) string { return b.answers[writingStage(request)] }}
	useBatchService(t, b.service)
	b.restart()
	t.Cleanup(func() { _ = b.db.Close() })
	return b
}

func (b *writingBench) restart() {
	b.Helper()
	if b.db != nil {
		if err := b.db.Close(); err != nil {
			b.Fatal(err)
		}
	}
	var err error
	if b.db, err = storage.Open(b.path); err != nil {
		b.Fatal(err)
	}
	model := func(name string) llm.Client { return batchTestClient(b.T, b.db, name, onlineModel{b: b}) }
	cfg := Config{DB: b.db, LLMClient: model("small"), ReportLLMClient: model("large"), RulesLLMClient: model("expert"), GroundingReviewLLMClient: model("second"), DeepThinking: true, Logger: quietLogger(), QualityThreshold: 1, RetryBackoff: -time.Second}
	if b.change != nil {
		b.change(&cfg)
	}
	b.p = New(cfg)
}

// visit offers the report to the pipeline like one poll does.
func (b *writingBench) visit(times int) {
	b.Helper()
	for range times {
		time.Sleep(2 * time.Millisecond) // a waiting item is due again after one
		if err := b.p.Process(context.Background(), []scraper.RawItem{b.item}); err != nil {
			b.Fatal(err)
		}
	}
}

func (b *writingBench) drafts() (out []string) {
	b.Helper()
	for draft, err := range b.db.DraftsWithStatus(storage.StatusPending) {
		if err != nil {
			b.Fatal(err)
		}
		out = append(out, draft.BriefYAML)
	}
	return out
}

func (b *writingBench) draft() string {
	b.Helper()
	got := b.drafts()
	if len(got) != 1 {
		b.Fatalf("%d drafts, requests %s", len(got), b.service.stages())
	}
	return got[0]
}

// A new report goes through every model in a batch, at half the price, and a
// restart while one of them works changes nothing. Failure cases: a step runs
// online all the same; the brief or its rules are bought again on a later
// visit; a report has no due time while its request waits, so that it would
// wait a day for its turn after a crash; the small model writes the brief of an
// article, of which it leaves out more; the more expensive report model writes
// one for a short source; a register entry gets rules.
func TestBriefAndRulesAreWrittenInBatches(t *testing.T) {
	const article = "small:quality small:extraction large:assembly expert:rules small:grounding/deep"
	for name, tc := range map[string]struct {
		length   int
		title    string
		waitsFor string
		requests string
	}{
		"article, waiting for the brief": {longReport, "A loader on Harbor servers", "assembly", article},
		"article, waiting for the rules": {longReport, "A loader on Harbor servers", "rules", article},
		"short report":                   {300, "A loader on Harbor servers", "rules", "small:quality small:extraction small:assembly expert:rules small:grounding"},
		"register entry":                 {300, "CVE-2099-4002 in Harbor", "assembly", "small:quality small:extraction small:assembly small:grounding"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newWritingBench(t, tc.length)
			b.item.Title = tc.title
			var unsaved []string
			b.service.created = func(step string) {
				if cp, err := b.db.GetProcessingCheckpoint(b.item.SourceID); step == tc.waitsFor && (err != nil || cp == nil || cp.RetryAt.IsZero()) {
					unsaved = append(unsaved, fmt.Sprintf("%s: %+v, %v", step, cp, err))
				}
			}
			b.service.setRunning(tc.waitsFor, true)
			b.visit(4)
			b.restart()
			b.visit(2)
			if got := b.drafts(); len(got) != 0 {
				t.Fatalf("the brief was finished without its %s:\n%s", tc.waitsFor, got[0])
			}
			b.service.setRunning(tc.waitsFor, false)
			b.visit(2)
			if got := b.draft(); strings.Contains(got, loaderRuleTitle) != strings.Contains(tc.requests, "expert:rules") {
				t.Errorf("draft:\n%s", got)
			}
			if got := b.service.stages(); got != tc.requests {
				t.Errorf("requests = %s\nwant       %s", got, tc.requests)
			}
			if len(unsaved) > 0 {
				t.Errorf("saved without a due time when the job started: %s", unsaved)
			}
		})
	}
}

// The main model overlooks errors in a long brief and writes weaker rules unless
// it thinks longer. Failure cases: it does not think longer there; it does for
// steps that gain nothing, or although nobody asked for it; a larger model that
// needs no more than its default does.
func TestMainModelThinksLongerWhereItPaysOff(t *testing.T) {
	alone := func(cfg *Config) { cfg.ReportLLMClient, cfg.RulesLLMClient = nil, nil }
	for name, tc := range map[string]struct {
		length   int
		rules    string
		change   func(*Config)
		requests string
	}{
		"article":      {longReport, "", alone, "small:quality small:extraction small:assembly small:rules/deep small:grounding/deep"},
		"short report": {300, "", alone, "small:quality small:extraction small:assembly small:rules/deep small:grounding"},
		"faulty rule":  {300, "Control_RunDLL", alone, "small:quality small:extraction small:assembly small:rules/deep small:repair/deep small:grounding"},
		"switched off": {longReport, "", func(cfg *Config) { alone(cfg); cfg.DeepThinking = false }, "small:quality small:extraction small:assembly small:rules small:grounding"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newWritingBench(t, tc.length)
			if tc.rules != "" { // matches the wrong event
				b.answers["rules"] = strings.Replace(b.answers["rules"], `\\ProgramData\\"]`, tc.rules+`"]`, 1)
				b.answers["repair"] = `{"selections":[{"name":"selection","fields":[{"field":"CommandLine","modifier":"contains","values":["\\ProgramData\\"]}]}],"condition":"selection"}`
			}
			b.change = tc.change
			b.restart()
			b.visit(4)
			b.draft()
			if got := b.service.stages(); got != tc.requests {
				t.Errorf("requests = %s\nwant       %s", got, tc.requests)
			}
		})
	}
}

// disputeOf is the answer of a check that finds one unsupported sentence.
func disputeOf(quote string) string {
	raw, _ := json.Marshal(map[string]any{"issues": []any{map[string]any{"kind": groundingKindUnsupported, "field": "content", "brief_quote": quote, "reason": "The source does not say so.", "subject": "", "source_quote": "", "source_evidence_id": ""}}})
	return string(raw)
}

const unsupportedSentence = "Operators sell the access to other groups."

// disputed lets the first brief hold an unsupported sentence, which the check
// finds and the correction removes.
func (b *writingBench) disputed() {
	b.service.answer = func(_, request string) string {
		switch stage := writingStage(request); {
		case stage == "assembly":
			return strings.Replace(b.answers[stage], `## Overview\n\n`, `## Overview\n\n`+unsupportedSentence+" ", 1)
		case stage == "grounding" && strings.Contains(request, unsupportedSentence):
			return disputeOf(unsupportedSentence)
		case stage == "correction":
			return b.answers["assembly"]
		default:
			return b.answers[stage]
		}
	}
}

// A correction returns the whole brief. Failure cases: an action that nobody
// disputed is gone afterwards, because the answer leaves it out; the expensive
// model makes the correction; the correction or the second opinion thinks
// longer, which costs more than it gains.
func TestCorrectedArticleKeepsItsActions(t *testing.T) {
	const claim, sentence = unsupportedSentence, "Attackers ran a DLL from ProgramData through rundll32 on Harbor servers."
	const requests = "small:quality small:extraction large:assembly expert:rules small:grounding/deep small:correction small:grounding/deep"
	for name, tc := range map[string]struct {
		recheck, requests string
	}{
		"settled":        {`{"issues":[]}`, requests},
		"still disputed": {disputeOf(sentence), requests + " second:grounding"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newWritingBench(t, longReport)
			b.service.answer = func(model, request string) string {
				switch stage := writingStage(request); {
				case stage == "correction":
					plan := strings.Index(b.answers["assembly"], `"action_plan"`)
					rest := strings.Index(b.answers["assembly"][plan:], `]},`)
					return b.answers["assembly"][:plan] + b.answers["assembly"][plan+rest+len(`]},`):]
				case stage == "assembly":
					return strings.Replace(b.answers[stage], `## Overview\n\n`, `## Overview\n\n`+claim+" ", 1)
				case stage == "grounding" && strings.Contains(request, claim):
					return disputeOf(claim)
				case stage == "grounding" && model == "small":
					return tc.recheck
				default:
					return b.answers[stage]
				}
			}
			b.visit(8)
			if got := b.draft(); strings.Contains(got, claim) || !strings.Contains(got, "Look for DLL files in ProgramData") {
				t.Errorf("draft:\n%s", got)
			}
			if got := b.service.stages(); got != tc.requests {
				t.Errorf("requests = %s\nwant       %s", got, tc.requests)
			}
		})
	}
}

// Failure cases: a report about an attack or a detection rule gets no rules;
// every register entry gets the expensive step; an exploited flaw does not.
func TestRulesAreWrittenWhereTheyPayOff(t *testing.T) {
	kev := scraper.NewKEVCatalog()
	if err := kev.Replace([]string{"CVE-2099-4001"}); err != nil {
		t.Fatal(err)
	}
	p := &Pipeline{kev: kev}
	entry := scraper.RawItem{Source: "nvd", Title: "CVE-2099-4002", Content: "Harbor before 2.4 has an injection flaw in /login."}
	with := func(change func(*scraper.RawItem)) scraper.RawItem { item := entry; change(&item); return item }
	for name, tc := range map[string]struct {
		item       scraper.RawItem
		extraction *ExtractionResult
		want       bool
	}{
		"register entry":     {entry, &ExtractionResult{}, false},
		"without extraction": {entry, nil, false},
		"short report":       {with(func(i *scraper.RawItem) { i.Title = "Loader started by Harbor" }), nil, true},
		"longest entry":      {with(func(i *scraper.RawItem) { i.Content = strings.Repeat("a", 4096) + " https://source.example/advisory" }), nil, false},
		"article about it":   {with(func(i *scraper.RawItem) { i.Content = strings.Repeat("a", longReport) }), nil, true},
		"detection rule":     {with(func(i *scraper.RawItem) { i.Source = "elastic" }), nil, true},
		"known exploited":    {with(func(i *scraper.RawItem) { i.Title = "CVE-2099-4001" }), nil, true},
		"reported exploited": {with(func(i *scraper.RawItem) { i.Content += " The flaw is actively exploited in the wild." }), nil, true},
		"exploited by model": {entry, &ExtractionResult{ActiveExploitation: true}, true},
		"public exploit": {with(func(i *scraper.RawItem) {
			i.Content += " The exploit has been disclosed to the public and may be used."
		}), nil, true},
		"exploit tracker": {with(func(i *scraper.RawItem) { i.Source = "sploitus" }), nil, true},
	} {
		if got := p.wantsRules(tc.item, tc.extraction); got != tc.want {
			t.Errorf("%s: rules wanted = %t, want %t", name, got, tc.want)
		}
	}
}

// The writer gets the public record of the CVE, which is read again on every
// visit. Failure case: another answer of the register, for example during an
// outage, changes the request, and the brief is bought again each time.
func TestWaitingBriefKeepsTheRecordItWasAskedWith(t *testing.T) {
	const cve = "CVE-2099-4001"
	b := newWritingBench(t, 300)
	b.item.Title += " " + cve
	b.item.Content += " The flaw is " + cve + "."
	b.p.cveVerifier.cache[cve] = verifiedAssemblyMeta(cve, "Harbor", "Update Harbor to 2.4.")
	b.service.setRunning("assembly", true)
	b.visit(2)
	b.restart()
	b.p.cveVerifier.cache[cve] = verifiedAssemblyMeta(cve, "Harbor", "Update Harbor to 2.5.")
	b.visit(1)
	b.service.setRunning("assembly", false)
	b.visit(3)
	b.draft()
	if got := strings.Count(b.service.stages(), "small:assembly"); got != 1 {
		t.Errorf("%d requests for the brief, want 1: %s", got, b.service.stages())
	}
}

// Failure cases: the request holds something that is another on the next visit,
// so that the brief is bought again and the first answer is never read: the
// month, or the vendor, which is looked for once more.
func TestWaitingBriefIsAskedForOnce(t *testing.T) {
	t.Run("month", func(t *testing.T) {
		p, prompts := evidenceAssemblyPipeline(t, NewCVEVerifier(nil, nil))
		state := processingCandidate{Item: scraper.RawItem{Source: "research", Title: "Loader", Content: "A loader."}, Writing: &briefWriting{Month: "2001-12"}}
		if err := p.writeBrief(context.Background(), &state); err != nil {
			t.Fatal(err)
		}
		if got := (*prompts)[0]; !strings.Contains(got, "slug prefix): 2001-12\n") {
			t.Errorf("request:\n%s", got)
		}
	})
	t.Run("vendor", func(t *testing.T) {
		b := newWritingBench(t, 300)
		b.item.Title = "CVE-2099-4002 in a web server"
		b.answers["extraction"] = `{"summary":"A flaw in a web server."}`
		calls := 0
		b.online = func(stage string, out any) error {
			if calls++; calls == 1 {
				return errors.New("unavailable")
			}
			return json.Unmarshal([]byte(`{"affected_vendors":["Example"],"affected_products":["Harbor"]}`), out)
		}
		b.service.setRunning("assembly", true)
		b.visit(3)
		b.service.setRunning("assembly", false)
		b.visit(3)
		b.draft()
		if got := strings.Count(b.service.stages(), "small:assembly"); got != 1 || calls == 0 {
			t.Errorf("%d requests for the brief, want 1; %d for the vendor", got, calls)
		}
	})
}

// A correction waits for its job like every other request. Failure case: the
// request holds the time at which its CVE was last looked up. That is every few
// minutes for a new CVE, and after each restart: every visit buys another
// correction, and none of them is ever read.
func TestWaitingCorrectionIsBoughtOnce(t *testing.T) {
	const cve = "CVE-2099-4001"
	b := newWritingBench(t, 300)
	b.item.Title += " " + cve
	b.answers["assembly"] = strings.Replace(b.answers["assembly"], "a loader runs", cve+" lets a loader run", 1)
	b.disputed()
	visits := 0
	visit := func(times int) {
		for range times {
			visits++
			meta := verifiedAssemblyMeta(cve, "Harbor", "Update Harbor to 2.4.")
			meta.Verification.CheckedAt = time.Now().Add(-time.Duration(visits) * time.Minute)
			b.p.cveVerifier.cache[cve] = meta
			b.visit(1)
		}
	}
	b.service.setRunning("correction", true)
	visit(6)
	b.restart()
	visit(3)
	b.service.setRunning("correction", false)
	visit(3)
	if got := b.draft(); strings.Contains(got, unsupportedSentence) {
		t.Errorf("draft:\n%s", got)
	}
	if got := strings.Count(b.service.stages(), "small:correction"); got != 1 {
		t.Errorf("%d corrections, want 1: %s", got, b.service.stages())
	}
}

// The parser warns about some rules that are right. Failure case: the model is
// asked to repair such a rule again after every later step of its brief.
func TestRuleIsRepairedOncePerBrief(t *testing.T) {
	b := newWritingBench(t, 300)
	b.answers["rules"] = strings.NewReplacer(`"modifier":"contains",`, ``, `"\\ProgramData\\"`, `"-NoProfile"`, `rundll32.exe C:\\ProgramData\\update.dll,Start"}`, `-NoProfile"}`).Replace(b.answers["rules"])
	b.answers["repair"] = `{"selections":[{"name":"selection","fields":[{"field":"CommandLine","values":["-NoProfile"]}]}],"condition":"selection"}`
	b.disputed()
	b.visit(12)
	if got := b.draft(); !strings.Contains(got, loaderRuleTitle) {
		t.Errorf("draft:\n%s", got)
	}
	if got := strings.Count(b.service.stages(), "expert:repair"); got != maxRuleRepairs {
		t.Errorf("%d repairs, want %d: %s", got, maxRuleRepairs, b.service.stages())
	}
}

// A rollback hands waiting items to a release that does not know this state. It
// starts an item of another policy again, but keeps one whose stage it does not
// know untouched, for good.
func TestWaitingBriefCanBeRolledBack(t *testing.T) {
	b := newWritingBench(t, 300)
	b.service.setRunning("assembly", true)
	b.visit(2)
	if _, state, _ := pendingCheckpoint(t, b.db, b.item.SourceID); state.Stage != "" || state.Writing == nil {
		t.Errorf("stage %q, writing %+v", state.Stage, state.Writing)
	}
}

// Failure case: the next visit asks for the brief of an accepted claim again at
// once, and so does every one after it.
func TestFailedBriefOfAClaimIsAskedForLater(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	client := &acceptedClaimLLM{claimRetryLLM: claimRetryLLM{grounded: true}}
	for visit := range 3 {
		ctx, _ := llm.WithStructuredBatch(context.Background())
		p := New(Config{DB: db, LLMClient: client, QualityThreshold: 1, Logger: quietLogger(), ProcessingPolicy: "provider/model-v1"})
		if err := p.processItem(ctx, claimRetryItem()); (err != nil) != (visit == 0) {
			t.Fatalf("visit %d: %v", visit, err)
		}
	}
	if client.assemblies != 1 || client.checks != 1 {
		t.Errorf("%d requests for the brief and %d checks of the claim, want 1 and 1", client.assemblies, client.checks)
	}
	expireClaimRetry(t, db, claimRetryItem().SourceID)
	ctx, _ := llm.WithStructuredBatch(context.Background())
	p := New(Config{DB: db, LLMClient: client, QualityThreshold: 1, Logger: quietLogger(), ProcessingPolicy: "provider/model-v1"})
	if err := p.processItem(ctx, claimRetryItem()); err == nil || client.assemblies != 2 || client.checks != 1 {
		t.Errorf("when due: %d requests for the brief, %d checks, %v", client.assemblies, client.checks, err)
	}
}

// A round saves an item whose request waits, and sends the request or looks for
// its answer right afterwards, for items that are due. Failure case: the item is
// due a moment later, so that a quick round skips it, and it waits for the next.
func TestWaitingItemIsDueInItsOwnRound(t *testing.T) {
	if due := pendingRetryAt(&llm.PendingBatchError{}); due.IsZero() || due.After(time.Now()) {
		t.Errorf("due in %s", time.Until(due))
	}
}

// An operator can stop all paid work. What was paid for before is still read.
// Failure case: only the answers of the main model are, so that a brief or rules
// by another model wait for the end of the stop, and are lost if the output of
// the job is deleted before it.
func TestPaidAnswersAreReadWhilePaidWorkIsStopped(t *testing.T) {
	for _, step := range []string{"assembly", "rules"} {
		t.Run(step, func(t *testing.T) {
			gate := paidadmission.New()
			gate.Release()
			b := newWritingBench(t, longReport)
			b.change = func(cfg *Config) { cfg.PaidAdmission = gate }
			b.restart()
			read := false
			b.service.answer = func(_, request string) string {
				read = read || writingStage(request) == step
				return b.answers[writingStage(request)]
			}
			b.service.setRunning(step, true)
			b.visit(3)
			gate.Hold()
			b.service.setRunning(step, false)
			if err := b.p.Process(context.Background(), []scraper.RawItem{b.item}); err != nil && !errors.Is(err, paidadmission.ErrDeferred) {
				t.Fatal(err)
			}
			if !read {
				t.Error("the answer was not read")
			}
		})
	}
}

// The batch service can fail a single request. Failure cases: the kept failure
// answers every later visit, so that the report never gets its brief; rules
// that cannot be had keep the brief back for good.
func TestFailedWritingRequestsAreAskedAgain(t *testing.T) {
	t.Run("brief", func(t *testing.T) {
		b := newWritingBench(t, longReport)
		brief := b.answers["assembly"]
		b.answers["assembly"] = ""
		b.visit(1)
		b.answers["assembly"] = brief
		b.visit(2)
		if got := b.draft(); !strings.Contains(got, loaderRuleTitle) {
			t.Errorf("draft:\n%s", got)
		}
		if got, want := strings.Count(b.service.stages(), "large:assembly"), 2; got != want {
			t.Errorf("%d requests for the brief, want %d", got, want)
		}
	})
	t.Run("rules", func(t *testing.T) {
		b := newWritingBench(t, longReport)
		b.answers["rules"] = ""
		b.visit(8)
		if got := b.draft(); strings.Contains(got, loaderRuleTitle) {
			t.Errorf("draft:\n%s", got)
		}
		if got := strings.Count(b.service.stages(), "expert:rules"); got != maxRuleFailures {
			t.Errorf("%d requests for the rules, want %d", got, maxRuleFailures)
		}
		if got := strings.Count(b.service.stages(), "large:assembly"); got != 1 {
			t.Errorf("%d requests for the brief, want 1", got)
		}
	})
}

// rulesModel fails every request for rules while it is down.
type rulesModel struct {
	noopLLM
	down bool
}

func (m *rulesModel) GenerateStructured(_ context.Context, _, _ string, _ *llm.Schema, out any) error {
	if m.down {
		return errors.New("constraint is too tall")
	}
	return json.Unmarshal([]byte(`{"behaviors":[],"rules":[]}`), out)
}

// A brief goes out without rules when they cannot be had. Failure cases: no
// brief gets rules any more and nobody hears of it; a single report whose rules
// the model refuses sends a person a message.
func TestMissingRulesAreReportedWhenNoBriefGetsAny(t *testing.T) {
	for name, tc := range map[string]struct {
		down   []bool // one brief every half an hour
		errors int
	}{
		"no brief gets rules": {[]bool{true, true, true, true}, 1},
		"some briefs do":      {[]bool{true, true, false, true}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			now := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			model := &rulesModel{}
			p := New(Config{LLMClient: model, Logger: logger, Failures: failures.New(failures.Config{Logger: logger, Now: func() time.Time { return now }})})
			for i, down := range tc.down {
				model.down = down
				state := &processingCandidate{Item: scraper.RawItem{SourceID: fmt.Sprint("report-", i)}, Writing: &briefWriting{Rules: true, RuleFailures: maxRuleFailures - 1}}
				if _, err := p.writeRules(context.Background(), "key", state, "severity: high\n"); err != nil {
					t.Fatal(err)
				}
				now = now.Add(30 * time.Minute)
			}
			if got := strings.Count(logs.String(), "level=ERROR"); got != tc.errors {
				t.Errorf("%d error lines, want %d:\n%s", got, tc.errors, logs.String())
			}
		})
	}
}
