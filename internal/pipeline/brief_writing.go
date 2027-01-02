package pipeline

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// briefWriting is what an item keeps while models write its brief and rules.
type briefWriting struct {
	// Evidence holds the primary records the writer was given, and Month the
	// month for the name of the brief. Either can be another on a later visit,
	// for example during an outage of a register, and another text would buy the
	// brief a second time.
	Evidence string
	Month    string `yaml:",omitempty"`
	// Failures counts the requests for the brief that failed for good. A batch
	// keeps a failure under its scope, so each one starts a new scope.
	Failures int `yaml:",omitempty"`
	// Rules is set once the brief is written and its rules are not.
	Rules bool `yaml:",omitempty"`
	// RuleFailures counts the failed requests for the rules.
	RuleFailures int `yaml:",omitempty"`
}

// awaitsBrief reports a checkpoint without a brief: its item has passed quality
// and extraction, and the request for its brief waits in a batch or has failed.
// It is no stage of its own, because an older release keeps a stage that it does
// not know for good; without one it starts the item again after a rollback.
func (s *processingCandidate) awaitsBrief() bool { return s.Writing != nil && !s.Writing.Rules }

// longReport is the length from which a source is an article that describes
// what an attack looks like. The description in a CVE record ends at 4,096
// characters.
const longReport = 6000

func isArticle(item scraper.RawItem) bool { return len(modelArticle(item)) >= longReport }

// briefWriter returns the model that writes the brief of an item. The report
// model leaves out far less of an article, but costs several times as much.
func (p *Pipeline) briefWriter(item scraper.RawItem) *BriefAssembler {
	if isArticle(item) {
		return p.reportWriter
	}
	return p.assembler
}

// wantsRules reports whether rules are to be written for an item. Each request
// costs several times what a brief does, and most items are short notices about
// a vulnerability. Those get rules only when it is exploited or an exploit is
// public.
func (p *Pipeline) wantsRules(item scraper.RawItem, extraction *ExtractionResult) bool {
	text := item.Title + " " + modelArticle(item)
	exploited := exploitationReported(item, strings.ToLower(text)) || extraction != nil && extraction.ActiveExploitation
	if exploited || isArticle(item) || isDetectionContent(item) || sourceReportsPublicExploit(item) {
		return true
	}
	cves := sourceCVEPattern.FindAllString(text, -1)
	return len(cves) == 0 || slices.ContainsFunc(cves, func(cve string) bool {
		listed, _ := p.kev.Lookup(cve)
		return listed
	})
}

// writeBrief asks for the brief of an item and puts it into the state. The
// request joins the pending batch when there is one.
func (p *Pipeline) writeBrief(ctx context.Context, state *processingCandidate, revision ...*editorialCorrectionFeedback) error {
	if state.Writing == nil {
		evidence, err := p.assemblyEvidence(ctx, state.Item, state.Extraction)
		if err != nil {
			return err
		}
		state.Writing = &briefWriting{Evidence: evidence, Month: time.Now().UTC().Format("2006-01")}
	}
	ctx = llm.WithBatchScope(llm.WithCallMetadata(ctx, llm.CallMetadata{Stage: "assembly"}), fmt.Sprintf("brief:%d", state.Writing.Failures))
	brief, err := p.briefWriter(state.Item).assemble(ctx, state.Item, state.Extraction, *state.Writing, revision...)
	if err != nil {
		return err
	}
	state.BriefYAML, state.Writing = brief, nil
	if p.wantsRules(state.Item, state.Extraction) {
		state.Writing = &briefWriting{Rules: true}
	}
	return nil
}

// pendingRetryAt is when an item is due again whose request waits in a batch: at
// once, because the round that saves the item also sends the request, for items
// that are due. Without a due time the item waits for the daily rotation if the
// process stops before the batch is done. That is right only for a request that
// an operator has to look at first.
func pendingRetryAt(err error) time.Time {
	if _, held := llm.BatchReviewWork(err); held {
		return time.Time{}
	}
	return time.Now().UTC().Truncate(time.Millisecond)
}

// keepUnwritten saves an item whose brief is not written yet: one whose
// request waits in a batch, or one whose request failed, for a later attempt.
func (p *Pipeline) keepUnwritten(ctx context.Context, key string, state processingCandidate, writeErr error) error {
	var pending *llm.PendingBatchError
	if errors.As(writeErr, &pending) {
		return errors.Join(writeErr, p.saveCandidate(key, state, pendingRetryAt(writeErr)))
	}
	writeErr = fmt.Errorf("brief assembly: %w", writeErr)
	if state.Writing == nil || errors.Is(writeErr, paidadmission.ErrDeferred) || !llm.StructuredBatchActive(ctx) {
		return writeErr
	}
	state.Writing.Failures++
	return errors.Join(writeErr, p.saveCandidate(key, state, time.Now().UTC().Add(p.groundingRetryDelay(state.Writing.Failures))))
}

// maxRuleFailures bounds the requests for the rules of one brief. After the
// last one the brief goes out without rules.
const maxRuleFailures = 3

// writeRules asks for the rules of a brief and puts them into it. It does
// nothing when they are not wanted or already written. The caller's scope holds
// the reservation of the candidate, so that a waiting request is found again.
func (p *Pipeline) writeRules(ctx context.Context, key string, state *processingCandidate, briefYAML string) (string, error) {
	if state.Writing == nil || !state.Writing.Rules {
		return briefYAML, nil
	}
	var brief map[string]any
	if err := yaml.Unmarshal([]byte(briefYAML), &brief); err != nil {
		return briefYAML, fmt.Errorf("reading the brief for its rules: %w", err)
	}
	severity, _ := brief["severity"].(string)
	rules, leftOut, err := p.rulesWriter.WriteRules(llm.WithCallMetadata(ctx, llm.CallMetadata{Stage: "rules"}), state.Item, state.Extraction, severity)
	if err != nil {
		var pending *llm.PendingBatchError
		if errors.As(err, &pending) || ctx.Err() != nil || errors.Is(err, paidadmission.ErrDeferred) {
			return briefYAML, err
		}
		state.Writing.RuleFailures++
		if failures := state.Writing.RuleFailures; failures < maxRuleFailures {
			// A batch keeps the failure under its scope: ask under a new one.
			state.RuleRepairReservation = ""
			return briefYAML, errors.Join(err, p.saveCandidate(key, *state, time.Now().UTC().Add(p.groundingRetryDelay(failures))))
		}
		p.failures.Log(ruleWriting, "brief continues without rules", err, "source_id", state.Item.SourceID, "attempts", state.Writing.RuleFailures)
		return briefYAML, nil
	}
	p.failures.Succeeded(ruleWriting)
	if len(leftOut) > 0 {
		p.logger.Info("left out written rules", "source_id", state.Item.SourceID, "reasons", leftOut)
	}
	if len(rules) == 0 {
		return briefYAML, nil
	}
	brief["rules"] = rules
	out, err := yaml.Marshal(brief)
	if err != nil {
		return briefYAML, fmt.Errorf("adding rules to the brief: %w", err)
	}
	return string(out), nil
}

// resumeBriefWriting continues with an item whose brief was requested on an
// earlier visit. Changed evidence or a changed policy starts the item again.
func (p *Pipeline) resumeBriefWriting(ctx context.Context, key string, item scraper.RawItem, attemptID string, cp storage.ProcessingCheckpoint, state processingCandidate) error {
	current := state.PolicyKey == p.processingPolicyKey()
	if current && (state.sourceRefreshDeferred(key) || cp.InputKey == key && time.Now().Before(cp.RetryAt)) {
		return nil
	}
	input := item.EvidenceRevision()
	refreshed, err := p.refreshSourceEvidence(ctx, item)
	if err != nil && current {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return p.deferSourceRefresh(cp, state, key, err)
	}
	if !current || p.processingKey(refreshed) != state.EvidenceKey {
		p.logger.Info("source evidence or policy changed; starting the item again", "source_id", item.SourceID)
		if err := p.db.DeleteProcessingCheckpoint(item.SourceID); err != nil {
			return err
		}
		return p.processItem(ctx, item)
	}
	delete(state.RefreshRetries, key)
	delete(state.RefreshRetryAttempts, key)
	state.Item, state.AttemptID, state.PinnedInput = refreshed, attemptID, input
	routing, done, err := p.routePreExtraction(ctx, key, state)
	if done || err != nil {
		return err
	}
	state.PreCVEs, state.RebuildDraftID = routing.PreCVEs, routing.RebuildDraftID
	return p.finishExtractedItem(ctx, key, state, routing.Decision, routing.Entries)
}
