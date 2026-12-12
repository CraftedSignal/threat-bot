package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/batchrecovery"
	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/pipeline"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// Every action is bounded to explicit items. prepare/check use mode=ro and do
// not initialize cloud credentials. Only execute --apply may submit paid work.
func runBatchRecovery(args []string, w io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: batch-recovery <prepare|check|execute> (see docs/batch-output-recovery.md)")
	}
	action := args[0]
	if action != "prepare" && action != "check" && action != "execute" {
		return fmt.Errorf("unknown batch recovery action")
	}
	f := flag.NewFlagSet("batch-recovery "+action, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	selection := f.String("selection", "", "JSON array of at most three exact retained requests and original job evidence")
	evidence := f.String("evidence", "", "immutable terminal/lost-output evidence file")
	planFile := f.String("plan", "", "exact reviewed plan file")
	expected := f.String("expect-sha256", "", "SHA-256 of exact reviewed plan bytes")
	operator := f.String("operator", "", "explicit approving operator identity")
	approvalRef := f.String("approval", "", "explicit approval reference bound to this plan hash")
	apply := f.Bool("apply", false, "execute one audited paid replacement per approved key")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected batch recovery arguments")
	}
	approval := batchrecovery.Approval{Operator: *operator, Reference: *approvalRef}
	if action == "execute" {
		if !*apply {
			return fmt.Errorf("execute requires --apply, exact plan SHA-256, operator and approval")
		}
		if err := approval.Validate(); err != nil {
			return err
		}
	} else if *apply || *operator != "" || *approvalRef != "" {
		return fmt.Errorf("approval/apply flags require execute")
	}
	if *evidence == "" {
		return fmt.Errorf("immutable evidence file required")
	}
	proof, err := readRecoveryFile(*evidence, 1<<20)
	if err != nil {
		return err
	}
	var p batchrecovery.Plan
	var raw []byte
	if action != "prepare" {
		if *selection != "" {
			return fmt.Errorf("selection requires prepare")
		}
		raw, err = readRecoveryFile(*planFile, batchrecovery.MaxPlanBytes)
		if err != nil {
			return err
		}
		p, err = batchrecovery.Decode(raw, *expected, time.Now())
		if err != nil {
			return err
		}
		if batchrecovery.Digest(proof) != p.EvidenceSHA256 {
			return fmt.Errorf("lost-output evidence SHA-256 changed")
		}
	} else if *planFile != "" || *expected != "" {
		return fmt.Errorf("prepare writes a new plan; do not supply plan/hash")
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if err := cfg.LLM.Validate(true); err != nil {
		return err
	}
	if cfg.DB.Path == "" || strings.Contains(cfg.DB.Path, ":memory:") || cfg.LLM.Provider != "vertexai" || !cfg.LLM.Batch.Enabled || cfg.LLM.Batch.Bucket == "" {
		return fmt.Errorf("recovery requires persistent db.path and configured Vertex batch")
	}
	if action != "prepare" && (p.Project != cfg.LLM.Project || p.Location != cfg.LLM.Location || p.Model != cfg.LLM.Model || p.Bucket != cfg.LLM.Batch.Bucket) {
		return fmt.Errorf("current batch configuration differs from approved plan")
	}
	ro, err := storage.OpenReadOnly(cfg.DB.Path)
	if err != nil {
		return err
	}
	defer func() { _ = ro.Close() }()
	if action == "prepare" {
		selected, err := readRecoveryFile(*selection, batchrecovery.MaxPlanBytes)
		if err != nil {
			return err
		}
		var items []batchrecovery.Item
		d := json.NewDecoder(bytes.NewReader(selected))
		d.DisallowUnknownFields()
		if err := d.Decode(&items); err != nil {
			return err
		}
		if err := d.Decode(new(any)); err != io.EOF {
			return fmt.Errorf("selection must contain one JSON array")
		}
		p, err = prepareRecoveryPlan(ro, cfg, items, batchrecovery.Digest(proof), time.Now().UTC())
		if err != nil {
			return err
		}
		raw, err = batchrecovery.Encode(p)
		if err != nil {
			return err
		}
		_, err = w.Write(raw)
		return err
	}
	// This audit survives the normal service consuming the job association and
	// accepted cache. A repeated execute remains a no-op even after completion.
	if exists, err := ro.ExistingBatchRecovery(p, *expected); err != nil {
		return err
	} else if exists {
		return json.NewEncoder(w).Encode(llm.RecoverySubmission{AlreadyAttempted: true})
	}
	reqs, err := recoveryRequests(ro, p.Items, p.Model, false)
	if err != nil {
		return err
	}
	if action == "check" {
		return json.NewEncoder(w).Encode(struct {
			PlanSHA256          string `json:"plan_sha256"`
			Items               int    `json:"items"`
			CurrentInputMatches bool   `json:"current_input_matches"`
			PaidCalls           int    `json:"paid_calls"`
		}{*expected, len(p.Items), true, 0})
	}
	runner, err := llm.NewVertexBatch(p.Project, p.Location, p.Model, p.Bucket, cfg.LLM.Batch.PollInterval, cfg.LLM.Batch.MaxWait, slog.Default())
	if err != nil {
		return err
	}
	db, err := storage.Open(cfg.DB.Path)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), cfg.LLM.Batch.MaxWait)
	defer cancel()
	result, err := runner.SubmitApprovedRecovery(ctx, p, string(raw), *expected, approval, reqs, db)
	if writeErr := json.NewEncoder(w).Encode(result); err == nil {
		err = writeErr
	}
	return err
}

func readRecoveryFile(path string, limit int64) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("recovery file path required")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("recovery file exceeds %d bytes", limit)
	}
	return raw, nil
}

func prepareRecoveryPlan(db *storage.DB, cfg *config.Config, items []batchrecovery.Item, evidenceSHA string, now time.Time) (batchrecovery.Plan, error) {
	p := batchrecovery.Plan{Version: 1, CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour), Project: cfg.LLM.Project, Location: cfg.LLM.Location, Model: cfg.LLM.Model, Bucket: cfg.LLM.Batch.Bucket, EvidenceSHA256: evidenceSHA, Items: items}
	if len(items) < 1 || len(items) > batchrecovery.MaxItems {
		return p, fmt.Errorf("select 1..%d exact requests", batchrecovery.MaxItems)
	}
	parts := strings.Split(items[0].Job.Name, "/")
	if len(parts) != 6 || parts[0] != "projects" {
		return p, fmt.Errorf("exact original provider job required")
	}
	p.ProviderProject = parts[1]
	if _, err := recoveryRequests(db, p.Items, p.Model, true); err != nil {
		return p, err
	}
	return p, p.Validate(now)
}

func recoveryRequests(db *storage.DB, items []batchrecovery.Item, model string, preparing bool) ([]llm.Request, error) {
	requests := make([]llm.Request, 0, len(items))
	for i := range items {
		item := &items[i]
		c, err := db.BatchRecoveryCandidate(*item)
		if err != nil {
			return nil, err
		}
		var raw scraper.RawItem
		if err := json.Unmarshal([]byte(c.Payload), &raw); err != nil {
			return nil, err
		}
		if raw.SourceID != item.SourceID || raw.ContentRevision() != item.Revision {
			return nil, fmt.Errorf("retained source identity/revision does not match request")
		}
		if seen, err := db.SeenEvidenceMatches(item.SourceID, raw.EvidenceRevision()); err != nil {
			return nil, err
		} else if seen {
			return nil, fmt.Errorf("retained evidence has already been handled; paid replacement refused")
		}
		req := pipeline.ExtractionRecoveryRequest(raw)
		key, schema := llm.RequestIdentity(model, req)
		payload := batchrecovery.Digest([]byte(c.Payload))
		evidence := raw.EvidenceRevision()
		if key != item.RequestKey || (item.SchemaSHA256 != "" && schema != item.SchemaSHA256) || (item.PayloadSHA256 != "" && payload != item.PayloadSHA256) || (item.EvidenceKey != "" && evidence != item.EvidenceKey) {
			return nil, fmt.Errorf("current extraction prompt/model/schema/payload differs from approved request")
		}
		if !preparing && (item.SchemaSHA256 == "" || item.PayloadSHA256 == "" || item.EvidenceKey == "") {
			return nil, fmt.Errorf("incomplete approved input proof")
		}
		item.SchemaSHA256, item.PayloadSHA256 = schema, payload
		item.EvidenceKey = evidence
		requests = append(requests, req)
	}
	return requests, nil
}
