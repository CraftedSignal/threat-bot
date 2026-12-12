package batchrecovery

import (
	"strings"
	"testing"
	"time"
)

func validPlan() Plan {
	now := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	job := "projects/123/locations/eu/batchPredictionJobs/456"
	return Plan{Version: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour), Model: "gemini-test", Project: "123", ProviderProject: "123", Location: "eu", Bucket: "private-batch", EvidenceSHA256: strings.Repeat("a", 64), Items: []Item{{SourceID: "nvd:CVE-2026-1234", Revision: "r1", PayloadSHA256: strings.Repeat("b", 64), RequestKey: strings.Repeat("c", 64), EvidenceKey: strings.Repeat("e", 64), SchemaSHA256: strings.Repeat("d", 64), ExpectedReference: "review:terminal_output_unavailable:" + job, Job: JobProof{Name: job, Model: "publishers/google/models/gemini-test", State: "JOB_STATE_SUCCEEDED", OutputURI: "gs://private-batch/output/original/result", CheckedAt: now}}}}
}

func TestPlanValidation(t *testing.T) {
	p := validPlan()
	if err := p.Validate(p.CreatedAt); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(*Plan)
	}{
		{"empty", func(p *Plan) { p.Items = nil }},
		{"too_many", func(p *Plan) {
			for _, c := range []string{"d", "e", "f"} {
				item := p.Items[0]
				item.SourceID += c
				item.RequestKey = strings.Repeat(c, 64)
				p.Items = append(p.Items, item)
			}
		}},
		{"duplicate", func(p *Plan) { p.Items = append(p.Items, p.Items[0]) }},
		{"duplicate_source", func(p *Plan) {
			item := p.Items[0]
			item.RequestKey = strings.Repeat("f", 64)
			p.Items = append(p.Items, item)
		}},
		{"duplicate_key", func(p *Plan) { item := p.Items[0]; item.SourceID += "different"; p.Items = append(p.Items, item) }},
		{"inconsistent_job_evidence", func(p *Plan) {
			item := p.Items[0]
			item.SourceID += "different"
			item.RequestKey = strings.Repeat("f", 64)
			item.Job.OutputURI += "different"
			p.Items = append(p.Items, item)
		}},
		{"expired", func(p *Plan) { p.ExpiresAt = p.CreatedAt.Add(-time.Minute) }},
		{"unbounded", func(p *Plan) { p.ExpiresAt = p.CreatedAt.Add(25 * time.Hour) }},
		{"foreign_job", func(p *Plan) { p.Items[0].Job.Name = "projects/other/locations/eu/batchPredictionJobs/456" }},
		{"wrong_ref", func(p *Plan) { p.Items[0].ExpectedReference = "review:creation_not_found:456" }},
		{"wrong_model", func(p *Plan) { p.Items[0].Job.Model = "publishers/google/models/other" }},
		{"foreign_bucket", func(p *Plan) { p.Items[0].Job.OutputURI = "gs://other/output/result" }},
		{"nonterminal", func(p *Plan) { p.Items[0].Job.State = "JOB_STATE_RUNNING" }},
		{"old_evidence", func(p *Plan) { p.Items[0].Job.CheckedAt = p.CreatedAt.Add(-25 * time.Hour) }},
		{"invalid_hash", func(p *Plan) { p.Items[0].RequestKey = "bad" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := validPlan()
			tc.edit(&p)
			if p.Validate(p.CreatedAt) == nil {
				t.Fatal("unsafe plan accepted")
			}
		})
	}
}

func TestDecodeBindsExactPlanBytesAndRejectsTrailingData(t *testing.T) {
	raw, err := Encode(validPlan())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(raw, Digest(raw), validPlan().CreatedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(append(raw, ' '), Digest(raw), validPlan().CreatedAt); err == nil {
		t.Fatal("tampering accepted")
	}
	bad := append(raw, []byte("{}")...)
	if _, err := Decode(bad, Digest(bad), validPlan().CreatedAt); err == nil {
		t.Fatal("trailing document accepted")
	}
}
