// Package batchrecovery defines the bounded operator approval for replacing
// terminal paid work whose original provider output is irrecoverably absent.
package batchrecovery

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

const MaxItems = 3
const MaxPlanBytes = 64 << 10
const ReviewPrefix = "review:terminal_output_unavailable:"

type Plan struct {
	Version         int       `json:"version"`
	CreatedAt       time.Time `json:"created_at"`
	ExpiresAt       time.Time `json:"expires_at"`
	Project         string    `json:"project"`
	ProviderProject string    `json:"provider_project"`
	Location        string    `json:"location"`
	Model           string    `json:"model"`
	Bucket          string    `json:"bucket"`
	EvidenceSHA256  string    `json:"evidence_sha256"`
	Items           []Item    `json:"items"`
}

type Item struct {
	SourceID          string   `json:"source_id"`
	Revision          string   `json:"revision"`
	PayloadSHA256     string   `json:"payload_sha256"`
	EvidenceKey       string   `json:"evidence_key"`
	RequestKey        string   `json:"request_key"`
	SchemaSHA256      string   `json:"schema_sha256"`
	ExpectedReference string   `json:"expected_reference"`
	Job               JobProof `json:"job"`
}

type JobProof struct {
	Name      string    `json:"name"`
	Model     string    `json:"model"`
	State     string    `json:"state"`
	OutputURI string    `json:"output_uri"`
	CheckedAt time.Time `json:"checked_at"`
}

// Approval is supplied explicitly by the operator. Software does not infer a
// human identity or an approval from the ambient cloud credential.
type Approval struct {
	Operator  string `json:"operator"`
	Reference string `json:"reference"`
}

func (a Approval) Validate() error {
	for _, value := range []string{a.Operator, a.Reference} {
		if strings.TrimSpace(value) != value || value == "" || len(value) > 256 || strings.ContainsAny(value, "\r\n\x00") {
			return fmt.Errorf("explicit bounded operator and approval reference required")
		}
	}
	return nil
}

var hashPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var resourcePart = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)

func (p Plan) Validate(now time.Time) error {
	if p.Version != 1 || len(p.Items) < 1 || len(p.Items) > MaxItems {
		return fmt.Errorf("recovery plan requires version 1 and 1..%d exact items", MaxItems)
	}
	if p.CreatedAt.IsZero() || p.CreatedAt.After(now.Add(time.Minute)) || !p.ExpiresAt.After(now) || !p.ExpiresAt.After(p.CreatedAt) || p.ExpiresAt.Sub(p.CreatedAt) > 24*time.Hour {
		return fmt.Errorf("recovery plan expired or validity exceeds 24 hours")
	}
	for _, part := range []string{p.Project, p.ProviderProject, p.Location, p.Model, p.Bucket} {
		if len(part) > 128 || !resourcePart.MatchString(part) {
			return fmt.Errorf("invalid recovery configuration identity")
		}
	}
	if !hashPattern.MatchString(p.EvidenceSHA256) {
		return fmt.Errorf("immutable evidence SHA-256 required")
	}
	keys, sources := map[string]bool{}, map[string]bool{}
	jobs := map[string]JobProof{}
	for _, item := range p.Items {
		if strings.TrimSpace(item.SourceID) != item.SourceID || item.SourceID == "" || len(item.SourceID) > 1024 || item.Revision == "" || len(item.Revision) > 256 || strings.ContainsAny(item.SourceID+item.Revision, "\r\n\x00") {
			return fmt.Errorf("exact source and revision required")
		}
		for _, hash := range []string{item.PayloadSHA256, item.EvidenceKey, item.RequestKey, item.SchemaSHA256} {
			if !hashPattern.MatchString(hash) {
				return fmt.Errorf("invalid item SHA-256")
			}
		}
		if keys[item.RequestKey] || sources[item.SourceID] {
			return fmt.Errorf("duplicate recovery source or request")
		}
		keys[item.RequestKey], sources[item.SourceID] = true, true
		prefix := "projects/" + p.ProviderProject + "/locations/" + p.Location + "/batchPredictionJobs/"
		id := strings.TrimPrefix(item.Job.Name, prefix)
		if id == item.Job.Name || !resourcePart.MatchString(id) || item.ExpectedReference != ReviewPrefix+item.Job.Name {
			return fmt.Errorf("review reference does not bind the exact configured provider job")
		}
		if old, exists := jobs[item.Job.Name]; exists && (old.Model != item.Job.Model || old.State != item.Job.State || old.OutputURI != item.Job.OutputURI) {
			return fmt.Errorf("inconsistent evidence for the same original job")
		}
		jobs[item.Job.Name] = item.Job
		if item.Job.Model != "publishers/google/models/"+p.Model || item.Job.State != "JOB_STATE_SUCCEEDED" {
			return fmt.Errorf("recovery requires matching model and succeeded original job")
		}
		outputPrefix := "gs://" + p.Bucket + "/output/"
		if len(item.Job.Name) > 512 || len(item.Job.OutputURI) > 4096 || !strings.HasPrefix(item.Job.OutputURI, outputPrefix) || len(item.Job.OutputURI) <= len(outputPrefix) || strings.ContainsAny(item.Job.OutputURI, "\r\n\x00?#") {
			return fmt.Errorf("original output must be inside configured batch output prefix")
		}
		if item.Job.CheckedAt.IsZero() || item.Job.CheckedAt.After(now.Add(time.Minute)) || now.Sub(item.Job.CheckedAt) > 24*time.Hour {
			return fmt.Errorf("terminal output evidence is stale")
		}
	}
	return nil
}

func Digest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

func Encode(p Plan) ([]byte, error) { return json.MarshalIndent(p, "", "  ") }

// Decode verifies the exact reviewed bytes before parsing the bounded plan.
func Decode(raw []byte, expectedSHA string, now time.Time) (Plan, error) {
	var p Plan
	if len(raw) > MaxPlanBytes || !hashPattern.MatchString(expectedSHA) || Digest(raw) != expectedSHA {
		return p, fmt.Errorf("recovery plan size or exact SHA-256 mismatch")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, fmt.Errorf("decoding recovery plan: %w", err)
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return p, fmt.Errorf("recovery plan must contain one JSON document")
	}
	return p, p.Validate(now)
}
