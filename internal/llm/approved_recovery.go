package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/batchrecovery"
)

type ApprovedRecoveryStore interface {
	BatchJobStore
	BatchJobReconciler
	ExistingBatchRecovery(batchrecovery.Plan, string) (bool, error)
	ClaimBatchRecovery(batchrecovery.Plan, string, string, batchrecovery.Approval, string) (bool, error)
}

type RecoverySubmission struct {
	AlreadyAttempted bool   `json:"already_attempted"`
	Reference        string `json:"reference,omitempty"`
}

// SubmitApprovedRecovery submits one reviewed replacement batch, without
// collecting or accepting its results. Normal service recovery still validates
// typed responses before caching and applying every ordinary publication gate.
func (b *VertexBatch) SubmitApprovedRecovery(ctx context.Context, p batchrecovery.Plan, raw, sha string, approval batchrecovery.Approval, reqs []Request, store ApprovedRecoveryStore) (RecoverySubmission, error) {
	var result RecoverySubmission
	decoded, err := batchrecovery.Decode([]byte(raw), sha, time.Now())
	if err != nil {
		return result, err
	}
	if !reflect.DeepEqual(decoded, p) {
		return result, fmt.Errorf("plan data differs from reviewed bytes")
	}
	if err := approval.Validate(); err != nil {
		return result, err
	}
	if b.project != p.Project || b.location != p.Location || b.model != p.Model || b.bucket != p.Bucket || len(reqs) != len(p.Items) || store == nil {
		return result, fmt.Errorf("recovery configuration or scope changed")
	}
	for i, req := range reqs {
		key, schema := RequestIdentity(b.model, req)
		item := p.Items[i]
		if key != item.RequestKey || schema != item.SchemaSHA256 || req.Metadata.SourceID != item.SourceID || req.Metadata.Stage != "extraction" {
			return result, fmt.Errorf("current extraction prompt/model/schema differs from approved request")
		}
	}
	if exists, err := store.ExistingBatchRecovery(p, sha); err != nil || exists {
		return RecoverySubmission{AlreadyAttempted: exists}, err
	}
	ctx, cancel := context.WithTimeout(withBatchCallMetadata(ctx, reqs), b.maxWait)
	defer cancel()
	checked := map[string]bool{}
	for _, item := range p.Items {
		if !checked[item.Job.Name] {
			if err := b.verifyLostOutput(ctx, item.Job); err != nil {
				return result, err
			}
			checked[item.Job.Name] = true
		}
	}
	reserved := &approvedRecoveryStore{ApprovedRecoveryStore: store, plan: p, raw: raw, sha: sha, approval: approval}
	// Copy the runner: never replace the normal service's job store in place.
	runner := *b
	runner.store = reserved
	client := *b.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	runner.httpClient = &client
	job, err := runner.submitNew(ctx, reqs)
	if err != nil {
		if !reserved.claimed {
			if exists, lookupErr := store.ExistingBatchRecovery(p, sha); lookupErr != nil {
				return result, lookupErr
			} else if exists {
				return RecoverySubmission{AlreadyAttempted: true}, nil
			}
		}
		return RecoverySubmission{Reference: reserved.intent}, err
	}
	return RecoverySubmission{Reference: job.Name}, nil
}

type approvedRecoveryStore struct {
	ApprovedRecoveryStore
	plan     batchrecovery.Plan
	raw, sha string
	approval batchrecovery.Approval
	claimed  bool
	intent   string
}

func (s *approvedRecoveryStore) ClaimBatchJob(keys []string, intent string) (bool, error) {
	if len(keys) != len(s.plan.Items) {
		return false, fmt.Errorf("recovery key scope changed")
	}
	for i, key := range keys {
		if key != s.plan.Items[i].RequestKey {
			return false, fmt.Errorf("recovery key scope changed")
		}
	}
	s.intent = intent
	ok, err := s.ClaimBatchRecovery(s.plan, s.raw, s.sha, s.approval, intent)
	s.claimed = ok
	return ok, err
}

func (s *approvedRecoveryStore) CompareAndSwapBatchJob(keys []string, expected, replacement string) (bool, error) {
	// Even a confirmed rejection or a cancellation before POST consumes this
	// one operator approval. Preserve a review guard instead of reopening it.
	if replacement == "" {
		replacement = "review:approved_retry_not_submitted:" + expected
	} else {
		prefix := "projects/" + s.plan.ProviderProject + "/locations/" + s.plan.Location + "/batchPredictionJobs/"
		if ValidateBatchJobResourceName(replacement) != nil || !strings.HasPrefix(replacement, prefix) {
			return false, fmt.Errorf("created job does not match approved provider scope; creation intent retained")
		}
	}
	return s.ApprovedRecoveryStore.CompareAndSwapBatchJob(keys, expected, replacement)
}

func (s *approvedRecoveryStore) PutBatchJob([]string, string) error {
	return fmt.Errorf("recovery requires atomic reference ownership")
}
func (s *approvedRecoveryStore) DeleteBatchJob([]string) error {
	return fmt.Errorf("recovery cannot delete a paid-work guard")
}

func (b *VertexBatch) verifyLostOutput(ctx context.Context, proof batchrecovery.JobProof) error {
	var job batchJob
	// Query through the configured project ID, then require the exact canonical
	// project-number resource returned in the evidence. This verifies aliases
	// without trusting a plan-supplied foreign project or requiring extra IAM.
	_, id, ok := strings.Cut(proof.Name, "/batchPredictionJobs/")
	if !ok {
		return fmt.Errorf("invalid original job identity")
	}
	resource := "projects/" + b.project + "/locations/" + b.location + "/batchPredictionJobs/" + id
	if err := b.recoveryGET(ctx, b.host()+"/v1/"+resource, &job); err != nil {
		return err
	}
	if job.Name != proof.Name || job.Model != proof.Model || job.State != proof.State || job.OutputInfo.GCSOutputDirectory != proof.OutputURI {
		return fmt.Errorf("original terminal job metadata differs from approved evidence")
	}
	bucket, prefix, ok := parseGCSURI(proof.OutputURI)
	if !ok || bucket != b.bucket {
		return fmt.Errorf("original output is outside configured bucket")
	}
	// No delimiter or suffix filter: ANY original object could preserve output.
	// Check live, all versions, and soft-deleted objects independently. A page
	// token is not evidence of emptiness, even when its first page has no items.
	for _, mode := range []string{"live", "versions", "softDeleted"} {
		query := url.Values{"prefix": {prefix + "/"}, "maxResults": {"1"}}
		if mode != "live" {
			query.Set(mode, "true")
		}
		endpoint := gcsEndpoint + "/storage/v1/b/" + url.PathEscape(bucket) + "/o?" + query.Encode()
		var listing struct {
			Kind          string            `json:"kind"`
			Items         []json.RawMessage `json:"items"`
			Prefixes      []string          `json:"prefixes"`
			NextPageToken string            `json:"nextPageToken"`
		}
		if err := b.recoveryGET(ctx, endpoint, &listing); err != nil {
			return fmt.Errorf("proving %s output absence: %w", mode, err)
		}
		if listing.Kind != "storage#objects" || len(listing.Items) != 0 || len(listing.Prefixes) != 0 || listing.NextPageToken != "" {
			return fmt.Errorf("original %s output may still be recoverable; replacement refused", mode)
		}
	}
	return nil
}

// Recovery proof reads reject redirects, truncation, trailing documents and
// malformed payloads. Missing permissions or unavailable metadata never prove
// irrecoverable output. These GETs never issue provider mutations.
func (b *VertexBatch) recoveryGET(ctx context.Context, endpoint string, out any) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || (u.Host != "storage.googleapis.com" && u.Host != strings.TrimPrefix(b.host(), "https://")) {
		return fmt.Errorf("untrusted recovery metadata endpoint")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	client := *b.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("recovery metadata GET returned HTTP %d", resp.StatusCode)
	}
	if err := readBatchMetadata(resp.Body, out); err != nil {
		return fmt.Errorf("invalid recovery metadata: %w", err)
	}
	return nil
}
