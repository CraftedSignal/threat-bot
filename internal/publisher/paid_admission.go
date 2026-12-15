package publisher

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

type paidPublicationAdmission struct {
	initialized    bool
	hold           *paidadmission.Hold
	token          string
	probe, stopped bool
	depth          int
	proof          bool
	proofToken     string
	context        context.Context
	ackTransport   http.RoundTripper
	migrationSink  string
}

// WithPaidAdmission shares one gate with every paid service caller. Initialize
// must run before restoring work or constructing any paid startup smoke call.
func WithPaidAdmission(gate *paidadmission.Gate) PublisherOption {
	return func(p *Publisher) {
		var migration string
		if p.admissionState != nil {
			migration = p.admissionState.migrationSink
		}
		p.admission = gate
		p.admissionState = &paidPublicationAdmission{migrationSink: migration}
	}
}

// WithPaidAdmissionMigrationSink permits only the explicitly reviewed old
// authority to move to the configured GCS authority. Empty is the fail-closed
// default; another Git repository can never use this migration permission.
func WithPaidAdmissionMigrationSink(reviewedOldSink string) PublisherOption {
	return func(p *Publisher) {
		if p.admissionState == nil {
			p.admissionState = &paidPublicationAdmission{}
		}
		p.admissionState.migrationSink = reviewedOldSink
	}
}
func (p *Publisher) paidServedAuthorityAllowed() error {
	s := p.admissionState
	if p.backend != "gcs" {
		return errors.New("served admission requires GCS authority")
	}
	if s.hold != nil && s.hold.Sink != p.paidAdmissionSink() && (s.migrationSink == "" || s.hold.Sink != s.migrationSink) {
		return errors.New("paid admission migration authority is not explicitly reviewed")
	}
	return nil
}
func (p *Publisher) paidAdmissionNow() time.Time {
	if p.admissionNow != nil {
		return p.admissionNow().UTC()
	}
	return time.Now().UTC()
}
func (p *Publisher) paidAdmissionSink() string {
	if p.backend == "gcs" {
		return p.storageFingerprint()
	}
	raw, _ := json.Marshal(struct{ Backend, API, Repository, Branch string }{"git", p.apiURL, p.repoSlug, p.publicationBranch()})
	return ComputeChecksum(raw)
}

// InitializePaidAdmission loads the recognized durable marker first. Retained
// work also conservatively closes bootstrap until its initial retry/drain.
func (p *Publisher) InitializePaidAdmission() error {
	if p.admission == nil {
		return nil
	}
	p.admission.Hold()
	if p.admissionState == nil {
		p.admissionState = &paidPublicationAdmission{}
	}
	if p.journal == nil {
		return errors.New("paid admission requires a durable publication journal")
	}
	if migration := p.admissionState.migrationSink; migration != "" {
		raw, err := hex.DecodeString(migration)
		if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != migration {
			return errors.New("invalid paid admission migration sink fingerprint")
		}
	}
	h, token, err := p.journal.LoadPaidAdmission()
	if err != nil {
		return fmt.Errorf("load paid admission: %w", err)
	}
	p.admissionState.hold = h
	p.admissionState.token = token
	p.admissionState.initialized = true
	if h != nil {
		return nil
	}
	pending, err := p.pendingAdmissionWork()
	if err != nil {
		return err
	}
	if !pending {
		p.admission.Release()
	}
	return nil
}
func (p *Publisher) pendingAdmissionWork() (bool, error) {
	rows, err := p.journal.ListPublishOutbox()
	if err != nil {
		return true, err
	}
	intents, err := p.journal.ListPublicationIntents()
	if err != nil {
		return true, err
	}
	attempt, err := p.journal.UnresolvedPublicationAttempt("feed")
	if err != nil {
		return true, err
	}
	return len(rows) != 0 || len(intents) != 0 || attempt != nil, nil
}
func (p *Publisher) checkPaidPublication() error {
	if p.admission == nil {
		return nil
	}
	s := p.admissionState
	if s == nil || !s.initialized {
		p.admission.Hold()
		return paidadmission.ErrDeferred
	}
	if s.hold != nil && (!s.probe || s.stopped) {
		return paidadmission.ErrDeferred
	}
	return nil
}

// Scopes share one proof through nested recovery/flush/publication, then erase
// it at the outer boundary. Only complete outer cleanup may remove a marker.
func (p *Publisher) beginPaidPublication() (func(*error), error) {
	if err := p.checkPaidPublication(); err != nil {
		return nil, err
	}
	if p.admission == nil {
		return func(*error) {}, nil
	}
	s := p.admissionState
	outer := s.depth == 0
	if outer {
		s.proof = false
		s.proofToken = s.token
	}
	s.depth++
	return func(result *error) {
		s.depth--
		if !outer {
			return
		}
		*result = p.captureRepositoryQuota(*result)
		if *result == nil {
			*result = p.releasePaidAdmissionAfterProgress()
		}
		s.proof = false
		s.proofToken = ""
	}, nil
}
func (p *Publisher) releasePaidAdmissionAfterProgress() error {
	s := p.admissionState
	incident, receipts, err := p.journal.LoadPaidServedReceipts()
	if err != nil {
		p.admission.Hold()
		return err
	}
	if len(receipts) != 0 {
		p.admission.Hold()
		if p.backend != "gcs" || s.hold == nil || s.token == "" {
			return paidadmission.ErrDeferred
		}
		if err := p.paidServedAuthorityAllowed(); err != nil {
			return err
		}
		ctx := s.context
		if ctx == nil {
			ctx = context.Background()
		}
		if err = p.verifyPaidServedReceipts(ctx, receipts); err != nil {
			return err
		}
		cleared, err := p.journal.ClearPaidServedAdmissionIfDrained(s.token, incident)
		if err != nil {
			return err
		}
		if !cleared {
			return paidadmission.ErrDeferred
		}
		s.hold = nil
		s.token = ""
		p.admission.Release()
		return nil
	}
	if s.hold != nil && p.backend == "gcs" {
		if err := p.paidServedAuthorityAllowed(); err != nil {
			return err
		}
		cleared, err := p.journal.ClearProvisionalPaidServedAdmissionIfDrained(s.token, incident)
		if err != nil {
			return err
		}
		if cleared {
			s.hold = nil
			s.token = ""
			p.admission.Release()
			return nil
		}
	}
	if s.hold == nil {
		if !p.admission.Closed() {
			return nil
		}
		// Missing marker is only a bootstrap case, never evidence that a locally
		// known marker was externally removed.
		pending, err := p.pendingAdmissionWork()
		if err != nil {
			return err
		}
		if pending {
			return paidadmission.ErrDeferred
		}
		h, _, err := p.journal.LoadPaidAdmission()
		if err != nil {
			return err
		}
		if h != nil {
			return paidadmission.ErrDeferred
		}
		p.admission.Release()
		return nil
	}
	if !s.proof || s.proofToken == "" || s.proofToken != s.token {
		return paidadmission.ErrDeferred
	}
	// Only an actual GCS publication can cross the old Git authority during
	// the reviewed migration. Another Git repository cannot clear this marker.
	if p.backend != "gcs" && s.hold.Sink != p.paidAdmissionSink() {
		return errors.New("paid admission publication authority changed")
	}
	cleared, err := p.journal.ClearPaidAdmissionIfDrained(s.proofToken)
	if err != nil {
		return err
	}
	if !cleared {
		return paidadmission.ErrDeferred
	}
	s.hold = nil
	s.token = ""
	p.admission.Release()
	return nil
}
func isRepositorySizeQuota(err error) bool {
	var api *githubAPIError
	if !errors.As(err, &api) || api.status != http.StatusForbidden {
		return false
	}
	var body struct {
		Message string          `json:"message"`
		Status  json.RawMessage `json:"status"`
	}
	if json.Unmarshal([]byte(api.body), &body) != nil || strings.TrimSpace(body.Message) != "Repository is above its size quota." {
		return false
	}
	if len(body.Status) == 0 {
		return true
	}
	var status string
	if json.Unmarshal(body.Status, &status) == nil {
		return status == "403"
	}
	return string(body.Status) == "403"
}

type quotaAdmissionError struct{ cause error }

func (e *quotaAdmissionError) Error() string {
	return "publication repository size quota; paid work held"
}
func (e *quotaAdmissionError) Unwrap() error { return e.cause }

// PublicationFailureClass implements paidadmission.Classified.
func (e *quotaAdmissionError) PublicationFailureClass() string { return "repository_size_quota" }
func (p *Publisher) captureRepositoryQuota(err error) error {
	if p.admission == nil || !isRepositorySizeQuota(err) {
		return err
	}
	var captured *quotaAdmissionError
	if errors.As(err, &captured) {
		return err
	}
	p.admission.Hold()
	s := p.admissionState
	s.stopped = true
	h, token, loadErr := p.journal.LoadPaidAdmission()
	if loadErr != nil {
		if s.hold == nil {
			now := p.paidAdmissionNow()
			s.hold = &paidadmission.Hold{Version: 1, Sink: p.paidAdmissionSink(), Since: now, RetryAt: now.Add(time.Minute), Failures: 1}
		}
		return &quotaAdmissionError{cause: errors.Join(err, loadErr)}
	}
	if h != nil {
		s.hold = h
		s.token = token
	}
	persistErr := p.schedulePaidAdmissionRetry()
	return &quotaAdmissionError{cause: errors.Join(err, persistErr)}
}
func (p *Publisher) schedulePaidAdmissionRetry() error {
	s := p.admissionState
	now := p.paidAdmissionNow()
	h := paidadmission.Hold{Version: 1, Sink: p.paidAdmissionSink(), Since: now, Failures: 1}
	if s.hold != nil {
		h = *s.hold
		if h.Failures < math.MaxUint32 {
			h.Failures++
		}
	}
	delay := time.Minute
	for i := uint32(1); i < h.Failures && delay < 15*time.Minute; i++ {
		delay = min(delay*2, 15*time.Minute)
	}
	h.RetryAt = now.Add(delay)
	s.hold = &h
	p.admission.Hold()
	token, err := p.journal.SavePaidAdmission(h, s.token)
	if err != nil {
		return fmt.Errorf("persist paid admission: %w", err)
	}
	s.token = token
	return nil
}

// RetryPaidAdmission admits only a due model-free restore/recovery/flush. It
// never buys inference and never treats a no-op as a recovered sink.
func (p *Publisher) RetryPaidAdmission(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.admission == nil {
		return nil
	}
	s := p.admissionState
	if s == nil || !s.initialized {
		return paidadmission.ErrDeferred
	}
	h, token, err := p.journal.LoadPaidAdmission()
	if err != nil {
		p.admission.Hold()
		return err
	}
	if h == nil && s.hold != nil {
		// A prior persistence failure or external removal cannot erase the local
		// known failure. Reestablish it before entering any provider operation.
		token, err = p.journal.SavePaidAdmission(*s.hold, "")
		if err != nil {
			return err
		}
		h = s.hold
	}
	s.hold = h
	s.token = token
	if h != nil && p.paidAdmissionNow().Before(h.RetryAt) {
		return paidadmission.ErrDeferred
	}
	s.probe = true
	s.context = ctx
	defer func() { s.context = nil }()
	s.stopped = false
	result := func() (err error) {
		done, err := p.beginPaidPublication()
		if err != nil {
			return err
		}
		defer done(&err)
		if _, err = p.RestoreOutbox(); err != nil {
			return err
		}
		return p.Flush()
	}()
	s.probe = false
	var captured *quotaAdmissionError
	if s.hold != nil && !errors.As(result, &captured) {
		result = errors.Join(result, p.schedulePaidAdmissionRetry())
	}
	return result
}

// verifiedPaidStorageReceipt verifies only the current unresolved journal
// receipt, through the existing read-only fence/ancestry protocol. A saved
// unrelated historical root or wrong digest cannot acknowledge current work.
func (p *Publisher) verifiedPaidStorageReceipt(a *storage.PublicationAttempt) (bool, error) {
	if p.admission == nil {
		return false, nil
	}
	if a.Fingerprint != p.storageFingerprint() {
		return false, errors.New("paid admission receipt authority mismatch")
	}
	current, err := p.journal.UnresolvedPublicationAttempt("feed")
	if err != nil {
		return false, err
	}
	if current == nil || current.ID != a.ID || current.State != "committed" || current.Digest != a.Digest || current.Fingerprint != a.Fingerprint || string(current.Receipt) != string(a.Receipt) {
		return false, errors.New("paid admission receipt is not the current publication")
	}
	var receipt feedstore.CommitOutcome
	if json.Unmarshal(a.Receipt, &receipt) != nil || receipt.Status != "committed" || receipt.Sequence == 0 {
		return false, errors.New("invalid paid admission publication receipt")
	}
	actual, err := p.feedStore.Reconcile(context.Background(), feedstore.Feed, feedstore.Operation{ID: a.ID, PayloadSHA256: a.Digest}, receipt.Root, 10000)
	if err != nil {
		return false, fmt.Errorf("verify paid admission receipt: %w", err)
	}
	if actual.Status != "committed" || actual.Root != receipt.Root || actual.Sequence != receipt.Sequence {
		return false, errors.New("paid admission publication receipt mismatch")
	}

	if err := p.requirePaidServedAdmission(a.ID); err != nil {
		return false, err
	}
	s := p.admissionState
	token, err := p.journal.SavePaidServedReceipt(s.token, a)
	if err != nil {
		return false, fmt.Errorf("persist owed served receipt: %w", err)
	}
	s.token = token
	return true, nil
}
