package publisher

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/paidadmission"
)

func TestPublicationFailureClass(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		want string
	}{
		{"quota", &quotaAdmissionError{cause: errors.New("x")}, "repository_size_quota"},
		{"quota wrapping api error", &quotaAdmissionError{cause: errors.Join(&githubAPIError{status: 403, body: "{}"})}, "repository_size_quota"},
		{"api 401", &githubAPIError{status: 401, body: "{}"}, "github_http_401"},
		{"wrapped api 502", fmt.Errorf("w: %w", &githubAPIError{status: 502}), "github_http_502"},
		{"other", errors.New("x"), "unclassified"},
	} {
		if got := paidadmission.FailureClass(tt.err); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

// The pipeline decides what to report from these errors alone, so the real
// hold must hand it typed data for the three cases it tells apart: the failure
// that opens the hold, a retry that is not due, and a due retry that fails for
// another reason.
func TestQuotaHoldErrorsCarryTypedClass(t *testing.T) {
	repo, p, _, gate := admissionGitFixture(t)
	status, body := http.StatusForbidden, repositoryQuotaBody
	interceptPublicationAPI(t, repo, p, func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/git/blobs") {
			w.WriteHeader(status)
			fmt.Fprint(w, body)
			return true
		}
		return false
	})
	now := time.Now().UTC()
	p.admissionNow = func() time.Time { return now }
	if err := p.InitializePaidAdmission(); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(outboxBriefYAML("brief", "queued")); err != nil {
		t.Fatal(err)
	}

	opening := p.Flush()
	if !gate.Closed() || paidadmission.OnlyDeferred(opening) || paidadmission.FailureClass(opening) != "repository_size_quota" {
		t.Fatalf("opening failure: closed=%v class=%q err=%v", gate.Closed(), paidadmission.FailureClass(opening), opening)
	}
	if notDue := p.RetryPaidAdmission(context.Background()); !paidadmission.OnlyDeferred(notDue) {
		t.Fatalf("retry before its time must be a pure deferral: %v", notDue)
	}

	now = now.Add(time.Hour)
	status, body = http.StatusUnauthorized, `{"message":"Bad credentials","status":"401"}`
	other := p.RetryPaidAdmission(context.Background())
	if !gate.Closed() || paidadmission.OnlyDeferred(other) || paidadmission.FailureClass(other) != "github_http_401" {
		t.Fatalf("held retry with another cause: closed=%v class=%q err=%v", gate.Closed(), paidadmission.FailureClass(other), other)
	}
}
