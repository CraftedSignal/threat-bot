package pipeline

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFinalReviewReceiverConflictMustSurfaceOperatorSignal(t *testing.T) {
	for _, status := range []int{409, 413} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			p, _ := durablePipelineFixture(t)
			binding := bindPipelineNotice(t, p.db, "draft", "one")
			var logs bytes.Buffer
			p.logger = slog.New(slog.NewTextHandler(&logs, nil))
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
			defer srv.Close()
			p.notifierURL = srv.URL
			err := p.DrainNotifications(context.Background())
			if err == nil || !strings.Contains(err.Error(), binding.Intent.EventID) || !strings.Contains(err.Error(), fmt.Sprint(status)) {
				t.Fatalf("permanent conflict has no actionable signal: %v logs=%s", err, logs.String())
			}
			held, err := p.db.ListHeldNotices("", 10)
			if err != nil || len(held) != 1 || held[0].EventID != binding.Intent.EventID || !strings.Contains(held[0].Reason, fmt.Sprint(status)) {
				t.Fatalf("durable conflict invisible: %+v %v", held, err)
			}
			p.noticeVerifier, _ = p.publisher.(NoticeServedVerifier)
			p.publisher = nil
			p.notifierBackend = "gcs"
			if err := p.DrainNotifications(context.Background()); err != nil {
				t.Fatal(err)
			}
			due, err := p.db.ListDueNotices(time.Now().Add(time.Hour), 10)
			if err != nil || len(due) != 0 {
				t.Fatal("held event retried or replaced")
			}

		})
	}
}
