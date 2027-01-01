package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/failures"
	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/publisher"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

type admissionSmokeClient struct {
	calls  int
	onCall func()
	err    error
}

func (c *admissionSmokeClient) Generate(context.Context, string, string) (string, error) {
	c.calls++
	return "", c.err
}
func (c *admissionSmokeClient) GenerateJSON(_ context.Context, _, _ string, out any) error {
	c.calls++
	if c.onCall != nil {
		c.onCall()
	}
	if c.err != nil {
		return c.err
	}
	return json.Unmarshal([]byte(`{"ok":true}`), out)
}
func (c *admissionSmokeClient) GenerateStructured(ctx context.Context, prompt, system string, _ *llm.Schema, out any) error {
	return c.GenerateJSON(ctx, prompt, system, out)
}
func TestRestartHoldSkipsSmokeAndKeepsCollectorReady(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "restart.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	if _, err = db.SavePaidAdmission(paidadmission.Hold{Version: 1, Sink: strings.Repeat("a", 64), Since: now, RetryAt: now.Add(time.Hour), Failures: 1}, ""); err != nil {
		t.Fatal(err)
	}
	gate := paidadmission.New()
	monitor := llm.NewHealthMonitor()
	raw := &admissionSmokeClient{}
	guarded := llm.WithPaidAdmission(monitor.Wrap("primary", "m", raw), gate)
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	pub := publisher.New("owner/feed", strings.Repeat("a", 64), func() string { return "" }, logger, publisher.WithOutbox(db), publisher.WithPaidAdmission(gate))
	pub.UseSegmented = true
	if err = initializeServiceAdmission(context.Background(), pub, db, gate, logger); err != nil {
		t.Fatal(err)
	}
	smoke := newStartupSmoke(gate, []llmCheck{{Role: "primary", Model: "m", Client: guarded}}, logger)
	if err = smoke.Check(context.Background()); !errors.Is(err, paidadmission.ErrDeferred) {
		t.Fatalf("held smoke result: %v", err)
	}
	if raw.calls != 0 || !gate.Closed() {
		t.Fatal("restart hold admitted smoke")
	}
	var poll atomic.Bool
	poll.Store(true)
	server := newHealthServer(&poll, monitor, gate)
	for _, path := range []string{"/healthz", "/readyz"} {
		rr := httptest.NewRecorder()
		server.Handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
		if rr.Code != 200 || !strings.Contains(rr.Body.String(), "publication_backpressure") {
			t.Fatalf("held %s: %d %q", path, rr.Code, rr.Body.String())
		}
	}
	h := monitor.Status().Models[0]
	if !h.LastOK.IsZero() || !h.LastError.IsZero() || h.ConsecutiveErrors != 0 {
		t.Fatalf("hold faked dependency result: %+v", h)
	}
	if strings.Contains(logs.String(), `"level":"ERROR"`) {
		t.Fatalf("intentional hold logged unhealthy: %s", logs.String())
	}
	poll.Store(false)
	rr := httptest.NewRecorder()
	server.Handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rr.Code != 503 {
		t.Fatal("held collector without functioning poll reported ready")
	}
}
func TestVerifiedReopenRunsSmokeOnceThenResumesNormalGates(t *testing.T) {
	gate := paidadmission.New()
	monitor := llm.NewHealthMonitor()
	var checks []llmCheck
	var clients []*admissionSmokeClient
	logger := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	for _, role := range []string{"primary", "fast", "repair"} {
		raw := &admissionSmokeClient{}
		clients = append(clients, raw)
		checks = append(checks, llmCheck{Role: role, Model: role, Client: llm.WithPaidAdmission(monitor.Wrap(role, role, raw), gate)})
	}
	smoke := newStartupSmoke(gate, checks, logger)
	_ = smoke.Check(context.Background())
	gate.Release()
	if err := smoke.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := smoke.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	gate.Hold()
	_ = smoke.Check(context.Background())
	gate.Release()
	if err := smoke.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, raw := range clients {
		if raw.calls != 1 {
			t.Fatalf("role smoke repeated: %d", raw.calls)
		}
	}
	if !monitor.Status().OK {
		t.Fatal("actual successful role checks not healthy")
	}
}
func TestVerifiedReopenResumesOnlyMissingSmokeRoles(t *testing.T) {
	gate := paidadmission.New()
	gate.Release()
	a, b := &admissionSmokeClient{}, &admissionSmokeClient{}
	a.onCall = gate.Hold
	monitor := llm.NewHealthMonitor()
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	smoke := newStartupSmoke(gate, []llmCheck{{Role: "primary", Model: "a", Client: llm.WithPaidAdmission(monitor.Wrap("primary", "a", a), gate)}, {Role: "fast", Model: "b", Client: llm.WithPaidAdmission(monitor.Wrap("fast", "b", b), gate)}}, logger)
	if err := smoke.Check(context.Background()); !errors.Is(err, paidadmission.ErrDeferred) {
		t.Fatalf("closure between roles: %v", err)
	}
	a.onCall = nil
	gate.Release()
	if err := smoke.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.calls != 1 || b.calls != 1 {
		t.Fatalf("role budget repeated: primary%d fast%d", a.calls, b.calls)
	}
	if strings.Contains(logs.String(), `"level":"ERROR"`) {
		t.Fatal("deferred missing role logged unavailable")
	}
}
func TestVerifiedReopenSmokeFailureDoesNotBecomePaidProbeLoop(t *testing.T) {
	gate := paidadmission.New()
	gate.Release()
	raw := &admissionSmokeClient{err: errors.New("actual unavailable")}
	smoke := newStartupSmoke(gate, []llmCheck{{Role: "primary", Model: "m", Client: llm.WithPaidAdmission(raw, gate)}}, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	for i := 0; i < 2; i++ {
		if err := smoke.Check(context.Background()); err == nil {
			t.Fatal("actual failure hidden")
		}
	}
	if raw.calls != 1 {
		t.Fatal("runtime smoke retried as paid health probe")
	}
}
func TestHeldSidePathsMakeNoPaidCall(t *testing.T) {
	gate := paidadmission.New()
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	if handleLoopError(context.Background(), logger, failures.New(failures.Config{Logger: logger}), "pipeline", paidadmission.ErrDeferred) {
		t.Fatal("hold stopped poll loop")
	}
	db, err := storage.Open(filepath.Join(t.TempDir(), "side.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	if _, err = db.SavePaidAdmission(paidadmission.Hold{Version: 1, Sink: strings.Repeat("a", 64), Since: now, RetryAt: now.Add(time.Hour), Failures: 1}, ""); err != nil {
		t.Fatal(err)
	}
	pub := publisher.New("owner/feed", strings.Repeat("a", 64), func() string { return "" }, logger, publisher.WithOutbox(db), publisher.WithPaidAdmission(gate))
	if err = pub.InitializePaidAdmission(); err != nil {
		t.Fatal(err)
	}
	daily, weekly := now.Add(-4*24*time.Hour), now.Add(-14*24*time.Hour)
	beforeDaily, beforeWeekly := daily, weekly
	catchUpDigests(context.Background(), db, pub, &daily, &weekly, logger, failures.New(failures.Config{Logger: logger}), gate)
	if !daily.Equal(beforeDaily) || !weekly.Equal(beforeWeekly) {
		t.Fatal("held catch-up advanced success time")
	}
	if state, err := db.GetDigestState("daily"); err != nil || state != nil {
		t.Fatal("held catch-up wrote success checkpoint")
	}
	if strings.Contains(logs.String(), `"level":"ERROR"`) {
		t.Fatalf("intentional side-path deferral logged operational error: %s", logs.String())
	}
}

func TestHeldSidePathsShutdownPrecedesIntentionalDeferral(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	if !handleLoopError(ctx, logger, failures.New(failures.Config{Logger: logger}), "collect", errors.Join(paidadmission.ErrDeferred, ctx.Err())) {
		t.Fatal("intentional deferral hid service shutdown")
	}
	if strings.Contains(logs.String(), `"level":"ERROR"`) {
		t.Fatal("shutdown emitted operational error")
	}
}
func TestRestartHoldWithoutPublisherDoesNotReopen(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "disabled.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	if _, err = db.SavePaidAdmission(paidadmission.Hold{Version: 1, Sink: strings.Repeat("a", 64), Since: now, RetryAt: now.Add(time.Hour), Failures: 1}, ""); err != nil {
		t.Fatal(err)
	}
	gate := paidadmission.New()
	gate.Release()
	if err = initializeServiceAdmission(context.Background(), nil, db, gate, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))); err != nil {
		t.Fatal(err)
	}
	if !gate.Closed() {
		t.Fatal("disabling publisher erased known quota admission hold")
	}
}
