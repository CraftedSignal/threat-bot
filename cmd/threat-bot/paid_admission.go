package main

import (
	"context"
	"errors"
	"log/slog"

	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/publisher"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// startupSmoke checks each missing configured role once. Publication deferral
// leaves that role unchecked; a real failure stays visible without a paid
// periodic health-probe loop. Calls are serialized by the service main loop.
type startupSmoke struct {
	gate    *paidadmission.Gate
	checks  []llmCheck
	logger  *slog.Logger
	checked map[string]bool
	failed  error
}

func newStartupSmoke(gate *paidadmission.Gate, checks []llmCheck, logger *slog.Logger) *startupSmoke {
	return &startupSmoke{gate: gate, checks: checks, logger: logger, checked: map[string]bool{}}
}
func (s *startupSmoke) Check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.gate != nil && s.gate.Closed() {
		return paidadmission.ErrDeferred
	}
	if s.failed != nil {
		return s.failed
	}
	for _, check := range s.checks {
		if s.gate != nil && s.gate.Closed() {
			return paidadmission.ErrDeferred
		}
		key := check.Role + "\x00" + check.Model
		if s.checked[key] {
			continue
		}
		err := smokeCheckLLMs(ctx, []llmCheck{check}, s.logger)
		if errors.Is(err, paidadmission.ErrDeferred) {
			return err
		}
		if err != nil {
			s.failed = err
			return err
		}
		s.checked[key] = true
	}
	return nil
}

// The marker is loaded before any smoke call. Retained work gets an initial
// model-free attempt; a blocked sink stays alive to poll and collect paid work.
func initializeServiceAdmission(ctx context.Context, pub *publisher.Publisher, db *storage.DB, gate *paidadmission.Gate, logger *slog.Logger) error {
	gate.Hold()
	if pub == nil {
		hold, _, err := db.LoadPaidAdmission()
		if err != nil {
			return err
		}
		if hold == nil {
			gate.Release()
		}
		return nil
	}
	if err := pub.InitializePaidAdmission(); err != nil {
		return err
	}
	if err := pub.RetryPaidAdmission(ctx); err != nil && !errors.Is(err, paidadmission.ErrDeferred) {
		logger.Warn("initial retained publication deferred; polling and collection continue", "error", err)
	}
	return nil
}
