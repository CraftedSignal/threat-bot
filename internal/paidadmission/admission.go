// Package paidadmission shares publication backpressure across paid callers.
package paidadmission

import (
	"encoding/hex"
	"errors"
	"sync/atomic"
	"time"
)

// ErrDeferred is an expected admission result, not a model failure.
var ErrDeferred = errors.New("publication backpressure: paid work deferred")

// ControlID and ControlKind identify the recognized outbox control protocol.
// Publication data readers must exclude either identity, including malformed rows.
const ControlID = "control:paid-admission:v1"
const ControlKind = "paid_admission"

// Hold is the durable known-quota incident. Sink is an authority hash, never a credential.
type Hold struct {
	Version  int       `json:"version"`
	Sink     string    `json:"sink"`
	Since    time.Time `json:"since"`
	RetryAt  time.Time `json:"retry_at"`
	Failures uint32    `json:"failures"`
}

// Validate checks the supported bounded incident representation.
func (h Hold) Validate() error {
	raw, err := hex.DecodeString(h.Sink)
	if h.Version != 1 || err != nil || len(raw) != 32 || hex.EncodeToString(raw) != h.Sink || h.Since.IsZero() || h.RetryAt.Before(h.Since) || h.Failures == 0 {
		return errors.New("invalid paid admission hold")
	}
	return nil
}

// Gate starts closed; only the publisher's initialization or verified progress
// owner may release it. A zero value is also closed.
type Gate struct{ open atomic.Bool }

func New() *Gate { return &Gate{} }
func (g *Gate) Check() error {
	if g.Closed() {
		return ErrDeferred
	}
	return nil
}
func (g *Gate) Closed() bool { return g == nil || !g.open.Load() }
func (g *Gate) Hold() {
	if g != nil {
		g.open.Store(false)
	}
}
func (g *Gate) Release() {
	if g != nil {
		g.open.Store(true)
	}
}
