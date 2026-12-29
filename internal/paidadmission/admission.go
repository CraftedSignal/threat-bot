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
type Gate struct {
	open     atomic.Bool
	reopened atomic.Uint64
}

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
	if g == nil || g.open.Load() {
		return
	}
	// Count before opening: a hold that starts after this release must never
	// observe the episode of the hold that just ended.
	g.reopened.Add(1)
	g.open.Store(true)
}

// Episode identifies the current hold. It changes each time a closed gate
// reopens, so state recorded during one hold cannot carry into the next.
func (g *Gate) Episode() uint64 {
	if g == nil {
		return 0
	}
	return g.reopened.Load()
}

// OnlyDeferred reports whether every leaf is ErrDeferred or an additional
// expected deferral sentinel supplied by the caller. Identity matters:
// errors.Is is not enough, and a joined real failure must remain a failure.
// nil is not deferred.
func OnlyDeferred(err error, additional ...error) bool {
	if err == nil {
		return false
	}
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		deferred := false
		for _, child := range e.Unwrap() {
			if child == nil {
				continue
			}
			if !OnlyDeferred(child, additional...) {
				return false
			}
			deferred = true
		}
		return deferred
	case interface{ Unwrap() error }:
		inner := e.Unwrap()
		if inner != nil {
			return OnlyDeferred(inner, additional...)
		}
	}
	if err == ErrDeferred {
		return true
	}
	for _, sentinel := range additional {
		if err == sentinel {
			return true
		}
	}
	return false
}

// UnclassifiedFailure is the class of errors that carry no typed class.
const UnclassifiedFailure = "unclassified"

// Classified is implemented by errors that know their publication failure
// class. Classes are typed data; never derive one from message text.
type Classified interface{ PublicationFailureClass() string }

// FailureClass returns the first class found in err's chain, or UnclassifiedFailure.
func FailureClass(err error) string {
	var c Classified
	if errors.As(err, &c) {
		if class := c.PublicationFailureClass(); class != "" {
			return class
		}
	}
	return UnclassifiedFailure
}
