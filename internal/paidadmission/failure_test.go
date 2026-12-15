package paidadmission

import (
	"errors"
	"fmt"
	"testing"
)

type classedErr struct{ class string }

func (e *classedErr) Error() string                   { return "classed" }
func (e *classedErr) PublicationFailureClass() string { return e.class }

func TestOnlyDeferred(t *testing.T) {
	real := errors.New("real")
	for _, tt := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"plain", ErrDeferred, true},
		{"wrapped", fmt.Errorf("x: %w", ErrDeferred), true},
		{"other", real, false},
		{"join deferred only", errors.Join(ErrDeferred, ErrDeferred), true},
		{"join with nil", errors.Join(ErrDeferred, nil), true},
		{"join with real", errors.Join(ErrDeferred, real), false},
		{"nested join real", fmt.Errorf("w: %w", errors.Join(ErrDeferred, fmt.Errorf("n: %w", errors.Join(real)))), false},
		{"multi %w", fmt.Errorf("%w %w", ErrDeferred, real), false},
		{"multi %w deferred", fmt.Errorf("%w %w", ErrDeferred, ErrDeferred), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := OnlyDeferred(tt.err); got != tt.want {
				t.Fatalf("OnlyDeferred = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFailureClass(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, UnclassifiedFailure},
		{"plain", errors.New("x"), UnclassifiedFailure},
		{"direct", &classedErr{"a"}, "a"},
		{"wrapped", fmt.Errorf("w: %w", &classedErr{"b"}), "b"},
		{"joined", errors.Join(errors.New("x"), &classedErr{"c"}), "c"},
		{"empty class", &classedErr{""}, UnclassifiedFailure},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := FailureClass(tt.err); got != tt.want {
				t.Fatalf("FailureClass = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestGateEpisodeChangesOnlyWhenReopened(t *testing.T) {
	var none *Gate
	if none.Episode() != 0 {
		t.Fatal("nil gate has an episode")
	}
	g := New()
	first := g.Episode()
	g.Hold()
	if g.Episode() != first {
		t.Fatal("holding a closed gate started a new episode")
	}
	g.Release()
	g.Release()
	g.Hold()
	second := g.Episode()
	if second == first {
		t.Fatal("a hold after a release shares the earlier hold's episode")
	}
	g.Hold()
	if g.Episode() != second {
		t.Fatal("holding a closed gate started a new episode")
	}
	g.Release()
	g.Hold()
	if g.Episode() == second {
		t.Fatal("a hold after a release shares the earlier hold's episode")
	}
}
