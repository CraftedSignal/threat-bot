package paidadmission

import (
	"errors"
	"sync"
	"testing"
)

func TestPaidAdmissionGateStartsClosedAndSharesTransitions(t *testing.T) {
	g := New()
	if !g.Closed() || !errors.Is(g.Check(), ErrDeferred) {
		t.Fatal("uninitialized gate admitted paid work")
	}
	g.Release()
	if g.Closed() || g.Check() != nil {
		t.Fatal("verified release stayed closed")
	}
	g.Hold()
	if !g.Closed() || !errors.Is(g.Check(), ErrDeferred) {
		t.Fatal("held gate admitted paid work")
	}
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				g.Hold()
				_ = g.Check()
				_ = g.Closed()
				g.Release()
			}
		}()
	}
	wg.Wait()
	g.Hold()
	if g.Check() != ErrDeferred {
		t.Fatal("final hold lost")
	}
}
