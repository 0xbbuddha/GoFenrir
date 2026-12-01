package core

import "testing"

func TestAttemptCounterCapsPerUserHost(t *testing.T) {
	c := NewAttemptCounter()
	max := 2 // threshold 3 -> budget 2

	// First two attempts allowed, third rejected (first reject warns).
	for i := 1; i <= 2; i++ {
		if ok, _ := c.Allow("h", "u", max); !ok {
			t.Fatalf("attempt %d should be allowed", i)
		}
	}
	ok, first := c.Allow("h", "u", max)
	if ok || !first {
		t.Fatalf("3rd attempt: want blocked+firstReject, got ok=%v first=%v", ok, first)
	}
	// Subsequent rejects do not re-warn.
	if ok, first := c.Allow("h", "u", max); ok || first {
		t.Fatalf("4th attempt: want blocked and no re-warn, got ok=%v first=%v", ok, first)
	}
	// Other host for same user is independent.
	if ok, _ := c.Allow("h2", "u", max); !ok {
		t.Fatal("same user on another host must get its own budget")
	}

	// threshold 1 -> budget 0 -> every attempt blocked.
	if ok, first := c.Allow("h", "locked", 0); ok || !first {
		t.Fatalf("budget 0 must block first attempt, got ok=%v first=%v", ok, first)
	}
}
