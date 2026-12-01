package core

import "sync"

// AttemptCounter caps the number of password attempts made per (target, user)
// pair during a spray, so GoFenrir stays below the domain lockout threshold.
// Keyed per host because badPwdCount is tracked per DC/host. Safe for
// concurrent use.
type AttemptCounter struct {
	mu       sync.Mutex
	attempts map[string]int
	warned   map[string]bool
}

func NewAttemptCounter() *AttemptCounter {
	return &AttemptCounter{attempts: make(map[string]int), warned: make(map[string]bool)}
}

func (c *AttemptCounter) key(target, user string) string {
	return target + "\x00" + user
}

// Allow reserves one attempt for the target/user pair. It returns allowed=false
// once max attempts have already been made (call only when protection is on;
// max is the safe budget, which may legitimately be 0 to block every attempt).
// firstReject is true only on the first rejection for that pair, so the caller
// can warn exactly once.
func (c *AttemptCounter) Allow(target, user string, max int) (allowed, firstReject bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := c.key(target, user)
	if c.attempts[k] >= max {
		if !c.warned[k] {
			c.warned[k] = true
			return false, true
		}
		return false, false
	}
	c.attempts[k]++
	return true, false
}
