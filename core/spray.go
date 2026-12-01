package core

import "sync"

// SuccessSet tracks the (target, user) pairs that already produced a valid
// credential during a spray, so the remaining passwords for that user on that
// host can be skipped. Keyed per host because a user may be valid on one
// target and not another. Safe for concurrent use.
type SuccessSet struct {
	mu sync.Mutex
	m  map[string]bool
}

func NewSuccessSet() *SuccessSet {
	return &SuccessSet{m: make(map[string]bool)}
}

func (s *SuccessSet) key(target, user string) string {
	return target + "\x00" + user
}

// Found reports whether a valid credential was already recorded for this
// target/user pair.
func (s *SuccessSet) Found(target, user string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[s.key(target, user)]
}

// Mark records a valid credential for this target/user pair.
func (s *SuccessSet) Mark(target, user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[s.key(target, user)] = true
}
