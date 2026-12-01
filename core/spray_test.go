package core

import (
	"sync"
	"testing"
)

func TestSuccessSetIsPerHost(t *testing.T) {
	s := NewSuccessSet()
	s.Mark("hostA", "alice")

	if !s.Found("hostA", "alice") {
		t.Fatal("alice should be marked on hostA")
	}
	// Same user on a different host must still be tried.
	if s.Found("hostB", "alice") {
		t.Fatal("alice must not be considered found on hostB")
	}
	// Different user on the same host must still be tried.
	if s.Found("hostA", "bob") {
		t.Fatal("bob must not be considered found on hostA")
	}
}

func TestSuccessSetConcurrent(t *testing.T) {
	s := NewSuccessSet()
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); s.Mark("h", "u"); s.Found("h", "u") }()
	}
	wg.Wait()
	if !s.Found("h", "u") {
		t.Fatal("expected marked after concurrent access")
	}
}
