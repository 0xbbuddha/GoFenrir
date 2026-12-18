package root

import (
	"reflect"
	"testing"
)

func TestResolveTargetsDedup(t *testing.T) {
	// -t repeats a positional, and a positional repeats itself: each host once, in order.
	got, err := resolveTargets("10.0.0.1", []string{"10.0.0.1", "10.0.0.2", "10.0.0.2"}, false)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.1", "10.0.0.2"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("resolveTargets dedup = %v, want %v", got, want)
	}

	if _, err := resolveTargets("", nil, false); err == nil {
		t.Error("expected an error when no target is given")
	}
}
