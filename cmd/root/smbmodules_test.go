package root

import "testing"

func TestParseRIDs(t *testing.T) {
	got, err := parseRIDs("500,1000-1002, 1337")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []uint32{500, 1000, 1001, 1002, 1337}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	for _, bad := range []string{"", "5-1", "abc", "1-x"} {
		if _, err := parseRIDs(bad); err == nil {
			t.Errorf("parseRIDs(%q) should have errored", bad)
		}
	}
}
