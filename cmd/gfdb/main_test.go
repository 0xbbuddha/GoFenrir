package main

import "testing"

func TestMatches(t *testing.T) {
	cases := []struct {
		filter string
		fields []string
		want   bool
	}{
		{"", []string{"anything"}, true},                 // empty filter matches all
		{"north", []string{"WINTERFELL", "north"}, true}, // case-insensitive field hit
		{"NORTH", []string{"north.local"}, true},         // case-insensitive filter
		{"essos", []string{"north", "WINTERFELL"}, false},
	}
	for _, c := range cases {
		if got := matches(c.filter, c.fields...); got != c.want {
			t.Errorf("matches(%q, %v) = %v, want %v", c.filter, c.fields, got, c.want)
		}
	}
}
