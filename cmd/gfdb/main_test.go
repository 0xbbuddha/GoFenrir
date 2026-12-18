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

func TestIsNTHash(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"8846f7eaee8fb117ad06bdd830b7586c", true},
		{"8846F7EAEE8FB117AD06BDD830B7586C", true},
		{"8846f7eaee8fb117ad06bdd830b7586", false},   // 31 chars
		{"8846f7eaee8fb117ad06bdd830b7586cc", false}, // 33 chars
		{"8846f7eaee8fb117ad06bdd830b7586g", false},  // non-hex
		{"", false},
	}
	for _, c := range cases {
		if got := isNTHash(c.in); got != c.want {
			t.Errorf("isNTHash(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}
