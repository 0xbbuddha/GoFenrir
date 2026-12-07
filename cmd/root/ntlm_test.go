package root

import "testing"

func TestNTHash(t *testing.T) {
	// Well-known NT hashes.
	cases := map[string]string{
		"password": "8846f7eaee8fb117ad06bdd830b7586c",
		"":         "31d6cfe0d16ae931b73c59d7e0c089c0",
	}
	for pw, want := range cases {
		if got := ntHash(pw); got != want {
			t.Errorf("ntHash(%q) = %s, want %s", pw, got, want)
		}
	}
}
