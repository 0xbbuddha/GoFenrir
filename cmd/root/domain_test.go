package root

import "testing"

func TestDomainFromDN(t *testing.T) {
	cases := map[string]string{
		"DC=north,DC=sevenkingdoms,DC=local": "north.sevenkingdoms.local",
		"DC=corp,DC=local":                   "corp.local",
		"dc=North,DC=Local":                  "North.Local", // case preserved in value, matched case-insensitively
		"DC=a, DC=b":                         "a.b",          // tolerant of spaces
		"CN=foo,DC=corp,DC=local":            "corp.local",   // non-DC RDNs ignored
		"":                                   "",
	}
	for dn, want := range cases {
		if got := domainFromDN(dn); got != want {
			t.Errorf("domainFromDN(%q) = %q, want %q", dn, got, want)
		}
	}
}
