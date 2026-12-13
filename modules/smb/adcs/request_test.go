package adcs

import "testing"

func TestBuildAttributes(t *testing.T) {
	if got := buildAttributes("User", ""); got != "CertificateTemplate:User" {
		t.Errorf("no SAN: got %q", got)
	}
	// ESC1: the alt UPN is appended as a SAN line the vulnerable template honours.
	got := buildAttributes("ESC1", "administrator@north.sevenkingdoms.local")
	want := "CertificateTemplate:ESC1\nSAN:upn=administrator@north.sevenkingdoms.local"
	if got != want {
		t.Errorf("with SAN: got %q, want %q", got, want)
	}
}
