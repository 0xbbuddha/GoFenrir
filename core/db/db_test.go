package db

import "testing"

func TestStoreDedupAndEnrich(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // isolate the store path

	created, _, err := Init()
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("expected a freshly created database")
	}

	AddHost(Host{IP: "10.0.0.1", Name: "DC01"})
	AddHost(Host{IP: "10.0.0.1", OS: "Windows Server 2022"}) // same IP, extra field
	AddHost(Host{IP: "10.0.0.2", Name: "WS01"})
	AddCred(Cred{Domain: "corp", Username: "admin", Secret: "pw"})
	AddCred(Cred{Domain: "corp", Username: "admin", Secret: "pw"}) // dup

	s, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Hosts) != 2 {
		t.Fatalf("hosts: got %d, want 2", len(s.Hosts))
	}
	if len(s.Creds) != 1 {
		t.Fatalf("creds: got %d, want 1 (dedup failed)", len(s.Creds))
	}
	for _, h := range s.Hosts {
		if h.IP == "10.0.0.1" && (h.Name != "DC01" || h.OS != "Windows Server 2022") {
			t.Fatalf("enrich failed: %+v", h)
		}
	}
	Close()
}
