package db

import (
	"os"
	"testing"
)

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
	AddAdmin(Admin{IP: "10.0.0.1", Domain: "corp", Username: "admin"})
	AddAdmin(Admin{IP: "10.0.0.1", Domain: "corp", Username: "admin"}) // dup
	AddShare(Share{IP: "10.0.0.1", Name: "C$", Type: "Disk", Access: "READ,WRITE"})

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
	if len(s.Admins) != 1 {
		t.Fatalf("admins: got %d, want 1 (dedup failed)", len(s.Admins))
	}
	if len(s.Shares) != 1 {
		t.Fatalf("shares: got %d, want 1", len(s.Shares))
	}
	for _, h := range s.Hosts {
		if h.IP == "10.0.0.1" && (h.Name != "DC01" || h.OS != "Windows Server 2022") {
			t.Fatalf("enrich failed: %+v", h)
		}
	}
	Close()
}

func TestDisableNoWrite(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	Disable()
	defer func() { disabled = false }() // reset package state for other tests
	AddHost(Host{IP: "10.0.0.9", Name: "X"})
	AddCred(Cred{Domain: "corp", Username: "u", Secret: "p"})
	if created, _, _ := Init(); created {
		t.Fatal("disabled store must not be created")
	}
	if _, err := os.Stat(Path()); !os.IsNotExist(err) {
		t.Fatalf("disabled store wrote a file at %s", Path())
	}
}
