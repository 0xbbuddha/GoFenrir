package db

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWorkspaces(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, ws := range []string{"default", "client-a"} {
		dir := filepath.Join(home, ".gofenrir", ws)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "store.db"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// a dir without a store must be ignored
	os.MkdirAll(filepath.Join(home, ".gofenrir", "empty"), 0o700)

	names, err := Workspaces()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, n := range names {
		got[n] = true
	}
	if len(names) != 2 || !got["default"] || !got["client-a"] {
		t.Errorf("Workspaces() = %v, want exactly [client-a default]", names)
	}
}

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
		if _, err := time.Parse(time.RFC3339, h.FirstSeen); err != nil {
			t.Fatalf("host first_seen not a timestamp: %q", h.FirstSeen)
		}
	}
	if _, err := time.Parse(time.RFC3339, s.Creds[0].FirstSeen); err != nil {
		t.Fatalf("cred first_seen not a timestamp: %q", s.Creds[0].FirstSeen)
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

func TestLookupSecret(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if _, _, err := Init(); err != nil {
		t.Fatal(err)
	}
	AddCred(Cred{Domain: "corp", Username: "admin", Secret: "pw", IsHash: false})
	AddCred(Cred{Domain: "corp", Username: "admin", Secret: "aabbccddeeff00112233445566778899", IsHash: true})
	AddCred(Cred{Domain: "other", Username: "svc", Secret: "svcpw", IsHash: false})

	// Prefers the hash over the password for the same user/domain.
	if sec, isHash, ok := LookupSecret("corp", "admin"); !ok || !isHash || sec != "aabbccddeeff00112233445566778899" {
		t.Errorf("admin: got %q hash=%v ok=%v", sec, isHash, ok)
	}
	// Case-insensitive username, any-domain fallback.
	if sec, isHash, ok := LookupSecret("corp", "SVC"); !ok || isHash || sec != "svcpw" {
		t.Errorf("svc any-domain: got %q hash=%v ok=%v", sec, isHash, ok)
	}
	// Unknown user.
	if _, _, ok := LookupSecret("corp", "nobody"); ok {
		t.Error("nobody: expected ok=false")
	}
}
