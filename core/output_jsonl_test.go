package core

import (
	"encoding/json"
	"testing"
)

func TestAuthLineValidAndInvalid(t *testing.T) {
	// Valid, password-based.
	var m map[string]string
	if err := json.Unmarshal([]byte(AuthLine("smb", "10.0.0.1", "CORP", "alice", "pw", "", true, "")), &m); err != nil {
		t.Fatal(err)
	}
	if m["result"] != "valid" || m["password"] != "pw" || m["protocol"] != "smb" || m["username"] != "alice" {
		t.Fatalf("valid record wrong: %+v", m)
	}
	if _, ok := m["hash"]; ok {
		t.Fatal("password creds must not emit a hash field")
	}

	// Invalid, hash-based, with error.
	m = nil
	json.Unmarshal([]byte(AuthLine("ldap", "dc", "CORP", "bob", "ignored", "aad3b:31d6", false, "bad creds")), &m)
	if m["result"] != "invalid" || m["hash"] != "aad3b:31d6" || m["error"] != "bad creds" {
		t.Fatalf("invalid record wrong: %+v", m)
	}
	if _, ok := m["password"]; ok {
		t.Fatal("hash creds must not emit a password field")
	}
}
