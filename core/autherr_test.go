package core

import (
	"errors"
	"testing"
)

func TestClassifyAuthError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want AuthOutcome
	}{
		{"nil is valid", nil, AuthValid},
		{"ldap 52e bad pw", errors.New(`LDAP Result Code 49 "Invalid Credentials": 80090308: ... data 52e, v4f7c`), AuthBad},
		{"ldap 775 locked", errors.New(`... AcceptSecurityContext error, data 775, v4f7c`), AuthLocked},
		{"ldap 773 must change", errors.New(`... data 773, v4f7c`), AuthRestricted},
		{"ldap 532 pw expired", errors.New(`... data 532, v4f7c`), AuthRestricted},
		{"ldap 525 no user", errors.New(`... data 525, v4f7c`), AuthBad},
		{"smb status logon failure", errors.New("authentication failed: STATUS_LOGON_FAILURE"), AuthBad},
		{"smb status locked", errors.New("authentication failed: STATUS_ACCOUNT_LOCKED_OUT"), AuthLocked},
		{"unknown stays bad", errors.New("connection reset by peer"), AuthBad},
	}
	for _, c := range cases {
		got, reason := ClassifyAuthError(c.err)
		if got != c.want {
			t.Errorf("%s: got %v want %v (reason %q)", c.name, got, c.want, reason)
		}
	}
	// A restricted outcome means the password was actually correct -> must be
	// recorded as a win, not silently dropped.
	if o, _ := ClassifyAuthError(errors.New("data 532")); o != AuthRestricted {
		t.Fatalf("532 must be restricted, got %v", o)
	}
}

func TestSprayStatsLine(t *testing.T) {
	s := &SprayStats{}
	s.Record(AuthValid)
	s.Record(AuthRestricted)
	s.Record(AuthLocked)
	s.Record(AuthBad)
	s.Record(AuthBad)
	got := s.Line()
	want := "Spray done: 5 tried · 1 valid · 1 valid-but-restricted · 1 locked · 2 failed"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
