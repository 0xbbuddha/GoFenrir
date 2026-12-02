package core

import (
	"fmt"
	"regexp"
	"strings"
	"sync/atomic"
)

// AuthOutcome is the coarse result of one authentication attempt.
type AuthOutcome int

const (
	AuthBad        AuthOutcome = iota // wrong password, or no such user
	AuthValid                         // success
	AuthRestricted                    // password correct but the account cannot log in now
	AuthLocked                        // account locked out
)

var ldapDataRE = regexp.MustCompile(`data ([0-9a-fA-F]{3,4})`)

// adData maps an Active Directory bind sub-status (the "data NNN" in an
// LDAP result-49 error) to a label and its classification. "restricted" means
// the supplied password was actually correct even though the bind was refused.
var adData = map[string]struct {
	label      string
	restricted bool
	locked     bool
}{
	"525": {"user not found", false, false},
	"52e": {"bad password", false, false},
	"530": {"logon time restricted", true, false},
	"531": {"workstation restricted", true, false},
	"532": {"password expired", true, false},
	"533": {"account disabled", true, false},
	"701": {"account expired", true, false},
	"773": {"must change password", true, false},
	"775": {"account locked out", false, true},
}

// ntStatus maps SMB NTSTATUS names (as they appear in the error text) to the
// same classification as adData.
var ntStatus = []struct {
	needle     string
	label      string
	restricted bool
	locked     bool
}{
	{"account_locked_out", "account locked out", false, true},
	{"password_expired", "password expired", true, false},
	{"password_must_change", "must change password", true, false},
	{"account_disabled", "account disabled", true, false},
	{"account_expired", "account expired", true, false},
	{"invalid_logon_hours", "logon time restricted", true, false},
	{"invalid_workstation", "workstation restricted", true, false},
	{"logon_failure", "bad password", false, false},
	{"no_such_user", "user not found", false, false},
}

// ClassifyAuthError turns a raw bind/login error into a coarse outcome and a
// short human reason. A nil error is AuthValid. Unrecognised errors are
// reported as AuthBad with a trimmed one-line message.
func ClassifyAuthError(err error) (AuthOutcome, string) {
	if err == nil {
		return AuthValid, ""
	}
	msg := err.Error()
	if m := ldapDataRE.FindStringSubmatch(msg); m != nil {
		code := strings.ToLower(m[1])
		if r, ok := adData[code]; ok {
			label := r.label + " (" + code + ")"
			switch {
			case r.locked:
				return AuthLocked, label
			case r.restricted:
				return AuthRestricted, label
			default:
				return AuthBad, label
			}
		}
	}
	low := strings.ToLower(msg)
	for _, s := range ntStatus {
		if strings.Contains(low, s.needle) {
			switch {
			case s.locked:
				return AuthLocked, s.label
			case s.restricted:
				return AuthRestricted, s.label
			default:
				return AuthBad, s.label
			}
		}
	}
	return AuthBad, shortError(msg)
}

// shortError keeps an unrecognised error readable: first line, trimmed. The
// full line is kept (not length-capped) so GSSAPI/connection errors stay
// diagnosable; only the recognised AD/NTSTATUS codes get a terse label.
func shortError(msg string) string {
	if i := strings.IndexByte(msg, '\n'); i >= 0 {
		msg = msg[:i]
	}
	return strings.TrimSpace(msg)
}

// SprayStats counts authentication outcomes across a concurrent spray.
type SprayStats struct {
	valid      atomic.Int64
	restricted atomic.Int64
	locked     atomic.Int64
	bad        atomic.Int64
}

func (s *SprayStats) Record(o AuthOutcome) {
	switch o {
	case AuthValid:
		s.valid.Add(1)
	case AuthRestricted:
		s.restricted.Add(1)
	case AuthLocked:
		s.locked.Add(1)
	default:
		s.bad.Add(1)
	}
}

// Line renders the end-of-spray summary.
func (s *SprayStats) Line() string {
	v, r, l, b := s.valid.Load(), s.restricted.Load(), s.locked.Load(), s.bad.Load()
	return fmt.Sprintf("Spray done: %d tried · %d valid · %d valid-but-restricted · %d locked · %d failed",
		v+r+l+b, v, r, l, b)
}
