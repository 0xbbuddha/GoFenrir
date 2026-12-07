package enumeration

import (
	"fmt"
	"strings"

	"github.com/0xbbuddha/GoFenrir/protocols/ldap"
)

type Pre2kEntry struct {
	SAMAccountName string
	Password       string // the implied default password (lowercase name without the trailing $)
}

// EnumPre2k finds pre-Windows 2000 computer accounts: enabled machine accounts
// that never logged on (logonCount=0) and never changed their password
// (pwdLastSet=0). Their password is still the default, the lowercase computer
// name without the trailing '$'.
func EnumPre2k(s *ldap.Session) ([]Pre2kEntry, error) {
	// userAccountControl 4096 = WORKSTATION_TRUST_ACCOUNT; bit 2 (ACCOUNTDISABLE) must be clear.
	entries, err := s.LdapSession.QueryWholeSubtree(
		"",
		"(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=4096)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(logonCount=0)(pwdLastSet=0))",
		[]string{"sAMAccountName"},
	)
	if err != nil {
		return nil, fmt.Errorf("failed to query pre-2k computers: %w", err)
	}

	var results []Pre2kEntry
	for _, entry := range entries {
		sam := entry.GetAttributeValue("sAMAccountName")
		results = append(results, Pre2kEntry{
			SAMAccountName: sam,
			Password:       strings.ToLower(strings.TrimSuffix(sam, "$")),
		})
	}
	return results, nil
}
