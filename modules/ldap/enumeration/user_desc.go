package enumeration

import (
	"fmt"

	"github.com/0xbbuddha/GoFenrir/protocols/ldap"
)

type UserDescEntry struct {
	SAMAccountName string
	Description    string
}

// EnumUserDescriptions returns user accounts whose description attribute is set.
// Admins often store passwords or hints there, so it is a cheap credential hunt.
func EnumUserDescriptions(s *ldap.Session) ([]UserDescEntry, error) {
	entries, err := s.LdapSession.QueryWholeSubtree(
		"",
		"(&(objectClass=user)(objectCategory=person)(description=*))",
		[]string{"sAMAccountName", "description"},
	)
	if err != nil {
		return nil, fmt.Errorf("failed to query user descriptions: %w", err)
	}

	var results []UserDescEntry
	for _, entry := range entries {
		results = append(results, UserDescEntry{
			SAMAccountName: entry.GetAttributeValue("sAMAccountName"),
			Description:    entry.GetAttributeValue("description"),
		})
	}
	return results, nil
}
