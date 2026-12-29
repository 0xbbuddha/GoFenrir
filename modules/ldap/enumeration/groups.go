package enumeration

import (
	"fmt"

	"github.com/0xbbuddha/GoFenrir/protocols/ldap"
	goldap "github.com/go-ldap/ldap/v3"
)

type GroupEntry struct {
	Name    string
	DN      string
	Members []string
}

func EnumGroups(s *ldap.Session) ([]GroupEntry, error) {
	entries, err := s.LdapSession.QueryWholeSubtree(
		"",
		"(objectClass=group)",
		[]string{"sAMAccountName", "distinguishedName", "member"},
	)
	if err != nil {
		return nil, fmt.Errorf("failed to enumerate groups: %w", err)
	}

	var groups []GroupEntry
	for _, entry := range entries {
		groups = append(groups, GroupEntry{
			Name:    entry.GetAttributeValue("sAMAccountName"),
			DN:      entry.GetAttributeValue("distinguishedName"),
			Members: entry.GetAttributeValues("member"),
		})
	}
	return groups, nil
}

// EnumGroupMembers resolves a group by sAMAccountName and returns its DN and the
// sAMAccountNames of all member users, recursively (LDAP_MATCHING_RULE_IN_CHAIN,
// so nested groups are expanded).
func EnumGroupMembers(s *ldap.Session, group string) (string, []string, error) {
	g, err := s.LdapSession.QueryWholeSubtree(
		"",
		"(&(objectClass=group)(sAMAccountName="+goldap.EscapeFilter(group)+"))",
		[]string{"distinguishedName"},
	)
	if err != nil {
		return "", nil, fmt.Errorf("group lookup failed: %w", err)
	}
	if len(g) == 0 {
		return "", nil, fmt.Errorf("group %q not found", group)
	}
	dn := g[0].GetAttributeValue("distinguishedName")

	entries, err := s.LdapSession.QueryWholeSubtree(
		"",
		"(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:="+goldap.EscapeFilter(dn)+"))",
		[]string{"sAMAccountName"},
	)
	if err != nil {
		return dn, nil, fmt.Errorf("member query failed: %w", err)
	}
	var names []string
	for _, e := range entries {
		if n := e.GetAttributeValue("sAMAccountName"); n != "" {
			names = append(names, n)
		}
	}
	return dn, names, nil
}
