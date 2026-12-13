package privilege

import (
	"fmt"

	"github.com/TheManticoreProject/Manticore/network/ldap/ldap_attributes"

	"github.com/0xbbuddha/GoFenrir/protocols/ldap"
)

type AdminEntry struct {
	SAMAccountName string
	DN             string
}

// EnumAdmins lists the members of the Domain Admins group. Membership is read
// from the group's `member` attribute (the normal case) and, for completeness,
// from users whose primaryGroupID is Domain Admins (rare). Results are deduped.
func EnumAdmins(s *ldap.Session, domain string) ([]AdminEntry, error) {
	seen := map[string]bool{}
	var results []AdminEntry
	add := func(sam, dn string) {
		if sam == "" || seen[sam] {
			return
		}
		seen[sam] = true
		results = append(results, AdminEntry{SAMAccountName: sam, DN: dn})
	}

	// Members via the Domain Admins group's `member` attribute.
	if sid, err := s.LdapSession.FindObjectSIDByRID(domain, ldap_attributes.RID_DOMAIN_GROUP_ADMINS); err == nil && sid != "" {
		groups, err := s.LdapSession.QueryWholeSubtree("", fmt.Sprintf("(objectSid=%s)", sid), []string{"member"})
		if err != nil {
			return nil, fmt.Errorf("failed to read Domain Admins group: %w", err)
		}
		if len(groups) > 0 {
			for _, memberDN := range groups[0].GetAttributeValues("member") {
				m, err := s.LdapSession.QueryWholeSubtree("", fmt.Sprintf("(distinguishedName=%s)", memberDN), []string{"sAMAccountName", "distinguishedName"})
				if err == nil && len(m) > 0 {
					add(m[0].GetAttributeValue("sAMAccountName"), memberDN)
				} else {
					add(memberDN, memberDN) // fallback: show the DN
				}
			}
		}
	}

	// Accounts whose primary group is Domain Admins (not listed in `member`).
	entries, err := s.LdapSession.QueryWholeSubtree(
		"",
		fmt.Sprintf("(&(objectClass=user)(objectCategory=person)(primaryGroupID=%d))", ldap_attributes.RID_DOMAIN_GROUP_ADMINS),
		[]string{"sAMAccountName", "distinguishedName"},
	)
	if err != nil {
		return nil, fmt.Errorf("failed to enumerate admins: %w", err)
	}
	for _, entry := range entries {
		add(entry.GetAttributeValue("sAMAccountName"), entry.GetAttributeValue("distinguishedName"))
	}

	return results, nil
}
