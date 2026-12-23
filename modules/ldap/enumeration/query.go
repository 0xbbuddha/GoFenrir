package enumeration

import (
	"fmt"

	"github.com/0xbbuddha/GoFenrir/protocols/ldap"
)

// QueryResult is one object returned by a raw LDAP query.
type QueryResult struct {
	DN    string
	Attrs map[string][]string
}

// RawQuery runs an arbitrary LDAP filter under the default naming context and
// returns the requested attributes (all attributes when attrs is empty). This
// is the nxc `--query` escape hatch for anything the dedicated flags do not
// cover.
func RawQuery(s *ldap.Session, filter string, attrs []string) ([]QueryResult, error) {
	entries, err := s.LdapSession.QueryWholeSubtree("", filter, attrs)
	if err != nil {
		return nil, fmt.Errorf("query failed: %w", err)
	}
	results := make([]QueryResult, 0, len(entries))
	for _, e := range entries {
		r := QueryResult{DN: e.DN, Attrs: map[string][]string{}}
		for _, a := range e.Attributes {
			r.Attrs[a.Name] = a.Values
		}
		results = append(results, r)
	}
	return results, nil
}
