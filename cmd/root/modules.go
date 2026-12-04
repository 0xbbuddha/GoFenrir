package root

import (
	"fmt"

	"github.com/0xbbuddha/GoFenrir/core"
	ldapenum "github.com/0xbbuddha/GoFenrir/modules/ldap/enumeration"
	"github.com/0xbbuddha/GoFenrir/protocols/ldap"
)

// ldapModule is a named, pluggable LDAP module run with -M <name>. Modules are
// reserved for capabilities that are NOT already built-in flags (nxc-style);
// adding one is appending to ldapModuleRegistry.
type ldapModule struct {
	name string
	desc string
	run  func(out *core.OutputBuffer, s *ldap.Session)
}

var ldapModuleRegistry = []ldapModule{
	{"user-desc", "List users whose 'description' is set (often leaks passwords/hints)", modUserDesc},
}

func listLDAPModules() {
	fmt.Printf("%s%sldap modules%s (run with -M <name>[,<name>...]):\n", blue, bold, reset)
	for _, m := range ldapModuleRegistry {
		fmt.Printf("  %s%-14s%s %s\n", cyan, m.name, reset, m.desc)
	}
}

// selectLDAPModules resolves the -M names to modules, erroring on any unknown
// name so a typo fails before connecting.
func selectLDAPModules(names []string) ([]ldapModule, error) {
	byName := make(map[string]ldapModule, len(ldapModuleRegistry))
	for _, m := range ldapModuleRegistry {
		byName[m.name] = m
	}
	var selected []ldapModule
	for _, n := range names {
		m, ok := byName[n]
		if !ok {
			return nil, fmt.Errorf("unknown module %q (use -L to list modules)", n)
		}
		selected = append(selected, m)
	}
	return selected, nil
}

func modUserDesc(out *core.OutputBuffer, s *ldap.Session) {
	entries, err := ldapenum.EnumUserDescriptions(s)
	if err != nil {
		out.Failure(fmt.Sprintf("[user-desc] %s", err.Error()))
		return
	}
	out.Section("User descriptions", len(entries))
	for i, e := range entries {
		out.TreeEntryColored(e.SAMAccountName, core.ColorGreen, i == len(entries)-1)
		out.TreeDetail("description", e.Description, true)
	}
}
