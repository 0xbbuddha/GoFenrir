package root

import (
	"fmt"

	"github.com/0xbbuddha/GoFenrir/core"
	ldapenum "github.com/0xbbuddha/GoFenrir/modules/ldap/enumeration"
	"github.com/0xbbuddha/GoFenrir/protocols/ldap"
)

// ldapModule is a named, pluggable LDAP module run with -M <name>. Modules are
// reserved for capabilities that are NOT already built-in flags;
// adding one is appending to ldapModuleRegistry.
type ldapModule struct {
	name string
	desc string
	run  func(out *core.OutputBuffer, s *ldap.Session)
}

var ldapModuleRegistry = []ldapModule{
	{"user-desc", "List users whose 'description' is set (often leaks passwords/hints)", modUserDesc},
	{"pre2k", "Find pre-2000 computer accounts still using their default password", modPre2k},
	{"group-mem", "List the members of a group, recursively (needs --group <name>)", modGroupMem},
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
		out.Failure(fmt.Sprintf("[user-desc] %s", core.FriendlyError(err)))
		return
	}
	out.Section("User descriptions", len(entries))
	for i, e := range entries {
		out.TreeEntryColored(e.SAMAccountName, core.ColorGreen, i == len(entries)-1)
		out.TreeDetail("description", e.Description, true)
	}
}

func modGroupMem(out *core.OutputBuffer, s *ldap.Session) {
	if ldapModGroup == "" {
		out.Failure("[group-mem] --group <name> is required")
		return
	}
	_, members, err := ldapenum.EnumGroupMembers(s, ldapModGroup)
	if err != nil {
		out.Failure(fmt.Sprintf("[group-mem] %s", core.FriendlyError(err)))
		return
	}
	out.Section(fmt.Sprintf("Members of %s", ldapModGroup), len(members))
	for i, m := range members {
		out.TreeEntryColored(m, core.ColorGreen, i == len(members)-1)
	}
}

func modPre2k(out *core.OutputBuffer, s *ldap.Session) {
	entries, err := ldapenum.EnumPre2k(s)
	if err != nil {
		out.Failure(fmt.Sprintf("[pre2k] %s", core.FriendlyError(err)))
		return
	}
	out.Section("Pre-2000 computers (default password)", len(entries))
	for i, e := range entries {
		out.TreeEntryColored(fmt.Sprintf("%s:%s", e.SAMAccountName, e.Password), core.ColorRed, i == len(entries)-1)
	}
}
