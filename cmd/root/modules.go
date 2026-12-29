package root

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/0xbbuddha/GoFenrir/core"
	"github.com/0xbbuddha/GoFenrir/core/db"
	ldapacl "github.com/0xbbuddha/GoFenrir/modules/ldap/acl"
	ldapadcs "github.com/0xbbuddha/GoFenrir/modules/ldap/adcs"
	ldapcreds "github.com/0xbbuddha/GoFenrir/modules/ldap/credentials"
	ldapenum "github.com/0xbbuddha/GoFenrir/modules/ldap/enumeration"
	"github.com/0xbbuddha/GoFenrir/protocols/ldap"
)

// ldapModule is a named, pluggable LDAP module run with -M <name>. Modules are
// the pluggable capabilities; adding one is appending to ldapModuleRegistry.
type ldapModule struct {
	name string
	desc string
	run  func(out *core.OutputBuffer, s *ldap.Session)
}

var ldapModuleRegistry = []ldapModule{
	{"user-desc", "List users whose 'description' is set (often leaks passwords/hints)", modUserDesc},
	{"pre2k", "Find pre-2000 computer accounts still using their default password", modPre2k},
	{"group-mem", "List the members of a group, recursively (needs --group <name>)", modGroupMem},
	{"maq", "Get ms-DS-MachineAccountQuota (machine accounts a user can create)", modMAQ},
	{"laps", "Dump LAPS passwords (LAPSv1 ms-Mcs-AdmPwd, LAPSv2 msLAPS-Password)", modLAPS},
	{"daclread", "Find dangerous ACEs (GenericAll, WriteDACL, DCSync...) across the domain", modDACLRead},
	{"adcs", "Enumerate CAs and templates, detect ESC1/ESC2/ESC3/ESC4/ESC9", modEnumADCS},
	{"get-network", "Dump AD-integrated DNS records (host->IP); write a hosts file with --dns-out", modGetNetwork},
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

func modGetNetwork(out *core.OutputBuffer, s *ldap.Session) {
	records, err := ldapenum.EnumDNSRecords(s)
	if err != nil {
		out.Failure(core.FriendlyError(err))
		return
	}
	out.Section("DNS Records", len(records))
	var hostLines []string
	seenHost := map[string]bool{}
	for i, r := range records {
		last := i == len(records)-1
		fqdn := r.Name
		switch {
		case r.Name == "@" && r.Zone != "":
			fqdn = r.Zone
		case r.Zone != "":
			fqdn = r.Name + "." + r.Zone
		}
		val := r.Value
		if r.IsIP() {
			val = fmt.Sprintf("%s%s%s", core.ColorGreen, r.Value, core.ColorReset)
			line := r.Value + "\t" + fqdn
			if !seenHost[line] {
				seenHost[line] = true
				hostLines = append(hostLines, line)
			}
		}
		out.TreeEntry(fmt.Sprintf("%-40s %-6s %s", fqdn, r.Type, val), last)
	}
	if ldapDNSOut != "" {
		if err := os.WriteFile(ldapDNSOut, []byte(strings.Join(hostLines, "\n")+"\n"), 0o600); err != nil {
			out.Failure(fmt.Sprintf("[get-network] DNS out: %s", err.Error()))
		} else {
			out.Success(fmt.Sprintf("[get-network] wrote %d host->IP entries to %s", len(hostLines), ldapDNSOut))
		}
	}
}

func modEnumADCS(out *core.OutputBuffer, s *ldap.Session) {
	cas, templates, err := ldapadcs.EnumADCS(s)
	if err != nil {
		out.Failure(core.FriendlyError(err))
		return
	}
	out.Section("Certificate Authorities", len(cas))
	for i, ca := range cas {
		out.TreeEntryColored(fmt.Sprintf("%s (%s)", ca.Name, ca.DNSHostname), core.ColorBlue, i == len(cas)-1)
		for j, t := range ca.Templates {
			out.TreeDetail("Template", t, j == len(ca.Templates)-1)
		}
	}

	out.Section("ADCS Enabled Templates", len(templates))
	for i, t := range templates {
		last := i == len(templates)-1
		color := core.ColorBlue
		label := t.Name
		if t.IsESC1 {
			color = core.ColorRed
			label += " [ESC1]"
		} else if t.IsESC2 {
			color = core.ColorRed
			label += " [ESC2]"
		} else if t.IsESC3 {
			color = core.ColorYellow
			label += " [ESC3]"
		} else if t.IsESC4 {
			color = core.ColorRed
			label += " [ESC4]"
		} else if t.IsESC9 {
			color = core.ColorYellow
			label += " [ESC9]"
		}
		out.TreeEntryColored(label, color, last)
		for j, eku := range t.EKUs {
			out.TreeDetail("EKU", eku, j == len(t.EKUs)-1)
		}
	}

	var vulnTemplates []ldapadcs.TemplateEntry
	for _, t := range templates {
		if t.IsESC1 || t.IsESC2 || t.IsESC3 || t.IsESC4 || t.IsESC9 {
			vulnTemplates = append(vulnTemplates, t)
		}
	}
	if len(vulnTemplates) == 0 {
		return
	}
	out.Section("Vulnerable Templates (ESC1/ESC2/ESC3/ESC4/ESC9)", len(vulnTemplates))
	for i, t := range vulnTemplates {
		last := i == len(vulnTemplates)-1
		tag := ""
		color := core.ColorYellow
		if t.IsESC1 {
			tag = "[ESC1]"
			color = core.ColorRed
		} else if t.IsESC2 {
			tag = "[ESC2]"
			color = core.ColorRed
		} else if t.IsESC3 {
			tag = "[ESC3]"
		} else if t.IsESC4 {
			tag = "[ESC4]"
			color = core.ColorRed
		} else if t.IsESC9 {
			tag = "[ESC9]"
		}
		out.TreeEntryColored(fmt.Sprintf("%s %s", t.Name, tag), color, last)
		out.TreeDetail("DN", t.DN, false)
		for j, p := range t.ESC4Principals {
			out.TreeDetail("Write access", p, j == len(t.ESC4Principals)-1)
		}
	}
}

func modMAQ(out *core.OutputBuffer, s *ldap.Session) {
	maq, err := ldapenum.GetMachineAccountQuota(s)
	if err != nil {
		out.Failure(core.FriendlyError(err))
		return
	}
	out.Section("Machine Account Quota", 1)
	value := strconv.Itoa(maq.Quota)
	if maq.IsDefault {
		value += " (default, attribute unset)"
	}
	out.TreeDetail("ms-DS-MachineAccountQuota", value, false)
	if maq.Quota > 0 {
		out.TreeDetail("Note", fmt.Sprintf("%sany authenticated user can create up to %d machine account(s) (RBCD/noPac)%s", core.ColorRed, maq.Quota, core.ColorReset), true)
	} else {
		out.TreeDetail("Note", fmt.Sprintf("%susers cannot create machine accounts%s", core.ColorGreen, core.ColorReset), true)
	}
}

func modLAPS(out *core.OutputBuffer, s *ldap.Session) {
	entries, err := ldapcreds.EnumLAPS(s)
	if err != nil {
		out.Failure(core.FriendlyError(err))
		return
	}
	out.Section("LAPS Passwords", len(entries))
	for i, e := range entries {
		last := i == len(entries)-1
		label := fmt.Sprintf("%s [LAPSv%d]", e.ComputerName, e.Version)
		out.TreeEntryColored(label, core.ColorRed, last)
		out.TreeDetail("Password", e.Password, false)
		if e.Expiration != "" {
			out.TreeDetail("Expiration", e.Expiration, true)
		}
		db.AddCred(db.Cred{Domain: ldapDomain, Username: e.ComputerName, Secret: e.Password, IsHash: false})
	}
}

func modDACLRead(out *core.OutputBuffer, s *ldap.Session) {
	aces, err := ldapacl.EnumDangerousACEs(s)
	if err != nil {
		out.Failure(core.FriendlyError(err))
		return
	}
	// Group by object for readability.
	type objKey struct{ name, typ string }
	grouped := make(map[objKey][]ldapacl.ACEEntry)
	var order []objKey
	for _, a := range aces {
		k := objKey{a.ObjectName, a.ObjectType}
		if _, exists := grouped[k]; !exists {
			order = append(order, k)
		}
		grouped[k] = append(grouped[k], a)
	}
	out.Section("Dangerous ACEs", len(aces))
	for i, k := range order {
		entries := grouped[k]
		out.TreeEntry(fmt.Sprintf("%s (%s)", k.name, k.typ), i == len(order)-1)
		for j, a := range entries {
			color := core.ColorYellow
			if a.Severity == "critical" {
				color = core.ColorRed
			}
			out.TreeDetail(a.Right, fmt.Sprintf("%s%s%s → %s", color, a.TrusteeName, core.ColorReset, a.TrusteeSID), j == len(entries)-1)
		}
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
