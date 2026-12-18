// gfdb is GoFenrir's loot console: it reads the store gf fills (~/.gofenrir)
// and lists the hosts and valid credentials gathered across runs.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/0xbbuddha/GoFenrir/core/db"
)

const usageText = `gfdb - GoFenrir loot console (reads the store gf fills under ~/.gofenrir)

Usage:
  gfdb [-w workspace] <command> [filter]

Commands:
  summary       counts and store path (default)
  hosts         hosts reached, with name/domain/OS/signing
  creds         valid credentials, with the hosts each is local admin on
  hashes        NT hashes in hashcat -m 1000 format (user:nthash), deduped
  admins        the credential -> admin-on-host relation
  shares        shares discovered, with probed access
  workspaces    workspaces that have a store (current marked *)
  export        dump the whole store as JSON
  help          show this help

Options:
  -w workspace  read a non-default workspace
  filter        case-insensitive substring to narrow table rows
`

func main() {
	args := os.Args[1:]
	current := "default"
	// Optional "-w <workspace>" to read a non-default store.
	if len(args) >= 2 && args[0] == "-w" {
		db.SetWorkspace(args[1])
		current = args[1]
		args = args[2:]
	}
	cmd := "summary"
	if len(args) > 0 {
		cmd = args[0]
	}
	filter := "" // optional case-insensitive substring to narrow table rows
	if len(args) > 1 {
		filter = args[1]
	}

	if cmd == "-h" || cmd == "--help" || cmd == "help" {
		fmt.Print(usageText)
		return
	}

	// workspaces scans the filesystem and must not create a store itself.
	if cmd == "workspaces" {
		names, err := db.Workspaces()
		if err != nil {
			fmt.Fprintf(os.Stderr, "gfdb: workspaces: %v\n", err)
			os.Exit(1)
		}
		for _, n := range names {
			mark := ""
			if n == current {
				mark = " *"
			}
			fmt.Printf("%s%s\n", n, mark)
		}
		return
	}

	switch cmd {
	case "hosts", "creds", "hashes", "admins", "shares", "export", "summary":
	default:
		fmt.Fprintln(os.Stderr, "usage: gfdb [-w workspace] [hosts|creds|hashes|admins|shares|workspaces|export|summary] [filter]")
		os.Exit(1)
	}

	// Don't create a store from this read-only tool.
	if !db.Exists() {
		fmt.Printf("no loot store yet at %s (run gf first)\n", db.Path())
		return
	}
	s, err := db.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "gfdb: cannot read store %s: %v\n", db.Path(), err)
		os.Exit(1)
	}

	switch cmd {
	case "hosts":
		printHosts(s, filter)
	case "creds":
		printCreds(s, filter)
	case "hashes":
		printHashes(s, filter)
	case "admins":
		printAdmins(s, filter)
	case "shares":
		printShares(s, filter)
	case "export":
		out, err := json.MarshalIndent(s, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "gfdb: export: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(string(out))
	case "summary":
		fmt.Printf("Store: %s\n%d hosts, %d creds, %d admin relations, %d shares\n",
			db.Path(), len(s.Hosts), len(s.Creds), len(s.Admins), len(s.Shares))
	}
}

// adminHosts maps "domain\username" (lowercased) to the IPs where that
// credential is local admin, for the ADMIN ON column of `gfdb creds`.
func adminHosts(s db.Store) map[string][]string {
	m := make(map[string][]string)
	for _, a := range s.Admins {
		k := strings.ToLower(a.Domain + "\\" + a.Username)
		m[k] = append(m[k], a.IP)
	}
	return m
}

// matches reports whether any field contains filter (case-insensitive). An
// empty filter matches everything.
func matches(filter string, fields ...string) bool {
	if filter == "" {
		return true
	}
	f := strings.ToLower(filter)
	for _, v := range fields {
		if strings.Contains(strings.ToLower(v), f) {
			return true
		}
	}
	return false
}

func printHosts(s db.Store, filter string) {
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "IP\tNAME\tDOMAIN\tOS\tSIGNING")
	for _, h := range s.Hosts {
		if matches(filter, h.IP, h.Name, h.Domain, h.OS) {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", h.IP, h.Name, h.Domain, h.OS, h.Signing)
		}
	}
	w.Flush()
}

func printCreds(s db.Store, filter string) {
	admins := adminHosts(s)
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "DOMAIN\tUSERNAME\tSECRET\tTYPE\tADMIN ON")
	for _, c := range s.Creds {
		if !matches(filter, c.Domain, c.Username, c.Secret) {
			continue
		}
		typ := "password"
		if c.IsHash {
			typ = "hash"
		}
		on := strings.Join(admins[strings.ToLower(c.Domain+"\\"+c.Username)], ",")
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", c.Domain, c.Username, c.Secret, typ, on)
	}
	w.Flush()
}

// printHashes emits deduped NT hashes as "username:nthash" for hashcat -m 1000
// (run hashcat with --username). Only hash creds with a usable NT hash are shown.
func printHashes(s db.Store, filter string) {
	seen := map[string]bool{}
	for _, c := range s.Creds {
		if !c.IsHash || !matches(filter, c.Domain, c.Username, c.Secret) {
			continue
		}
		nt := c.Secret
		if i := strings.IndexByte(nt, ':'); i >= 0 { // [LM:]NT -> NT
			nt = nt[i+1:]
		}
		if !isNTHash(nt) || nt == "31d6cfe0d16ae931b73c59d7e0c089c0" {
			continue // skip non-hashes and the empty-password hash (uncrackable/pointless)
		}
		line := c.Username + ":" + nt
		if seen[line] {
			continue
		}
		seen[line] = true
		fmt.Println(line)
	}
}

// isNTHash reports whether s is 32 hexadecimal characters.
func isNTHash(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

func printAdmins(s db.Store, filter string) {
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "IP\tADMIN")
	for _, a := range s.Admins {
		if matches(filter, a.IP, a.Domain, a.Username) {
			fmt.Fprintf(w, "%s\t%s\\%s\n", a.IP, a.Domain, a.Username)
		}
	}
	w.Flush()
}

func printShares(s db.Store, filter string) {
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "IP\tSHARE\tACCESS\tTYPE\tREMARK")
	for _, sh := range s.Shares {
		if matches(filter, sh.IP, sh.Name, sh.Access, sh.Type, sh.Remark) {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", sh.IP, sh.Name, sh.Access, sh.Type, sh.Remark)
		}
	}
	w.Flush()
}
