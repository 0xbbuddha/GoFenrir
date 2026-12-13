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

	s, err := db.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "gfdb: cannot read store %s: %v\n", db.Path(), err)
		os.Exit(1)
	}

	switch cmd {
	case "hosts":
		printHosts(s)
	case "creds":
		printCreds(s)
	case "admins":
		printAdmins(s)
	case "shares":
		printShares(s)
	case "workspaces":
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
	default:
		fmt.Fprintln(os.Stderr, "usage: gfdb [-w workspace] [hosts|creds|admins|shares|workspaces|export|summary]")
		os.Exit(1)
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

func printHosts(s db.Store) {
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "IP\tNAME\tDOMAIN\tOS\tSIGNING")
	for _, h := range s.Hosts {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", h.IP, h.Name, h.Domain, h.OS, h.Signing)
	}
	w.Flush()
}

func printCreds(s db.Store) {
	admins := adminHosts(s)
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "DOMAIN\tUSERNAME\tSECRET\tTYPE\tADMIN ON")
	for _, c := range s.Creds {
		typ := "password"
		if c.IsHash {
			typ = "hash"
		}
		on := strings.Join(admins[strings.ToLower(c.Domain+"\\"+c.Username)], ",")
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", c.Domain, c.Username, c.Secret, typ, on)
	}
	w.Flush()
}

func printAdmins(s db.Store) {
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "IP\tADMIN")
	for _, a := range s.Admins {
		fmt.Fprintf(w, "%s\t%s\\%s\n", a.IP, a.Domain, a.Username)
	}
	w.Flush()
}

func printShares(s db.Store) {
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "IP\tSHARE\tACCESS\tTYPE\tREMARK")
	for _, sh := range s.Shares {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", sh.IP, sh.Name, sh.Access, sh.Type, sh.Remark)
	}
	w.Flush()
}
