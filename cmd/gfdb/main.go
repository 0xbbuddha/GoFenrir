// gfdb is GoFenrir's loot console: it reads the store gf fills (~/.gofenrir)
// and lists the hosts and valid credentials gathered across runs.
package main

import (
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/0xbbuddha/GoFenrir/core/db"
)

func main() {
	cmd := "summary"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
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
	case "summary":
		fmt.Printf("Store: %s\n%d hosts, %d creds\n", db.Path(), len(s.Hosts), len(s.Creds))
	default:
		fmt.Fprintln(os.Stderr, "usage: gfdb [hosts|creds|summary]")
		os.Exit(1)
	}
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
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "DOMAIN\tUSERNAME\tSECRET\tTYPE")
	for _, c := range s.Creds {
		typ := "password"
		if c.IsHash {
			typ = "hash"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", c.Domain, c.Username, c.Secret, typ)
	}
	w.Flush()
}
