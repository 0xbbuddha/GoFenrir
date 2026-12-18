package root

import (
	"fmt"
	"os"
	"runtime/debug"

	"github.com/0xbbuddha/GoFenrir/core"
	"github.com/0xbbuddha/GoFenrir/core/db"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var (
	Verbose     bool
	Debug       bool
	Threads     int
	Timeout     int
	LogFile     string
	JSONL       bool
	OnlySuccess bool
	OutValid    string
	Timestamp   bool
	NoDB        bool
	Workspace   string
)

// nonActionFlags are the connection/auth/output flags. Any OTHER flag the user
// set means they asked for an action (enum, attack, module...), so the host
// banner is auto-compacted to one line to keep the results readable.
var nonActionFlags = map[string]bool{
	"target": true, "username": true, "password": true, "hash": true,
	"domain": true, "port": true, "tls": true, "connect-timeout": true,
	"kerberos": true, "aes-key": true, "ccache": true, "kirbi": true, "keytab": true,
	"local-auth": true, "no-bruteforce": true, "continue-on-success": true,
	"lockout-threshold": true, "password-spray": true,
	"no-banner": true, "oneline": true, "help": true, "cert": true, "key": true,
	"threads": true, "timeout": true, "log": true, "verbose": true, "debug": true,
	"timestamp": true, "jsonl": true, "only-success": true, "out-valid": true,
	"no-db": true, "workspace": true,
}

// initLoot opens the loot store and, only the first time it is created,
// announces it (as the first line of the run). Subsequent writes are silent.
func initLoot() {
	created, path, err := db.Init()
	if err != nil {
		core.Failure(fmt.Sprintf("[db] %s", err.Error()))
		return
	}
	if created {
		core.Info(fmt.Sprintf("Initialized loot database -> %s (browse with gfdb)", path))
	}
}

// hasActionFlag reports whether the user set any flag beyond connection/auth/
// output, i.e. requested an action.
func hasActionFlag(cmd *cobra.Command) bool {
	action := false
	cmd.Flags().Visit(func(f *pflag.Flag) {
		if !nonActionFlags[f.Name] {
			action = true
		}
	})
	return action
}

// resolveTargets builds the target list nxc-style: the target is positional
// (`gf smb 10.0.0.1`), one or more, while -t/--target is still accepted. Each
// spec may be an IP, range, CIDR, hostname, or @file.
func resolveTargets(flagTarget string, args []string, fromDB bool) ([]string, error) {
	specs := args
	if flagTarget != "" {
		specs = append([]string{flagTarget}, args...)
	}
	var targets []string
	seen := map[string]bool{}
	// --targets-from-db seeds the host list from the loot store (already-IP, no parse).
	if fromDB {
		for _, ip := range db.HostIPs() {
			if !seen[ip] {
				seen[ip] = true
				targets = append(targets, ip)
			}
		}
	}
	if len(specs) == 0 && len(targets) == 0 {
		if fromDB {
			return nil, fmt.Errorf("--targets-from-db: no hosts in the loot store yet")
		}
		return nil, fmt.Errorf("a target is required (positional, e.g. `gf smb 10.0.0.1`, or -t)")
	}
	for _, s := range specs {
		ts, err := core.ParseTargets(s)
		if err != nil {
			return nil, err
		}
		// Dedup (order-preserving): overlapping CIDRs or a repeated -t/positional
		// must not double the auth attempts (and the lockout count) on a host.
		for _, t := range ts {
			if !seen[t] {
				seen[t] = true
				targets = append(targets, t)
			}
		}
	}
	return targets, nil
}

func getCommit() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" {
				if len(s.Value) >= 8 {
					return s.Value[:8]
				}
				return s.Value
			}
		}
	}
	return "unknown"
}

const (
	cyan  = "\x1b[96m"
	blue  = "\x1b[94m"
	bold  = "\x1b[1m"
	reset = "\x1b[0m"
)

const banner = cyan + `
    |\      _,,,---,,_
    /,` + "`" + `.-'` + "`" + `'    -.  ;-;;,_
   |,4-  ) )-,_..;\ (  ` + "`" + `'-'
  '---''(_/--'  ` + "`" + `-'\_)
` + reset + blue + bold + `
    GoFenrir: network execution tool
    Powered by TheManticoreProject/Manticore
    https://github.com/0xbbuddha/GoFenrir
` + reset

var rootCmd = &cobra.Command{
	Use:     "gf",
	Short:   "GoFenrir: network execution framework powered by Manticore",
	Version: fmt.Sprintf("%s (%s) commit %s", core.Version, core.Codename, getCommit()),
	RunE: func(cmd *cobra.Command, args []string) error {
		cmd.Help()
		return nil
	},
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		if LogFile != "" {
			if err := core.SetLogFile(LogFile); err != nil {
				return err
			}
		}
		core.SetNoTimestamp(!Timestamp)
		core.SetVerbose(Verbose)
		core.SetDebug(Debug)
		db.SetWorkspace(Workspace)
		if NoDB {
			db.Disable()
		}
		return nil
	},
}

func customHelp(cmd *cobra.Command, args []string) {
	fmt.Print(banner)
	fmt.Printf("    "+cyan+"Version"+reset+"  : %s\n", core.Version)
	fmt.Printf("    "+cyan+"Codename"+reset+" : "+bold+"%s"+reset+"\n", core.Codename)
	fmt.Printf("    "+cyan+"Commit"+reset+"   : %s\n\n", getCommit())

	// Subcommand help: show usage + flags grouped by category
	if cmd.Name() != "gf" {
		fmt.Printf(blue+bold+"Usage:"+reset+"\n  %s\n\n", cmd.UseLine())
		if cmd.Short != "" {
			fmt.Printf("%s\n\n", cmd.Short)
		}

		// Collect flags by group, preserving definition order within each group
		groupOrder := []string{"Connection", "Authentication", "Enumeration", "Domain", "Kerberos", "Delegation", "Ticket Forging", "ADCS", "Credential Attacks"}
		groups := map[string][]*pflag.Flag{}
		cmd.LocalFlags().VisitAll(func(f *pflag.Flag) {
			if f.Name == "help" {
				return
			}
			group := "Other"
			if g, ok := f.Annotations["group"]; ok && len(g) > 0 {
				group = g[0]
			}
			groups[group] = append(groups[group], f)
		})
		// Append any groups not in the predefined order
		seen := map[string]bool{}
		for _, g := range groupOrder {
			seen[g] = true
		}
		for g := range groups {
			if !seen[g] {
				groupOrder = append(groupOrder, g)
			}
		}

		for _, groupName := range groupOrder {
			flags, ok := groups[groupName]
			if !ok || len(flags) == 0 {
				continue
			}
			fmt.Printf("\n%s%s:%s\n", blue+bold, groupName, reset)
			for _, f := range flags {
				shorthand := ""
				if f.Shorthand != "" {
					shorthand = fmt.Sprintf("-%s, ", f.Shorthand)
				} else {
					shorthand = "    "
				}
				nameCol := f.Name
				if f.Value.Type() != "bool" {
					nameCol = f.Name + " " + f.Value.Type()
				}
				fmt.Printf("  %s--%-30s %s\n", shorthand, nameCol, f.Usage)
			}
		}

		fmt.Printf("\n%sGlobal:%s\n", blue+bold, reset)
		fmt.Println("      --threads int             Number of concurrent threads (default 1)")
		fmt.Println("      --timeout int             Timeout per thread in seconds (default 30)")
		fmt.Println("      --log string              Export output to a file")
		fmt.Println("      --timestamp               Prefix each line with a timestamp (off by default)")
		fmt.Println("      --jsonl                   Emit --password-spray results as JSON lines")
		fmt.Println("      --only-success            Spray: hide failed attempts")
		fmt.Println("      --out-valid string        Spray: append valid creds (user:secret) to a file")
		fmt.Println("      --verbose                 Verbose output")
		fmt.Println("      --debug                   Debug output")
		fmt.Println("  -h, --help                    Show this help")
		return
	}

	// Root help
	fmt.Printf(blue + bold + "Usage:" + reset + "\n  gf [protocol] [target...] [flags]\n\n")
	fmt.Println(blue + bold + "Available Protocols:" + reset)
	for _, sub := range cmd.Commands() {
		if sub.Name() == "help" || sub.Name() == "completion" {
			continue
		}
		fmt.Printf("  "+cyan+"%-10s"+reset+" %s\n", sub.Name(), sub.Short)
	}
	fmt.Println(blue + bold + "\nGlobal Flags:" + reset)
	fmt.Println("      target(s)           Target IP, range, CIDR, hostname or @file (positional, nxc-style)")
	fmt.Println("  -t, --target string     Same as positional target (optional; both accepted)")
	fmt.Println("  -u, --username string   Username")
	fmt.Println("  -p, --password string   Password")
	fmt.Println("  -H, --hash string       NT hash (format: [LM:]NT)")
	fmt.Println("  -d, --domain string     Domain")
	fmt.Println(blue + bold + "\nOptions:" + reset)
	fmt.Println("      --threads int       Number of concurrent threads (default 1)")
	fmt.Println("      --timeout int       Timeout per thread in seconds (default 30)")
	fmt.Println("      --log string        Export output to a file")
	fmt.Println("      --timestamp         Prefix each line with a timestamp (off by default)")
	fmt.Println("      --jsonl             Emit --password-spray results as JSON lines")
	fmt.Println("      --only-success      Spray: hide failed attempts")
	fmt.Println("      --out-valid string  Spray: append valid creds to a file")
	fmt.Println("      --verbose           Verbose output")
	fmt.Println("      --debug             Debug output")
	fmt.Println("  -h, --help              Show this help")
}

func Execute() {
	rootCmd.SetHelpFunc(customHelp)

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func init() {
	rootCmd.PersistentFlags().BoolVar(&Verbose, "verbose", false, "Verbose output")
	rootCmd.PersistentFlags().BoolVar(&Debug, "debug", false, "Debug output")
	rootCmd.PersistentFlags().IntVar(&Threads, "threads", 1, "Number of concurrent threads")
	rootCmd.PersistentFlags().IntVar(&Timeout, "timeout", 30, "Timeout per thread in seconds")
	rootCmd.PersistentFlags().StringVar(&LogFile, "log", "", "Export output to a file")
	rootCmd.PersistentFlags().BoolVar(&Timestamp, "timestamp", false, "Prefix each output line with a timestamp (off by default, nxc-style)")
	rootCmd.PersistentFlags().BoolVar(&NoDB, "no-db", false, "Do not record anything to the loot store")
	rootCmd.PersistentFlags().StringVar(&Workspace, "workspace", "", "Loot store workspace (default: default)")
	rootCmd.PersistentFlags().BoolVar(&JSONL, "jsonl", false, "Emit --password-spray results as JSON lines (one object per attempt)")
	rootCmd.PersistentFlags().BoolVar(&OnlySuccess, "only-success", false, "During --password-spray, print only valid/restricted/locked results (hide failures)")
	rootCmd.PersistentFlags().StringVar(&OutValid, "out-valid", "", "During --password-spray, append each valid credential (user:password/hash) to this file")
}

// handleSprayResult classifies one spray attempt, updates stats, records a
// proven-valid credential, and prints the result line (unless suppressed).
// Shared by the smb and ldap spray paths; the caller flushes out afterwards.
func handleSprayResult(out *core.OutputBuffer, stats *core.SprayStats, found *core.SuccessSet, proto string, job core.Job, domain string, err error) {
	outcome, reason := core.ClassifyAuthError(err)
	stats.Record(outcome)

	secret := job.Cred.Password
	if job.Cred.Hash != "" {
		secret = job.Cred.Hash
	}

	// A correct password (valid or restricted) ends this user's attempts and,
	// if requested, is written to the valid-credentials file.
	if outcome == core.AuthValid || outcome == core.AuthRestricted {
		if found != nil {
			found.Mark(job.Target, job.Cred.Username)
		}
		db.AddHost(db.Host{IP: job.Target, Domain: domain})
		db.AddCred(db.Cred{Domain: domain, Username: job.Cred.Username, Secret: secret, IsHash: job.Cred.Hash != ""})
		if OutValid != "" {
			if e := core.AppendLinesToFile(OutValid, []string{job.Cred.Username + ":" + secret}); e != nil {
				out.Failure(e.Error())
			}
		}
	}

	if JSONL {
		errMsg := ""
		if err != nil {
			errMsg = err.Error()
		}
		out.Raw(core.AuthLine(proto, job.Target, domain, job.Cred.Username, job.Cred.Password, job.Cred.Hash, outcome == core.AuthValid, errMsg))
		return
	}

	credShown := job.Cred.Username
	if job.Cred.Hash != "" {
		credShown += " (hash: " + job.Cred.Hash + ")"
	} else {
		credShown += " / " + job.Cred.Password
	}

	switch outcome {
	case core.AuthValid:
		out.TreeEntryColored(fmt.Sprintf("%-30s VALID", credShown), core.ColorGreen, false)
	case core.AuthRestricted:
		out.TreeEntryColored(fmt.Sprintf("%-30s VALID - %s", credShown, reason), core.ColorYellow, false)
	case core.AuthLocked:
		out.TreeEntryColored(fmt.Sprintf("%-30s %s", credShown, reason), core.ColorYellow, false)
	default:
		if OnlySuccess {
			return
		}
		out.TreeEntryColored(fmt.Sprintf("%-30s %s", credShown, reason), core.ColorRed, false)
	}
}
