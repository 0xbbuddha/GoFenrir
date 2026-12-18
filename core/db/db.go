// Package db is GoFenrir's loot store: a SQLite database under ~/.gofenrir that
// capitalises hosts and valid credentials across runs (the gfdb console reads
// it, and so can any SQLite-aware tool). The driver is pure Go (modernc), so no
// cgo and `go install` stays toolchain-free.
package db

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// Host is one target seen with a working session.
type Host struct {
	IP        string `json:"ip"`
	Name      string `json:"name,omitempty"`
	Domain    string `json:"domain,omitempty"`
	OS        string `json:"os,omitempty"`
	Signing   string `json:"signing,omitempty"`
	FirstSeen string `json:"first_seen,omitempty"`
}

// Cred is one credential proven valid.
type Cred struct {
	Domain    string `json:"domain,omitempty"`
	Username  string `json:"username"`
	Secret    string `json:"secret,omitempty"`
	IsHash    bool   `json:"is_hash,omitempty"`
	FirstSeen string `json:"first_seen,omitempty"`
}

// Admin records that a credential is a local admin on a host (the cred->admin
// relation): which key opens which box.
type Admin struct {
	IP       string `json:"ip"`
	Domain   string `json:"domain,omitempty"`
	Username string `json:"username"`
}

// Share is a share discovered on a host, with the probed access.
type Share struct {
	IP     string `json:"ip"`
	Name   string `json:"name"`
	Type   string `json:"type,omitempty"`
	Access string `json:"access,omitempty"`
	Remark string `json:"remark,omitempty"`
}

// Store is an in-memory snapshot (what gfdb reads).
type Store struct {
	Hosts  []Host  `json:"hosts"`
	Creds  []Cred  `json:"creds"`
	Admins []Admin `json:"admins"`
	Shares []Share `json:"shares"`
}

const schema = `
CREATE TABLE IF NOT EXISTS hosts (
	ip TEXT PRIMARY KEY, name TEXT, domain TEXT, os TEXT, signing TEXT, first_seen TEXT
);
CREATE TABLE IF NOT EXISTS creds (
	domain TEXT, username TEXT, secret TEXT, is_hash INTEGER, first_seen TEXT,
	PRIMARY KEY (domain, username, secret)
);
CREATE TABLE IF NOT EXISTS admins (
	ip TEXT, domain TEXT, username TEXT,
	PRIMARY KEY (ip, domain, username)
);
CREATE TABLE IF NOT EXISTS shares (
	ip TEXT, name TEXT, type TEXT, access TEXT, remark TEXT,
	PRIMARY KEY (ip, name)
);`

var (
	mu        sync.Mutex
	conn      *sql.DB
	openErr   error
	created   bool // the database file did not exist when first opened
	workspace = "default"
	disabled  bool // --no-db: never touch disk
)

// SetWorkspace selects the store namespace (~/.gofenrir/<ws>/store.db). Call
// before the first write.
func SetWorkspace(name string) {
	if name != "" {
		workspace = name
	}
}

// Disable turns off all persistence (--no-db).
func Disable() { disabled = true }

// Path is the current store location (~/.gofenrir/<workspace>/store.db).
func Path() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".gofenrir", workspace, "store.db")
}

// Exists reports whether the current workspace's store file is present (so a
// read-only reader can avoid creating an empty database).
func Exists() bool {
	_, err := os.Stat(Path())
	return err == nil
}

// Workspaces lists the workspace names that have a store (~/.gofenrir/*/store.db).
func Workspaces() ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(filepath.Join(home, ".gofenrir"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(home, ".gofenrir", e.Name(), "store.db")); err == nil {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

// openDB lazily opens the database and ensures the schema. One connection
// serialises writes (SQLite is single-writer), avoiding "database is locked"
// under gf's concurrent workers. Caller holds mu.
func openDB() (*sql.DB, error) {
	if conn != nil || openErr != nil {
		return conn, openErr
	}
	path := Path()
	if openErr = os.MkdirAll(filepath.Dir(path), 0o700); openErr != nil {
		return nil, openErr
	}
	if _, statErr := os.Stat(path); os.IsNotExist(statErr) {
		created = true
	}
	d, err := sql.Open("sqlite", path)
	if err != nil {
		openErr = err
		return nil, err
	}
	d.SetMaxOpenConns(1)
	if _, err := d.Exec(schema); err != nil {
		d.Close()
		openErr = err
		return nil, err
	}
	// Migrate stores created before first_seen existed. SQLite has no
	// "ADD COLUMN IF NOT EXISTS"; a duplicate-column error is expected and ignored.
	d.Exec(`ALTER TABLE hosts ADD COLUMN first_seen TEXT`)
	d.Exec(`ALTER TABLE creds ADD COLUMN first_seen TEXT`)
	conn = d
	return conn, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// AddHost upserts a host, enriching any empty columns of an existing row.
func AddHost(h Host) {
	if disabled || h.IP == "" {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	d, err := openDB()
	if err != nil {
		return
	}
	if _, err := d.Exec(`INSERT OR IGNORE INTO hosts(ip,name,domain,os,signing,first_seen) VALUES(?,?,?,?,?,?)`,
		h.IP, h.Name, h.Domain, h.OS, h.Signing, now()); err != nil {
		return
	}
	// Fill columns that are empty, preferring the new non-empty values.
	d.Exec(`UPDATE hosts SET
		name    = CASE WHEN ?<>'' THEN ? ELSE name END,
		domain  = CASE WHEN ?<>'' THEN ? ELSE domain END,
		os      = CASE WHEN ?<>'' THEN ? ELSE os END,
		signing = CASE WHEN ?<>'' THEN ? ELSE signing END
		WHERE ip=?`,
		h.Name, h.Name, h.Domain, h.Domain, h.OS, h.OS, h.Signing, h.Signing, h.IP)
}

// AddCred records a credential (de-duplicated on domain+username+secret).
func AddCred(c Cred) {
	if disabled || c.Username == "" {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	d, err := openDB()
	if err != nil {
		return
	}
	d.Exec(`INSERT OR IGNORE INTO creds(domain,username,secret,is_hash,first_seen) VALUES(?,?,?,?,?)`,
		c.Domain, c.Username, c.Secret, boolInt(c.IsHash), now())
}

// now is the timestamp stored in first_seen (UTC, RFC3339).
func now() string { return time.Now().UTC().Format(time.RFC3339) }

// AddAdmin records that (domain\username) is local admin on ip.
func AddAdmin(a Admin) {
	if disabled || a.IP == "" || a.Username == "" {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	d, err := openDB()
	if err != nil {
		return
	}
	d.Exec(`INSERT OR IGNORE INTO admins(ip,domain,username) VALUES(?,?,?)`,
		a.IP, a.Domain, a.Username)
}

// AddShare records a discovered share and its access.
func AddShare(s Share) {
	if disabled || s.IP == "" || s.Name == "" {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	d, err := openDB()
	if err != nil {
		return
	}
	d.Exec(`INSERT OR REPLACE INTO shares(ip,name,type,access,remark) VALUES(?,?,?,?,?)`,
		s.IP, s.Name, s.Type, s.Access, s.Remark)
}

// Init opens (creating if needed) the database so callers can announce a
// freshly created store. It returns whether the file was just created, the
// path, and any open error.
func Init() (bool, string, error) {
	if disabled {
		return false, Path(), nil
	}
	mu.Lock()
	defer mu.Unlock()
	_, err := openDB()
	return created, Path(), err
}

// Close closes the database handle (call once, deferred, at the end of a run).
func Close() {
	mu.Lock()
	defer mu.Unlock()
	if conn != nil {
		conn.Close()
		conn = nil
	}
}

// Load reads the whole store (for gfdb). It opens/creates the database.
func Load() (Store, error) {
	mu.Lock()
	defer mu.Unlock()
	var s Store
	d, err := openDB()
	if err != nil {
		return s, err
	}
	rows, err := d.Query(`SELECT ip,name,domain,os,signing,COALESCE(first_seen,'') FROM hosts ORDER BY ip`)
	if err != nil {
		return s, err
	}
	for rows.Next() {
		var h Host
		if err := rows.Scan(&h.IP, &h.Name, &h.Domain, &h.OS, &h.Signing, &h.FirstSeen); err != nil {
			rows.Close()
			return s, err
		}
		s.Hosts = append(s.Hosts, h)
	}
	rows.Close()

	crows, err := d.Query(`SELECT domain,username,secret,is_hash,COALESCE(first_seen,'') FROM creds ORDER BY domain,username`)
	if err != nil {
		return s, err
	}
	for crows.Next() {
		var c Cred
		var isHash int
		if err := crows.Scan(&c.Domain, &c.Username, &c.Secret, &isHash, &c.FirstSeen); err != nil {
			crows.Close()
			return s, err
		}
		c.IsHash = isHash != 0
		s.Creds = append(s.Creds, c)
	}
	crows.Close()

	arows, err := d.Query(`SELECT ip,domain,username FROM admins ORDER BY ip`)
	if err != nil {
		return s, err
	}
	for arows.Next() {
		var a Admin
		if err := arows.Scan(&a.IP, &a.Domain, &a.Username); err != nil {
			arows.Close()
			return s, err
		}
		s.Admins = append(s.Admins, a)
	}
	arows.Close()

	srows, err := d.Query(`SELECT ip,name,type,access,remark FROM shares ORDER BY ip,name`)
	if err != nil {
		return s, err
	}
	defer srows.Close()
	for srows.Next() {
		var sh Share
		if err := srows.Scan(&sh.IP, &sh.Name, &sh.Type, &sh.Access, &sh.Remark); err != nil {
			return s, err
		}
		s.Shares = append(s.Shares, sh)
	}
	return s, nil
}

// HostIPs returns the IPs of every host in the store, for --targets-from-db.
// Returns nil if there is no store.
func HostIPs() []string {
	if !Exists() {
		return nil
	}
	s, err := Load()
	if err != nil {
		return nil
	}
	ips := make([]string, 0, len(s.Hosts))
	for _, h := range s.Hosts {
		ips = append(ips, h.IP)
	}
	return ips
}

// LookupSecret returns the best stored secret for username (case-insensitive),
// for credential reuse. A hash is preferred over a password, and a matching
// domain over any domain. Returns ok=false if there is no store or no match.
func LookupSecret(domain, username string) (secret string, isHash bool, ok bool) {
	if !Exists() {
		return "", false, false
	}
	s, err := Load()
	if err != nil {
		return "", false, false
	}
	u := strings.ToLower(username)
	d := strings.ToLower(domain)
	// Priority: domain+hash > domain+password > any+hash > any+password.
	best := -1
	for _, c := range s.Creds {
		if strings.ToLower(c.Username) != u || c.Secret == "" {
			continue
		}
		domMatch := d != "" && strings.ToLower(c.Domain) == d
		var rank int
		switch {
		case domMatch && c.IsHash:
			rank = 3
		case domMatch:
			rank = 2
		case c.IsHash:
			rank = 1
		default:
			rank = 0
		}
		if rank > best {
			best, secret, isHash, ok = rank, c.Secret, c.IsHash, true
		}
	}
	return secret, isHash, ok
}
