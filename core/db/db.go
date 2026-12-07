// Package db is GoFenrir's loot store: a SQLite database under ~/.gofenrir that
// capitalises hosts and valid credentials across runs (the gfdb console reads
// it, and so can any SQLite-aware tool). The driver is pure Go (modernc), so no
// cgo and `go install` stays toolchain-free.
package db

import (
	"database/sql"
	"os"
	"path/filepath"
	"sync"

	_ "modernc.org/sqlite"
)

// Host is one target seen with a working session.
type Host struct {
	IP      string
	Name    string
	Domain  string
	OS      string
	Signing string
}

// Cred is one credential proven valid.
type Cred struct {
	Domain   string
	Username string
	Secret   string
	IsHash   bool
}

// Store is an in-memory snapshot (what gfdb reads).
type Store struct {
	Hosts []Host
	Creds []Cred
}

const schema = `
CREATE TABLE IF NOT EXISTS hosts (
	ip TEXT PRIMARY KEY, name TEXT, domain TEXT, os TEXT, signing TEXT
);
CREATE TABLE IF NOT EXISTS creds (
	domain TEXT, username TEXT, secret TEXT, is_hash INTEGER,
	PRIMARY KEY (domain, username, secret)
);`

var (
	mu      sync.Mutex
	conn    *sql.DB
	openErr error
	created bool // the database file did not exist when first opened
)

// Path is the default store location (~/.gofenrir/default/store.db).
func Path() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".gofenrir", "default", "store.db")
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
	if h.IP == "" {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	d, err := openDB()
	if err != nil {
		return
	}
	if _, err := d.Exec(`INSERT OR IGNORE INTO hosts(ip,name,domain,os,signing) VALUES(?,?,?,?,?)`,
		h.IP, h.Name, h.Domain, h.OS, h.Signing); err != nil {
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
	if c.Username == "" {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	d, err := openDB()
	if err != nil {
		return
	}
	d.Exec(`INSERT OR IGNORE INTO creds(domain,username,secret,is_hash) VALUES(?,?,?,?)`,
		c.Domain, c.Username, c.Secret, boolInt(c.IsHash))
}

// Init opens (creating if needed) the database so callers can announce a
// freshly created store. It returns whether the file was just created, the
// path, and any open error.
func Init() (bool, string, error) {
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
	rows, err := d.Query(`SELECT ip,name,domain,os,signing FROM hosts ORDER BY ip`)
	if err != nil {
		return s, err
	}
	for rows.Next() {
		var h Host
		if err := rows.Scan(&h.IP, &h.Name, &h.Domain, &h.OS, &h.Signing); err != nil {
			rows.Close()
			return s, err
		}
		s.Hosts = append(s.Hosts, h)
	}
	rows.Close()

	crows, err := d.Query(`SELECT domain,username,secret,is_hash FROM creds ORDER BY domain,username`)
	if err != nil {
		return s, err
	}
	defer crows.Close()
	for crows.Next() {
		var c Cred
		var isHash int
		if err := crows.Scan(&c.Domain, &c.Username, &c.Secret, &isHash); err != nil {
			return s, err
		}
		c.IsHash = isHash != 0
		s.Creds = append(s.Creds, c)
	}
	return s, nil
}
