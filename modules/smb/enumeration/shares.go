package enumeration

import (
	"fmt"
	"strings"
	"time"

	mssrvs "github.com/TheManticoreProject/Manticore/network/dcerpc/ms-protocols/ms-srvs"

	"github.com/0xbbuddha/GoFenrir/protocols/smb"
)

var CommonShares = []string{
	"ADMIN$",
	"C$",
	"D$",
	"IPC$",
	"NETLOGON",
	"SYSVOL",
	"print$",
}

// ShareEntry describes a share returned by NetrShareEnum.
type ShareEntry struct {
	Name      string
	TypeLabel string // "Disk", "Print", "IPC", "Device", etc.
	Comment   string
	Hidden    bool // name ends with '$'
	CanRead   bool
	CanWrite  bool
}

// probeAccess connects to a share and tests read (list the root) and write
// (create then remove a throwaway directory). The write probe briefly creates a
// uniquely-named directory on a disk share and deletes it; it is skipped for
// IPC/Print shares. Both are best-effort: any error just means "no".
func probeAccess(session *smb.Session, name, typeLabel string) (read, write bool) {
	if session.Client.TreeConnect(name) != nil {
		return false, false
	}
	if _, err := session.Client.ListDirectory("", "*"); err == nil {
		read = true
	}
	if strings.HasPrefix(typeLabel, "Disk") {
		probe := fmt.Sprintf("gf_%d", time.Now().UnixNano())
		if session.Client.CreateDirectory(probe) == nil {
			write = true
			session.Client.DeleteDirectory(probe)
		}
	}
	return read, write
}

const (
	stypeDiskTree  = uint32(0x00000000)
	stypePrintQ    = uint32(0x00000001)
	stypeDevice    = uint32(0x00000002)
	stypeIPC       = uint32(0x00000003)
	stypeSpecial   = uint32(0x80000000)
	stypeTemporary = uint32(0x40000000)
)

// DiscoverShares lists every share via NetrShareEnum (the same method netexec
// uses), returning type, comment and read access for each. If the RPC
// enumeration is refused (common for low-privileged users), it falls back to
// probing the well-known share names so at least the reachable ones surface.
// The returned bool is true when the fallback probe was used.
func DiscoverShares(session *smb.Session) ([]ShareEntry, bool, error) {
	entries, err := EnumShares(session)
	if err == nil {
		return entries, false, nil
	}

	// Enumeration denied: probe the common names directly.
	probed := make([]ShareEntry, 0, len(CommonShares))
	for _, name := range CommonShares {
		typeLabel := "Disk"
		if name == "IPC$" {
			typeLabel = "IPC"
		}
		read, write := probeAccess(session, name, typeLabel)
		if !read && !write {
			continue // not connectable / no access
		}
		probed = append(probed, ShareEntry{
			Name:      name,
			TypeLabel: typeLabel,
			Hidden:    name[len(name)-1] == '$',
			CanRead:   read,
			CanWrite:  write,
		})
	}
	if len(probed) == 0 {
		return nil, true, err
	}
	return probed, true, nil
}

// EnumShares lists all shares on the target via srvsvc NetrShareEnum (level 1),
// then attempts a TreeConnect on each to determine read access.
func EnumShares(session *smb.Session) ([]ShareEntry, error) {
	if err := session.TreeConnect("IPC$"); err != nil {
		return nil, fmt.Errorf("IPC$: %w", err)
	}

	srvs := mssrvs.New(session.Client)
	shares, err := srvs.ListShares()
	if err != nil {
		return nil, fmt.Errorf("ListShares: %w", err)
	}

	entries := make([]ShareEntry, 0, len(shares))
	for _, s := range shares {
		e := ShareEntry{
			Name:    s.Name,
			Comment: s.Comment,
			Hidden:  len(s.Name) > 0 && s.Name[len(s.Name)-1] == '$',
		}

		base := s.Type &^ (stypeSpecial | stypeTemporary)
		switch base {
		case stypeDiskTree:
			e.TypeLabel = "Disk"
		case stypePrintQ:
			e.TypeLabel = "Print"
		case stypeDevice:
			e.TypeLabel = "Device"
		case stypeIPC:
			e.TypeLabel = "IPC"
		default:
			e.TypeLabel = fmt.Sprintf("Type(%d)", base)
		}
		if s.Type&stypeSpecial != 0 {
			e.TypeLabel += "/Special"
		}
		if s.Type&stypeTemporary != 0 {
			e.TypeLabel += "/Temp"
		}

		e.CanRead, e.CanWrite = probeAccess(session, e.Name, e.TypeLabel)
		entries = append(entries, e)
	}
	return entries, nil
}
