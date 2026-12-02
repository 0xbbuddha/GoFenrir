package smb

import (
	"fmt"
	"time"

	smbclient "github.com/TheManticoreProject/Manticore/network/smb/client"
	"github.com/TheManticoreProject/Manticore/windows/credentials"
)

// DialTimeout bounds every SMB connect/negotiate attempt. Zero keeps the
// manticore default (10s); a negative value disables the bound. It is set once
// from the --timeout flag before any session is opened.
var DialTimeout time.Duration

type Session struct {
	Host   string
	Port   int
	Client *smbclient.Client
}

// DialOptions returns the shared dial options (currently the configured timeout),
// so probes that dial outside NewSession stay consistent with it.
func DialOptions() smbclient.Options {
	return smbclient.Options{DialTimeout: DialTimeout}
}

func NewSession(host string, port int, domain, username, password, hash string) (*Session, error) {
	creds, err := credentials.NewCredentials(domain, username, password, hash)
	if err != nil {
		return nil, fmt.Errorf("invalid credentials: %w", err)
	}

	c, err := smbclient.Dial(host, port, DialOptions())
	if err != nil {
		return nil, fmt.Errorf("connection failed: %w", err)
	}

	if err := c.Login(creds); err != nil {
		c.Disconnect()
		return nil, fmt.Errorf("authentication failed: %w", err)
	}

	return &Session{
		Host:   host,
		Port:   port,
		Client: c,
	}, nil
}

// KerberosAuth carries optional Kerberos material for a Kerberos (SPNEGO) login.
// The strongest secret present is used: ccache, kirbi, keytab, AES key, then the
// NT hash / password passed to the session.
type KerberosAuth struct {
	AESKey string
	CCache string
	Kirbi  string
	Keytab string
}

// NewKerberosSession authenticates over SMB with Kerberos. The KDC is the target
// host itself (so it works by IP, like impacket, without DNS SRV discovery), and
// the service SPN is cifs/<server DNS name> discovered from the negotiate — so an
// IP target still names a registered principal.
func NewKerberosSession(host string, port int, domain, username, password, hash string, krb KerberosAuth) (*Session, error) {
	creds, err := credentials.NewCredentials(domain, username, password, hash)
	if err != nil {
		return nil, fmt.Errorf("invalid credentials: %w", err)
	}
	if krb.CCache != "" {
		if err := creds.SetCCache(krb.CCache); err != nil {
			return nil, fmt.Errorf("ccache: %w", err)
		}
	}
	if krb.Kirbi != "" {
		if err := creds.SetKirbi(krb.Kirbi); err != nil {
			return nil, fmt.Errorf("kirbi: %w", err)
		}
	}
	if krb.Keytab != "" {
		if err := creds.SetKeytab(krb.Keytab); err != nil {
			return nil, fmt.Errorf("keytab: %w", err)
		}
	}
	if krb.AESKey != "" {
		if err := creds.SetAESKey(krb.AESKey); err != nil {
			return nil, fmt.Errorf("aes-key: %w", err)
		}
	}

	c, err := smbclient.Dial(host, port, DialOptions())
	if err != nil {
		return nil, fmt.Errorf("connection failed: %w", err)
	}

	spnHost := host
	if name := c.ServerIdentity().DNSComputerName; name != "" {
		spnHost = name
	}
	if err := c.LoginKerberos(creds, smbclient.KerberosOptions{KDCHost: host, SPN: "cifs/" + spnHost}); err != nil {
		c.Disconnect()
		return nil, fmt.Errorf("authentication failed: %w", err)
	}

	return &Session{
		Host:   host,
		Port:   port,
		Client: c,
	}, nil
}

func (s *Session) TreeConnect(share string) error {
	return s.Client.TreeConnect(share)
}

func (s *Session) Close() {
	s.Client.Disconnect()
}
